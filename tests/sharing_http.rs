//! Issue #30: per-session sharing over HTTP — named grants, public flag and
//! fail-closed config gates. Fixtures use test-only password hashes.

#[rustfmt::skip]
mod sharing {
use base64::Engine;
use hans::auth::hash_password;
use hans::config::Config;
use hans::db::{NewMessage, Store};
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Clone, Copy)]
struct Options { enabled: bool, allow_public: bool }
fn on(enabled: bool, allow_public: bool) -> Options { Options { enabled, allow_public } }

struct TestServer { port: u16, shutdown: Arc<AtomicBool>, dir: PathBuf, store: Arc<Store> }
impl Drop for TestServer {
    fn drop(&mut self) { self.shutdown.store(true, Ordering::Relaxed); }
}
impl TestServer {
    fn restart(&mut self, options: Options) {
        self.shutdown.store(true, Ordering::Relaxed);
        let app = App::create(config(&self.dir, options), &mut |_| {}).unwrap();
        self.store = app.store.clone();
        let (listener, port) = bind("127.0.0.1", 0).unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = shutdown.clone();
        std::thread::spawn(move || serve_listener(app, listener, flag));
        self.port = port;
        self.shutdown = shutdown;
    }
}

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("hans-sharing-{name}-{}-{}", std::process::id(), hans::db::now_ms()))
}

fn config(dir: &Path, options: Options) -> Config {
    hans::config::validate_config(&config_value(dir, options), "test").unwrap()
}

fn config_value(dir: &Path, options: Options) -> Value {
    let hash = |name: &str| hash_password(&format!("{name}-password")).unwrap();
    json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1", "port": 8787, "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash("alice"), "role": "admin"},
            {"username": "bob", "passwordHash": hash("bob"), "role": "user"},
            {"username": "carol", "passwordHash": hash("carol"), "role": "user"}
        ],
        "sandbox": {
            "runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 22000,
            "commandTimeoutMs": 10000, "maxOutputBytes": 65536, "codeTimeoutMs": 5000,
            "codeMaxOutputBytes": 65536, "codeMaxHeapBytes": 33554432
        },
        "provider": {"type": "fake"}, "agent": {"maxSteps": 4, "historyMessages": 20},
        "limits": {"loginPerMinute": 10000, "messagesPerMinute": 10000, "toolCallsPerMinute": 10000},
        "sharing": {
            "enabled": options.enabled, "allowPublic": options.allow_public,
            "allowedUsers": ["bob", "carol"]
        }
    })
}

fn start(name: &str, options: Options) -> TestServer {
    start_with(name, options, json!({}))
}

fn start_with(name: &str, options: Options, plugins: Value) -> TestServer {
    let dir = temp_dir(name);
    let mut value = config_value(&dir, options);
    value["plugins"] = plugins;
    let config = hans::config::validate_config(&value, "test").unwrap();
    let app = App::create(config, &mut |_| {}).unwrap();
    let store = app.store.clone();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || serve_listener(app, listener, flag));
    TestServer { port, shutdown, dir, store }
}

fn basic(user: &str) -> String {
    format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{user}:{user}-password")))
}

fn request(port: u16, method: &str, path: &str, auth: Option<&str>, body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(std::time::Duration::from_secs(20))).unwrap();
    let body = body.unwrap_or("");
    let mut text = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n", body.len());
    if let Some(auth) = auth { text.push_str(&format!("Authorization: {auth}\r\n")); }
    text.push_str("\r\n");
    text.push_str(body);
    stream.write_all(text.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or(("", &text));
    let status = head.lines().next().and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok()).unwrap_or(0);
    (status, body.to_string())
}

macro_rules! req {
    ($s:expr, $m:expr, $p:expr, $a:expr) => { request($s.port, $m, &$p, Some(&$a), None) };
    ($s:expr, $m:expr, $p:expr, $a:expr, $b:expr) => { request($s.port, $m, &$p, Some(&$a), Some(&$b.to_string())) };
}

fn json_body(text: &str) -> Value { serde_json::from_str(text).unwrap_or(Value::Null) }
fn create(port: u16, auth: &str, title: &str) -> String {
    let (status, body) = request(port, "POST", "/api/sessions", Some(auth), Some(&json!({"title": title}).to_string()));
    assert_eq!(status, 201);
    json_body(&body)["id"].as_str().unwrap().to_string()
}
fn say(port: u16, auth: &str, id: &str, content: &str) -> u16 {
    request(port, "POST", &format!("/api/sessions/{id}/messages"), Some(auth), Some(&json!({"content": content}).to_string())).0
}
fn command(port: u16, auth: &str, id: &str, command: &str, arguments: &str) -> u16 {
    request(port, "POST", &format!("/api/sessions/{id}/command"), Some(auth), Some(&json!({"command": command, "arguments": arguments}).to_string())).0
}

fn grant(port: u16, auth: &str, id: &str, target: &str) -> (u16, Value) {
    let (status, body) = request(port, "POST", &format!("/api/sessions/{id}/shares"), Some(auth), Some(&json!({"username": target}).to_string()));
    (status, json_body(&body))
}
fn public_toggle(port: u16, auth: &str, id: &str, value: &str) -> (u16, Value) {
    let (status, body) = request(port, "PATCH", &format!("/api/sessions/{id}/shares/public"), Some(auth), Some(value));
    (status, json_body(&body))
}

#[test]
fn named_grant_is_read_only_and_revoke_restores_privacy() {
    // `example` is enabled and has state: only the owner may see its field.
    let server = start_with(
        "grant",
        on(true, false),
        json!({"example": {"enabled": true}}),
    );
    let (alice, bob, carol) = (basic("alice"), basic("bob"), basic("carol"));
    let id = create(server.port, &alice, "shared title");
    assert_eq!(say(server.port, &alice, &id, "shared text"), 200);
    assert_eq!(command(server.port, &alice, &id, "goal", "shared objective"), 200);
    assert_eq!(command(server.port, &alice, &id, "example", "hello"), 200);
    let child = server.store.create_agent_session("alice", "child", "build", Some(&id)).unwrap();

    assert_eq!(req!(server, "GET", format!("/api/sessions/{id}"), bob).0, 404, "no leak before grant");
    assert_eq!(grant(server.port, &alice, &id, "bob").0, 200);
    let (status, body) = req!(server, "GET", format!("/api/sessions/{id}/shares"), alice);
    assert_eq!(status, 200);
    let shape = json_body(&body);
    assert_eq!(shape["owner"], "alice");
    assert_eq!(shape["users"], json!(["bob"]));
    assert_eq!(shape["public"], false);
    assert_eq!(grant(server.port, &alice, &id, "bob").0, 200, "duplicate grant is idempotent");

    let (status, body) = req!(server, "GET", "/api/sessions?search=shared", bob);
    assert_eq!(status, 200);
    let listed = json_body(&body);
    assert!(listed["data"].as_array().unwrap().iter().any(|row| row["title"] == "shared title"));
    let (status, body) = req!(server, "GET", format!("/api/sessions?parentID={id}"), bob);
    assert_eq!(json_body(&body)["data"][0]["id"], child.id, "parentID={status}");
    let (status, body) = req!(server, "GET", format!("/api/sessions/{id}"), bob);
    assert_eq!(status, 200);
    let detail = json_body(&body);
    assert_eq!(detail["username"], "alice", "decrypt with owner, not viewer");
    assert_eq!(detail["title"], "shared title");
    assert!(detail["messages"][0]["content"].as_str().unwrap().contains("shared text"));
    // `goal` stays ordinary session payload for shared readers (as before
    // the plugin port); every other plugin view field stays owner-only.
    assert_eq!(detail["goal"]["text"], "shared objective");
    assert!(detail["goal"]["updatedAt"].as_i64().unwrap() > 0);
    assert!(detail.get("example").is_none(), "{detail}");
    // The owner does see the enabled `example` field (its state was written).
    let (status, body) = req!(server, "GET", format!("/api/sessions/{id}"), alice);
    assert_eq!(status, 200);
    let owner_detail = json_body(&body);
    assert_eq!(owner_detail["example"]["state"]["last"], "hello", "{owner_detail}");
    assert_eq!(owner_detail["goal"]["text"], "shared objective");

    // A corrupt goal is a 500 for shared readers too, never a masked null.
    let raw = rusqlite::Connection::open(server.dir.join("hans.db")).unwrap();
    raw.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
    raw.execute(
        "UPDATE session_plugin_state SET state = '{\"status\":\"verified\"}'
          WHERE session_id = ?1 AND plugin = 'goal'",
        rusqlite::params![id],
    ).unwrap();
    assert_eq!(req!(server, "GET", format!("/api/sessions/{id}"), bob).0, 500);
    raw.execute(
        "DELETE FROM session_plugin_state WHERE session_id = ?1 AND plugin = 'goal'",
        rusqlite::params![id],
    ).unwrap();

    let (status, body) = req!(server, "GET", format!("/api/sessions/{id}/children"), bob);
    assert_eq!(status, 200);
    assert_eq!(json_body(&body)["data"][0]["id"], child.id);
    let (status, _) = req!(server, "GET", format!("/api/sessions/{id}"), carol);
    assert_eq!(status, 404, "grant is only for the named user");

    for (method, path, body) in [
        ("PATCH", format!("/api/sessions/{id}"), Some(json!({"title": "stolen"}).to_string())),
        ("DELETE", format!("/api/sessions/{id}"), None),
        ("POST", format!("/api/sessions/{id}/messages"), Some(json!({"content": "stolen"}).to_string())),
        ("POST", format!("/api/sessions/{id}/interrupt"), None),
    ] {
        let (status, _) = request(server.port, method, &path, Some(&bob), body.as_deref());
        assert_eq!(status, 403, "{method} {path} must be read-only");
    }
    assert_eq!(say(server.port, &alice, &id, "owner still writes"), 200);

    assert_eq!(request(server.port, "DELETE", &format!("/api/sessions/{id}/shares/bob"), Some(&alice), None).0, 204);
    assert_eq!(req!(server, "GET", format!("/api/sessions/{id}"), bob).0, 404);
    assert_eq!(request(server.port, "DELETE", &format!("/api/sessions/{id}/shares/bob"), Some(&alice), None).0, 404);
}

#[test]
fn public_sharing_is_for_authenticated_users_and_audited() {
    let server = start_with(
        "public",
        on(true, true),
        json!({"example": {"enabled": true}}),
    );
    let (alice, bob, carol) = (basic("alice"), basic("bob"), basic("carol"));
    let id = create(server.port, &alice, "public title");
    assert_eq!(say(server.port, &alice, &id, "public marker"), 200);
    assert_eq!(command(server.port, &alice, &id, "goal", "public objective"), 200);
    assert_eq!(command(server.port, &alice, &id, "example", "hello"), 200);
    let (status, body) = public_toggle(server.port, &alice, &id, "{\"public\":true}");
    assert_eq!(status, 200);
    assert_eq!(body["public"], true);
    for user in [&bob, &carol] {
        let (status, body) = req!(server, "GET", format!("/api/sessions/{id}"), user);
        assert_eq!(status, 200);
        let detail = json_body(&body);
        assert!(detail["messages"][0]["content"].as_str().unwrap().contains("public marker"));
        assert_eq!(detail["goal"]["text"], "public objective");
        assert!(detail.get("example").is_none(), "public readers see only goal: {detail}");
    }
    let (_, body) = req!(server, "GET", format!("/api/sessions/{id}"), alice);
    assert_eq!(json_body(&body)["example"]["state"]["last"], "hello");
    let (status, _) = request(server.port, "GET", &format!("/api/sessions/{id}"), None, None);
    assert_eq!(status, 401, "no anonymous access");
    assert_eq!(say(server.port, &bob, &id, "stolen"), 403);
    assert_eq!(public_toggle(server.port, &bob, &id, "{\"public\":false}").0, 404, "owner only");
    let (status, body) = req!(server, "GET", "/api/audit?limit=100", alice);
    assert_eq!(status, 200);
    let audit = json_body(&body)["data"].as_array().unwrap().clone();
    assert!(audit.iter().any(|row| row["action"] == "share.public_on" && row["detail"] == id));
    assert!(!audit.iter().any(|row| row["detail"].as_str().unwrap_or("").contains("public marker")));
    assert_eq!(public_toggle(server.port, &alice, &id, "{\"public\":false}").0, 200);
    assert_eq!(req!(server, "GET", format!("/api/sessions/{id}"), carol).0, 404);
}

#[test]
fn config_gates_fail_closed_on_the_same_database() {
    let mut server = start("restart", on(true, true));
    let (alice, bob, carol) = (basic("alice"), basic("bob"), basic("carol"));
    let id = create(server.port, &alice, "persisted");
    let child = server.store.create_agent_session("alice", "child", "build", Some(&id)).unwrap();
    assert_eq!(grant(server.port, &alice, &id, "bob").0, 200);
    assert_eq!(public_toggle(server.port, &alice, &id, "{\"public\":true}").0, 200);

    // Same DB, next process with sharing disabled: stored rows are inert.
    server.restart(on(false, false));
    assert_eq!(req!(server, "GET", format!("/api/sessions/{id}/shares"), alice).0, 403);
    assert_eq!(request(server.port, "DELETE", &format!("/api/sessions/{id}/shares/bob"), Some(&alice), None).0, 403);
    assert_eq!(req!(server, "GET", format!("/api/sessions/{id}"), bob).0, 404);
    let (status, body) = req!(server, "GET", "/api/sessions", bob);
    assert!(json_body(&body)["data"].as_array().unwrap().is_empty(), "{status}");
    let (status, body) = req!(server, "GET", format!("/api/sessions/{id}"), alice);
    assert_eq!(json_body(&body)["sharedPublic"], true, "flag retained: {status}");

    // Enabled again, but allowPublic=false: the grant works, public stays inert.
    server.restart(on(true, false));
    assert_eq!(req!(server, "GET", format!("/api/sessions/{id}"), bob).0, 200);
    assert_eq!(req!(server, "GET", format!("/api/sessions/{id}"), carol).0, 404);
    assert_eq!(public_toggle(server.port, &alice, &id, "{\"public\":false}").0, 403);
    let (status, body) = req!(server, "GET", format!("/api/sessions/{id}/children"), bob);
    assert_eq!(json_body(&body)["data"][0]["id"], child.id, "children: {status}");

    server.restart(on(true, true));
    assert_eq!(req!(server, "GET", format!("/api/sessions/{id}"), carol).0, 200, "public readable again");
}

#[test]
fn run_pins_stay_private_in_shared_transcripts() {
    let server = start("runpins", on(true, true));
    let (alice, bob, carol) = (basic("alice"), basic("bob"), basic("carol"));
    let id = create(server.port, &alice, "pinned transcript");
    let metadata = json!({
        "automation": {"id": "aut", "run": 1},
        "runPins": {"mcpServers": ["secret-server"], "systemPrompt": "agent"},
    });
    server
        .store
        .add_message(
            &id,
            "alice",
            NewMessage {
                role: "user",
                content: "automation prompt",
                metadata: Some(&metadata),
                ..Default::default()
            },
        )
        .unwrap();
    // The owner keeps the run metadata.
    let (_, body) = req!(server, "GET", format!("/api/sessions/{id}"), alice);
    assert_eq!(
        json_body(&body)["messages"][0]["metadata"]["runPins"]["systemPrompt"],
        "agent"
    );
    // A named grantee and a public viewer see the automation link, never the pin.
    assert_eq!(grant(server.port, &alice, &id, "bob").0, 200);
    assert_eq!(
        public_toggle(server.port, &alice, &id, "{\"public\":true}").0,
        200
    );
    for viewer in [&bob, &carol] {
        let (status, body) = req!(server, "GET", format!("/api/sessions/{id}"), viewer);
        assert_eq!(status, 200);
        let detail = json_body(&body);
        let metadata = &detail["messages"][0]["metadata"];
        assert!(metadata.get("runPins").is_none(), "{detail}");
        assert_eq!(metadata["automation"]["id"], "aut");
    }
}

#[test]
fn session_prompt_is_visible_to_grantee_and_public_viewers() {
    // Owner decision (#113): the session system prompt is ordinary session
    // payload data, like agent/model/goal, so readable non-owners see it.
    // Only run-pin metadata stays owner-only.
    let server = start("prompt", on(true, true));
    let (alice, bob, carol) = (basic("alice"), basic("bob"), basic("carol"));
    let marker = "SHARED_SESSION_PROMPT_MARKER";
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        Some(&alice),
        Some(&json!({"title": "prompted", "systemPrompt": marker}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let id = json_body(&body)["id"].as_str().unwrap().to_string();
    assert_eq!(grant(server.port, &alice, &id, "bob").0, 200);
    assert_eq!(public_toggle(server.port, &alice, &id, "{\"public\":true}").0, 200);
    for viewer in [&alice, &bob, &carol] {
        let (status, body) = request(
            server.port,
            "GET",
            &format!("/api/sessions/{id}"),
            Some(viewer.as_str()),
            None,
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(json_body(&body)["systemPrompt"], marker, "{viewer}");
    }
    // The list payload carries it too (it is part of every session value).
    let (status, body) = request(server.port, "GET", "/api/sessions", Some(bob.as_str()), None);
    assert_eq!(status, 200);
    let listed = json_body(&body);
    let row = listed["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .expect("granted session is listed");
    assert_eq!(row["systemPrompt"], marker);
    // Read visibility never becomes write access: a grantee and a public
    // viewer both stay 403 on the prompt field, and the stored value is
    // unchanged.
    for viewer in [&bob, &carol] {
        let (status, body) = request(
            server.port,
            "PATCH",
            &format!("/api/sessions/{id}"),
            Some(viewer.as_str()),
            Some(&json!({"systemPrompt": "hijacked"}).to_string()),
        );
        assert_eq!(status, 403, "{viewer}: {body}");
    }
    let (status, body) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}"),
        Some(alice.as_str()),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["systemPrompt"], marker);
}

#[test]
fn share_endpoints_are_owner_only_and_strict() {
    let server = start("strict", on(true, false));
    let (alice, bob) = (basic("alice"), basic("bob"));
    let id = create(server.port, &alice, "strict");
    for body in [None, Some("null"), Some("{\"username\":3}"), Some("{}")] {
        let (status, _) = request(server.port, "POST", &format!("/api/sessions/{id}/shares"), Some(&alice), body);
        assert_eq!(status, 400, "bad payload: {body:?}");
    }
    assert_eq!(grant(server.port, &alice, &id, "ghost").0, 403);
    assert_eq!(grant(server.port, &alice, &id, "alice").0, 403, "no self-share");
    assert_eq!(grant(server.port, &bob, &id, "bob").0, 404, "non-owner cannot grant");
    assert_eq!(public_toggle(server.port, &alice, &id, "{\"public\":\"yes\"}").0, 403, "allowPublic=false");
    assert_eq!(req!(server, "GET", "/api/sessions/missing/shares", alice).0, 404);

    let disabled = start("disabled", on(false, false));
    assert_eq!(req!(disabled, "GET", format!("/api/sessions/{id}/shares"), alice).0, 403);
    assert_eq!(req!(disabled, "GET", "/api/sessions/whatever/shares", alice).0, 403, "gate precedes lookup");
    assert_eq!(request(disabled.port, "PATCH", "/api/sessions/whatever/shares/public", Some(&alice), Some("{\"public\":true}")).0, 403);
    let (status, body) = req!(disabled, "GET", "/api/me", alice);
    assert_eq!(json_body(&body)["sharing"]["enabled"], false, "me: {status}");
}
include!("support/transcript_page_cases.rs");
}
