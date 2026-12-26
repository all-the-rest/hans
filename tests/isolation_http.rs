//! User isolation over HTTP: owner-scoped sessions, workspaces, widgets,
//! revisions, rate limits and cancellation flags. Local synthetic fixtures only.

use base64::Engine;
use hans::auth::hash_password;
use hans::config::{validate_config, Config};
use hans::db::{now_ms, Store};
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    store: Arc<Store>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    dir: PathBuf,
}
impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn config(dir: &Path, script: Value, limits: Value) -> Config {
    validate_config(&json!({
        "secret": "0123456789abcdef0123456789abcdef", "host": "127.0.0.1",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "auto", "dataDir": dir.join("sandboxes"), "uidBase": 26000,
            "commandTimeoutMs": 10_000, "maxOutputBytes": 65_536,
            "codeTimeoutMs": 5_000, "codeMaxOutputBytes": 65_536, "codeMaxHeapBytes": 33_554_432},
        "provider": {"type": "fake", "script": script},
        "agent": {"maxSteps": 6, "historyMessages": 20}, "limits": limits
    }), "isolation-http-test").unwrap()
}
fn start(name: &str, script: Value, limits: Value) -> TestServer {
    let dir = std::env::temp_dir().join(format!(
        "hans-iso-{name}-{}-{}",
        std::process::id(),
        now_ms()
    ));
    let app = App::create(config(&dir, script, limits), &mut |_| {}).unwrap();
    let store = app.store.clone();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || serve_listener(app, listener, flag));
    TestServer {
        port,
        shutdown,
        store,
        dir,
    }
}
fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}
const ALICE: &str = "alice-password";
const BOB: &str = "bob-password";

/// `line` is the request line, e.g. "GET /api/sessions".
fn call(port: u16, auth: &str, line: &str, payload: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let timeout = Some(Duration::from_secs(20));
    stream.set_read_timeout(timeout).unwrap();
    let raw = format!(
        "{line} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{payload}",
        payload.len());
    stream.write_all(raw.as_bytes()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap_or(("", &response));
    let words: Vec<&str> = head.split_whitespace().collect();
    let status = words.get(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    (status, body.to_string())
}
fn value(port: u16, auth: &str, line: &str, payload: &str) -> Value {
    serde_json::from_str(&call(port, auth, line, payload).1).unwrap_or(Value::Null)
}
fn code(port: u16, auth: &str, line: &str, payload: &str) -> u16 {
    call(port, auth, line, payload).0
}
fn events(body: &str) -> Vec<Value> {
    let lines = body.lines().filter_map(|l| l.strip_prefix("data: "));
    lines.filter_map(|l| serde_json::from_str(l).ok()).collect()
}
fn ids(body: &Value) -> Vec<&str> {
    let rows = body["data"].as_array().into_iter().flatten();
    rows.filter_map(|r| r["id"].as_str()).collect()
}
fn session(port: u16, auth: &str, title: &str) -> String {
    let payload = json!({"title": title}).to_string();
    let v = value(port, auth, "POST /api/sessions", &payload);
    v["id"].as_str().unwrap().to_string()
}
fn send(port: u16, auth: &str, id: &str, content: &str) -> String {
    let line = format!("POST /api/sessions/{id}/messages");
    let payload = json!({"content": content}).to_string();
    call(port, auth, &line, &payload).1
}
fn detail(port: u16, auth: &str, id: &str) -> Value {
    value(port, auth, &format!("GET /api/sessions/{id}"), "")
}
fn tool_result(body: &str) -> Value {
    let found = events(body)
        .into_iter()
        .find(|e| e["type"] == "tool_result");
    found.expect("tool result")
}

#[test]
fn alice_cannot_read_bobs_detail_children_or_search_by_his_parent_id() {
    let server = start("read", json!([]), json!({}));
    let p = server.port;
    let alice = basic("alice", ALICE);
    let bob = basic("bob", BOB);
    let bob_id = session(p, &bob, "alpha secret");
    let child = server
        .store
        .create_agent_session("bob", "alpha child", "build", Some(&bob_id))
        .unwrap()
        .id;
    for path in [
        format!("/api/sessions/{bob_id}"),
        format!("/api/sessions/{bob_id}/children"),
        format!("/api/sessions/{child}"),
    ] {
        assert_eq!(code(p, &alice, &format!("GET {path}"), ""), 404, "{path}");
    }
    let found = value(p, &alice, "GET /api/sessions?search=alpha", "");
    assert!(ids(&found).is_empty(), "{found}");
    let found = value(
        p,
        &alice,
        &format!("GET /api/sessions?parentID={bob_id}"),
        "",
    );
    assert!(found["data"].as_array().unwrap().is_empty(), "{found}");
    assert_eq!(detail(p, &bob, &bob_id)["title"], "alpha secret");
}

#[test]
fn alice_cannot_mutate_bobs_session_and_no_audit_row_is_written_for_her() {
    let server = start("mutate", json!([]), json!({}));
    let p = server.port;
    let alice = basic("alice", ALICE);
    let bob = basic("bob", BOB);
    let bob_id = session(p, &bob, "bob keeps");
    let base = format!("/api/sessions/{bob_id}");
    for (line, payload) in [
        (
            format!("POST {base}/messages"),
            json!({"content": "steal"}).to_string(),
        ),
        (format!("POST {base}/interrupt"), String::new()),
        (
            format!("PATCH {base}"),
            json!({"title": "stolen"}).to_string(),
        ),
        (format!("DELETE {base}"), String::new()),
    ] {
        assert_eq!(code(p, &alice, &line, &payload), 404, "{line}");
    }
    let audit = value(p, &alice, "GET /api/audit?limit=100", "");
    let leaked: Vec<&Value> = audit["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["username"] == "alice" && e["detail"] == bob_id)
        .collect();
    assert!(leaked.is_empty(), "{leaked:?}");
    assert_eq!(detail(p, &bob, &bob_id)["title"], "bob keeps");
}

#[cfg(target_os = "linux")]
#[test]
fn shortcuts_cannot_cross_user_workspaces_in_either_direction() {
    let server = start("workspace", json!([]), json!({}));
    let p = server.port;
    let alice = basic("alice", ALICE);
    let bob = basic("bob", BOB);
    let a = session(p, &alice, "alice files");
    let b = session(p, &bob, "bob files");
    send(p, &alice, &a, "write:shared.txt|alice-secret");
    send(p, &bob, &b, "write:shared.txt|bob-secret");
    let alice_file = server.dir.join("sandboxes/alice/workspace/shared.txt");
    let bob_file = server.dir.join("sandboxes/bob/workspace/shared.txt");
    assert_eq!(
        std::fs::read_to_string(&alice_file).unwrap(),
        "alice-secret"
    );
    assert_eq!(std::fs::read_to_string(&bob_file).unwrap(), "bob-secret");
    let body = send(p, &alice, &a, &format!("shell: cat {}", bob_file.display()));
    let out = tool_result(&body)["output"].as_str().unwrap().to_string();
    assert!(
        out.contains("Permission denied") && !out.contains("bob-secret"),
        "{out}"
    );
    let body = send(p, &bob, &b, &format!("shell: cat {}", alice_file.display()));
    let out = tool_result(&body)["output"].as_str().unwrap().to_string();
    assert!(
        out.contains("Permission denied") && !out.contains("alice-secret"),
        "{out}"
    );
    let body = send(
        p,
        &alice,
        &a,
        &format!("write:{}|stolen", bob_file.display()),
    );
    assert_eq!(tool_result(&body)["ok"], false);
    assert_eq!(std::fs::read_to_string(&bob_file).unwrap(), "bob-secret");
}

#[test]
fn alice_cannot_rename_bobs_session_via_store_or_patch() {
    let server = start("rename", json!([]), json!({}));
    let p = server.port;
    let alice = basic("alice", ALICE);
    let bob = basic("bob", BOB);
    let bob_id = session(p, &bob, "bob original");
    server
        .store
        .rename_session(&bob_id, "alice", "stolen")
        .unwrap();
    assert_eq!(detail(p, &bob, &bob_id)["title"], "bob original");
    let patch = json!({"title": "stolen"}).to_string();
    assert_eq!(
        code(p, &alice, &format!("PATCH /api/sessions/{bob_id}"), &patch),
        404
    );
    assert_eq!(detail(p, &bob, &bob_id)["title"], "bob original");
}

#[test]
fn document_revisions_are_per_user_even_for_the_same_document_id() {
    let server = start(
        "documents",
        json!([
            {"tool": "document", "args": {"id": "note", "title": "Note", "content": "a1"}},
            {"tool": "document", "args": {"id": "note", "title": "Note", "content": "a2"}},
            {"content": "alice done"},
            {"tool": "document", "args": {"id": "note", "title": "Note", "content": "b1"}},
            {"content": "bob done"}
        ]),
        json!({}),
    );
    let p = server.port;
    let alice = basic("alice", ALICE);
    let bob = basic("bob", BOB);
    let a = session(p, &alice, "alice notes");
    let b = session(p, &bob, "bob notes");
    let a_ev = events(&send(p, &alice, &a, "write a"));
    let b_ev = events(&send(p, &bob, &b, "write b"));
    let revisions = |ev: &[Value]| -> Vec<(u64, String)> {
        let ui = ev.iter().filter(|e| e["type"] == "ui");
        ui.map(|e| {
            let block = &e["message"]["blocks"][0];
            (
                block["revision"].as_u64().unwrap(),
                block["content"].as_str().unwrap().into(),
            )
        })
        .collect()
    };
    assert_eq!(
        revisions(&a_ev),
        vec![(1, "a1".into()), (2, "a2".into())],
        "{a_ev:?}"
    );
    assert_eq!(revisions(&b_ev), vec![(1, "b1".into())], "{b_ev:?}");
    // Inspect the parsed document blocks, not raw JSON substrings: a random
    // tool-call id can contain "a1"/"a2" and made this assertion flaky.
    let own = detail(p, &bob, &b)["messages"].clone();
    let documents: Vec<&str> = own
        .as_array()
        .expect("messages array")
        .iter()
        .flat_map(|message| message["blocks"].as_array().into_iter().flatten())
        .filter(|block| block["kind"].as_str() == Some("document"))
        .filter_map(|block| block["content"].as_str())
        .collect();
    assert_eq!(documents, vec!["b1"], "{own}");
}

#[test]
fn another_user_cannot_read_alices_ui_blocks_via_session_detail() {
    let question = json!({"kind": "question", "id": "q", "prompt": "Choose",
        "options": [{"id": "one", "label": "One", "value": "one"}]});
    let server = start(
        "ui",
        json!([
            {"tool": "ui", "args": {"blocks": [question]}}, {"content": "done"}
        ]),
        json!({}),
    );
    let p = server.port;
    let alice = basic("alice", ALICE);
    let bob = basic("bob", BOB);
    let a = session(p, &alice, "alice widget");
    let ev = events(&send(p, &alice, &a, "ask"));
    assert_eq!(
        ev.iter().find(|e| e["type"] == "ui").unwrap()["message"]["blocks"][0]["kind"],
        "question"
    );
    let own = detail(p, &alice, &a);
    let ui: Vec<&Value> = own["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["role"] == "ui")
        .collect();
    assert_eq!(ui.len(), 1);
    assert_eq!(ui[0]["blocks"][0]["id"], "q");
    assert_eq!(code(p, &bob, &format!("GET /api/sessions/{a}"), ""), 404);
    assert!(ids(&value(p, &bob, "GET /api/sessions?search=widget", "")).is_empty());
}

#[test]
fn message_rate_limits_are_per_user() {
    let server = start("rates", json!([]), json!({"messagesPerMinute": 1}));
    let p = server.port;
    let alice = basic("alice", ALICE);
    let bob = basic("bob", BOB);
    let a = session(p, &alice, "alice rate");
    let b = session(p, &bob, "bob rate");
    let once = json!({"content": "one"}).to_string();
    assert_eq!(
        code(
            p,
            &alice,
            &format!("POST /api/sessions/{a}/messages"),
            &once
        ),
        200
    );
    assert_eq!(
        code(
            p,
            &alice,
            &format!("POST /api/sessions/{a}/messages"),
            &once
        ),
        429
    );
    let body = send(p, &bob, &b, "bob one");
    assert!(events(&body).iter().any(|e| e["type"] == "done"), "{body}");
}

#[test]
fn interrupting_alices_turn_does_not_cancel_bobs_concurrent_turn() {
    let server = start("cancel", json!([]), json!({}));
    let p = server.port;
    let alice = basic("alice", ALICE);
    let bob = basic("bob", BOB);
    let a = session(p, &alice, "alice long");
    let b = session(p, &bob, "bob short");
    let mut reader = BufReader::new({
        let mut socket = TcpStream::connect(("127.0.0.1", p)).unwrap();
        let timeout = Some(Duration::from_secs(20));
        socket.set_read_timeout(timeout).unwrap();
        let payload = json!({"content": "shell: sleep 5; echo alice-late"}).to_string();
        let raw = format!(
            "POST /api/sessions/{a}/messages HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: {alice}\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len());
        socket.write_all(raw.as_bytes()).unwrap();
        socket
    });
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap_or(0) > 0 {
        if line.contains("\"type\":\"tool_call\"") {
            break;
        }
        line.clear();
    }
    assert!(line.contains("tool_call"), "alice's shell must start");
    let bob_auth = bob.clone();
    let bob_id = b.clone();
    let handle = std::thread::spawn(move || send(p, &bob_auth, &bob_id, "shell: printf bob-ok"));
    let started = Instant::now();
    let (status, body) = call(p, &alice, &format!("POST /api/sessions/{a}/interrupt"), "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["interrupted"],
        true
    );
    let bob_body = handle.join().unwrap();
    assert!(started.elapsed() < Duration::from_secs(4));
    let result = tool_result(&bob_body);
    assert_eq!(result["ok"], true);
    assert!(result["output"].as_str().unwrap().contains("bob-ok"));
    assert!(events(&bob_body).iter().any(|e| e["type"] == "done"));
    let mut rest = String::new();
    reader.read_to_string(&mut rest).unwrap();
    let a_ev = events(&format!("{line}{rest}"));
    assert!(!a_ev.iter().any(|e| e["type"] == "done"));
}
