//! Issue #97 Phase 1: fail-closed admin config reload, conservative hot /
//! restart-only classification, MCP reconcile and per-step tool refresh.
//! Marker discipline: no config value, secret or file content may appear in
//! a response, audit row or owner event.

use base64::Engine;
use hans::auth::hash_password;
use hans::config::load_config;
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

const MARKER: &str = "MARKER-RELOAD-SECRET-9c4f21";
static NEXT: AtomicU64 = AtomicU64::new(0);

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
    path: PathBuf,
    value: Value,
    app: App,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn write_private(path: &Path, value: &Value) {
    std::fs::write(path, serde_json::to_string_pretty(value).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn config_value(dir: &Path) -> Value {
    json!({
        "secret": MARKER,
        "host": "127.0.0.1",
        "port": 18787,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 42000},
        "providers": {"remote": {"type": "openai", "baseUrl": "https://example.invalid/v1", "apiKey": "", "model": "stub-model"}},
        "models": [{"id": "m1", "provider": "remote", "default": true}],
        "agent": {"maxSteps": 2, "historyMessages": 10},
        "mcp": {
            "servers": [{
                "name": "echo",
                "command": env!("CARGO_BIN_EXE_hans"),
                "args": ["mcp-echo"],
                "description": "first"
            }],
            "agents": {},
            "timeoutMs": 10_000
        },
        "toolGates": {"enabled": false}
    })
}

fn start(name: &str) -> TestServer {
    let dir = std::env::temp_dir().join(format!(
        "hans-config-reload-{name}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hans.json");
    let value = config_value(&dir);
    write_private(&path, &value);
    let config = load_config(&path).unwrap();
    let app = App::create(config, &mut |_| {}).unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let served = app.clone();
    std::thread::spawn(move || serve_listener(served, listener, flag));
    TestServer {
        port,
        shutdown,
        dir,
        path,
        value,
        app,
    }
}

fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

fn request(port: u16, method: &str, path: &str, auth: &str, body: Option<&str>) -> (u16, Value) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let body = body.unwrap_or("");
    let raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAuthorization: {auth}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(raw.as_bytes()).unwrap();
    let mut text = Vec::new();
    stream.read_to_end(&mut text).unwrap();
    let text = String::from_utf8_lossy(&text);
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let payload = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or("");
    (status, serde_json::from_str(payload).unwrap_or(Value::Null))
}

fn reload(s: &TestServer, user: &str, password: &str) -> (u16, Value) {
    request(
        s.port,
        "POST",
        "/api/admin/config/reload",
        &basic(user, password),
        None,
    )
}

fn assert_clean(body: &Value) {
    let text = body.to_string();
    assert!(!text.contains(MARKER), "secret marker leaked: {text}");
    assert!(!text.contains("alice-password"), "password leaked: {text}");
    assert!(!text.contains("mcp-echo"), "config value leaked: {text}");
}

fn write(s: &TestServer, value: &Value) {
    write_private(&s.path, value);
}

fn names(definitions: &[Value]) -> Vec<String> {
    definitions
        .iter()
        .filter_map(|d| d["function"]["name"].as_str().map(str::to_string))
        .collect()
}

#[test]
fn non_admin_is_forbidden_and_nothing_leaks() {
    let s = start("forbidden");
    let (status, body) = reload(&s, "bob", "bob-password");
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["_tag"], "ForbiddenError");
    assert_clean(&body);
    let (_, audit) = request(
        s.port,
        "GET",
        "/api/audit?limit=20",
        &basic("alice", "alice-password"),
        None,
    );
    assert_clean(&audit);
    assert!(audit.to_string().contains("forbidden"));
}

#[test]
fn invalid_file_keeps_generation_and_returns_sanitized_400() {
    let s = start("invalid");
    let generation = s.app.generation();
    std::fs::write(&s.path, "{ definitely not json").unwrap();
    let (status, body) = reload(&s, "alice", "alice-password");
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["outcome"], "invalid");
    assert_eq!(body["generation"], generation);
    assert_clean(&body);
    assert_eq!(s.app.generation(), generation);
    let (_, audit) = request(
        s.port,
        "GET",
        "/api/audit?limit=20",
        &basic("alice", "alice-password"),
        None,
    );
    assert_clean(&audit);
    assert!(audit.to_string().contains("config.reload"));

    let mut valid = s.value.clone();
    valid["toolGates"]["enabled"] = json!(true);
    valid["secret"] = json!("short");
    write(&s, &valid);
    let (status, body) = reload(&s, "alice", "alice-password");
    assert_eq!(status, 400, "{body}");
    assert_eq!(s.app.generation(), generation);
    assert_clean(&body);
}

#[test]
fn restart_only_change_is_rejected_with_keys_and_no_swap() {
    let s = start("restart");
    let generation = s.app.generation();
    let mut changed = s.value.clone();
    changed["port"] = json!(9999);
    changed["toolGates"]["enabled"] = json!(true);
    write(&s, &changed);

    let (status, body) = reload(&s, "alice", "alice-password");
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["outcome"], "restart-required");
    assert_eq!(body["changedKeys"], json!(["port", "toolGates"]));
    assert_eq!(body["generation"], generation);
    assert_clean(&body);
    assert_eq!(s.app.generation(), generation);
    assert!(s.app.config_snapshot().config.port != 9999);
    assert!(!s.app.gates.config().enabled);
}

#[test]
fn mcp_allowlist_is_hot_and_removed_servers_leave_offering_and_call_gate() {
    let s = start("mcp");
    let session = s.app.store.create_session("alice", "ctx").unwrap();
    assert!(
        names(&s.app.mcp.tool_definitions("general", &[], None)).is_empty(),
        "no allowlist yet"
    );

    let mut allowed = s.value.clone();
    allowed["mcp"]["agents"] = json!({"general": ["echo"]});
    write(&s, &allowed);
    let (status, body) = reload(&s, "alice", "alice-password");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["outcome"], "applied");
    assert_eq!(body["changedKeys"], json!(["mcp"]));
    assert_eq!(body["generation"], s.app.generation());
    assert_clean(&body);

    let offered = names(&s.app.mcp.tool_definitions("general", &[], None));
    assert!(
        offered.iter().any(|name| name == "mcp__echo__add"),
        "{offered:?}"
    );
    let context = s
        .app
        .agent
        .context_for_step(&session, "alice", 0, None, None);
    assert!(
        names(&context.tools)
            .iter()
            .any(|name| name == "mcp__echo__add"),
        "per-step context must re-resolve MCP tools"
    );

    let mut removed = allowed.clone();
    removed["mcp"] = json!({"servers": [], "agents": {}, "timeoutMs": 10_000});
    write(&s, &removed);
    let (status, body) = reload(&s, "alice", "alice-password");
    assert_eq!(status, 200, "{body}");
    assert!(s.app.mcp.server_info("echo").is_none());
    assert!(
        names(&s.app.mcp.tool_definitions("general", &[], None)).is_empty(),
        "removed server must leave tool offering"
    );
    let context = s
        .app
        .agent
        .context_for_step(&session, "alice", 0, None, None);
    assert!(
        !names(&context.tools)
            .iter()
            .any(|name| name == "mcp__echo__add"),
        "next step must not offer the removed tool"
    );
    let cancel = Arc::new(AtomicBool::new(false));
    let call = s.app.mcp.call(
        "general",
        "mcp__echo__add",
        &json!({"a": 1, "b": 2}),
        &cancel,
        &[],
        None,
        None,
    );
    assert!(
        call.is_err(),
        "removed server must not be callable: {call:?}"
    );
}

#[test]
fn in_process_config_writers_keep_the_reload_baseline_in_sync() {
    let s = start("keywrite");
    let (status, body) = request(
        s.port,
        "PUT",
        "/api/admin/providers/m1/key",
        &basic("alice", "alice-password"),
        Some(&json!({"apiKey": "a-new-key-for-test"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");

    let generation = s.app.generation();
    // Edit the *current* file (the API just wrote a provider key into it).
    let mut changed: Value =
        serde_json::from_str(&std::fs::read_to_string(&s.path).unwrap()).unwrap();
    changed["toolGates"]["enabled"] = json!(true);
    write(&s, &changed);
    let (status, body) = reload(&s, "alice", "alice-password");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["changedKeys"], json!(["toolGates"]));
    assert_eq!(s.app.generation(), generation + 1);
    assert_clean(&body);
}

#[test]
fn tool_gates_reload_keeps_unchanged_mcp_runtime_state() {
    let s = start("toggle");
    let provider_before = s.app.models.resolve(Some("m1")).unwrap().1;
    let info = s.app.mcp.set_enabled("echo", false).unwrap();
    assert!(info.disabled);
    assert!(s.app.mcp.server_info("echo").unwrap().disabled);

    let mut changed = s.value.clone();
    changed["toolGates"] = json!({"enabled": true, "timeoutSecs": 120, "rules": []});
    write(&s, &changed);
    let (status, body) = reload(&s, "alice", "alice-password");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["changedKeys"], json!(["toolGates"]));
    assert!(s.app.gates.config().enabled, "gate accepted the new config");
    assert!(
        s.app.mcp.server_info("echo").unwrap().disabled,
        "unchanged server kept its runtime toggle"
    );
    let provider_after = s.app.models.resolve(Some("m1")).unwrap().1;
    assert!(
        Arc::ptr_eq(&provider_before, &provider_after),
        "a toolGates-only reload must not rebuild providers or drop provider session state"
    );
    assert_clean(&body);
}

#[test]
fn changed_mcp_server_restarts_disabled_and_event_is_sanitized() {
    let s = start("changed");
    let sub = s.app.events.subscribe("alice", None);
    let mut changed = s.value.clone();
    changed["mcp"]["servers"][0]["description"] = json!("second");
    changed["mcp"]["agents"] = json!({"general": ["echo"]});
    write(&s, &changed);
    let (status, body) = reload(&s, "alice", "alice-password");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["changedKeys"], json!(["mcp"]));
    assert!(
        s.app.mcp.server_info("echo").unwrap().disabled,
        "changed server must restart fail-closed"
    );
    // The changed server keeps a #63 server row: connecting must not
    // bootstrap-approve its tool list.
    assert!(hans::mcp_policy_store::server_initialized(&s.app.store, "echo").unwrap());
    s.app.mcp.set_enabled("echo", true).unwrap();
    let policy = hans::mcp_policy_store::get_tool(&s.app.store, "echo", "add")
        .unwrap()
        .unwrap();
    assert!(policy.pending, "changed tools must stay pending review");
    assert!(!policy.enabled, "changed tools must stay disabled");
    assert!(
        names(&s.app.mcp.tool_definitions("general", &[], None)).is_empty(),
        "pending tools must not be offered"
    );
    assert_clean(&body);

    let event =
        hans::events::recv_timeout(&sub, Duration::from_secs(2)).expect("config.reloaded event");
    assert_eq!(event["type"], "config.reloaded");
    assert_eq!(event["data"]["changedKeys"], json!(["mcp"]));
    assert!(event["data"]["generation"].as_u64().is_some_and(|n| n >= 2));
    assert_clean(&event);
}

#[test]
fn model_prompt_guidance_is_hot_and_applied_on_the_next_step() {
    let s = start("guidance");
    let session = s.app.store.create_session("alice", "ctx").unwrap();
    let before = s
        .app
        .agent
        .context_for_step(&session, "alice", 0, None, Some("m1"));
    let before_prompt = before.system_message["content"].as_str().unwrap();
    assert!(!before_prompt.contains("RELOAD_PROMPT_GUIDANCE"));

    let mut changed = s.value.clone();
    changed["models"][0]["promptGuidance"] = json!("RELOAD_PROMPT_GUIDANCE");
    write(&s, &changed);
    let (status, body) = reload(&s, "alice", "alice-password");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["outcome"], "applied");
    assert_eq!(body["changedKeys"], json!(["models"]));
    assert!(!body.to_string().contains("RELOAD_PROMPT_GUIDANCE"));
    assert_clean(&body);

    let after = s
        .app
        .agent
        .context_for_step(&session, "alice", 0, None, Some("m1"));
    let after_prompt = after.system_message["content"].as_str().unwrap();
    assert!(after_prompt.contains("RELOAD_PROMPT_GUIDANCE"));
    assert!(after_prompt.contains("Sandbox user: alice"));
}

#[test]
fn users_are_hot_and_update_the_live_directory() {
    let s = start("users");
    let mut changed = s.value.clone();
    changed["users"].as_array_mut().unwrap().push(json!({
        "username": "dave",
        "passwordHash": hash_password("dave-password").unwrap(),
        "role": "user"
    }));
    write(&s, &changed);
    let (status, body) = reload(&s, "alice", "alice-password");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["changedKeys"], json!(["users"]));
    let (status, body) = request(
        s.port,
        "GET",
        "/api/me",
        &basic("dave", "dave-password"),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["username"], "dave");
    assert_eq!(body["role"], "user");
}

#[test]
fn users_reload_refuses_new_names_with_residual_data() {
    let s = start("users-residual");
    // A previous identity left a conversation behind under "ghost". The DEK
    // is derived from the name, so re-adding it would decrypt the leftovers.
    let conn = rusqlite::Connection::open(s.value["db"].as_str().unwrap()).unwrap();
    conn.busy_timeout(Duration::from_secs(10)).unwrap();
    conn.execute(
        "INSERT INTO sessions (id, username, title, created_at, updated_at)
         VALUES ('ses_ghost', 'ghost', '', 1, 1)",
        [],
    )
    .unwrap();
    drop(conn);
    let mut changed = s.value.clone();
    changed["users"].as_array_mut().unwrap().push(json!({
        "username": "ghost",
        "passwordHash": hash_password("ghost-password").unwrap(),
        "role": "user"
    }));
    write(&s, &changed);
    let (status, body) = reload(&s, "alice", "alice-password");
    assert_eq!(status, 400, "{body}");
    // Nothing was published: the residual name still cannot authenticate.
    let (status, body) = request(
        s.port,
        "GET",
        "/api/me",
        &basic("ghost", "ghost-password"),
        None,
    );
    assert_eq!(status, 401, "{body}");
}

#[test]
fn users_reload_purges_removed_owner_runtime_state() {
    let s = start("users-purge");
    s.app.events.publish("bob", "session.created", json!({}));
    // Subscribed after the publish: no queued frame masks the disconnect.
    let live = s.app.events.subscribe("bob", None);
    let mut changed = s.value.clone();
    changed["users"]
        .as_array_mut()
        .unwrap()
        .retain(|user| user["username"] != "bob");
    write(&s, &changed);
    let (status, body) = reload(&s, "alice", "alice-password");
    assert_eq!(status, 200, "{body}");
    assert!(matches!(
        live.rx.recv_timeout(Duration::from_millis(200)),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
    ));
    let replay = s.app.events.subscribe("bob", Some(0));
    assert!(
        replay.rx.recv_timeout(Duration::from_millis(50)).is_err(),
        "a removed name must not replay old events after a reload"
    );
}
