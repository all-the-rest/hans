//! Persistent KV storage (#67): owner-scoped AEAD store, automation and
//! chat psychoscript globals, delete cascade, HTTP global cleanup,
//! limits and the fail-closed flag. Local fixtures only.

use base64::Engine;
use hans::agent::Agent;
use hans::automations::AutomationRuntime;
use hans::codemode::{run as code_run, CodeHooks, SessionHook};
use hans::config::validate_config;
use hans::crypto::Crypto;
use hans::db::Store;
use hans::http::{bind, serve_listener, App};
use hans::kv_store::{StorageConfig, GLOBAL_NAMESPACE};
use hans::mcp::McpManager;
use hans::provider::{ChatResponse, Provider};
use hans::ratelimit::RateLimiter;
use hans::sandbox::Sandbox;
use hans::storage_host::chat_hook;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const MARKER: &str = "MARKER-SECRET-VALUE-xyz";
const AUTO_A: &str = "aut_aaaaaaaaaaaaaaaaaaaaaaaa";

fn enabled() -> StorageConfig {
    StorageConfig {
        enabled: true,
        ..StorageConfig::default()
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    std::env::temp_dir().join(format!("hans-kv-{tag}-{}-{suffix}", std::process::id()))
}

// ---------- runtime fixture (automations + chat code) ----------

struct CountingProvider;

impl Provider for CountingProvider {
    fn chat(
        &self,
        _messages: &[Value],
        _tools: &[Value],
        _cancel: &AtomicBool,
    ) -> Result<ChatResponse, String> {
        Ok(ChatResponse {
            content: "done".into(),
            tool_calls: Vec::new(),
            usage: json!({}),
        })
    }
}

struct Fixture {
    dir: PathBuf,
    store: Arc<Store>,
    sandbox: Arc<Sandbox>,
    runtime: AutomationRuntime,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[rustfmt::skip]
fn fixture(storage_enabled: bool) -> Fixture {
    let dir = temp_dir(&format!("runtime-{storage_enabled}"));
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": "scrypt$test", "role": "admin"},
            {"username": "bob", "passwordHash": "scrypt$test", "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 32000, "commandTimeoutMs": 10000, "codeTimeoutMs": 5000, "codeMaxOutputBytes": 65536, "codeMaxHeapBytes": 33554432},
        "provider": {"type": "fake", "script": [{"content": "done"}]},
        "agent": {"maxSteps": 2, "historyMessages": 10, "maxSubagentDepth": 2},
        "limits": {"messagesPerMinute": 1000, "toolCallsPerMinute": 1000},
        "automations": {"enabled": true, "minIntervalSecs": 60, "codeMinIntervalSecs": 15, "tickSecs": 5, "codeTimeoutMs": 4000},
        "storage": {"enabled": storage_enabled}
    });
    let config = validate_config(&input, "kv-runtime").unwrap();
    let crypto = Crypto::from_config(None, &config.secret, false).unwrap();
    let store = Arc::new(Store::open_with_crypto(&config.db, crypto).unwrap());
    let sandbox = Arc::new(Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap());
    let limiter = Arc::new(RateLimiter::new());
    let mcp = Arc::new(McpManager::new(&config.mcp));
    let agent = Arc::new(Agent::new(store.clone(), sandbox.clone(), Arc::new(CountingProvider), config.agent.clone(), Arc::new(config.clone()), config.limits.clone(), limiter.clone(), mcp.clone()));
    let runtime = AutomationRuntime { store: store.clone(), sandbox: sandbox.clone(), agent, config: Arc::new(config), limiter, doorbell: Arc::new(hans::automations::Doorbell::new()), mcp, listeners: hans::automation_events::ListenerRegistry::new(), models: None, events: Arc::new(hans::events::EventBus::new()), jobs: None };
    Fixture { dir, store, sandbox, runtime }
}

const COUNTER_SOURCE: &str = "storage_set(\"counter\", ((storage_get(\"counter\") || 0) + 1)); storage_global_set(\"shared\", \"from-owner\"); return {state: {n: storage_get(\"counter\")}}";

fn create_counter(fixture: &Fixture) -> String {
    let session = fixture
        .store
        .create_session("alice", "kv automation")
        .unwrap();
    let body = json!({
        "name": "counter",
        "trigger": {"type": "every", "seconds": 15},
        "action": {"type": "code", "source": COUNTER_SOURCE},
        "sessionId": session.id,
    });
    fixture
        .runtime
        .create("alice", &session, &body, None)
        .unwrap()
        .id
}

#[test]
fn automation_code_roundtrips_per_automation_and_global_namespaces() {
    let fixture = fixture(true);
    let a = create_counter(&fixture);
    let b = create_counter(&fixture);
    assert_ne!(a, b);
    let first = fixture.runtime.run_now(&a, "alice", None).unwrap();
    assert_eq!(first.state["n"], 1);
    let second = fixture.runtime.run_now(&a, "alice", None).unwrap();
    assert_eq!(
        second.state["n"], 2,
        "automation namespace persists across runs"
    );
    // B has its own namespace: its counter starts at 1, not A's 2.
    let b_first = fixture.runtime.run_now(&b, "alice", None).unwrap();
    assert_eq!(b_first.state["n"], 1);
    // Both wrote the shared global namespace of the same owner.
    assert_eq!(
        fixture
            .store
            .kv_get("alice", GLOBAL_NAMESPACE, "shared")
            .unwrap(),
        Some(json!("from-owner"))
    );
    assert_eq!(
        fixture.store.kv_get("alice", &a, "counter").unwrap(),
        Some(json!(2))
    );
    assert_eq!(
        fixture.store.kv_get("alice", &b, "counter").unwrap(),
        Some(json!(1))
    );
}

#[test]
fn automation_delete_cascades_only_its_namespace() {
    let fixture = fixture(true);
    let id = create_counter(&fixture);
    fixture.runtime.run_now(&id, "alice", None).unwrap();
    // Foreign delete: no effect on the automation or its KV rows.
    assert!(!fixture.store.delete_automation(&id, "bob").unwrap());
    assert_eq!(
        fixture.store.kv_keys("alice", &id).unwrap(),
        vec!["counter"]
    );
    // Owner delete: automation namespace dies in the same transaction,
    // the global namespace survives.
    assert!(fixture.store.delete_automation(&id, "alice").unwrap());
    assert!(fixture.store.kv_keys("alice", &id).unwrap().is_empty());
    assert_eq!(
        fixture
            .store
            .kv_get("alice", GLOBAL_NAMESPACE, "shared")
            .unwrap(),
        Some(json!("from-owner"))
    );
    // A later automation gets a fresh id/namespace (counter restarts).
    let next = create_counter(&fixture);
    assert_ne!(next, id);
    let run = fixture.runtime.run_now(&next, "alice", None).unwrap();
    assert_eq!(run.state["n"], 1);
}

#[test]
fn automation_storage_fails_closed_when_disabled() {
    let fixture = fixture(false);
    let id = create_counter(&fixture);
    let after = fixture.runtime.run_now(&id, "alice", None).unwrap();
    assert_eq!(after.last_outcome.as_deref(), Some("error"));
    let output = after.last_output.as_deref().unwrap_or("");
    assert!(output.contains("storage is disabled"), "{output}");
    assert!(fixture.store.kv_keys("alice", &id).unwrap().is_empty());
    assert!(!output.contains(MARKER));
}

fn dummy_hooks(storage: Option<hans::codemode::StorageHook>) -> CodeHooks {
    let inert: SessionHook = Arc::new(|_| Ok("ok".into()));
    CodeHooks {
        rename_session: inert.clone(),
        ui: inert.clone(),
        app_bundle: inert.clone(),
        document: inert.clone(),
        publish_file: None,
        task: inert.clone(),
        invoke_function: None,
        save_function: inert,
        storage,
        gate: None,
        browser: None,
    }
}

#[test]
fn chat_code_tool_global_works_automation_scope_fails_closed() {
    let fixture = fixture(true);
    let cfg = fixture.runtime.config.storage.clone();
    let hook = chat_hook(
        fixture.store.clone(),
        cfg,
        "alice".to_string(),
        true,
        "general",
        Arc::new(|_| Ok(())),
    );
    let cancel = Arc::new(AtomicBool::new(false));
    let out = code_run(
        &fixture.sandbox,
        "alice",
        "storage_global_set(\"chatkey\", {v: 3}); return {v: storage_global_get(\"chatkey\"), keys: storage_global_keys()}",
        fixture.sandbox.config(),
        &cancel,
        Some(dummy_hooks(Some(hook))),
    )
    .unwrap();
    assert!(out.contains("\"v\": 3") && out.contains("chatkey"), "{out}");
    assert_eq!(
        fixture
            .store
            .kv_get("alice", GLOBAL_NAMESPACE, "chatkey")
            .unwrap(),
        Some(json!({"v": 3}))
    );
    // Same names without an automation context: fail closed, no global fallback.
    let err = code_run(
        &fixture.sandbox,
        "alice",
        "return storage_get(\"chatkey\")",
        fixture.sandbox.config(),
        &cancel,
        Some(dummy_hooks(Some(chat_hook(
            fixture.store.clone(),
            fixture.runtime.config.storage.clone(),
            "alice".to_string(),
            true,
            "build",
            Arc::new(|_| Ok(())),
        )))),
    )
    .unwrap_err();
    assert!(err.contains("requires an automation context"), "{err}");
    // The other user's global view is empty.
    let bob_out = code_run(
        &fixture.sandbox,
        "bob",
        "return {v: storage_global_get(\"chatkey\"), keys: storage_global_keys()}",
        fixture.sandbox.config(),
        &cancel,
        Some(dummy_hooks(Some(chat_hook(
            fixture.store.clone(),
            fixture.runtime.config.storage.clone(),
            "bob".to_string(),
            true,
            "general",
            Arc::new(|_| Ok(())),
        )))),
    )
    .unwrap();
    assert!(
        bob_out.contains("\"v\": null") && bob_out.contains("\"keys\": []"),
        "{bob_out}"
    );
    // plan has no `code` tool at all, and its hook refuses on its own.
    assert!(!hans::agents::find("plan").unwrap().tools.contains(&"code"));
    let plan_hook = chat_hook(
        fixture.store.clone(),
        fixture.runtime.config.storage.clone(),
        "alice".to_string(),
        false,
        "plan",
        Arc::new(|_| Ok(())),
    );
    let err = code_run(
        &fixture.sandbox,
        "alice",
        "return storage_global_get(\"chatkey\")",
        fixture.sandbox.config(),
        &cancel,
        Some(dummy_hooks(Some(plan_hook))),
    )
    .unwrap_err();
    assert!(err.contains("not available to the plan agent"), "{err}");
    // Without any hooks (direct tool path) storage still fails closed.
    let err = code_run(
        &fixture.sandbox,
        "alice",
        "return storage_global_get(\"chatkey\")",
        fixture.sandbox.config(),
        &cancel,
        None,
    )
    .unwrap_err();
    assert!(err.contains("not available in this context"), "{err}");
}

// ---------- HTTP cleanup tests ----------

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
    store: Arc<Store>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn http_start(storage_enabled: bool) -> TestServer {
    let dir = temp_dir(&format!("http-{storage_enabled}"));
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hans::auth::hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hans::auth::hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 33000, "commandTimeoutMs": 10000, "codeTimeoutMs": 5000, "codeMaxOutputBytes": 65536, "codeMaxHeapBytes": 33554432},
        "provider": {"type": "fake", "script": [{"content": "done"}]},
        "agent": {"maxSteps": 2, "historyMessages": 10},
        "limits": {"messagesPerMinute": 1000, "loginPerMinute": 1000, "toolCallsPerMinute": 1000},
        "storage": {"enabled": storage_enabled},
    });
    let config = validate_config(&input, "kv-http").unwrap();
    let app = App::create(config, &mut |_| {}).unwrap();
    let store = app.store.clone();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || serve_listener(app, listener, flag));
    TestServer {
        port,
        shutdown,
        dir,
        store,
    }
}

fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

fn request(port: u16, method: &str, path: &str, auth: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: {auth}\r\nContent-Length: 0\r\n\r\n"
    );
    stream.write_all(raw.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let payload = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or(text);
    (status, payload)
}

#[test]
fn http_global_cleanup_is_owner_scoped_and_value_free() {
    let server = http_start(true);
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let cfg = enabled();
    server
        .store
        .kv_set("alice", GLOBAL_NAMESPACE, "b-key", &json!(MARKER), &cfg)
        .unwrap();
    server
        .store
        .kv_set("alice", GLOBAL_NAMESPACE, "a-key", &json!({"x": 1}), &cfg)
        .unwrap();
    server
        .store
        .kv_set("alice", AUTO_A, "auto-key", &json!(MARKER), &cfg)
        .unwrap();
    server
        .store
        .kv_set("bob", GLOBAL_NAMESPACE, "b-key", &json!("bob-value"), &cfg)
        .unwrap();

    // List: metadata only, no values anywhere in the response.
    let (status, body) = request(server.port, "GET", "/api/storage/global", &alice);
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(MARKER), "list leaked a value: {body}");
    let data: Value = serde_json::from_str(&body).unwrap();
    let keys: Vec<&str> = data["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["key"].as_str().unwrap())
        .collect();
    // Oldest first (created_at), then key. Both keys may share the same
    // millisecond timestamp, in which case the key tie-break decides.
    let mut sorted: Vec<(&str, i64)> = data["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| (i["key"].as_str().unwrap(), i["createdAt"].as_i64().unwrap()))
        .collect();
    sorted.sort_by_key(|(key, created)| (*created, *key));
    let expected: Vec<&str> = sorted.iter().map(|(key, _)| *key).collect();
    assert_eq!(keys, expected, "sorted by created_at then key: {body}");
    assert!(keys.contains(&"a-key") && keys.contains(&"b-key"));
    assert!(data["data"][0].get("value").is_none());
    assert!(data["data"][0]["createdAt"].as_i64().is_some());
    assert!(data["data"][0]["namespace"] == GLOBAL_NAMESPACE);

    // Bob sees only his own key; deleting alice's key name as bob is a
    // fixed 404 that leaves alice's row intact (he owns a same-named key,
    // so use a key only alice has).
    let (status, body) = request(server.port, "GET", "/api/storage/global", &bob);
    assert_eq!(status, 200);
    assert!(body.contains("b-key") && !body.contains("a-key"), "{body}");
    let (status, _) = request(server.port, "DELETE", "/api/storage/global/a-key", &bob);
    assert_eq!(status, 404);
    assert_eq!(
        server
            .store
            .kv_get("alice", GLOBAL_NAMESPACE, "a-key")
            .unwrap(),
        Some(json!({"x": 1}))
    );

    // Unauthenticated reaches nothing.
    let (status, _) = request(server.port, "GET", "/api/storage/global", "Basic invalid");
    assert_eq!(status, 401);

    // Invalid key shape: strict 400; unknown valid key: fixed 404.
    let (status, _) = request(
        server.port,
        "DELETE",
        "/api/storage/global/bad%20key",
        &alice,
    );
    assert_eq!(status, 400);
    let (status, _) = request(server.port, "DELETE", "/api/storage/global/nope", &alice);
    assert_eq!(status, 404);

    // Delete own global key; automation namespace untouched.
    let (status, body) = request(server.port, "DELETE", "/api/storage/global/a-key", &alice);
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        server
            .store
            .kv_get("alice", GLOBAL_NAMESPACE, "a-key")
            .unwrap(),
        None
    );
    assert_eq!(
        server.store.kv_get("alice", AUTO_A, "auto-key").unwrap(),
        Some(json!(MARKER))
    );

    // Purge: only the caller's global keys.
    let (status, body) = request(server.port, "POST", "/api/storage/global/purge", &alice);
    assert_eq!(status, 200, "{body}");
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["purged"], 1);
    assert!(server
        .store
        .kv_keys("alice", GLOBAL_NAMESPACE)
        .unwrap()
        .is_empty());
    assert_eq!(
        server.store.kv_keys("alice", AUTO_A).unwrap(),
        vec!["auto-key"]
    );
    assert_eq!(
        server.store.kv_keys("bob", GLOBAL_NAMESPACE).unwrap(),
        vec!["b-key"]
    );

    // Audit carries actions and key names only — never values.
    let audit = server.store.list_audit(100).unwrap();
    let actions: Vec<&str> = audit.iter().map(|e| e.action.as_str()).collect();
    assert!(actions.contains(&"storage.global.list"));
    assert!(actions.contains(&"storage.global.delete"));
    assert!(actions.contains(&"storage.global.purge"));
    for entry in &audit {
        assert!(
            !entry.detail.contains(MARKER) && !entry.action.contains(MARKER),
            "{entry:?}"
        );
        assert!(!entry.detail.contains("bob-value"), "{entry:?}");
    }
}

#[test]
fn http_global_cleanup_fails_closed_when_disabled() {
    let server = http_start(false);
    let alice = basic("alice", "alice-password");
    for (method, path) in [
        ("GET", "/api/storage/global"),
        ("DELETE", "/api/storage/global/k"),
        ("POST", "/api/storage/global/purge"),
    ] {
        let (status, body) = request(server.port, method, path, &alice);
        assert_eq!(status, 403, "{method} {path}: {body}");
        assert!(body.contains("storage is disabled"), "{body}");
    }
}

#[test]
fn chat_storage_calls_consume_the_tool_rate_limit() {
    let fixture = fixture(true);
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let rate: hans::storage_host::RateCheck = Arc::new(move |tool| {
        if counter.fetch_add(1, Ordering::Relaxed) >= 1 {
            return Err(format!(
                "tool rate limit exceeded for {tool}; retry in 1 ms"
            ));
        }
        Ok(())
    });
    let hook = chat_hook(
        fixture.store.clone(),
        enabled(),
        "alice".to_string(),
        true,
        "general",
        rate,
    );
    let cancel = Arc::new(AtomicBool::new(false));
    let err = code_run(
        &fixture.sandbox,
        "alice",
        "storage_global_set(\"one\", 1); return storage_global_set(\"two\", 2)",
        fixture.sandbox.config(),
        &cancel,
        Some(dummy_hooks(Some(hook))),
    )
    .unwrap_err();
    assert!(err.contains("rate limit"), "{err}");
    assert_eq!(
        fixture.store.kv_keys("alice", GLOBAL_NAMESPACE).unwrap(),
        vec!["one"]
    );
}
