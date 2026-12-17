//! Issue #64: custom instructions, custom rules, gate integration,
//! standing rules from approvals, sealed storage, rekey and wipe.
//! Compact layout kept under the 600-line test-file budget; the module is
//! exempt from rustfmt for the same reason (see `src/db.rs` precedent).

#[rustfmt::skip]
mod inner {

use base64::Engine;
use hans::agent::Agent;
use hans::auth::hash_password;
use hans::config::{validate_config, Config};
use hans::crypto::Crypto;
use hans::db::Store;
use hans::http::{bind, serve_listener, App};
use hans::provider::{ChatResponse, Provider};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Default)]
struct ScriptedProvider { captured: Arc<Mutex<Vec<Value>>>, calls: Arc<AtomicUsize> }
impl Provider for ScriptedProvider {
    fn chat(&self, messages: &[Value], _tools: &[Value], _cancel: &AtomicBool) -> Result<ChatResponse, String> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.captured.lock().unwrap().push(json!({"messages": messages}));
        Ok(ChatResponse { content: "done".to_string(), tool_calls: Vec::new(), usage: json!({}) })
    }
}

fn temp_dir(name: &str) -> PathBuf {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    std::env::temp_dir().join(format!("hans-policy-{name}-{}-{suffix}", std::process::id()))
}

fn direct_agent(dir: &Path) -> (Arc<Store>, Agent, ScriptedProvider) {
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef", "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": "scrypt$test", "role": "admin"}, {"username": "bob", "passwordHash": "scrypt$test", "role": "user"}],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 29000, "commandTimeoutMs": 10000, "codeTimeoutMs": 5000, "codeMaxOutputBytes": 65536, "codeMaxHeapBytes": 33554432},
        "agent": {"maxSteps": 2, "historyMessages": 10, "maxSubagentDepth": 2},
        "limits": {"messagesPerMinute": 1000, "toolCallsPerMinute": 1000}
    });
    let config = validate_config(&input, "policy-direct").unwrap();
    let store = Arc::new(Store::open_with_crypto(&config.db, Crypto::from_config(None, &config.secret, false).unwrap()).unwrap());
    let sandbox = Arc::new(hans::sandbox::Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap());
    let provider = ScriptedProvider::default();
    let agent = Agent::new(store.clone(), sandbox, Arc::new(provider.clone()), config.agent.clone(), Arc::new(config.clone()), config.limits.clone(), Arc::new(hans::ratelimit::RateLimiter::new()), Arc::new(hans::mcp::McpManager::new(&config.mcp)));
    (store, agent, provider)
}

#[test]
fn instructions_appear_in_prompt_for_right_agent_and_user_only() {
    let dir = temp_dir("prompt");
    let (store, agent, provider) = direct_agent(&dir);
    hans::policy_store::put_instructions(&store, "alice", "general", "ALWAYS_MARKER_INSTRUCTION").unwrap();
    let run = |username: &str, agent_id: &str| {
        let session = store.create_agent_session(username, "t", agent_id, None).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        agent.run(&session, username, "hello", &mut |_| true, &cancel, None).unwrap();
        provider.captured.lock().unwrap().last().unwrap()["messages"][0]["content"].as_str().unwrap().to_string()
    };
    assert!(run("alice", "general").contains("ALWAYS_MARKER_INSTRUCTION"));
    assert!(!run("alice", "build").contains("ALWAYS_MARKER_INSTRUCTION"), "other agent must not see it");
    assert!(!run("bob", "general").contains("ALWAYS_MARKER_INSTRUCTION"), "other user must not see it");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sealed_at_rest_rekey_and_wipe() {
    let dir = temp_dir("store");
    let db = dir.join("hans.db");
    let old = Crypto::new([7u8; 32]);
    let (rule_id, handoff_id) = {
        let store = Store::open_with_crypto(&db, old.clone()).unwrap();
        hans::policy_store::put_instructions(&store, "alice", "general", "INSTRMARKERSECRET text").unwrap();
        let rule = hans::policy_store::create_rule(&store, "alice",
            hans::policy_store::ActionPattern { tool: Some("shell".into()), server: None, resource: Some("*echo*".into()) },
            "auto", Some("NOTEMARKERSECRET".into())).unwrap();
        let session = store.create_session("alice", "t").unwrap();
        let handoff_id = hans::policy_store::create_handoff(&store, "alice", &session.id, &rule.id, "shell", &json!({"tool": "shell", "resource": "echo HOFFMARKERSECRET"})).unwrap();
        hans::policy_store::put_instructions(&store, "bob", "general", "BOBMARKER").unwrap();
        (rule.id, handoff_id)
    };
    let text = String::from_utf8_lossy(&std::fs::read(&db).unwrap()).into_owned();
    for marker in ["INSTRMARKERSECRET", "NOTEMARKERSECRET", "HOFFMARKERSECRET", "*echo*"] {
        assert!(!text.contains(marker), "plaintext {marker} at rest");
    }
    let new = Crypto::new([9u8; 32]);
    { let store = Store::open_with_crypto(&db, old.clone()).unwrap(); store.rekey(&old, &new).unwrap(); }
    {
        let store = Store::open_with_crypto(&db, new.clone()).unwrap();
        assert_eq!(hans::policy_store::get_instructions(&store, "alice", "general").unwrap(), "INSTRMARKERSECRET text");
        let rule = hans::policy_store::get_rule(&store, "alice", &rule_id).unwrap().unwrap();
        assert_eq!(rule.note.as_deref(), Some("NOTEMARKERSECRET"));
        let sessions = store.list_sessions("alice").unwrap();
        let handoffs = hans::policy_store::list_handoffs(&store, "alice", &sessions[0].id).unwrap();
        assert_eq!(handoffs.len(), 1);
        assert_eq!(handoffs[0].id, handoff_id);
        assert_eq!(handoffs[0].detail["resource"], "echo HOFFMARKERSECRET");
        hans::policy_store::wipe_user_policy(&store, "alice").unwrap();
        assert_eq!(hans::policy_store::get_instructions(&store, "alice", "general").unwrap(), "");
        assert!(hans::policy_store::list_rules(&store, "alice").unwrap().is_empty());
        assert!(hans::policy_store::list_handoffs(&store, "alice", &sessions[0].id).unwrap().is_empty());
        assert_eq!(hans::policy_store::get_instructions(&store, "bob", "general").unwrap(), "BOBMARKER");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn undecryptable_rule_store_evaluates_err_not_silent_none() {
    // #70 F6: a corrupted/undecryptable rule row must surface Err so the
    // gate denies, instead of silently dropping every ask/handoff rule.
    let dir = temp_dir("corrupt-eval");
    let db = dir.join("hans.db");
    {
        let store = Store::open_with_crypto(&db, Crypto::new([7u8; 32])).unwrap();
        hans::policy_store::create_rule(&store, "alice",
            hans::policy_store::ActionPattern { tool: Some("shell".into()), server: None, resource: None },
            "ask", None).unwrap();
        let rule = hans::policy_store::evaluate(&store, "alice", "shell", &json!({"command": "echo hi"})).unwrap();
        assert!(rule.is_some());
    }
    {
        let store = Store::open_with_crypto(&db, Crypto::new([9u8; 32])).unwrap();
        assert!(hans::policy_store::evaluate(&store, "alice", "shell", &json!({"command": "echo hi"})).is_err());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------- HTTP harness (mirrors tests/gates.rs) ----------

struct TestServer { port: u16, shutdown: Arc<AtomicBool>, dir: PathBuf, app: App }
impl Drop for TestServer { fn drop(&mut self) { self.shutdown.store(true, Ordering::Relaxed); } }

fn http_config(dir: &Path, script: Value, tool_gates: Option<Value>) -> Config {
    let mut value = json!({
        "secret": "0123456789abcdef0123456789abcdef", "host": "127.0.0.1", "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"}, {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}],
        "sandbox": {"runtime": "landlock", "dataDir": dir.join("sandboxes"), "uidBase": 25000, "commandTimeoutMs": 10_000, "maxOutputBytes": 65_536, "codeTimeoutMs": 10_000, "codeMaxOutputBytes": 65_536, "codeMaxHeapBytes": 33_554_432},
        "provider": {"type": "fake", "script": script}, "agent": {"maxSteps": 6, "historyMessages": 20},
        "limits": {"loginPerMinute": 100000, "messagesPerMinute": 100000, "toolCallsPerMinute": 100000}
    });
    if let Some(gates) = tool_gates { value["toolGates"] = gates; }
    validate_config(&value, "policy-test").unwrap()
}

fn start(name: &str, script: Value, tool_gates: Option<Value>) -> TestServer {
    let dir = temp_dir(&format!("http-{name}"));
    let app = App::create(http_config(&dir, script, tool_gates), &mut |_| {}).unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let served = app.clone();
    std::thread::spawn(move || serve_listener(served, listener, flag));
    TestServer { port, shutdown, dir, app }
}

fn basic(user: &str, password: &str) -> String { format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))) }
fn alice() -> String { basic("alice", "alice-password") }
fn bob() -> String { basic("bob", "bob-password") }

fn request(port: u16, method: &str, path: &str, auth: &str, body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let body = body.unwrap_or("");
    let raw = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    stream.write_all(raw.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text.lines().next().and_then(|line| line.split_whitespace().nth(1)).and_then(|code| code.parse::<u16>().ok()).unwrap_or(0);
    (status, text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or(text))
}

fn req(server: &TestServer, method: &str, path: &str, auth: &str, body: Option<Value>) -> (u16, Value) {
    let text = body.as_ref().map(|value| value.to_string());
    let (status, body) = request(server.port, method, path, auth, text.as_deref());
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

fn events_of(body: &str) -> Vec<Value> { body.lines().filter_map(|line| line.strip_prefix("data: ")).filter_map(|line| serde_json::from_str(line).ok()).collect() }

fn session(server: &TestServer, auth: &str, agent: &str) -> String {
    let (status, body) = req(server, "POST", "/api/sessions", auth, Some(json!({"title": "t", "agent": agent})));
    assert_eq!(status, 201, "{body}");
    body["id"].as_str().unwrap().to_string()
}

fn send(server: &TestServer, auth: &str, id: &str, body: Value) -> Vec<Value> {
    let (status, text) = request(server.port, "POST", &format!("/api/sessions/{id}/messages"), auth, Some(&body.to_string()));
    assert_eq!(status, 200, "{text}");
    events_of(&text)
}

fn spawn_turn(server: &TestServer, auth: &str, id: &str, body: Value) -> mpsc::Receiver<Value> {
    let (tx, rx) = mpsc::channel();
    let (port, auth, id) = (server.port, auth.to_string(), id.to_string());
    std::thread::spawn(move || {
        let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        let payload = body.to_string();
        let raw = format!("POST /api/sessions/{id}/messages HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{payload}", payload.len());
        socket.write_all(raw.as_bytes()).unwrap();
        let mut reader = BufReader::new(socket);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => if let Some(data) = line.trim_end().strip_prefix("data: ") { if let Ok(event) = serde_json::from_str::<Value>(data) { let _ = tx.send(event); } }
            }
        }
    });
    rx
}

fn collect(rx: &mpsc::Receiver<Value>) -> Vec<Value> {
    let mut events = Vec::new();
    while let Ok(event) = rx.recv_timeout(Duration::from_secs(30)) { events.push(event); }
    events
}

fn wait_pending(server: &TestServer, auth: &str, id: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (status, body) = req(server, "GET", &format!("/api/sessions/{id}/permissions"), auth, None);
        assert_eq!(status, 200, "{body}");
        if let Some(first) = body["data"].as_array().and_then(|rows| rows.first()).cloned() { return first; }
        assert!(Instant::now() < deadline, "no pending permission appeared");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn reply(server: &TestServer, auth: &str, id: &str, request_id: &str, body: Value) -> (u16, Value) {
    req(server, "POST", &format!("/api/sessions/{id}/permissions/{request_id}/reply"), auth, Some(body))
}

fn audit_details(server: &TestServer, action: &str) -> Vec<String> {
    server.app.store.list_audit(500).unwrap().into_iter().filter(|entry| entry.action == action).map(|entry| entry.detail).collect()
}

fn make_rule(server: &TestServer, auth: &str, body: Value) -> Value {
    let (status, text) = req(server, "POST", "/api/rules", auth, Some(body.clone()));
    assert_eq!(status, 201, "{text}");
    text
}

fn tool_result<'a>(events: &'a [Value], name: &str) -> &'a Value {
    events.iter().find(|e| e["type"] == "tool_result" && e["name"] == name).expect("tool result")
}

fn shell_script(command: &str) -> Value { json!([{"tool": "shell", "args": {"command": command}}, {"content": "done"}]) }

#[test]
fn instructions_http_crud_validation_and_isolation() {
    let server = start("instr", json!([{"content": "done"}]), None);
    let (status, body) = req(&server, "GET", "/api/agents/general/instructions", &alice(), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["instructions"], "");
    let (status, body) = req(&server, "PUT", "/api/agents/general/instructions", &alice(), Some(json!({"instructions": "INSTRMARKERSECRET be terse"})));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["instructions"], "INSTRMARKERSECRET be terse");
    let (_, body) = req(&server, "GET", "/api/agents/general/instructions", &alice(), None);
    assert_eq!(body["instructions"], "INSTRMARKERSECRET be terse");
    let (status, body) = req(&server, "GET", "/api/agents/general/instructions", &bob(), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["instructions"], "", "bob sees none of alice's");
    let (status, _) = req(&server, "GET", "/api/agents/general/instructions", "", None);
    assert_eq!(status, 401);
    for (path, body) in [
        ("/api/agents/root/instructions", json!({"instructions": "x"})),
        ("/api/agents/general/instructions", json!({"instructions": 3})),
        ("/api/agents/general/instructions", json!({"instructions": "x", "bogus": 1})),
        ("/api/agents/general/instructions", json!({"instructions": "x".repeat(8001)})),
        ("/api/agents/general/instructions", json!({})),
    ] {
        let (status, text) = req(&server, "PUT", path, &alice(), Some(body));
        assert_eq!(status, 400, "{path} {text}");
    }
    let (status, _) = req(&server, "GET", "/api/agents/root/instructions", &alice(), None);
    assert_eq!(status, 400);
    let (status, body) = req(&server, "PUT", "/api/agents/general/instructions", &alice(), Some(json!({"instructions": ""})));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["instructions"], "");
    for detail in audit_details(&server, "instructions.update") {
        assert!(!detail.contains("INSTRMARKERSECRET"), "{detail}");
    }
}

#[test]
fn rules_crud_validation_and_isolation() {
    let server = start("rules", json!([{"content": "done"}]), None);
    for bad in [
        json!({"mode": "auto"}),
        json!({"actionPattern": {"resource": "*"}, "mode": "auto"}),
        json!({"actionPattern": {"server": "web"}, "mode": "auto"}),
        json!({"actionPattern": {"tool": "shell", "bogus": 1}, "mode": "auto"}),
        json!({"actionPattern": {"tool": 3}, "mode": "auto"}),
        json!({"actionPattern": {"tool": "shell"}, "mode": "sometimes"}),
        json!({"actionPattern": {"tool": "shell"}, "mode": "auto", "note": "x".repeat(1001)}),
        json!({"actionPattern": {"tool": "shell"}, "mode": "auto", "bogus": true}),
        json!({"actionPattern": {"tool": "has space"}, "mode": "auto"}),
    ] {
        let (status, text) = req(&server, "POST", "/api/rules", &alice(), Some(bad.clone()));
        assert_eq!(status, 400, "{bad} -> {text}");
    }
    let rule = make_rule(&server, &alice(), json!({"actionPattern": {"tool": "shell", "resource": "*echo*"}, "mode": "auto", "note": "NOTEMARKERSECRET"}));
    let id = rule["id"].as_str().unwrap().to_string();
    assert_eq!(rule["actionPattern"]["tool"], "shell");
    let (status, body) = req(&server, "GET", "/api/rules", &alice(), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"].as_array().unwrap().len(), 1);
    let (status, body) = req(&server, "GET", &format!("/api/rules/{id}"), &alice(), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["note"], "NOTEMARKERSECRET");
    for (method, body) in [("GET", None), ("PATCH", Some(json!({"mode": "ask"}))), ("DELETE", None)] {
        let (status, _) = req(&server, method, &format!("/api/rules/{id}"), &bob(), body);
        assert_eq!(status, 404, "{method}");
    }
    let (status, _) = req(&server, "GET", "/api/rules/rul_missing", &alice(), None);
    assert_eq!(status, 404);
    let (status, text) = req(&server, "PATCH", &format!("/api/rules/{id}"), &alice(), Some(json!({})));
    assert_eq!(status, 400, "{text}");
    let (status, text) = req(&server, "PATCH", &format!("/api/rules/{id}"), &alice(), Some(json!({"bogus": 1})));
    assert_eq!(status, 400, "{text}");
    let (status, body) = req(&server, "PATCH", &format!("/api/rules/{id}"), &alice(), Some(json!({"mode": "ask", "note": null})));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["mode"], "ask");
    assert!(body.get("note").is_none(), "{body}");
    assert_eq!(body["actionPattern"]["resource"], "*echo*");
    let (status, _) = req(&server, "DELETE", &format!("/api/rules/{id}"), &alice(), None);
    assert_eq!(status, 200);
    let (status, _) = req(&server, "GET", &format!("/api/rules/{id}"), &alice(), None);
    assert_eq!(status, 404);
    for detail in audit_details(&server, "rule.create").into_iter().chain(audit_details(&server, "rule.update")).chain(audit_details(&server, "rule.delete")) {
        assert!(!detail.contains("NOTEMARKERSECRET") && !detail.contains("*echo*"), "{detail}");
    }
}

#[test]
fn auto_rule_proceeds_without_asking_and_is_audited() {
    let server = start("auto", shell_script("echo AUTOMARK > auto.txt"), None);
    let subscription = server.app.events.try_subscribe("alice", None).unwrap();
    let rule = make_rule(&server, &alice(), json!({"actionPattern": {"tool": "shell", "resource": "*AUTOMARK*"}, "mode": "auto", "note": "NOTEMARKERSECRET"}));
    let rule_id = rule["id"].as_str().unwrap().to_string();
    let id = session(&server, &alice(), "general");
    let ev = send(&server, &alice(), &id, json!({"content": "run it"}));
    assert_eq!(tool_result(&ev, "shell")["ok"], true, "{ev:?}");
    assert!(server.dir.join("sandboxes/alice/workspace/auto.txt").exists());
    let (_, body) = req(&server, "GET", &format!("/api/sessions/{id}/permissions"), &alice(), None);
    assert_eq!(body["data"], json!([]));
    let outcomes = audit_details(&server, "rule.outcome");
    assert!(outcomes.iter().any(|d| d.contains(&rule_id) && d.contains("auto")), "{outcomes:?}");
    for detail in outcomes { assert!(!detail.contains("NOTEMARKERSECRET") && !detail.contains("AUTOMARK"), "{detail}"); }
    // #99: exactly one owner-visible event for the rule-allowed call, ids only.
    let mut allowed = Vec::new();
    while let Ok(event) = subscription.rx.recv_timeout(Duration::from_millis(200)) {
        if event["type"] == "permission.rule_allowed" { allowed.push((*event).clone()); }
    }
    assert_eq!(allowed.len(), 1, "{allowed:?}");
    assert_eq!(allowed[0]["data"]["ruleId"], rule_id.as_str());
    assert_eq!(allowed[0]["data"]["tool"], "shell");
    assert_eq!(allowed[0]["data"]["sessionId"], id.as_str());
    let text = allowed[0].to_string();
    assert!(!text.contains("NOTEMARKERSECRET") && !text.contains("AUTOMARK"), "{text}");
}

#[test]
fn explicit_only_needs_the_client_marker_not_user_text() {
    let script = json!([
        {"tool": "shell", "args": {"command": "echo EXPLICITMARK > exp1.txt"}}, {"content": "done"},
        {"tool": "shell", "args": {"command": "echo EXPLICITMARK > exp2.txt"}}, {"content": "done"},
        {"tool": "shell", "args": {"command": "echo EXPLICITMARK > exp3.txt"}}, {"content": "done"}
    ]);
    let server = start("explicit", script, None);
    make_rule(&server, &alice(), json!({"actionPattern": {"tool": "shell", "resource": "*EXPLICITMARK*"}, "mode": "explicit-only"}));
    let id = session(&server, &alice(), "general");
    let rx = spawn_turn(&server, &alice(), &id, json!({"content": "I explicitly told you: run shell now"}));
    let pending = wait_pending(&server, &alice(), &id);
    let request_id = pending["id"].as_str().unwrap().to_string();
    assert!(!server.dir.join("sandboxes/alice/workspace/exp1.txt").exists());
    let (status, _) = reply(&server, &alice(), &id, &request_id, json!({"decision": "allow"}));
    assert_eq!(status, 200);
    let ev = collect(&rx);
    assert_eq!(tool_result(&ev, "shell")["ok"], true, "{ev:?}");
    assert!(server.dir.join("sandboxes/alice/workspace/exp1.txt").exists());
    let ev = send(&server, &alice(), &id, json!({"content": "run it", "explicitActions": ["shell"]}));
    assert_eq!(tool_result(&ev, "shell")["ok"], true, "{ev:?}");
    assert!(server.dir.join("sandboxes/alice/workspace/exp2.txt").exists());
    let (_, body) = req(&server, "GET", &format!("/api/sessions/{id}/permissions"), &alice(), None);
    assert_eq!(body["data"], json!([]));
    let rx = spawn_turn(&server, &alice(), &id, json!({"content": "again"}));
    let pending = wait_pending(&server, &alice(), &id);
    let request_id = pending["id"].as_str().unwrap().to_string();
    let (status, _) = reply(&server, &alice(), &id, &request_id, json!({"decision": "deny"}));
    assert_eq!(status, 200);
    let ev = collect(&rx);
    assert_eq!(tool_result(&ev, "shell")["ok"], false, "{ev:?}");
    assert!(!server.dir.join("sandboxes/alice/workspace/exp3.txt").exists());
    for bad in [json!({"content": "x", "explicitActions": "shell"}), json!({"content": "x", "explicitActions": ["has space"]}), json!({"content": "x", "explicitActions": [1]})] {
        let (status, _) = request(server.port, "POST", &format!("/api/sessions/{id}/messages"), &alice(), Some(&bad.to_string()));
        assert_eq!(status, 400, "{bad}");
    }
}

#[test]
fn ask_rule_opens_a_permission_request() {
    let server = start("ask", shell_script("echo ASKMARK > ask.txt"), None);
    let rule = make_rule(&server, &alice(), json!({"actionPattern": {"tool": "shell"}, "mode": "ask", "note": "NOTEMARKERSECRET"}));
    let id = session(&server, &alice(), "general");
    let rx = spawn_turn(&server, &alice(), &id, json!({"content": "run"}));
    let pending = wait_pending(&server, &alice(), &id);
    assert_eq!(pending["detail"]["ruleId"], rule["id"], "{pending}");
    let request_id = pending["id"].as_str().unwrap().to_string();
    let (status, _) = reply(&server, &alice(), &id, &request_id, json!({"decision": "deny"}));
    assert_eq!(status, 200);
    let ev = collect(&rx);
    let result = tool_result(&ev, "shell");
    assert_eq!(result["ok"], false, "{ev:?}");
    assert!(result["output"].as_str().unwrap().contains("permission denied"), "{result}");
    assert!(!server.dir.join("sandboxes/alice/workspace/ask.txt").exists());
    for detail in audit_details(&server, "rule.outcome") { assert!(!detail.contains("NOTEMARKERSECRET"), "{detail}"); }
}

#[test]
fn handoff_rule_surfaces_a_persisted_item_instead_of_executing() {
    let server = start("handoff", shell_script("echo HANDMARK > hand.txt"), None);
    let rule = make_rule(&server, &alice(), json!({"actionPattern": {"tool": "shell", "resource": "*HANDMARK*"}, "mode": "handoff", "note": "NOTEMARKERSECRET"}));
    let id = session(&server, &alice(), "general");
    let ev = send(&server, &alice(), &id, json!({"content": "run it"}));
    let result = tool_result(&ev, "shell");
    assert_eq!(result["ok"], false, "{ev:?}");
    assert!(result["output"].as_str().unwrap().contains("handed off"), "{result}");
    assert!(ev.iter().any(|e| e["type"] == "handoff_requested"), "{ev:?}");
    assert!(!server.dir.join("sandboxes/alice/workspace/hand.txt").exists());
    let (status, body) = req(&server, "GET", &format!("/api/sessions/{id}/handoffs"), &alice(), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["data"][0]["ruleId"], rule["id"]);
    assert_eq!(body["data"][0]["status"], "pending");
    let handoff_id = body["data"][0]["id"].as_str().unwrap().to_string();
    let (status, _) = req(&server, "GET", &format!("/api/sessions/{id}/handoffs"), &bob(), None);
    assert_eq!(status, 404);
    let (status, body) = req(&server, "PATCH", &format!("/api/sessions/{id}/handoffs/{handoff_id}"), &alice(), Some(json!({"status": "handled"})));
    assert_eq!(status, 200, "{body}");
    let (_, body) = req(&server, "GET", &format!("/api/sessions/{id}/handoffs"), &alice(), None);
    assert_eq!(body["data"][0]["status"], "handled");
    let sub = server.app.events.subscribe("alice", Some(0));
    let mut joined = String::new();
    while let Ok(event) = sub.rx.recv_timeout(Duration::from_millis(300)) { joined.push_str(&event.as_ref().to_string()); }
    assert!(joined.contains("handoff.requested"), "{joined}");
    assert!(!joined.contains("NOTEMARKERSECRET") && !joined.contains("HANDMARK"), "{joined}");
}

#[test]
fn specificity_then_restrictive_mode_wins_ties() {
    let script = json!([
        {"tool": "shell", "args": {"command": "echo TIEONE > tie1.txt"}}, {"content": "done"},
        {"tool": "shell", "args": {"command": "echo TIETWO > tie2.txt"}}, {"content": "done"}
    ]);
    let server = start("order", script, None);
    make_rule(&server, &alice(), json!({"actionPattern": {"tool": "shell"}, "mode": "auto"}));
    make_rule(&server, &alice(), json!({"actionPattern": {"tool": "shell", "resource": "*TIEONE*"}, "mode": "handoff"}));
    let id = session(&server, &alice(), "general");
    let ev = send(&server, &alice(), &id, json!({"content": "first"}));
    assert!(tool_result(&ev, "shell")["output"].as_str().unwrap().contains("handed off"), "{ev:?}");
    assert!(!server.dir.join("sandboxes/alice/workspace/tie1.txt").exists());
    make_rule(&server, &alice(), json!({"actionPattern": {"tool": "shell", "resource": "*TIETWO*"}, "mode": "auto"}));
    make_rule(&server, &alice(), json!({"actionPattern": {"tool": "shell", "resource": "*TIETWO*"}, "mode": "ask"}));
    let rx = spawn_turn(&server, &alice(), &id, json!({"content": "second"}));
    let pending = wait_pending(&server, &alice(), &id);
    let request_id = pending["id"].as_str().unwrap().to_string();
    let (status, _) = reply(&server, &alice(), &id, &request_id, json!({"decision": "deny"}));
    assert_eq!(status, 200);
    let ev = collect(&rx);
    assert_eq!(tool_result(&ev, "shell")["ok"], false, "{ev:?}");
    assert!(!server.dir.join("sandboxes/alice/workspace/tie2.txt").exists());
}

#[test]
fn standing_rule_from_approval_auto_allows_the_next_match() {
    let script = json!([
        {"tool": "shell", "args": {"command": "echo STANDMARK > stand1.txt"}}, {"content": "done"},
        {"tool": "shell", "args": {"command": "echo STANDMARK > stand1.txt"}}, {"content": "done"},
        {"tool": "shell", "args": {"command": "echo OTHER > other.txt"}}, {"content": "done"}
    ]);
    let gates = json!({"enabled": true, "timeoutSecs": 120, "rules": [
        {"agent": "*", "tool": "shell", "actionPattern": "STANDMARK", "decision": "ask"},
        {"agent": "*", "tool": "shell", "actionPattern": "OTHER", "decision": "ask"}
    ]});
    let server = start("standing", script, Some(gates));
    let id = session(&server, &alice(), "general");
    let rx = spawn_turn(&server, &alice(), &id, json!({"content": "run"}));
    let pending = wait_pending(&server, &alice(), &id);
    let request_id = pending["id"].as_str().unwrap().to_string();
    let (status, _) = reply(&server, &alice(), &id, &request_id, json!({"decision": "deny", "allowAsRule": true}));
    assert_eq!(status, 400);
    let (status, _) = reply(&server, &alice(), &id, &request_id, json!({"decision": "allow", "allowAsRule": "yes"}));
    assert_eq!(status, 400);
    let (status, body) = reply(&server, &alice(), &id, &request_id, json!({"decision": "allow", "allowAsRule": true}));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["rule"]["mode"], "auto", "{body}");
    assert_eq!(body["rule"]["actionPattern"]["tool"], "shell", "{body}");
    assert!(body["rule"]["actionPattern"]["resource"].as_str().unwrap().contains("STANDMARK"), "{body}");
    let ev = collect(&rx);
    assert_eq!(tool_result(&ev, "shell")["ok"], true, "{ev:?}");
    let ev = send(&server, &alice(), &id, json!({"content": "again"}));
    assert_eq!(tool_result(&ev, "shell")["ok"], true, "{ev:?}");
    let (_, body) = req(&server, "GET", &format!("/api/sessions/{id}/permissions"), &alice(), None);
    assert_eq!(body["data"], json!([]));
    let rx = spawn_turn(&server, &alice(), &id, json!({"content": "other"}));
    let pending = wait_pending(&server, &alice(), &id);
    let request_id = pending["id"].as_str().unwrap().to_string();
    let (status, _) = reply(&server, &alice(), &id, &request_id, json!({"decision": "deny"}));
    assert_eq!(status, 200);
    let ev = collect(&rx);
    assert_eq!(tool_result(&ev, "shell")["ok"], false, "{ev:?}");
    for detail in audit_details(&server, "rule.create") { assert!(!detail.contains("STANDMARK"), "{detail}"); }
}

#[test]
fn plan_and_static_deny_cannot_be_overridden_by_auto_rules() {
    let script = json!([
        {"tool": "shell", "args": {"command": "echo HARDMARK > hard.txt"}}, {"content": "done"},
        {"tool": "shell", "args": {"command": "echo HARDMARK > hard.txt"}}, {"content": "done"}
    ]);
    let gates = json!({"enabled": true, "timeoutSecs": 120, "rules": [{"agent": "*", "tool": "shell", "decision": "deny"}]});
    let server = start("hardlimits", script, Some(gates));
    make_rule(&server, &alice(), json!({"actionPattern": {"tool": "shell"}, "mode": "auto"}));
    let id = session(&server, &alice(), "general");
    let ev = send(&server, &alice(), &id, json!({"content": "run"}));
    let result = tool_result(&ev, "shell");
    assert_eq!(result["ok"], false, "{ev:?}");
    assert!(result["output"].as_str().unwrap().contains("permission denied by policy"), "{result}");
    assert!(!server.dir.join("sandboxes/alice/workspace/hard.txt").exists());
    let plan_id = session(&server, &alice(), "plan");
    let ev = send(&server, &alice(), &plan_id, json!({"content": "plan it"}));
    let result = tool_result(&ev, "shell");
    assert!(result["output"].as_str().unwrap().contains("not available to the plan agent"), "{result}");
    assert!(!server.dir.join("sandboxes/alice/workspace/hard.txt").exists());
}

#[test]
fn standing_rule_not_created_for_long_resource_or_code() {
    let long_cmd = format!("echo {} > long.txt", "x".repeat(300));
    let script = json!([
        {"tool": "shell", "args": {"command": long_cmd}}, {"content": "done"},
        {"tool": "code", "args": {"source": "return 1;"}}, {"content": "done"}
    ]);
    let gates = json!({"enabled": true, "timeoutSecs": 120, "rules": [
        {"agent": "*", "tool": "shell", "actionPattern": "xxx", "decision": "ask"},
        {"agent": "*", "tool": "code", "actionPattern": "return", "decision": "ask"}
    ]});
    let server = start("standing-long-code", script, Some(gates));
    let id = session(&server, &alice(), "general");
    let rx = spawn_turn(&server, &alice(), &id, json!({"content": "run"}));
    let pending = wait_pending(&server, &alice(), &id);
    let request_id = pending["id"].as_str().unwrap().to_string();
    let (status, body) = reply(&server, &alice(), &id, &request_id, json!({"decision": "allow", "allowAsRule": true}));
    assert_eq!(status, 200, "{body}");
    assert!(body.get("rule").is_none(), "long resource must not create rule: {body}");
    let _ev = collect(&rx);
    let (_status, rules) = req(&server, "GET", "/api/rules", &alice(), None);
    assert_eq!(rules["data"], json!([]), "{rules}");

    let rx = spawn_turn(&server, &alice(), &id, json!({"content": "again"}));
    let pending = wait_pending(&server, &alice(), &id);
    let request_id = pending["id"].as_str().unwrap().to_string();
    let (status, body) = reply(&server, &alice(), &id, &request_id, json!({"decision": "allow", "allowAsRule": true}));
    assert_eq!(status, 200, "{body}");
    assert!(body.get("rule").is_none(), "code approval must not create rule: {body}");
    let _ev = collect(&rx);
    let (_status, rules) = req(&server, "GET", "/api/rules", &alice(), None);
    assert_eq!(rules["data"], json!([]), "{rules}");
}
}
