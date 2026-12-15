//! Direct gap coverage from the #44 review (issue #45): plan-agent denial,
//! rate-limit exhaustion inside stored functions (chat + automation),
//! depth-0 absence, `/function` with the gate off/on, disabled chat
//! `save_function`, audit rows, and the `maxPerUser` race. Local fake
//! fixtures only, mirroring `tests/functions_http.rs`/`functions_runtime.rs`.

use base64::Engine;
use hans::auth::hash_password;
use hans::automations::AutomationRuntime;
use hans::config::{validate_config, Config};
use hans::db::Store;
use hans::functions::{call_named, save_named, HostCall};
use hans::http::{bind, serve_listener, App};
use hans::sandbox::Sandbox;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Duration;

struct Server {
    port: u16,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
    store: Arc<Store>,
    sandbox: Arc<Sandbox>,
    automation: Arc<AutomationRuntime>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[rustfmt::skip]
fn config(dir: &Path, enabled: bool, script: Value, tool_calls: u32) -> Config {
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef", "host": "127.0.0.1", "db": dir.join("hans.db"),
        "users": [{"username": "admin", "passwordHash": hash_password("admin-password").unwrap(), "role": "admin"}],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 34000, "commandTimeoutMs": 10000, "codeTimeoutMs": 5000, "codeMaxOutputBytes": 65536, "codeMaxHeapBytes": 33554432},
        "provider": {"type": "fake", "script": script},
        "agent": {"maxSteps": 8, "historyMessages": 20, "maxSubagentDepth": 2},
        "limits": {"messagesPerMinute": 1000, "loginPerMinute": 1000, "toolCallsPerMinute": tool_calls},
        "automations": {"enabled": true, "minIntervalSecs": 60, "codeMinIntervalSecs": 15, "tickSecs": 5, "codeTimeoutMs": 4000},
        "functions": {"enabled": enabled, "maxPerUser": 20},
    });
    validate_config(&input, "review44-gaps-test").unwrap()
}

#[rustfmt::skip]
fn start(name: &str, enabled: bool, script: Value, tool_calls: u32) -> Server {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("hans-review44-{name}-{}-{suffix}", std::process::id()));
    let app = App::create(config(&dir, enabled, script, tool_calls), &mut |_| {}).unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let (store, sandbox, automation) = (app.store.clone(), app.sandbox.clone(), app.automation.clone());
    std::thread::spawn(move || serve_listener(app, listener, flag));
    Server { port, shutdown, dir, store, sandbox, automation }
}

#[rustfmt::skip]
fn basic() -> String { format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("admin:admin-password")) }
#[rustfmt::skip]
fn cancel() -> Arc<AtomicBool> { Arc::new(AtomicBool::new(false)) }
#[rustfmt::skip]
fn json_body(text: &str) -> Value { serde_json::from_str(text).unwrap_or(Value::Null) }
#[rustfmt::skip]
fn events(body: &str) -> Vec<Value> { body.lines().filter_map(|line| line.strip_prefix("data: ")).filter_map(|line| serde_json::from_str(line).ok()).collect() }
#[rustfmt::skip]
fn results(body: &str) -> Vec<Value> { events(body).into_iter().filter(|e| e["type"] == "tool_result").collect() }
#[rustfmt::skip]
fn field_text(events: &[Value], ty: &str) -> String { events.iter().filter(|e| e["type"] == ty).map(|e| e["message"]["content"].as_str().or_else(|| e["message"].as_str()).unwrap_or("")).collect::<Vec<_>>().join("\n") }

#[rustfmt::skip]
fn request(port: u16, method: &str, path: &str, auth: &str, body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let body = body.unwrap_or("");
    let raw = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    stream.write_all(raw.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|c| c.parse().ok()).unwrap_or(0);
    (status, text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or(text))
}

#[rustfmt::skip]
fn new_session(server: &Server, body: Value) -> String {
    let (status, text) = request(server.port, "POST", "/api/sessions", &basic(), Some(&body.to_string()));
    assert_eq!(status, 201, "{text}");
    json_body(&text)["id"].as_str().unwrap().to_string()
}
#[rustfmt::skip]
fn send(server: &Server, session_id: &str, content: &str) -> String {
    let (status, text) = request(server.port, "POST", &format!("/api/sessions/{session_id}/messages"), &basic(), Some(&json!({"content": content}).to_string()));
    assert_eq!(status, 200, "{text}");
    text
}
#[rustfmt::skip]
fn slash(server: &Server, session_id: &str, arguments: &str) -> Vec<Value> {
    let (status, text) = request(server.port, "POST", &format!("/api/sessions/{session_id}/command"), &basic(), Some(&json!({"command": "function", "arguments": arguments}).to_string()));
    assert_eq!(status, 200, "{text}");
    events(&text)
}

#[test]
#[rustfmt::skip]
fn plan_agent_cannot_save_or_invoke_functions_via_chat() {
    let script = json!([
        {"tool": "code", "args": {"source": "return save_function({name: 'sneaky', source: 'return 1'})"}},
        {"tool": "code", "args": {"source": "return invoke_function({name: 'seed'})"}},
        {"content": "done"}
    ]);
    let server = start("plan", true, script, 1000);
    save_named(&server.store, "admin", "", "seed", "return 1", 20).unwrap();
    let id = new_session(&server, json!({"title": "plan fns", "agent": "plan"}));
    let reported = results(&send(&server, &id, "save and call"));
    assert_eq!(reported.len(), 2, "{reported:?}");
    for result in &reported {
        assert_eq!(result["ok"], false, "{result}");
        assert!(result["output"].as_str().unwrap().contains("tool 'code' is not available to the plan agent"), "{result}");
    }
    assert_eq!(server.store.count_functions("admin").unwrap(), 1, "plan saved nothing");
    assert_eq!(server.store.get_function_by_name("admin", "", "seed").unwrap().unwrap().call_count, 0, "plan invoked nothing");
}

#[test]
#[rustfmt::skip]
fn chat_rate_limit_exhaustion_inside_a_saved_function() {
    // Budget 3: outer `code` tool (1) + invoke hook (2) + first shell
    // inside the stored function (3); the second shell must be denied.
    let script = json!([
        {"tool": "code", "args": {"source": "return invoke_function({name: 'twice'})"}},
        {"content": "done"}
    ]);
    let server = start("chat-rate", true, script, 3);
    save_named(&server.store, "admin", "", "twice", "shell({command: \"printf a\"}); const r = shell({command: \"printf b\"}); return r.stdout", 20).unwrap();
    let id = new_session(&server, json!({"title": "rate inside"}));
    let reported = results(&send(&server, &id, "call twice"));
    assert_eq!(reported.len(), 1, "{reported:?}");
    assert_eq!(reported[0]["ok"], false, "{reported:?}");
    assert!(reported[0]["output"].as_str().unwrap().contains("tool rate limit exceeded"), "{reported:?}");
    assert_eq!(server.store.get_function_by_name("admin", "", "twice").unwrap().unwrap().call_count, 0, "failed calls are not counted");
}

#[test]
#[rustfmt::skip]
fn automation_rate_limit_exhaustion_inside_a_saved_function() {
    // Budget 2: automation invoke hook (1) + first shell inside (2).
    let server = start("auto-rate", true, json!([{"content": "done"}]), 2);
    save_named(&server.store, "admin", "", "twice", "shell({command: \"printf a\"}); const r = shell({command: \"printf b\"}); return r.stdout", 20).unwrap();
    let session = server.store.create_session("admin", "auto fn rate").unwrap();
    let body = json!({"name": "counter", "trigger": {"type": "every", "seconds": 15}, "action": {"type": "code", "source": "const r = invoke_function({name: \"twice\"}); return {state: {out: r}}"}, "sessionId": session.id});
    let created = server.automation.create("admin", &session, &body, None).unwrap();
    let after = server.automation.run_now(&created.id, "admin", None).unwrap();
    assert_eq!(after.last_outcome.as_deref(), Some("error"), "{after:?}");
    assert!(after.last_output.as_deref().unwrap_or("").contains("tool rate limit exceeded"), "{:?}", after.last_output);
    assert_eq!(server.store.get_function_by_name("admin", "", "twice").unwrap().unwrap().call_count, 0, "failed calls are not counted");
}

#[test]
#[rustfmt::skip]
fn depth_zero_stored_function_has_no_code_task_or_ui_globals() {
    let server = start("depth0", true, json!([{"content": "done"}]), 1000);
    save_named(&server.store, "admin", "", "probe", "return {code: typeof code, task: typeof task, ui: typeof ui, invoke_function: typeof invoke_function, save_function: typeof save_function, shell: typeof shell}", 20).unwrap();
    let sandbox = server.sandbox.clone();
    let host: HostCall = Arc::new(move |tool, args, cancel| hans::tools::execute_tool_value(&sandbox, "admin", tool, args, cancel));
    let value = call_named(&server.store, &server.sandbox, "admin", "", "probe", &json!({}), &cancel(), 5_000, &host).unwrap();
    assert_eq!(value, json!({"code": "undefined", "task": "undefined", "ui": "undefined", "invoke_function": "undefined", "save_function": "undefined", "shell": "function"}));
}

#[test]
#[rustfmt::skip]
fn slash_function_fails_closed_when_the_gate_is_disabled() {
    let server = start("slash-off", false, json!([{"content": "done"}]), 1000);
    let id = new_session(&server, json!({"title": "slash off"}));
    for arguments in ["list", "create {\"name\":\"greet\",\"source\":\"return 1\"}", "delete fun_whatever"] {
        let errors = field_text(&slash(&server, &id, arguments), "error");
        assert!(errors.contains("functions are disabled"), "{arguments}: {errors}");
    }
    assert_eq!(server.store.count_functions("admin").unwrap(), 0);
}

#[test]
#[rustfmt::skip]
fn slash_function_delete_removes_a_saved_function_when_enabled() {
    let server = start("slash-on", true, json!([{"content": "done"}]), 1000);
    let id = new_session(&server, json!({"title": "slash on"}));
    let created = field_text(&slash(&server, &id, "create {\"name\":\"greet\",\"source\":\"return 1\"}"), "note");
    let fn_id = created.split("saved function greet as ").nth(1).map(|s| s.trim().to_string()).unwrap_or_else(|| panic!("no saved id in {created}"));
    assert!(fn_id.starts_with("fun_"), "{fn_id}");
    let deleted = field_text(&slash(&server, &id, &format!("delete {fn_id}")), "note");
    assert!(deleted.contains(&format!("deleted {fn_id}")), "{deleted}");
    assert_eq!(server.store.count_functions("admin").unwrap(), 0);
    assert!(field_text(&slash(&server, &id, "list"), "note").contains("no functions"));
    assert!(field_text(&slash(&server, &id, "delete fun_missing"), "error").contains("function not found"));
}

#[test]
#[rustfmt::skip]
fn chat_save_function_fails_closed_when_the_gate_is_disabled_and_stores_nothing() {
    let script = json!([
        {"tool": "code", "args": {"source": "return save_function({name: 'greetfn', source: 'return 1'})"}},
        {"content": "done"}
    ]);
    let server = start("chat-save-off", false, script, 1000);
    let id = new_session(&server, json!({"title": "save off"}));
    let reported = results(&send(&server, &id, "save it"));
    assert_eq!(reported.len(), 1, "{reported:?}");
    assert_eq!(reported[0]["ok"], false, "{reported:?}");
    assert!(reported[0]["output"].as_str().unwrap().contains("functions are disabled"), "{reported:?}");
    assert_eq!(server.store.count_functions("admin").unwrap(), 0, "no row stored");
}

#[test]
#[rustfmt::skip]
fn audit_rows_record_function_save_and_delete_without_secrets() {
    let server = start("audit", true, json!([{"content": "done"}]), 1000);
    let create = json!({"name": "audited", "source": "return 'TOPSECRET_SOURCE_MARKER'"}).to_string();
    let (status, body) = request(server.port, "POST", "/api/functions", &basic(), Some(&create));
    assert_eq!(status, 201, "{body}");
    let fn_id = json_body(&body)["id"].as_str().unwrap().to_string();
    let (status, body) = request(server.port, "DELETE", &format!("/api/functions/{fn_id}"), &basic(), None);
    assert_eq!(status, 200, "{body}");
    let entries = server.store.list_audit(100).unwrap();
    let save = entries.iter().find(|e| e.action == "function.save").unwrap_or_else(|| panic!("no function.save row in {entries:?}"));
    assert_eq!((save.username.as_str(), save.detail.as_str()), ("admin", fn_id.as_str()));
    let delete = entries.iter().find(|e| e.action == "function.delete").unwrap_or_else(|| panic!("no function.delete row in {entries:?}"));
    assert_eq!((delete.username.as_str(), delete.detail.as_str()), ("admin", fn_id.as_str()));
    for entry in &entries {
        let rendered = serde_json::to_string(entry).unwrap();
        assert!(!rendered.contains("TOPSECRET_SOURCE_MARKER"), "source leaked: {rendered}");
        assert!(!rendered.contains("admin-password"), "password leaked: {rendered}");
    }
}

#[test]
#[rustfmt::skip]
fn concurrent_saves_never_exceed_max_per_user() {
    let server = start("quota-race", true, json!([{"content": "done"}]), 1000);
    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8).map(|i| {
        let (store, barrier) = (server.store.clone(), barrier.clone());
        std::thread::spawn(move || { barrier.wait(); save_named(&store, "admin", "", &format!("fn{i}"), "return 1", 3) })
    }).collect();
    let mut accepted = 0;
    for handle in handles {
        match handle.join().unwrap() {
            Ok(_) => accepted += 1,
            Err(error) => assert!(error.contains("function limit reached (maxPerUser = 3)"), "{error}"),
        }
    }
    assert_eq!(accepted, 3, "exactly the cap is accepted");
    assert_eq!(server.store.count_functions("admin").unwrap(), 3);
    let winner = server.store.list_functions("admin").unwrap()[0].name.clone();
    save_named(&server.store, "admin", "", &winner, "return 2", 3).unwrap();
    assert_eq!(server.store.count_functions("admin").unwrap(), 3);
}
