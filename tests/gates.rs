//! Wave 4 turn gates (issue #56): permission ask/reply, question forms,
//! plan invariant, interrupt/timeout fail-closed, audit/event hygiene.
//! All fixtures are local and synthetic; turns that block on the gate run
//! in a thread whose SSE events are forwarded over a channel.

use base64::Engine;
use hans::auth::hash_password;
use hans::config::{validate_config, Config};
use hans::db::now_ms;
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
    app: App,
}
impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn config(dir: &Path, script: Value, tool_gates: Option<Value>) -> Config {
    let mut value = json!({
        "secret": "0123456789abcdef0123456789abcdef", "host": "127.0.0.1",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "auto", "dataDir": dir.join("sandboxes"), "uidBase": 25000,
            "commandTimeoutMs": 10_000, "maxOutputBytes": 65_536,
            "codeTimeoutMs": 10_000, "codeMaxOutputBytes": 65_536, "codeMaxHeapBytes": 33_554_432},
        "provider": {"type": "fake", "script": script},
        "agent": {"maxSteps": 6, "historyMessages": 20}
    });
    if let Some(gates) = tool_gates {
        value["toolGates"] = gates;
    }
    validate_config(&value, "gates-test").unwrap()
}

fn start(name: &str, script: Value, tool_gates: Option<Value>) -> TestServer {
    let dir = std::env::temp_dir().join(format!(
        "hans-gates-{name}-{}-{}",
        std::process::id(),
        now_ms()
    ));
    let app = App::create(config(&dir, script, tool_gates), &mut |_| {}).unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let served = app.clone();
    std::thread::spawn(move || serve_listener(served, listener, flag));
    TestServer {
        port,
        shutdown,
        dir,
        app,
    }
}

fn ask_all() -> Option<Value> {
    Some(json!({"enabled": true, "timeoutSecs": 120, "rules": [
        {"agent": "*", "tool": "shell", "actionPattern": "MARKERSECRET", "decision": "ask"}
    ]}))
}

fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

fn request(port: u16, method: &str, path: &str, auth: &str, body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let body = body.unwrap_or("");
    let raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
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
    (
        status,
        text.split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or(text),
    )
}

fn json_body(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

fn events_of(body: &str) -> Vec<Value> {
    body.lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn session(server: &TestServer, auth: &str, title: &str, agent: &str) -> String {
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        auth,
        Some(&json!({"title": title, "agent": agent}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    json_body(&body)["id"].as_str().unwrap().to_string()
}

fn send(server: &TestServer, auth: &str, id: &str, content: &str) -> String {
    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/messages"),
        auth,
        Some(&json!({"content": content}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    body
}

/// Start a turn in a thread; parsed SSE events arrive on the channel.
fn spawn_turn(server: &TestServer, auth: &str, id: &str, content: &str) -> mpsc::Receiver<Value> {
    let (tx, rx) = mpsc::channel();
    let port = server.port;
    let auth = auth.to_string();
    let id = id.to_string();
    let content = content.to_string();
    std::thread::spawn(move || {
        let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let body = json!({"content": content}).to_string();
        let raw = format!(
            "POST /api/sessions/{id}/messages HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(raw.as_bytes()).unwrap();
        let mut reader = BufReader::new(socket);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if let Some(data) = line.trim_end().strip_prefix("data: ") {
                        if let Ok(event) = serde_json::from_str::<Value>(data) {
                            let _ = tx.send(event);
                        }
                    }
                }
            }
        }
    });
    rx
}

fn collect(rx: &mpsc::Receiver<Value>) -> Vec<Value> {
    let mut events = Vec::new();
    while let Ok(event) = rx.recv_timeout(Duration::from_secs(30)) {
        events.push(event);
    }
    events
}

fn wait_pending(server: &TestServer, auth: &str, id: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (status, body) = request(
            server.port,
            "GET",
            &format!("/api/sessions/{id}/permissions"),
            auth,
            None,
        );
        assert_eq!(status, 200, "{body}");
        let data = json_body(&body)["data"].clone();
        if let Some(first) = data.as_array().and_then(|rows| rows.first()).cloned() {
            return first;
        }
        assert!(Instant::now() < deadline, "no pending permission appeared");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn bus_types(server: &TestServer, owner: &str) -> Vec<Value> {
    let sub = server.app.events.subscribe(owner, Some(0));
    let mut events = Vec::new();
    while let Ok(event) = sub.rx.recv_timeout(Duration::from_millis(300)) {
        events.push(event.as_ref().clone());
    }
    events
}

fn audit(server: &TestServer, action: &str) -> Vec<String> {
    server
        .app
        .store
        .list_audit(500)
        .unwrap()
        .into_iter()
        .filter(|entry| entry.action == action)
        .map(|entry| entry.detail)
        .collect()
}

#[test]
fn default_off_gate_never_pauses_a_tool_call() {
    let server = start(
        "off",
        json!([{"tool": "shell", "args": {"command": "echo plain-ok"}}, {"content": "done"}]),
        None,
    );
    let auth = basic("alice", "alice-password");
    let id = session(&server, &auth, "plain", "general");
    let ev = events_of(&send(&server, &auth, &id, "run it"));
    let result = ev.iter().find(|e| e["type"] == "tool_result").unwrap();
    assert_eq!(result["ok"], true, "{result}");
    assert!(result["output"].as_str().unwrap().contains("plain-ok"));
    let (status, body) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}/permissions"),
        &auth,
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["data"], json!([]));
    assert!(audit(&server, "permission.ask").is_empty());
}

fn gated_shell_run(name: &str, decision: &str) -> (TestServer, Vec<Value>) {
    let server = start(
        name,
        json!([
            {"tool": "shell", "args": {"command": "echo MARKERSECRET > marker.txt"}},
            {"content": "recovered"}
        ]),
        ask_all(),
    );
    let auth = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let id = session(&server, &auth, "gated", "general");
    let rx = spawn_turn(&server, &auth, &id, "run gated shell");
    let pending = wait_pending(&server, &auth, &id);
    let request_id = pending["id"].as_str().unwrap().to_string();
    assert_eq!(pending["tool"], "shell");
    assert!(
        pending["detail"]["arguments"]["command"]
            .as_str()
            .unwrap()
            .contains("MARKERSECRET"),
        "{pending}"
    );
    // Foreign user: unreadable session -> 404 for list and reply.
    let (status, _) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}/permissions"),
        &bob,
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/permissions/{request_id}/reply"),
        &bob,
        Some(&json!({"decision": "allow"}).to_string()),
    );
    assert_eq!(status, 404);
    // Unknown request id for the owner -> 404; bad decision -> 400.
    let (status, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/permissions/pmr_missing/reply"),
        &auth,
        Some(&json!({"decision": "allow"}).to_string()),
    );
    assert_eq!(status, 404);
    let (status, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/permissions/{request_id}/reply"),
        &auth,
        Some(&json!({"decision": "maybe"}).to_string()),
    );
    assert_eq!(status, 400);
    // The real reply.
    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/permissions/{request_id}/reply"),
        &auth,
        Some(&json!({"decision": decision}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    // Second reply conflicts.
    let (status, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/permissions/{request_id}/reply"),
        &auth,
        Some(&json!({"decision": decision}).to_string()),
    );
    assert_eq!(status, 409);
    let events = collect(&rx);
    (server, events)
}

#[test]
fn ask_allow_runs_the_tool_and_deny_blocks_it() {
    let (server, ev) = gated_shell_run("allow", "allow");
    let asked = ev
        .iter()
        .position(|e| e["type"] == "permission_asked")
        .expect("asked");
    let replied = ev
        .iter()
        .position(|e| e["type"] == "permission_replied")
        .expect("replied");
    let result = ev
        .iter()
        .position(|e| e["type"] == "tool_result")
        .expect("tool result");
    assert!(asked < replied && replied < result, "{ev:?}");
    assert_eq!(ev[replied]["decision"], "allow");
    assert_eq!(ev[result]["ok"], true, "{ev:?}");
    let marker = server.dir.join("sandboxes/alice/workspace/marker.txt");
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap().trim(),
        "MARKERSECRET"
    );
    // Audit carries ids only; bus events never carry the command.
    let asks = audit(&server, "permission.ask");
    assert_eq!(asks.len(), 1, "{asks:?}");
    assert!(asks[0].contains("ses_"));
    assert_eq!(audit(&server, "permission.reply").len(), 1);
    for detail in audit(&server, "permission.ask")
        .into_iter()
        .chain(audit(&server, "permission.reply"))
    {
        assert!(!detail.contains("MARKERSECRET"), "{detail}");
    }
    let bus = bus_types(&server, "alice");
    let joined = bus
        .iter()
        .map(|e| e.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        joined.contains("permission.asked") && joined.contains("permission.replied"),
        "{joined}"
    );
    assert!(!joined.contains("MARKERSECRET"), "{joined}");

    let (server, ev) = gated_shell_run("deny", "deny");
    let result = ev
        .iter()
        .find(|e| e["type"] == "tool_result")
        .expect("tool result");
    assert_eq!(result["ok"], false, "{ev:?}");
    assert!(
        result["output"]
            .as_str()
            .unwrap()
            .contains("permission denied"),
        "{result}"
    );
    let marker = server.dir.join("sandboxes/alice/workspace/marker.txt");
    assert!(!marker.exists(), "denied tool must not execute");
}

#[test]
fn interrupt_cancels_a_pending_ask_fail_closed() {
    let server = start(
        "interrupt",
        json!([
            {"tool": "shell", "args": {"command": "echo MARKERSECRET > marker.txt"}},
            {"content": "should not happen"}
        ]),
        ask_all(),
    );
    let auth = basic("alice", "alice-password");
    let id = session(&server, &auth, "gated", "general");
    let rx = spawn_turn(&server, &auth, &id, "run gated shell");
    let pending = wait_pending(&server, &auth, &id);
    let request_id = pending["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/interrupt"),
        &auth,
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["interrupted"], true);
    let ev = collect(&rx);
    let result = ev
        .iter()
        .find(|e| e["type"] == "tool_result")
        .expect("tool result");
    assert_eq!(result["ok"], false, "{ev:?}");
    assert!(
        result["output"].as_str().unwrap().contains("cancelled"),
        "{result}"
    );
    assert!(!server
        .dir
        .join("sandboxes/alice/workspace/marker.txt")
        .exists());
    assert_eq!(
        hans::gate_store::get_permission_status(&server.app.store, "alice", &id, &request_id)
            .unwrap()
            .as_deref(),
        Some("expired")
    );
}

#[test]
fn plan_agent_is_denied_immediately_and_never_asked() {
    let server = start(
        "plan",
        json!([
            {"tool": "shell", "args": {"command": "echo MARKERSECRET > marker.txt"}},
            {"tool": "question", "args": {"question": "?", "fields": [{"id": "a", "label": "A", "type": "text"}]}},
            {"content": "plan done"}
        ]),
        Some(json!({"enabled": true, "timeoutSecs": 120, "rules": [
            {"agent": "*", "tool": "*", "decision": "ask"}
        ]})),
    );
    let auth = basic("alice", "alice-password");
    let id = session(&server, &auth, "planning", "plan");
    let ev = events_of(&send(&server, &auth, &id, "try to write"));
    let results: Vec<&Value> = ev.iter().filter(|e| e["type"] == "tool_result").collect();
    assert_eq!(results.len(), 2, "{ev:?}");
    assert!(
        results[0]["output"]
            .as_str()
            .unwrap()
            .contains("not available to the plan agent"),
        "{results:?}"
    );
    assert!(
        results[1]["output"]
            .as_str()
            .unwrap()
            .contains("not available to the plan agent"),
        "{results:?}"
    );
    assert!(
        hans::gate_store::list_all_permission_ids(&server.app.store, "alice", &id)
            .unwrap()
            .is_empty()
    );
    assert!(audit(&server, "permission.ask").is_empty());
}

#[test]
fn pending_question_form_snapshot_observes_lifecycle() {
    let server = start(
        "form-snapshot",
        json!([
            {"tool": "question", "args": {"question": "Which color?", "fields": [
                {"id": "color", "label": "Color", "type": "select", "options": ["red", "blue"], "required": true},
                {"id": "note", "label": "Note", "type": "text"}
            ]}},
            {"content": "form done"}
        ]),
        None,
    );
    let auth = basic("alice", "alice-password");
    let id = session(&server, &auth, "ask me", "general");
    let forms_path = format!("/api/sessions/{id}/forms");
    let (status, body) = request(server.port, "GET", "/api/health", &auth, None);
    assert_eq!(status, 200);
    assert_eq!(json_body(&body)["pendingQuestionForms"], true);
    let (status, body) = request(server.port, "GET", &forms_path, &auth, None);
    assert_eq!(status, 200);
    assert_eq!(json_body(&body), json!({"data": []}));
    let expired = hans::gate_store::create_form(
        &server.app.store,
        "alice",
        &id,
        None,
        &json!({"question": "Expired fixture", "fields": [{"id": "note", "label": "Note", "type": "text"}]}),
        now_ms() - 1,
    )
    .unwrap();
    let rx = spawn_turn(&server, &auth, &id, "ask the user");
    // Wait for the turn-stream form event (the formId source for clients).
    let mut asked = None;
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(event) => {
                let is_asked = event["type"] == "form_asked";
                if is_asked {
                    asked = Some(event);
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let asked = asked.expect("form_asked event");
    let form_id = asked["formId"].as_str().unwrap().to_string();
    assert_eq!(asked["fields"][0]["id"], "color");
    let (status, body) = request(server.port, "GET", &forms_path, &auth, None);
    assert_eq!(status, 200, "{body}");
    let snapshot = json_body(&body);
    let rows = snapshot["data"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    let pending = &rows[0];
    assert_eq!(pending["id"], form_id);
    assert_eq!(pending["question"], asked["question"]);
    assert_eq!(pending["fields"], asked["fields"]);
    assert_eq!(pending.as_object().unwrap().len(), 5);
    assert!(pending["createdAt"].is_i64());
    assert!(pending["expiresAt"].as_i64().unwrap() > now_ms());
    // Observation does not expire rows or answer a gate.
    let expired_row = hans::gate_store::get_form(&server.app.store, "alice", &id, &expired)
        .unwrap()
        .unwrap();
    assert_eq!(expired_row.status, "pending");
    assert!(expired_row.answers.is_none());
    let pending_row = hans::gate_store::get_form(&server.app.store, "alice", &id, &form_id)
        .unwrap()
        .unwrap();
    assert_eq!(pending_row.status, "pending");
    assert!(pending_row.answers.is_none());
    let other = session(&server, &auth, "separate session", "general");
    let (status, body) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{other}/forms"),
        &auth,
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(json_body(&body), json!({"data": []}));
    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/forms/{form_id}/reply"),
        &auth,
        Some(&json!({"answers": {"color": "red"}}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let (status, body) = request(server.port, "GET", &forms_path, &auth, None);
    assert_eq!(status, 200);
    assert_eq!(json_body(&body), json!({"data": []}));
    assert!(collect(&rx).iter().any(|e| e["type"] == "form_replied"));
}

#[test]
fn question_form_pauses_turn_validates_and_returns_answers() {
    let server = start(
        "form",
        json!([
            {"tool": "question", "args": {"question": "Which color?", "fields": [
                {"id": "color", "label": "Color", "type": "select", "options": ["red", "blue"], "required": true},
                {"id": "note", "label": "Note", "type": "text"}
            ]}},
            {"content": "form done"}
        ]),
        None,
    );
    let auth = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let id = session(&server, &auth, "ask me", "general");
    let rx = spawn_turn(&server, &auth, &id, "ask the user");
    // Wait for the turn-stream form event (the formId source for clients).
    let mut asked = None;
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut collected = Vec::new();
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(event) => {
                let is_asked = event["type"] == "form_asked";
                collected.push(event.clone());
                if is_asked {
                    asked = Some(event);
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let asked = asked.expect("form_asked event");
    let form_id = asked["formId"].as_str().unwrap().to_string();
    assert_eq!(asked["fields"][0]["id"], "color");
    // Foreign user cannot reply; invalid answers stay pending (400).
    let (status, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/forms/{form_id}/reply"),
        &bob,
        Some(&json!({"answers": {"color": "red"}}).to_string()),
    );
    assert_eq!(status, 404);
    for bad in [
        json!({"answers": {"color": "green"}}),
        json!({"answers": {"bogus": 1, "color": "red"}}),
        json!({"answers": {"note": "hi"}}),
        json!({"answers": {"color": "red", "note": 7}}),
    ] {
        let (status, body) = request(
            server.port,
            "POST",
            &format!("/api/sessions/{id}/forms/{form_id}/reply"),
            &auth,
            Some(&bad.to_string()),
        );
        assert_eq!(status, 400, "{body}");
    }
    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/forms/{form_id}/reply"),
        &auth,
        Some(&json!({"answers": {"color": "red", "note": "ANSWERSECRET"}}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let (status, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/forms/{form_id}/reply"),
        &auth,
        Some(&json!({"answers": {"color": "blue"}}).to_string()),
    );
    assert_eq!(status, 409);
    collected.extend(collect(&rx));
    let result = collected
        .iter()
        .find(|e| e["type"] == "tool_result" && e["name"] == "question")
        .expect("question tool result");
    assert_eq!(result["ok"], true, "{result}");
    let output = result["output"].as_str().unwrap();
    assert!(
        output.contains("\"red\"") && output.contains("ANSWERSECRET"),
        "{output}"
    );
    assert!(collected.iter().any(|e| e["type"] == "form_replied"));
    assert_eq!(audit(&server, "form.ask").len(), 1);
    assert_eq!(audit(&server, "form.reply").len(), 1);
    for detail in audit(&server, "form.ask")
        .into_iter()
        .chain(audit(&server, "form.reply"))
    {
        assert!(!detail.contains("ANSWERSECRET"), "{detail}");
    }
    let bus = bus_types(&server, "alice");
    let joined = bus
        .iter()
        .map(|e| e.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        joined.contains("form.asked") && joined.contains("form.replied"),
        "{joined}"
    );
    assert!(!joined.contains("ANSWERSECRET"), "{joined}");
}

#[test]
fn code_mode_host_calls_obey_the_same_gate() {
    let server = start(
        "codemode",
        json!([
            {"tool": "code", "args": {"source": "shell({ command: \"echo CODEMARKER > code-marker.txt\" }); return \"ran\";"}},
            {"content": "code done"}
        ]),
        Some(json!({"enabled": true, "timeoutSecs": 120, "rules": [
            {"agent": "*", "tool": "shell", "actionPattern": "code-marker", "decision": "ask"}
        ]})),
    );
    let auth = basic("alice", "alice-password");
    let id = session(&server, &auth, "coded", "general");
    let rx = spawn_turn(&server, &auth, &id, "run code");
    let pending = wait_pending(&server, &auth, &id);
    assert_eq!(pending["tool"], "shell", "{pending}");
    let request_id = pending["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/permissions/{request_id}/reply"),
        &auth,
        Some(&json!({"decision": "allow"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let ev = collect(&rx);
    let result = ev
        .iter()
        .find(|e| e["type"] == "tool_result" && e["name"] == "code")
        .expect("code tool result");
    assert_eq!(result["ok"], true, "{ev:?}");
    assert!(
        result["output"].as_str().unwrap().contains("ran"),
        "{result}"
    );
    let marker = server.dir.join("sandboxes/alice/workspace/code-marker.txt");
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap().trim(),
        "CODEMARKER"
    );
}

#[test]
fn expired_deadline_denies_without_a_reply() {
    let server = start(
        "expiry",
        json!([
            {"tool": "shell", "args": {"command": "echo MARKERSECRET > marker.txt"}},
            {"content": "recovered"}
        ]),
        ask_all(),
    );
    let auth = basic("alice", "alice-password");
    let id = session(&server, &auth, "gated", "general");
    let rx = spawn_turn(&server, &auth, &id, "run gated shell");
    let pending = wait_pending(&server, &auth, &id);
    let request_id = pending["id"].as_str().unwrap().to_string();
    assert!(
        hans::gate_store::expire_permission_now(&server.app.store, "alice", &id, &request_id)
            .unwrap()
    );
    let ev = collect(&rx);
    let result = ev
        .iter()
        .find(|e| e["type"] == "tool_result")
        .expect("tool result");
    assert_eq!(result["ok"], false, "{ev:?}");
    assert!(
        result["output"].as_str().unwrap().contains("timed out"),
        "{result}"
    );
    assert!(!server
        .dir
        .join("sandboxes/alice/workspace/marker.txt")
        .exists());
    assert_eq!(
        hans::gate_store::get_permission_status(&server.app.store, "alice", &id, &request_id)
            .unwrap()
            .as_deref(),
        Some("expired")
    );
}
