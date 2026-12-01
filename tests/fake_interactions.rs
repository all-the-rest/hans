//! Fake-provider interactions over HTTP: scripted tools, shortcuts, typed
//! widgets, delegation and cancellation. All fixtures are local and synthetic.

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
use std::sync::Arc;
use std::time::{Duration, Instant};

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
}
impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn config(dir: &Path, script: Value) -> Config {
    validate_config(
        &json!({
            "secret": "0123456789abcdef0123456789abcdef", "host": "127.0.0.1",
            "db": dir.join("hans.db"),
            "users": [
                {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"},
                {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}
            ],
            "sandbox": {"runtime": "landlock", "dataDir": dir.join("sandboxes"), "uidBase": 25000,
                "commandTimeoutMs": 10_000, "maxOutputBytes": 65_536,
                "codeTimeoutMs": 5_000, "codeMaxOutputBytes": 65_536, "codeMaxHeapBytes": 33_554_432},
            "provider": {"type": "fake", "script": script},
            "agent": {"maxSteps": 6, "historyMessages": 20}
        }),
        "fake-interactions-test",
    ).unwrap()
}

fn start(name: &str, script: Value) -> TestServer {
    let dir = std::env::temp_dir().join(format!(
        "hans-fake-{name}-{}-{}",
        std::process::id(),
        now_ms()
    ));
    let app = App::create(config(&dir, script), &mut |_| {}).unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || serve_listener(app, listener, flag));
    TestServer {
        port,
        shutdown,
        dir,
    }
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
        .set_read_timeout(Some(Duration::from_secs(20)))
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
fn events(body: &str) -> Vec<Value> {
    body.lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}
fn text(event: &Value) -> &str {
    event["message"]["content"].as_str().unwrap_or("")
}
fn session(server: &TestServer, auth: &str, title: &str) -> String {
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        auth,
        Some(&json!({"title": title}).to_string()),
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
fn detail(server: &TestServer, auth: &str, id: &str) -> Value {
    let (_, body) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}"),
        auth,
        None,
    );
    json_body(&body)
}

#[test]
fn scripted_tool_then_final_answer_stream_in_the_expected_order() {
    let server = start(
        "order",
        json!([
            {"tool": "shell", "args": {"command": "printf scripted-ok"}}, {"content": "done"}
        ]),
    );
    let auth = basic("alice", "alice-password");
    let id = session(&server, &auth, "sequence");
    let ev = events(&send(&server, &auth, &id, "run it"));
    let call = ev.iter().position(|e| e["type"] == "tool_call").unwrap();
    let result = ev.iter().position(|e| e["type"] == "tool_result").unwrap();
    let final_answer = ev
        .iter()
        .position(|e| e["type"] == "assistant" && text(e) == "done")
        .unwrap();
    assert!(call < result && result < final_answer, "{ev:?}");
    assert_eq!(ev[call]["name"], "shell");
    assert_eq!(ev[result]["name"], "shell");
    assert!(ev[result]["output"]
        .as_str()
        .unwrap()
        .contains("scripted-ok"));
    assert!(ev.iter().any(|e| e["type"] == "done"));
    let session = detail(&server, &auth, &id);
    let roles: Vec<&str> = session["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["role"].as_str())
        .collect();
    assert_eq!(
        roles,
        vec!["user", "assistant", "tool", "assistant"],
        "{roles:?}"
    );
}

#[test]
fn write_shortcut_writes_a_private_file_reflected_by_the_tool_result() {
    let server = start("write", json!([]));
    let auth = basic("alice", "alice-password");
    let id = session(&server, &auth, "write");
    let ev = events(&send(&server, &auth, &id, "write:private.txt|secret-note"));
    let result = ev.iter().find(|e| e["type"] == "tool_result").unwrap();
    assert_eq!(result["name"], "write_file");
    assert_eq!(result["ok"], true, "{result}");
    let answer = ev
        .iter()
        .find(|e| e["type"] == "assistant" && text(e).starts_with("Tool result:"))
        .unwrap();
    let answer = text(answer);
    assert!(
        answer.contains("wrote") && answer.contains("private.txt"),
        "{answer}"
    );
    let file = server.dir.join("sandboxes/alice/workspace/private.txt");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "secret-note");
}

#[test]
fn code_shortcut_runs_psychoscript_through_http_and_sse() {
    let server = start("code", json!([]));
    let auth = basic("alice", "alice-password");
    let id = session(&server, &auth, "code");
    let source = r#"const w = write_file({ path: "calc.txt", content: "answer" }); const r = read_file({ path: "calc.txt" }); return { bytes: w.bytes, read: r };"#;
    let ev = events(&send(&server, &auth, &id, &format!("code: {source}")));
    assert!(ev
        .iter()
        .any(|e| e["type"] == "tool_call" && e["name"] == "code"));
    let result = ev
        .iter()
        .find(|e| e["type"] == "tool_result" && e["name"] == "code")
        .unwrap();
    assert_eq!(result["ok"], true, "{result}");
    let output = result["output"].as_str().unwrap();
    assert!(
        output.contains("\"read\": \"answer\"") && output.contains("\"bytes\": 6"),
        "{output}"
    );
    assert!(ev.iter().any(|e| e["type"] == "done"));
}

#[test]
fn unknown_scripted_tool_fails_visibly_but_the_turn_completes() {
    let server = start("unknown", json!([{"tool": "teleport", "args": {}}]));
    let auth = basic("alice", "alice-password");
    let id = session(&server, &auth, "unknown tool");
    let ev = events(&send(&server, &auth, &id, "teleport me"));
    let result = ev.iter().find(|e| e["type"] == "tool_result").unwrap();
    assert_eq!(result["name"], "teleport");
    assert_eq!(result["ok"], false, "{result}");
    assert!(result["output"]
        .as_str()
        .unwrap()
        .contains("not available to the general agent"));
    let answer = ev
        .iter()
        .find(|e| e["type"] == "assistant" && text(e).starts_with("Tool result:"))
        .unwrap();
    assert!(text(answer).contains("not available"));
    assert!(ev.iter().any(|e| e["type"] == "done"));
}

#[test]
fn two_sequential_turns_preserve_history_and_distinct_replies() {
    let server = start("history", json!([]));
    let auth = basic("alice", "alice-password");
    let id = session(&server, &auth, "two turns");
    let first = events(&send(&server, &auth, &id, "first turn"));
    let second = events(&send(&server, &auth, &id, "second turn"));
    assert!(first.iter().any(|e| text(e) == "Echo: first turn"));
    assert!(second.iter().any(|e| text(e) == "Echo: second turn"));
    let transcript = detail(&server, &auth, &id)["messages"].to_string();
    assert!(transcript.contains("first turn") && transcript.contains("second turn"));
    assert_eq!(transcript.matches("\"role\":\"user\"").count(), 2);
    assert_eq!(transcript.matches("\"role\":\"assistant\"").count(), 2);
}

#[test]
fn scripted_ui_blocks_are_stored_as_ui_messages_and_streamed() {
    let question = json!({"kind": "question", "id": "next", "prompt": "Pick one",
        "options": [{"id": "tests", "label": "Tests", "value": "tests"}]});
    let server = start(
        "ui",
        json!([
            {"tool": "ui", "args": {"blocks": [question]}},
            {"tool": "document", "args": {"id": "note", "title": "Note", "content": "v1"}},
            {"content": "widgets done"}
        ]),
    );
    let auth = basic("alice", "alice-password");
    let id = session(&server, &auth, "widgets");
    let ev = events(&send(&server, &auth, &id, "show widgets"));
    let streamed: Vec<Value> = ev.into_iter().filter(|e| e["type"] == "ui").collect();
    assert_eq!(streamed.len(), 2, "{streamed:?}");
    assert_eq!(streamed[0]["message"]["blocks"][0]["kind"], "question");
    assert_eq!(streamed[0]["message"]["blocks"][0]["id"], "next");
    assert_eq!(streamed[1]["message"]["blocks"][0]["kind"], "document");
    assert_eq!(streamed[1]["message"]["blocks"][0]["revision"], 1);
    let messages = detail(&server, &auth, &id)["messages"]
        .as_array()
        .unwrap()
        .clone();
    let ui: Vec<&Value> = messages.iter().filter(|m| m["role"] == "ui").collect();
    assert_eq!(ui.len(), 2, "{ui:?}");
    assert!(ui.iter().all(|m| m["blocks"].is_array()));
}

#[test]
fn scripted_task_creates_a_child_and_returns_its_answer_to_the_parent() {
    let server = start(
        "task",
        json!([
            {"tool": "task", "args": {"description": "inspect the workspace",
                "prompt": "report what you see", "agent": "build"}},
            {"content": "child answer 42"}, {"content": "parent done"}
        ]),
    );
    let auth = basic("alice", "alice-password");
    let parent = session(&server, &auth, "delegate");
    let ev = events(&send(&server, &auth, &parent, "delegate this"));
    let finish = ev
        .iter()
        .find(|e| e["type"] == "subagent" && e["action"] == "finish")
        .expect("finish");
    assert_eq!(finish["ok"], true);
    assert_eq!(finish["agent"], "build");
    let child = finish["sessionId"].as_str().unwrap();
    assert!(ev
        .iter()
        .any(|e| e["type"] == "subagent" && e["action"] == "start"));
    let result = ev
        .iter()
        .find(|e| e["type"] == "tool_result" && e["name"] == "task")
        .unwrap();
    assert!(result["output"]
        .as_str()
        .unwrap()
        .contains("child answer 42"));
    assert!(ev
        .iter()
        .any(|e| e["type"] == "assistant" && text(e) == "parent done"));
    assert!(detail(&server, &auth, child)["messages"]
        .to_string()
        .contains("child answer 42"));
    let parent_text = detail(&server, &auth, &parent)["messages"].to_string();
    assert!(
        !parent_text.contains("\"content\":\"child answer 42\""),
        "{parent_text:?}"
    );
}

#[test]
fn interrupt_stops_a_scripted_turn_and_leaves_a_consistent_transcript() {
    let server = start(
        "interrupt",
        json!([
            {"tool": "shell", "args": {"command": "sleep 6; echo too-late"}},
            {"content": "should not run"}
        ]),
    );
    let auth = basic("alice", "alice-password");
    let id = session(&server, &auth, "cancel me");
    let mut reader = BufReader::new({
        let mut socket = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let body = json!({"content": "run it"}).to_string();
        let raw = format!(
            "POST /api/sessions/{id}/messages HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len());
        socket.write_all(raw.as_bytes()).unwrap();
        socket
    });
    let mut line = String::new();
    let mut saw_call = false;
    while reader.read_line(&mut line).unwrap_or(0) > 0 {
        if line.contains("\"type\":\"tool_call\"") {
            saw_call = true;
            break;
        }
        line.clear();
    }
    assert!(saw_call, "the scripted shell must start before interrupt");
    let started = Instant::now();
    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/interrupt"),
        &auth,
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["interrupted"], true);
    let mut rest = String::new();
    reader.read_to_string(&mut rest).unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    let all = format!("{line}{rest}");
    let ev = events(&all);
    assert!(ev.iter().any(|e| e["type"] == "tool_result"), "{all}");
    assert!(!ev
        .iter()
        .any(|e| e["type"] == "assistant" && text(e) == "should not run"));
    assert!(!ev.iter().any(|e| e["type"] == "done"));
    let transcript = detail(&server, &auth, &id)["messages"].to_string();
    assert!(transcript.contains("run it"));
    assert!(!transcript.contains("should not run"), "{transcript}");
}
