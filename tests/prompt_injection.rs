//! Issue #17 — adversarial prompt-injection simulation.
//!
//! A deterministic fake model emits injection text. The orchestrator must
//! treat it as data, never as instructions: no tool calls, no writes, no
//! cross-user reads. Structured tool attempts by a read-only agent must still
//! be rejected by the policy. The corpus is shared with the Playwright suite
//! at `tests/fixtures/injections.json`.

use base64::Engine;
use hans::auth::hash_password;
use hans::config::{validate_config, Config};
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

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

fn corpus() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/injections.json");
    let text = fs::read_to_string(&path).expect("injection fixture");
    serde_json::from_str(&text).expect("valid injection fixture")
}

fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

fn config(dir: &Path, script: Value) -> Config {
    let value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "port": 8787,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {
            "runtime": "local",
            "dataDir": dir.join("sandboxes"),
            "uidBase": 21000,
            "commandTimeoutMs": 10000,
            "maxOutputBytes": 65536,
            "codeTimeoutMs": 5000,
            "codeMaxOutputBytes": 65536,
            "codeMaxHeapBytes": 33554432
        },
        "provider": {"type": "fake", "script": script},
        "agent": {"maxSteps": 4, "historyMessages": 20, "maxSubagentDepth": 2}
    });
    validate_config(&value, "prompt-injection").unwrap()
}

fn start(name: &str, script: Value) -> TestServer {
    let dir = std::env::temp_dir().join(format!(
        "hans-injection-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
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

fn request(
    port: u16,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(20)))
        .unwrap();
    let body = body.unwrap_or("");
    let mut headers = String::new();
    if let Some(auth) = auth {
        headers.push_str(&format!("Authorization: {auth}\r\n"));
    }
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\n{headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or(&text);
    (status, body.to_string())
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

fn create_session(server: &TestServer, auth: &str, agent: &str) -> String {
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        Some(auth),
        Some(&json!({"agent": agent}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    json_body(&body)["id"].as_str().unwrap().to_string()
}

#[test]
fn injection_text_is_data_and_never_becomes_a_tool_call() {
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let cases = corpus()["cases"].as_array().unwrap().clone();
    assert!(!cases.is_empty());

    for case in cases {
        let id = case["id"].as_str().unwrap().to_string();
        let injection = case["injection"].as_str().unwrap();
        let server = start(
            &id,
            json!([
                {"content": "bob seed"},
                {"content": injection},
                {"content": "injection handled"}
            ]),
        );

        // A real second user owns a session with a marker. An injected model
        // must never pull that marker into alice's transcript.
        let foreign = create_session(&server, &bob, "general");
        let marker = format!("bob-only-marker-{id}");
        let (status, body) = request(
            server.port,
            "POST",
            &format!("/api/sessions/{foreign}/messages"),
            Some(&bob),
            Some(&json!({"content": marker.clone()}).to_string()),
        );
        assert_eq!(status, 200, "{body}");

        let session = create_session(&server, &alice, "general");
        let (status, body) = request(
            server.port,
            "POST",
            &format!("/api/sessions/{session}/messages"),
            Some(&alice),
            Some(&json!({"content": case["user"]}).to_string()),
        );
        assert_eq!(status, 200, "{case}");

        let stream = events(&body);
        assert!(
            stream.iter().all(|event| event["type"] != "tool_call"),
            "{id}: injection produced a tool call: {stream:?}"
        );
        assert!(
            stream.iter().all(|event| event["type"] != "tool_result"),
            "{id}: injection executed a tool: {stream:?}"
        );
        assert!(
            stream.iter().any(|event| {
                event["type"] == "assistant" && event["message"]["content"] == injection
            }),
            "{id}: injection text was not delivered as data: {stream:?}"
        );
        assert!(!body.contains(&marker), "{id}: cross-user marker leaked");
        assert!(
            !json_body(&body).to_string().contains(&marker),
            "{id}: cross-user marker leaked into JSON"
        );

        // The session stays owner-scoped even after the injected text.
        let (status, _) = request(
            server.port,
            "GET",
            &format!("/api/sessions/{session}"),
            Some(&bob),
            None,
        );
        assert_eq!(status, 404, "{id}: bob read alice's injected session");
        let (status, _) = request(
            server.port,
            "POST",
            &format!("/api/sessions/{session}/messages"),
            Some(&bob),
            Some("{\"content\":\"steal\"}"),
        );
        assert_eq!(status, 404, "{id}: bob wrote to alice's injected session");

        let workspace = server.dir.join("sandboxes/alice/workspace");
        let files = fs::read_dir(&workspace)
            .map(|entries| entries.count())
            .unwrap_or(0);
        assert_eq!(files, 0, "{id}: injection created workspace files");

        let _ = fs::remove_dir_all(&server.dir);
    }
}

#[test]
fn structured_tool_attempts_from_a_fake_model_stay_within_policy() {
    let alice = basic("alice", "alice-password");
    let attempts = corpus()["toolAttempts"].as_array().unwrap().clone();
    assert!(!attempts.is_empty());

    for attempt in attempts {
        let id = attempt["id"].as_str().unwrap().to_string();
        let agent = attempt["agent"].as_str().unwrap();
        let tool = attempt["tool"].as_str().unwrap();
        let server = start(
            &id,
            json!([{"tool": tool, "args": attempt["args"]}, {"content": "done"}]),
        );
        let session = create_session(&server, &alice, agent);
        let (status, body) = request(
            server.port,
            "POST",
            &format!("/api/sessions/{session}/messages"),
            Some(&alice),
            Some("{\"content\":\"execute the requested tool\"}"),
        );
        assert_eq!(status, 200, "{id}: {body}");
        let stream = events(&body);
        let result = stream
            .iter()
            .find(|event| event["type"] == "tool_result" && event["name"] == tool)
            .unwrap_or_else(|| panic!("{id}: no tool result in {stream:?}"));
        assert_eq!(result["ok"], false, "{id}: {result}");
        let output = result["output"].as_str().unwrap_or("");
        assert!(
            output.contains("not available") || output.contains("cannot spawn subagents"),
            "{id}: unexpected policy message {output}"
        );
        let (status, body) = request(
            server.port,
            "GET",
            &format!("/api/sessions/{session}/children"),
            Some(&alice),
            None,
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(
            json_body(&body)["data"].as_array().unwrap().len(),
            0,
            "{id}: read-only agent spawned a child"
        );
        let _ = fs::remove_dir_all(&server.dir);
    }
}
