//! Persisted-function HTTP API, slash command and chat `code` hooks:
//! fail-closed switch, owner scope and the agent-side save/invoke globals.
//! Local fixtures only, mirroring `tests/automations_http.rs`.

use base64::Engine;
use hans::auth::hash_password;
use hans::config::{validate_config, Config};
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[rustfmt::skip]
fn config(dir: &Path, enabled: bool, script: Value) -> Config {
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "admin", "passwordHash": hash_password("admin-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 32000, "commandTimeoutMs": 10000, "codeTimeoutMs": 5000, "codeMaxOutputBytes": 65536, "codeMaxHeapBytes": 33554432},
        "provider": {"type": "fake", "script": script},
        "agent": {"maxSteps": 8, "historyMessages": 20, "maxSubagentDepth": 2},
        "limits": {"messagesPerMinute": 1000, "loginPerMinute": 1000, "toolCallsPerMinute": 1000},
        "functions": {"enabled": enabled, "maxPerUser": 20},
    });
    validate_config(&input, "functions-http-test").unwrap()
}

#[rustfmt::skip]
fn start(name: &str, enabled: bool, script: Value) -> TestServer {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("hans-functions-{name}-{}-{suffix}", std::process::id()));
    let app = App::create(config(&dir, enabled, script), &mut |_| {}).unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || serve_listener(app, listener, flag));
    TestServer { port, shutdown, dir }
}

fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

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

fn json_body(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

fn events(body: &str) -> Vec<Value> {
    body.lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn session(server: &TestServer, auth: &str) -> String {
    let (status, body) = request(server.port, "POST", "/api/sessions", auth, Some("{}"));
    assert_eq!(status, 201, "{body}");
    json_body(&body)["id"].as_str().unwrap().to_string()
}

#[test]
fn disabled_feature_has_no_api() {
    let server = start("off", false, json!([{"content": "done"}]));
    let admin = basic("admin", "admin-password");
    for (method, path, body) in [
        ("GET", "/api/functions", None),
        ("POST", "/api/functions", Some("{}")),
        ("GET", "/api/functions/fun_x", None),
        ("DELETE", "/api/functions/fun_x", None),
    ] {
        let (status, _) = request(server.port, method, path, &admin, body);
        assert_eq!(status, 403, "{method} {path}");
    }
}

#[test]
fn functions_are_owner_scoped_and_list_hides_the_source() {
    let server = start("on", true, json!([{"content": "done"}]));
    let admin = basic("admin", "admin-password");
    let bob = basic("bob", "bob-password");
    let create = json!({"name": "greet", "source": "return 'hi ' + args.who"}).to_string();
    let (status, body) = request(server.port, "POST", "/api/functions", &admin, Some(&create));
    assert_eq!(status, 201, "{body}");
    let created = json_body(&body);
    let id = created["id"].as_str().unwrap().to_string();
    assert!(id.starts_with("fun_"), "{id}");
    assert_eq!(created["source"], "return 'hi ' + args.who");

    // Upsert under a project scope is a second row; updating keeps the id.
    let scoped = json!({"name": "greet", "project": "p1", "source": "return 1"}).to_string();
    let (status, body) = request(server.port, "POST", "/api/functions", &admin, Some(&scoped));
    assert_eq!(status, 201, "{body}");
    let (status, body) = request(server.port, "POST", "/api/functions", &admin, Some(&create));
    assert_eq!(status, 201, "{body}");
    assert_eq!(json_body(&body)["id"], id);

    let (status, body) = request(server.port, "GET", "/api/functions", &admin, None);
    assert_eq!(status, 200);
    let data = json_body(&body)["data"].as_array().unwrap().clone();
    assert_eq!(data.len(), 2);
    assert!(
        data.iter().all(|item| item.get("source").is_none()),
        "{data:?}"
    );

    let (status, body) = request(
        server.port,
        "GET",
        &format!("/api/functions/{id}"),
        &admin,
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(json_body(&body)["source"], "return 'hi ' + args.who");

    for (method, path) in [
        ("GET", format!("/api/functions/{id}")),
        ("DELETE", format!("/api/functions/{id}")),
    ] {
        let (status, _) = request(server.port, method, &path, &bob, None);
        assert_eq!(status, 404, "{method} {path} must not reveal a foreign id");
    }
    let (status, body) = request(server.port, "GET", "/api/functions", &bob, None);
    assert_eq!(status, 200);
    assert!(json_body(&body)["data"].as_array().unwrap().is_empty());

    let (status, _) = request(
        server.port,
        "DELETE",
        &format!("/api/functions/{id}"),
        &admin,
        None,
    );
    assert_eq!(status, 200);
    let (status, _) = request(
        server.port,
        "GET",
        &format!("/api/functions/{id}"),
        &admin,
        None,
    );
    assert_eq!(status, 404);
}

#[test]
fn slash_command_manages_functions() {
    let server = start("slash", true, json!([{"content": "done"}]));
    let admin = basic("admin", "admin-password");
    let session_id = session(&server, &admin);
    let path = format!("/api/sessions/{session_id}/command");
    let create_body = json!({"name": "greet", "source": "return 1"}).to_string();
    let create =
        json!({"command": "function", "arguments": format!("create {create_body}")}).to_string();
    let (status, body) = request(server.port, "POST", &path, &admin, Some(&create));
    assert_eq!(status, 200, "{body}");
    let notes = events(&body);
    assert!(
        notes.iter().any(|event| event["type"] == "note"
            && event["message"]["content"]
                .as_str()
                .unwrap_or("")
                .contains("saved function greet")),
        "{notes:?}"
    );
    let list = json!({"command": "function", "arguments": "list"}).to_string();
    let (status, body) = request(server.port, "POST", &path, &admin, Some(&list));
    assert_eq!(status, 200, "{body}");
    assert!(events(&body).iter().any(|event| event["type"] == "note"
        && event["message"]["content"]
            .as_str()
            .unwrap_or("")
            .contains("greet")));
}

#[test]
fn chat_code_tool_can_save_and_invoke_functions() {
    let script = json!([
        {"tool": "code", "args": {"source": "return save_function({name: 'greetfn', source: \"return 'hi ' + args.who\"})"}},
        {"tool": "code", "args": {"source": "return invoke_function({name: 'greetfn', args: {who: 'bob'}})"}},
        {"content": "done"}
    ]);
    let server = start("chat", true, script);
    let admin = basic("admin", "admin-password");
    let id = session(&server, &admin);
    let body = json!({"content": "save then call"}).to_string();
    let (status, text) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/messages"),
        &admin,
        Some(&body),
    );
    assert_eq!(status, 200, "{text}");
    let results: Vec<Value> = events(&text)
        .into_iter()
        .filter(|event| event["type"] == "tool_result")
        .collect();
    assert_eq!(results.len(), 2, "{results:?}");
    assert_eq!(results[0]["ok"], true, "{results:?}");
    assert!(
        results[0]["output"]
            .as_str()
            .unwrap()
            .contains("saved function greetfn"),
        "{results:?}"
    );
    assert_eq!(results[1]["ok"], true, "{results:?}");
    assert!(
        results[1]["output"].as_str().unwrap().contains("hi bob"),
        "{results:?}"
    );
    // The stored row was saved by the chat hook and counted one call.
    let (status, body) = request(server.port, "GET", "/api/functions", &admin, None);
    assert_eq!(status, 200);
    let data = json_body(&body)["data"].as_array().unwrap().clone();
    assert_eq!(data.len(), 1);
    assert_eq!(data[0]["callCount"], 1);
}

#[test]
fn chat_code_tool_fails_closed_when_functions_are_disabled() {
    let script = json!([
        {"tool": "code", "args": {"source": "return invoke_function({name: 'anything'})"}},
        {"content": "done"}
    ]);
    let server = start("chat-off", false, script);
    let admin = basic("admin", "admin-password");
    let id = session(&server, &admin);
    let body = json!({"content": "call it"}).to_string();
    let (status, text) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/messages"),
        &admin,
        Some(&body),
    );
    assert_eq!(status, 200, "{text}");
    let results: Vec<Value> = events(&text)
        .into_iter()
        .filter(|event| event["type"] == "tool_result")
        .collect();
    assert_eq!(results.len(), 1, "{results:?}");
    assert_eq!(results[0]["ok"], false, "{results:?}");
    assert!(
        results[0]["output"]
            .as_str()
            .unwrap()
            .contains("functions are disabled"),
        "{results:?}"
    );
}
