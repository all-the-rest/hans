//! HTTP behaviour and cross-user ownership over the shared store.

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

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hans-http-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ))
}

fn config(dir: &Path) -> Config {
    let password = hash_password("alice-password").unwrap();
    let bob = hash_password("bob-password").unwrap();
    let value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "port": 8787,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": password, "role": "admin"},
            {"username": "bob", "passwordHash": bob, "role": "user"}
        ],
        "sandbox": {
            "runtime": "local",
            "dataDir": dir.join("sandboxes"),
            "uidBase": 20000,
            "commandTimeoutMs": 10000,
            "maxOutputBytes": 65536,
            "codeTimeoutMs": 5000,
            "codeMaxOutputBytes": 65536,
            "codeMaxHeapBytes": 33554432
        },
        "provider": {"type": "fake"},
        "agent": {"maxSteps": 4, "historyMessages": 20}
    });
    validate_config(&value, "test").unwrap()
}

fn start(name: &str) -> TestServer {
    let dir = temp_dir(name);
    let app = App::create(config(&dir), &mut |_| {}).unwrap();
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

fn request(
    port: u16,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: Option<&str>,
) -> (u16, String, Vec<(String, String)>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(20)))
        .unwrap();
    let body = body.unwrap_or("");
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(auth) = auth {
        request.push_str(&format!("Authorization: {auth}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or(("", &text));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let headers = head
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_string()))
        .collect();
    (status, body.to_string(), headers)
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

#[test]
fn health_is_public_and_everything_else_requires_auth() {
    let server = start("health");
    let (status, body, _) = request(server.port, "GET", "/api/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(json_body(&body)["version"], env!("CARGO_PKG_VERSION"));

    let (status, _, headers) = request(server.port, "GET", "/api/me", None, None);
    assert_eq!(status, 401);
    assert!(headers
        .iter()
        .any(|(name, value)| name == "www-authenticate" && value.contains("Basic")));

    let (status, _, _) = request(
        server.port,
        "GET",
        "/api/me",
        Some(&basic("alice", "wrong")),
        None,
    );
    assert_eq!(status, 401);

    let (status, body, headers) = request(
        server.port,
        "GET",
        "/api/me",
        Some(&basic("alice", "alice-password")),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(json_body(&body)["username"], "alice");
    assert_eq!(json_body(&body)["role"], "admin");
    assert!(headers.iter().any(|(name, _)| name == "set-cookie"));
}

#[test]
fn notification_read_receipts_are_strict_and_owner_scoped() {
    let server = start("notification-read");
    let alice = basic("alice", "alice-password");
    // Unauthenticated callers never reach the handler.
    assert_eq!(
        request(
            server.port,
            "POST",
            "/api/notifications/read",
            None,
            Some("{}")
        )
        .0,
        401
    );
    for body in [
        "{}",
        r#"{"notificationIds": []}"#,
        r#"{"notificationIds": ["bad id!"]}"#,
        r#"{"notificationIds": ["ntf_ok"], "extra": true}"#,
        r#"{"notificationIds": "ntf_ok"}"#,
    ] {
        assert_eq!(
            request(
                server.port,
                "POST",
                "/api/notifications/read",
                Some(&alice),
                Some(body)
            )
            .0,
            400,
            "{body}"
        );
    }
    assert_eq!(
        request(
            server.port,
            "GET",
            "/api/notifications/read",
            Some(&alice),
            None
        )
        .0,
        405
    );
    let (status, body, _) = request(
        server.port,
        "POST",
        "/api/notifications/read",
        Some(&alice),
        Some(r#"{"notificationIds": ["ntf_aut_1_1"]}"#),
    );
    assert_eq!(status, 200);
    assert_eq!(json_body(&body)["read"], 1);
}

#[test]
fn sessions_are_private_to_their_owner() {
    let server = start("ownership");
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");

    let (status, body, _) = request(
        server.port,
        "POST",
        "/api/sessions",
        Some(&alice),
        Some("{}"),
    );
    assert_eq!(status, 201);
    let session_id = json_body(&body)["id"].as_str().unwrap().to_string();

    let (status, _, _) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{session_id}"),
        Some(&bob),
        None,
    );
    assert_eq!(status, 404, "bob must not read alice's session");

    let (status, _, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{session_id}/messages"),
        Some(&bob),
        Some(&json!({"content": "steal"}).to_string()),
    );
    assert_eq!(status, 404, "bob must not write to alice's session");

    let (status, body, _) = request(server.port, "GET", "/api/sessions", Some(&bob), None);
    assert_eq!(status, 200);
    assert_eq!(json_body(&body)["data"].as_array().unwrap().len(), 0);

    let (status, body, _) = request(server.port, "GET", "/api/sessions", Some(&alice), None);
    assert_eq!(status, 200);
    assert_eq!(json_body(&body)["data"].as_array().unwrap().len(), 1);

    let (status, _, _) = request(
        server.port,
        "DELETE",
        &format!("/api/sessions/{session_id}"),
        Some(&bob),
        None,
    );
    assert_eq!(status, 404);
}

#[test]
fn chat_runs_tools_and_streams_sse() {
    let server = start("chat");
    let auth = basic("alice", "alice-password");
    let (status, body, _) = request(
        server.port,
        "POST",
        "/api/sessions",
        Some(&auth),
        Some("{}"),
    );
    assert_eq!(status, 201);
    let session_id = json_body(&body)["id"].as_str().unwrap().to_string();

    let (status, body, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{session_id}/messages"),
        Some(&auth),
        Some(&json!({"content": "shell: printf hello-from-sandbox"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let events = events(&body);
    let kinds: Vec<&str> = events
        .iter()
        .filter_map(|event| event["type"].as_str())
        .collect();
    assert!(kinds.contains(&"tool_call"), "{kinds:?}");
    assert!(kinds.contains(&"tool_result"), "{kinds:?}");
    assert!(kinds.contains(&"assistant"), "{kinds:?}");
    assert!(kinds.contains(&"done"), "{kinds:?}");
    let tool_result = events
        .iter()
        .find(|event| event["type"] == "tool_result")
        .unwrap();
    assert_eq!(tool_result["ok"], true);
    assert!(
        tool_result["output"]
            .as_str()
            .unwrap()
            .contains("hello-from-sandbox"),
        "{tool_result}"
    );

    let (status, body, _) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{session_id}"),
        Some(&auth),
        None,
    );
    assert_eq!(status, 200);
    let session = json_body(&body);
    assert_eq!(session["title"], "shell: printf hello-from-sandbox");
    let messages = session["messages"].as_array().unwrap();
    assert!(messages.iter().any(|message| message["role"] == "tool"));
}

#[test]
fn code_mode_runs_through_the_http_api() {
    let server = start("code");
    let auth = basic("alice", "alice-password");
    let (_, body, _) = request(
        server.port,
        "POST",
        "/api/sessions",
        Some(&auth),
        Some("{}"),
    );
    let session_id = json_body(&body)["id"].as_str().unwrap().to_string();

    let source = r#"
        const written = write_file({ path: "notes.txt", content: "code mode" });
        const read = read_file({ path: "notes.txt" });
        return { written: written.bytes, read };
    "#;
    let (status, body, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{session_id}/messages"),
        Some(&auth),
        Some(&json!({"content": format!("code: {source}")}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let tool_result = events(&body)
        .into_iter()
        .find(|event| event["type"] == "tool_result" && event["name"] == "code")
        .expect("code tool result");
    assert_eq!(tool_result["ok"], true, "{tool_result}");
    let output = tool_result["output"].as_str().unwrap();
    assert!(output.contains("\"read\": \"code mode\""), "{output}");
    assert!(output.contains("\"written\": 9"), "{output}");
}

#[test]
fn cookie_auth_and_session_rename_and_delete() {
    let server = start("lifecycle");
    let (_, body, headers) = request(
        server.port,
        "GET",
        "/api/me",
        Some(&basic("alice", "alice-password")),
        None,
    );
    assert_eq!(json_body(&body)["username"], "alice");
    let cookie = headers
        .iter()
        .find(|(name, _)| name == "set-cookie")
        .map(|(_, value)| value.clone())
        .unwrap();
    let cookie = cookie.split(';').next().unwrap().to_string();

    let mut stream = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
    let message = "GET /api/me HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nCookie: "
        .to_string()
        + &cookie
        + "\r\n\r\n";
    stream.write_all(message.as_bytes()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("\"username\":\"alice\""), "{response}");

    let auth = basic("alice", "alice-password");
    let (_, body, _) = request(
        server.port,
        "POST",
        "/api/sessions",
        Some(&auth),
        Some("{}"),
    );
    let session_id = json_body(&body)["id"].as_str().unwrap().to_string();
    let (status, body, _) = request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{session_id}"),
        Some(&auth),
        Some(&json!({"title": "Renamed"}).to_string()),
    );
    assert_eq!(status, 200);
    assert_eq!(json_body(&body)["title"], "Renamed");

    let (status, _, _) = request(
        server.port,
        "DELETE",
        &format!("/api/sessions/{session_id}"),
        Some(&auth),
        None,
    );
    assert_eq!(status, 204);
    let (status, _, _) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{session_id}"),
        Some(&auth),
        None,
    );
    assert_eq!(status, 404);
}

#[test]
fn workspace_files_are_owned_by_the_user() {
    let server = start("workspace");
    let auth = basic("alice", "alice-password");
    let (_, body, _) = request(
        server.port,
        "POST",
        "/api/sessions",
        Some(&auth),
        Some("{}"),
    );
    let session_id = json_body(&body)["id"].as_str().unwrap().to_string();
    let (status, _, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{session_id}/messages"),
        Some(&auth),
        Some(&json!({"content": "write: owned.txt | owned"}).to_string()),
    );
    assert_eq!(status, 200);
    let file = server.dir.join("sandboxes/alice/workspace/owned.txt");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), " owned");
    let _ = std::fs::remove_dir_all(&server.dir);
}
