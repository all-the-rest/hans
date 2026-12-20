//! HTTP-level tests for the v0.3/v0.4 features: encryption at rest, rate
//! limiting, the audit log, SSO, agents, subagents, MCP and CORS.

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
        "hans-features-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ))
}

fn base_value(dir: &Path) -> Value {
    let alice = hash_password("alice-password").unwrap();
    let bob = hash_password("bob-password").unwrap();
    json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "port": 8787,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": alice, "role": "admin"},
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
    })
}

fn config(dir: &Path, overrides: Value) -> Config {
    let mut value = base_value(dir);
    if let Some(object) = overrides.as_object() {
        for (key, entry) in object {
            value[key] = entry.clone();
        }
    }
    validate_config(&value, "test").unwrap()
}

fn start(name: &str, overrides: Value) -> TestServer {
    let dir = temp_dir(name);
    let app = App::create(config(&dir, overrides), &mut |_| {}).unwrap();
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

fn request_with(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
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
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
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

fn request(
    port: u16,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: Option<&str>,
) -> (u16, String, Vec<(String, String)>) {
    let headers: Vec<(String, String)> = auth
        .map(|auth| vec![("Authorization".to_string(), auth.to_string())])
        .unwrap_or_default();
    request_with(port, method, path, &headers, body)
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

fn create_session(server: &TestServer, auth: &str) -> String {
    let (status, body, _) = request(server.port, "POST", "/api/sessions", Some(auth), Some("{}"));
    assert_eq!(status, 201, "{body}");
    json_body(&body)["id"].as_str().unwrap().to_string()
}

#[test]
fn session_content_is_encrypted_at_rest() {
    let server = start("encryption", json!({}));
    let auth = basic("alice", "alice-password");
    let session = create_session(&server, &auth);
    let marker = "top-secret-marker-7f3a";
    let (status, body, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{session}/messages"),
        Some(&auth),
        Some(&json!({"content": format!("write: notes.txt | {marker}")}).to_string()),
    );
    assert_eq!(status, 200, "{body}");

    let raw = rusqlite::Connection::open(server.dir.join("hans.db")).unwrap();
    let title: String = raw
        .query_row(
            "SELECT title FROM sessions WHERE id = ?1",
            [&session],
            |row| row.get(0),
        )
        .unwrap();
    let content: String = raw
        .query_row(
            "SELECT content FROM messages WHERE session_id = ?1",
            [&session],
            |row| row.get(0),
        )
        .unwrap();
    assert!(title.starts_with("hans1:"), "{title}");
    assert!(content.starts_with("hans1:"), "{content}");
    assert!(!title.contains(marker), "{title}");
    assert!(!content.contains(marker), "{content}");
    // The workspace itself is plaintext for the user's tools.
    assert_eq!(
        std::fs::read_to_string(server.dir.join("sandboxes/alice/workspace/notes.txt")).unwrap(),
        format!(" {marker}")
    );

    // The API returns the plaintext title and messages.
    let (status, body, _) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{session}"),
        Some(&auth),
        None,
    );
    assert_eq!(status, 200);
    let body = json_body(&body);
    assert!(body["title"].as_str().unwrap().contains(marker));
    assert!(body["messages"].as_array().unwrap().iter().any(|message| {
        message["content"]
            .as_str()
            .map(|text| text.contains(marker))
            .unwrap_or(false)
    }));
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn failed_logins_are_rate_limited() {
    let server = start("login-limit", json!({"limits": {"loginPerMinute": 3}}));
    for _ in 0..3 {
        let (status, _, _) = request(
            server.port,
            "GET",
            "/api/me",
            Some(&basic("alice", "wrong")),
            None,
        );
        assert_eq!(status, 401);
    }
    let (status, body, headers) = request(
        server.port,
        "GET",
        "/api/me",
        Some(&basic("alice", "wrong")),
        None,
    );
    assert_eq!(status, 429, "{body}");
    assert!(headers.iter().any(|(name, _)| name == "retry-after"));

    // Even the correct password is rejected while the bucket is empty.
    let (status, _, _) = request(
        server.port,
        "GET",
        "/api/me",
        Some(&basic("alice", "alice-password")),
        None,
    );
    assert_eq!(status, 429);
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn audit_log_is_admin_only_and_records_actions() {
    let server = start("audit", json!({}));
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let session = create_session(&server, &alice);
    let (status, _, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{session}/messages"),
        Some(&alice),
        Some(&json!({"content": "shell: printf audit"}).to_string()),
    );
    assert_eq!(status, 200);

    let (status, body, _) = request(server.port, "GET", "/api/audit", Some(&alice), None);
    assert_eq!(status, 200, "{body}");
    let entries = json_body(&body)["data"].as_array().unwrap().clone();
    assert!(entries.iter().any(|entry| entry["action"] == "login"));
    assert!(entries
        .iter()
        .any(|entry| entry["action"] == "session.create"));
    assert!(entries.iter().any(|entry| entry["action"] == "message"));
    assert!(entries.iter().any(|entry| entry["action"] == "tool"
        && entry["detail"].as_str().unwrap_or("").contains("shell")));

    // Renaming a session is a session change and must be audited too.
    let (status, _, _) = request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{session}"),
        Some(&alice),
        Some(&json!({"title": "renamed"}).to_string()),
    );
    assert_eq!(status, 200);
    let (status, body, _) = request(server.port, "GET", "/api/audit", Some(&alice), None);
    assert_eq!(status, 200, "{body}");
    let entries = json_body(&body)["data"].as_array().unwrap().clone();
    assert!(
        entries
            .iter()
            .any(|entry| entry["action"] == "session.update" && entry["detail"] == session),
        "{entries:?}"
    );

    let (status, _, _) = request(server.port, "GET", "/api/audit", Some(&bob), None);
    assert_eq!(status, 403);

    let (status, body, _) = request(server.port, "GET", "/api/audit?limit=1", Some(&alice), None);
    assert_eq!(status, 200);
    assert_eq!(json_body(&body)["data"].as_array().unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn sso_header_is_trusted_only_from_configured_proxies() {
    let server = start(
        "sso",
        json!({"sso": {
            "mode": "header",
            "header": "X-Forwarded-User",
            "trustedProxies": ["127.0.0.1/32"]
        }}),
    );
    let headers = vec![("X-Forwarded-User".to_string(), "alice".to_string())];
    let (status, body, _) = request_with(server.port, "GET", "/api/me", &headers, None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["username"], "alice");
    assert_eq!(json_body(&body)["auth"], "sso");

    let unknown = vec![("X-Forwarded-User".to_string(), "mallory".to_string())];
    let (status, _, _) = request_with(server.port, "GET", "/api/me", &unknown, None);
    assert_eq!(status, 401);

    let (status, _, _) = request(
        server.port,
        "GET",
        "/api/me",
        Some(&basic("alice", "alice-password")),
        None,
    );
    assert_eq!(status, 401, "Basic auth must be off in SSO mode by default");
    let _ = std::fs::remove_dir_all(&server.dir);

    let untrusted = start(
        "sso-untrusted",
        json!({"sso": {
            "mode": "header",
            "header": "X-Forwarded-User",
            "trustedProxies": ["10.0.0.0/8"]
        }}),
    );
    let headers = vec![("X-Forwarded-User".to_string(), "alice".to_string())];
    let (status, _, _) = request_with(untrusted.port, "GET", "/api/me", &headers, None);
    assert_eq!(status, 401);
    let _ = std::fs::remove_dir_all(&untrusted.dir);
}

#[test]
fn successful_sso_requests_do_not_consume_the_login_bucket() {
    let server = start(
        "sso-bucket",
        json!({
            "limits": {"loginPerMinute": 2},
            "sso": {
                "mode": "header",
                "header": "X-Forwarded-User",
                "trustedProxies": ["127.0.0.1/32"],
                "allowBasicAuth": true
            }
        }),
    );
    let alice = vec![("X-Forwarded-User".to_string(), "alice".to_string())];
    for attempt in 1..=5 {
        let (status, body, _) = request_with(server.port, "GET", "/api/me", &alice, None);
        assert_eq!(
            status, 200,
            "SSO request {attempt} must not be throttled: {body}"
        );
    }

    // The five successful requests produced at most one audit row.
    let (status, body, _) = request(
        server.port,
        "GET",
        "/api/audit",
        Some(&basic("alice", "alice-password")),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let entries = json_body(&body)["data"].as_array().unwrap().clone();
    let sso_logins = entries
        .iter()
        .filter(|entry| entry["action"] == "login" && entry["detail"] == "sso")
        .count();
    assert_eq!(sso_logins, 1, "{entries:?}");

    // Unknown forwarded identities still hit the login bucket: the audit call
    // above used one of the two tokens, so the first unknown user is
    // unauthenticated and the second is rejected by the limiter.
    let mallory = vec![("X-Forwarded-User".to_string(), "mallory".to_string())];
    let (status, _, _) = request_with(server.port, "GET", "/api/me", &mallory, None);
    assert_eq!(status, 401);
    let (status, _, headers) = request_with(server.port, "GET", "/api/me", &mallory, None);
    assert_eq!(status, 429);
    assert!(headers.iter().any(|(name, _)| name == "retry-after"));
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn message_rate_limit_returns_429() {
    let server = start("message-limit", json!({"limits": {"messagesPerMinute": 1}}));
    let auth = basic("alice", "alice-password");
    let session = create_session(&server, &auth);
    let (status, body, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{session}/messages"),
        Some(&auth),
        Some(&json!({"content": "shell: printf one"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let (status, body, headers) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{session}/messages"),
        Some(&auth),
        Some(&json!({"content": "shell: printf two"}).to_string()),
    );
    assert_eq!(status, 429, "{body}");
    assert!(headers.iter().any(|(name, _)| name == "retry-after"));

    // The audit write is bounded like the login path: rejections inside one
    // dedupe window share a row instead of growing the table. The window is a
    // one-token-per-minute bucket refilled from its first use, so a stalled CI
    // may straddle it; assert the actual guarantee (never two rows closer than
    // a window) instead of assuming a single row.
    let (status, _, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{session}/messages"),
        Some(&auth),
        Some(&json!({"content": "shell: printf three"}).to_string()),
    );
    assert_eq!(status, 429);
    let (status, body, _) = request(server.port, "GET", "/api/audit", Some(&auth), None);
    assert_eq!(status, 200, "{body}");
    let entries = json_body(&body)["data"].as_array().unwrap().clone();
    let mut rejected: Vec<i64> = entries
        .iter()
        .filter(|entry| entry["action"] == "message" && entry["detail"] == "rate-limited")
        .map(|entry| entry["created_at"].as_i64().unwrap())
        .collect();
    rejected.sort();
    assert!(!rejected.is_empty(), "{entries:?}");
    for pair in rejected.windows(2) {
        assert!(
            pair[1] - pair[0] >= 59_000,
            "rate-limit audit rows must be a window apart: {rejected:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn tool_rate_limit_is_a_failed_tool_result() {
    let server = start(
        "tool-limit",
        json!({"limits": {"toolCallsPerMinute": 1, "messagesPerMinute": 10}}),
    );
    let auth = basic("alice", "alice-password");
    let session = create_session(&server, &auth);
    let (status, _, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{session}/messages"),
        Some(&auth),
        Some(&json!({"content": "shell: printf first"}).to_string()),
    );
    assert_eq!(status, 200);
    let (status, body, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{session}/messages"),
        Some(&auth),
        Some(&json!({"content": "shell: printf second"}).to_string()),
    );
    assert_eq!(status, 200);
    let limited = events(&body)
        .into_iter()
        .find(|event| event["type"] == "tool_result")
        .expect("tool result");
    assert_eq!(limited["ok"], false, "{limited}");
    assert!(
        limited["output"]
            .as_str()
            .unwrap_or("")
            .contains("rate limit"),
        "{limited}"
    );
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn agents_are_listed_and_sessions_bind_an_agent() {
    let server = start("agents", json!({}));
    let auth = basic("alice", "alice-password");

    let (status, body, _) = request(server.port, "GET", "/api/agents", Some(&auth), None);
    assert_eq!(status, 200, "{body}");
    let payload = json_body(&body);
    let agents = payload["data"].as_array().unwrap();
    for id in ["general", "build", "plan"] {
        assert!(agents.iter().any(|agent| agent["id"] == id), "{agents:?}");
    }
    assert_eq!(payload["default"], "general");
    let plan = agents.iter().find(|agent| agent["id"] == "plan").unwrap();
    assert!(!plan["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|tool| tool == "write_file"));

    let (status, body, _) = request(
        server.port,
        "POST",
        "/api/sessions",
        Some(&auth),
        Some(&json!({"agent": "plan", "title": "planning"}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let session = json_body(&body);
    assert_eq!(session["agent"], "plan");
    assert!(session.get("parentId").is_none());
    let session_id = session["id"].as_str().unwrap().to_string();

    let (status, body, _) = request(
        server.port,
        "POST",
        "/api/sessions",
        Some(&auth),
        Some(&json!({"agent": "root"}).to_string()),
    );
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("unknown agent"));

    // A plan session may not write even when the model calls write_file.
    let (status, body, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{session_id}/messages"),
        Some(&auth),
        Some(&json!({"content": "write: notes.txt | must not exist"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let events = events(&body);
    let result = events
        .iter()
        .find(|event| event["type"] == "tool_result")
        .expect("tool result");
    assert_eq!(result["ok"], false);
    assert!(
        result["output"]
            .as_str()
            .unwrap_or("")
            .contains("not available"),
        "{result}"
    );
    assert!(!server
        .dir
        .join("sandboxes/alice/workspace/notes.txt")
        .exists());
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn a_task_call_creates_a_child_session_and_returns_its_answer() {
    let server = start(
        "subagent",
        json!({
            "provider": {"type": "fake", "script": [
                {"tool": "task", "args": {
                    "description": "inspect the workspace",
                    "prompt": "report what you see",
                    "agent": "build"
                }},
                {"content": "child answer 42"},
                {"content": "parent done"}
            ]}
        }),
    );
    let auth = basic("alice", "alice-password");
    let parent = create_session(&server, &auth);

    let (status, body, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{parent}/messages"),
        Some(&auth),
        Some(&json!({"content": "delegate this"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let stream = events(&body);
    assert!(
        stream
            .iter()
            .any(|event| event["type"] == "assistant"
                && event["message"]["content"] == "parent done"),
        "{stream:?}"
    );
    let finish = stream
        .iter()
        .find(|event| event["type"] == "subagent" && event["action"] == "finish")
        .expect("subagent finish event");
    assert_eq!(finish["ok"], true);
    assert_eq!(finish["agent"], "build");
    let child = finish["sessionId"].as_str().unwrap().to_string();

    let tool_result = stream
        .iter()
        .find(|event| event["type"] == "tool_result" && event["name"] == "task")
        .expect("task result");
    assert_eq!(tool_result["ok"], true);
    assert!(
        tool_result["output"]
            .as_str()
            .unwrap_or("")
            .contains("child answer 42"),
        "{tool_result}"
    );

    let (status, body, _) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{child}"),
        Some(&auth),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let child_session = json_body(&body);
    assert_eq!(child_session["agent"], "build");
    assert_eq!(child_session["parentId"], parent.as_str());
    let messages = child_session["messages"].as_array().unwrap();
    assert!(messages
        .iter()
        .any(|message| message["role"] == "user" && message["content"] == "report what you see"));
    assert!(messages
        .iter()
        .any(|message| message["role"] == "assistant" && message["content"] == "child answer 42"));

    let (status, body, _) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{parent}/children"),
        Some(&auth),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let children = json_body(&body);
    assert_eq!(children["data"][0]["id"], child.as_str());

    // The user can talk to the subagent directly; it is a normal session.
    let (status, body, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{child}/messages"),
        Some(&auth),
        Some(&json!({"content": "follow up"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let stream = events(&body);
    assert!(stream.iter().any(|event| event["type"] == "assistant"
        && event["message"]["content"]
            .as_str()
            .unwrap_or("")
            .contains("follow up")));
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn subagent_depth_limit_is_enforced() {
    let server = start(
        "subagent-depth",
        json!({
            "agent": {"maxSteps": 4, "historyMessages": 20, "maxSubagentDepth": 0},
            "provider": {"type": "fake", "script": [
                {"tool": "task", "args": {"description": "x", "prompt": "y"}},
                {"content": "stopped"}
            ]}
        }),
    );
    let auth = basic("alice", "alice-password");
    let session = create_session(&server, &auth);
    let (status, body, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{session}/messages"),
        Some(&auth),
        Some(&json!({"content": "try to delegate"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let events = events(&body);
    assert!(
        !events
            .iter()
            .any(|event| event["type"] == "subagent" && event["action"] == "start"),
        "{events:?}"
    );
    let result = events
        .iter()
        .find(|event| event["type"] == "tool_result" && event["name"] == "task")
        .expect("task result");
    assert_eq!(result["ok"], false);
    assert!(
        result["output"]
            .as_str()
            .unwrap_or("")
            .contains("depth limit"),
        "{result}"
    );
    let children = server.dir.join("hans.db");
    assert!(children.exists());
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn the_web_ui_exposes_agents_and_subagents() {
    let server = start("web-ui", json!({}));
    let auth = basic("alice", "alice-password");
    let (status, body, _) = request(server.port, "GET", "/", Some(&auth), None);
    assert_eq!(status, 200);
    for marker in ["/api/agents", "/api/sessions/", "subagent", "id=\"agent\""] {
        assert!(body.contains(marker), "UI is missing {marker}");
    }
    assert!(body.contains("renderSessions"), "UI script is missing");
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn mcp_tools_are_scoped_to_the_agents_that_may_use_them() {
    let server = start(
        "mcp",
        json!({
            "provider": {"type": "fake", "script": [
                {"tool": "mcp__echo__add", "args": {"a": 19, "b": 23}},
                {"content": "mcp done"},
                {"tool": "mcp__echo__add", "args": {"a": 1, "b": 2}},
                {"content": "plan done"}
            ]},
            "mcp": {
                "timeoutMs": 10000,
                "servers": [{
                    "name": "echo",
                    "command": env!("CARGO_BIN_EXE_hans"),
                    "args": ["mcp-echo"]
                }],
                "agents": {"general": ["echo"]}
            }
        }),
    );
    let auth = basic("alice", "alice-password");

    // `general` may use the configured server: the child process answers over
    // stdio JSON-RPC and the result reaches the model as a tool result.
    let session = create_session(&server, &auth);
    let (status, body, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{session}/messages"),
        Some(&auth),
        Some(&json!({"content": "add 19 and 23"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let stream = events(&body);
    let result = stream
        .iter()
        .find(|event| event["type"] == "tool_result" && event["name"] == "mcp__echo__add")
        .expect("MCP tool result");
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(result["output"], "42");

    // `plan` has no MCP server, so a hallucinated MCP call is rejected even
    // though the server is configured globally.
    let (status, body, _) = request(
        server.port,
        "POST",
        "/api/sessions",
        Some(&auth),
        Some(&json!({"agent": "plan"}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let plan = json_body(&body)["id"].as_str().unwrap().to_string();
    let (status, body, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{plan}/messages"),
        Some(&auth),
        Some(&json!({"content": "try an MCP tool"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let stream = events(&body);
    let result = stream
        .iter()
        .find(|event| event["type"] == "tool_result" && event["name"] == "mcp__echo__add")
        .expect("rejected MCP call");
    assert_eq!(result["ok"], false, "{result}");
    assert!(
        result["output"]
            .as_str()
            .unwrap_or("")
            .contains("not available to the plan agent"),
        "{result}"
    );
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn cors_is_opt_in_and_exact() {
    let server = start(
        "cors",
        json!({
            "web": {"corsOrigins": ["http://localhost:8790"]}
        }),
    );
    let auth = basic("alice", "alice-password");

    let (status, body, headers) = request_with(
        server.port,
        "GET",
        "/api/sessions",
        &[
            ("Authorization".to_string(), auth.clone()),
            ("Origin".to_string(), "http://localhost:8790".to_string()),
        ],
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert!(
        headers
            .iter()
            .any(|(name, value)| name == "access-control-allow-origin"
                && value == "http://localhost:8790"),
        "{headers:?}"
    );

    let (status, _, headers) = request_with(
        server.port,
        "OPTIONS",
        "/api/sessions",
        &[
            ("Origin".to_string(), "http://localhost:8790".to_string()),
            (
                "Access-Control-Request-Headers".to_string(),
                "authorization".to_string(),
            ),
        ],
        None,
    );
    assert_eq!(status, 204, "{headers:?}");
    assert!(
        headers
            .iter()
            .any(|(name, value)| name == "access-control-allow-headers"
                && value.contains("authorization")),
        "{headers:?}"
    );

    // An unlisted origin gets no CORS headers and cannot preflight.
    let (status, _, headers) = request_with(
        server.port,
        "GET",
        "/api/sessions",
        &[
            ("Authorization".to_string(), auth),
            ("Origin".to_string(), "https://evil.example".to_string()),
        ],
        None,
    );
    assert_eq!(status, 200);
    assert!(
        !headers
            .iter()
            .any(|(name, _)| name == "access-control-allow-origin"),
        "{headers:?}"
    );
    let (status, _, _) = request_with(
        server.port,
        "OPTIONS",
        "/api/sessions",
        &[("Origin".to_string(), "https://evil.example".to_string())],
        None,
    );
    assert_eq!(status, 403);
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn plan_cannot_delegate_write_work() {
    let server = start(
        "plan-no-spawn",
        json!({
            "provider": {"type": "fake", "script": [
                {"tool": "task", "args": {"description": "write", "prompt": "edit a file", "agent": "general"}},
                {"content": "plan done"}
            ]}
        }),
    );
    let auth = basic("alice", "alice-password");
    let (status, body, _) = request(
        server.port,
        "POST",
        "/api/sessions",
        Some(&auth),
        Some(&json!({"agent": "plan"}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let session = json_body(&body)["id"].as_str().unwrap().to_string();

    let (status, body, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{session}/messages"),
        Some(&auth),
        Some(&json!({"content": "try to delegate an edit"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let stream = events(&body);
    let result = stream
        .iter()
        .find(|event| event["type"] == "tool_result" && event["name"] == "task")
        .expect("rejected task result");
    assert_eq!(result["ok"], false, "{result}");
    assert!(
        result["output"]
            .as_str()
            .unwrap_or("")
            .contains("cannot spawn subagents"),
        "{result}"
    );
    let (status, body, _) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{session}/children"),
        Some(&auth),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["data"].as_array().unwrap().len(), 0);
    let _ = std::fs::remove_dir_all(&server.dir);
}
