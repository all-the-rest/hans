//! Shared harness for #63 tests (server fixture, HTTP helpers, SSE
//! permission-wait helpers). Included via `#[path]` from `mcp_tools.rs`.

use super::fake::{spawn_fake, FakeState};
use base64::Engine;
use hans::auth::hash_password;
use hans::config::{load_config, Config};
use hans::http::{bind, serve_listener, App};
use hans::session_store::{PatchOutcome, SessionPatch};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

pub const MARKER: &str = "MARKERSECRET-config-9f27d1";
pub const ARG_MARKER: &str = "ARGUMENT-MARKER-51bd02";

pub struct TestServer {
    pub port: u16,
    pub shutdown: Arc<AtomicBool>,
    pub dir: PathBuf,
    pub config_file: PathBuf,
    pub app: App,
    pub fake: Arc<FakeState>,
    pub fake_url: String,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hans-mcp-tools-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ))
}

pub fn tool(name: &str, description: &str, annotations: Option<Value>) -> Value {
    let mut out = json!({
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": {"input": {"type": "string"}}}
    });
    if let Some(annotations) = annotations {
        out["annotations"] = annotations;
    }
    out
}

pub fn read_tool() -> Value {
    let mut value = tool(
        "readtool",
        &format!("Reads things safely ({MARKER})"),
        Some(json!({"readOnlyHint": true})),
    );
    value["inputSchema"]["properties"]["input"]["description"] = json!(format!("echo {MARKER}"));
    value
}

pub fn boot(
    dir: &PathBuf,
    config_file: PathBuf,
    fake: Arc<FakeState>,
    fake_url: String,
) -> TestServer {
    let _ = dir;
    let config: Config = load_config(&config_file).unwrap();
    let app = App::create(config, &mut |_| {}).unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let served = app.clone();
    std::thread::spawn(move || serve_listener(served, listener, flag));
    TestServer {
        port,
        shutdown,
        dir: dir.clone(),
        config_file,
        app,
        fake,
        fake_url,
    }
}

pub fn start(name: &str, tools: Vec<Value>, script: Value) -> TestServer {
    let dir = temp_dir(name);
    std::fs::create_dir_all(&dir).unwrap();
    let (fake_url, fake_state) = spawn_fake(tools);
    let value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1", "port": 8787,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 32000},
        "provider": {"type": "fake", "script": script},
        "agent": {"maxSteps": 4, "historyMessages": 20},
        "limits": {"messagesPerMinute": 1000, "loginPerMinute": 1000, "toolCallsPerMinute": 1000},
        "mcp": {
            "timeoutMs": 10000,
            "servers": [{"name": "fake", "url": fake_url, "auth": {"kind": "bearer", "value": MARKER}}],
            "agents": {"general": ["fake"]}
        }
    });
    let config_file = dir.join("hans.json");
    std::fs::write(&config_file, serde_json::to_string_pretty(&value).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&config_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    boot(&dir, config_file, fake_state, fake_url)
}

pub fn restart(old: &TestServer) -> TestServer {
    old.shutdown.store(true, Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(250));
    boot(
        &old.dir.clone(),
        old.config_file.clone(),
        old.fake.clone(),
        old.fake_url.clone(),
    )
}

pub fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}
pub fn alice() -> String {
    basic("alice", "alice-password")
}
pub fn bob() -> String {
    basic("bob", "bob-password")
}

pub fn request(
    port: u16,
    method: &str,
    path: &str,
    auth: &str,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let body = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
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
    (status, body.to_string())
}

pub fn json_body(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

/// Test helper: write one session MCP subset through the same atomic PATCH
/// path production uses (there is no separate widening-capable setter).
pub fn set_subset(
    store: &hans::db::Store,
    id: &str,
    expected: Option<&[String]>,
    servers: &[String],
) -> Result<PatchOutcome, String> {
    store.patch_session(
        id,
        "alice",
        SessionPatch {
            mcp_servers: Some((expected, servers)),
            ..Default::default()
        },
    )
}

pub fn detail(server: &TestServer, auth: &str, name: &str) -> (u16, Value) {
    let (status, body) = request(
        server.port,
        "GET",
        &format!("/api/mcp/servers/{name}"),
        auth,
        None,
    );
    (status, json_body(&body))
}

pub fn tool_entry(detail: &Value, name: &str) -> Value {
    detail["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == name)
        .unwrap_or_else(|| panic!("no tool {name} in {detail:?}"))
        .clone()
}

pub fn events_of(body: &str) -> Vec<Value> {
    body.lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

pub fn audit(server: &TestServer, action: &str) -> Vec<String> {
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

pub fn spawn_turn(server: &TestServer, id: &str, content: &str) -> mpsc::Receiver<Value> {
    let (tx, rx) = mpsc::channel();
    let port = server.port;
    let auth = alice();
    let id = id.to_string();
    let content = content.to_string();
    std::thread::spawn(move || {
        let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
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

pub fn wait_pending(server: &TestServer, id: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (status, body) = request(
            server.port,
            "GET",
            &format!("/api/sessions/{id}/permissions"),
            &alice(),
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

pub fn collect(rx: &mpsc::Receiver<Value>) -> Vec<Value> {
    let mut events = Vec::new();
    while let Ok(event) = rx.recv_timeout(Duration::from_secs(30)) {
        events.push(event);
    }
    events
}
