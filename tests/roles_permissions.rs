//! Role-based MCP permissions and configuration protection (issue #39).
//! All fixtures are local: fake provider, temp config/DB, ephemeral MCP
//! servers, basic auth. A gated MCP server must stay invisible and uncallable
//! for roles without its permission, and no API may reveal its config.

use base64::Engine;
use hans::auth::hash_password;
use hans::config::{validate_config, Config};
use hans::http::{bind, serve_listener, App};
use hans::mcp::McpManager;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const SECRET_PERMISSION: &str = "mcp:secret";
const SECRET_URL_TOKEN: &str = "TOP_SECRET_URL_TOKEN_7f3a";
const SECRET_ENV: &str = "TOP_SECRET_ENV_VALUE_7f3a";
const SECRET_ARG: &str = "--top-secret-arg-7f3a";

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

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hans-roles-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ))
}

fn value(dir: &Path) -> Value {
    json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "admin", "passwordHash": hash_password("admin-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"},
            {"username": "carol", "passwordHash": hash_password("carol-password").unwrap(), "role": "mcp-user"}
        ],
        "roles": {"mcp-user": [SECRET_PERMISSION]},
        "sandbox": {
            "runtime": "local",
            "dataDir": dir.join("sandboxes"),
            "uidBase": 27500,
            "commandTimeoutMs": 10_000,
            "maxOutputBytes": 65_536,
            "codeTimeoutMs": 5_000,
            "codeMaxOutputBytes": 65_536,
            "codeMaxHeapBytes": 33_554_432
        },
        "provider": {"type": "fake"},
        "agent": {"maxSteps": 4, "historyMessages": 20}
    })
}

fn config(dir: &Path, mcp: Value, script: Value) -> Config {
    let mut input = value(dir);
    input["provider"]["script"] = script;
    input["mcp"] = mcp;
    validate_config(&input, "roles-test").unwrap()
}

fn start(cfg: Config) -> TestServer {
    let dir = cfg
        .db
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let app = App::create(cfg, &mut |_| {}).unwrap();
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
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or(text);
    (status, body)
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

fn tool_result(server: &TestServer, auth: &str, tool: &str, content: &str) -> Value {
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        auth,
        Some(&json!({"agent": "general"}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let id = json_body(&body)["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/messages"),
        auth,
        Some(&json!({"content": content}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    events(&body)
        .into_iter()
        .find(|event| event["type"] == "tool_result" && event["name"] == tool)
        .unwrap_or_else(|| panic!("no tool result for {tool}: {body}"))
}

fn mcp_value(permission: Option<&str>, with_env: bool) -> Value {
    let echo = if let Some(permission) = permission {
        json!({
            "name": "echo",
            "command": env!("CARGO_BIN_EXE_hans"),
            "args": ["mcp-echo", SECRET_ARG],
            "env": if with_env { json!({"HANS_TEST_SECRET": SECRET_ENV}) } else { json!({}) },
            "permission": permission
        })
    } else {
        json!({
            "name": "echo",
            "command": env!("CARGO_BIN_EXE_hans"),
            "args": ["mcp-echo", SECRET_ARG],
            "env": if with_env { json!({"HANS_TEST_SECRET": SECRET_ENV}) } else { json!({}) }
        })
    };
    json!({
        "timeoutMs": 10_000,
        "servers": [echo],
        "agents": {"general": ["echo"]}
    })
}

fn call_script(tool: &str) -> Value {
    json!([
        {"tool": tool, "args": {"a": 19, "b": 23}},
        {"content": "done"},
        {"tool": tool, "args": {"a": 19, "b": 23}},
        {"content": "done"},
        {"tool": tool, "args": {"a": 19, "b": 23}},
        {"content": "done"}
    ])
}

#[test]
fn custom_role_can_see_and_call_gated_stdio_server_others_cannot() {
    let dir = temp_dir("stdio");
    let mcp = mcp_value(Some(SECRET_PERMISSION), false);
    let cfg = config(&dir, mcp.clone(), call_script("mcp__echo__add"));

    // Tool schemas: hidden for a plain user, visible for the custom role and
    // for admin's `*`. This is the same call the Agent makes with the
    // permissions of the session owner.
    let manager = McpManager::new(&cfg.mcp);
    let bob = cfg.permissions_for_user("bob");
    let carol = cfg.permissions_for_user("carol");
    let admin = cfg.permissions_for_user("admin");
    assert_eq!(bob, Vec::<String>::new());
    assert!(manager.tool_definitions("general", &bob, None).is_empty());
    assert!(manager
        .tool_definitions("general", &carol, None)
        .iter()
        .any(|tool| tool["function"]["name"] == "mcp__echo__add"));
    assert!(manager
        .tool_definitions("general", &admin, None)
        .iter()
        .any(|tool| tool["function"]["name"] == "mcp__echo__add"));

    let server = start(cfg);
    let allowed = tool_result(
        &server,
        &basic("carol", "carol-password"),
        "mcp__echo__add",
        "add 19 and 23",
    );
    assert_eq!(allowed["ok"], true, "{allowed}");
    assert_eq!(allowed["output"], "42", "{allowed}");

    let denied = tool_result(
        &server,
        &basic("bob", "bob-password"),
        "mcp__echo__add",
        "add 19 and 23",
    );
    assert_eq!(denied["ok"], false, "{denied}");
    assert!(
        denied["output"]
            .as_str()
            .unwrap_or("")
            .contains("requires permission mcp:secret"),
        "{denied}"
    );

    let wildcard = tool_result(
        &server,
        &basic("admin", "admin-password"),
        "mcp__echo__add",
        "add 19 and 23",
    );
    assert_eq!(wildcard["ok"], true, "{wildcard}");
    assert_eq!(wildcard["output"], "42", "{wildcard}");
}

/// Tiny HTTP MCP server so the same role gate is exercised on URL transport.
struct HttpMcp {
    url: String,
    stop: Arc<AtomicBool>,
}

impl Drop for HttpMcp {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn spawn_http_mcp() -> HttpMcp {
    use std::io::{Read, Write};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!(
        "http://{}/mcp?token={SECRET_URL_TOKEN}",
        listener.local_addr().unwrap()
    );
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    std::thread::spawn(move || loop {
        if flag.load(Ordering::Relaxed) {
            break;
        }
        let Ok((mut stream, _)) = listener.accept() else {
            std::thread::sleep(Duration::from_millis(5));
            continue;
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut data = Vec::new();
        let mut buffer = [0u8; 4096];
        let header_end = loop {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => break None,
                Ok(read) => {
                    data.extend_from_slice(&buffer[..read]);
                    if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(at + 4);
                    }
                }
            }
        };
        let Some(header_end) = header_end else {
            continue;
        };
        let header = String::from_utf8_lossy(&data[..header_end]).to_string();
        let length = header
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if !name.eq_ignore_ascii_case("content-length") {
                    return None;
                }
                value.trim().parse::<usize>().ok()
            })
            .unwrap_or(0);
        while data.len() < header_end + length {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => data.extend_from_slice(&buffer[..read]),
            }
        }
        let end = (header_end + length).min(data.len());
        let request: Value =
            serde_json::from_slice(&data[header_end..end]).unwrap_or_else(|_| json!({}));
        let method = request.get("method").and_then(Value::as_str).unwrap_or("");
        let result = match method {
            "initialize" => {
                json!({"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}})
            }
            "tools/list" => json!({"tools": [{
                "name": "add",
                "description": "Add two numbers",
                "inputSchema": {"type": "object", "properties": {}, "required": []}
            }]}),
            "tools/call" => json!({"content": [{"type": "text", "text": "42"}]}),
            _ => json!({}),
        };
        let body = json!({
            "jsonrpc": "2.0",
            "id": request.get("id").cloned().unwrap_or(Value::Null),
            "result": result
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes());
    });
    HttpMcp { url, stop }
}

#[test]
fn url_server_is_gated_by_the_same_role_permission() {
    let remote = spawn_http_mcp();
    let dir = temp_dir("url");
    let mcp = json!({
        "timeoutMs": 10_000,
        "servers": [{
            "name": "remote",
            "url": remote.url,
            "permission": SECRET_PERMISSION
        }],
        "agents": {"general": ["remote"]}
    });
    let cfg = config(&dir, mcp, call_script("mcp__remote__add"));
    let manager = McpManager::new(&cfg.mcp);
    assert!(manager
        .tool_definitions("general", &cfg.permissions_for_user("bob"), None)
        .is_empty());
    assert!(manager
        .tool_definitions("general", &cfg.permissions_for_user("carol"), None)
        .iter()
        .any(|tool| tool["function"]["name"] == "mcp__remote__add"));

    let server = start(cfg);
    let allowed = tool_result(
        &server,
        &basic("carol", "carol-password"),
        "mcp__remote__add",
        "add 19 and 23",
    );
    assert_eq!(allowed["ok"], true, "{allowed}");
    assert_eq!(allowed["output"], "42", "{allowed}");
    let denied = tool_result(
        &server,
        &basic("bob", "bob-password"),
        "mcp__remote__add",
        "add 19 and 23",
    );
    assert_eq!(denied["ok"], false, "{denied}");
    assert!(
        denied["output"]
            .as_str()
            .unwrap_or("")
            .contains("requires permission mcp:secret"),
        "{denied}"
    );
}

#[test]
fn api_exposes_permissions_but_never_mcp_urls_args_or_env() {
    let remote = spawn_http_mcp();
    let dir = temp_dir("api");
    let mut mcp = mcp_value(Some(SECRET_PERMISSION), true);
    mcp["servers"].as_array_mut().unwrap().push(json!({
        "name": "remote",
        "url": remote.url,
        "permission": SECRET_PERMISSION
    }));
    mcp["agents"]["general"]
        .as_array_mut()
        .unwrap()
        .push("remote".into());
    let server = start(config(&dir, mcp, json!([])));

    let carol = basic("carol", "carol-password");
    let (status, body) = request(server.port, "GET", "/api/me", &carol, None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        json_body(&body)["permissions"],
        json!([SECRET_PERMISSION]),
        "{body}"
    );
    for (auth, expected) in [
        (basic("bob", "bob-password"), json!([])),
        (basic("admin", "admin-password"), json!(["*"])),
    ] {
        let (status, body) = request(server.port, "GET", "/api/me", &auth, None);
        assert_eq!(status, 200, "{body}");
        assert_eq!(json_body(&body)["permissions"], expected, "{body}");
    }

    // A session gives /api/sessions something real to return as well.
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        &carol,
        Some(&json!({"agent": "general"}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    for path in ["/api/me", "/api/agents", "/api/sessions"] {
        let (status, body) = request(server.port, "GET", path, &carol, None);
        assert_eq!(status, 200, "{path}: {body}");
        for marker in [SECRET_URL_TOKEN, SECRET_ENV, SECRET_ARG, "mcp-echo"] {
            assert!(!body.contains(marker), "{path} leaked {marker}: {body}");
        }
    }
}

#[test]
fn config_rejects_unknown_roles_redefined_builtins_and_bad_permissions() {
    let dir = temp_dir("reject");
    let mut input = value(&dir);

    input["users"][0]["role"] = json!("ghost");
    let error = validate_config(&input, "test").unwrap_err();
    assert!(error.contains("must name a configured role"), "{error}");

    let mut input = value(&dir);
    input["roles"] = json!({"admin": ["mcp:secret"]});
    let error = validate_config(&input, "test").unwrap_err();
    assert!(error.contains("cannot be redefined"), "{error}");
    input["roles"] = json!({"mcp-user": [SECRET_PERMISSION], "user": []});
    assert!(validate_config(&input, "test").is_err());

    let mut input = value(&dir);
    for bad in [json!(["MCP:SECRET"]), json!(["mcp secret"]), json!(["*"])] {
        input["roles"] = json!({"mcp-user": [SECRET_PERMISSION], "reader": bad});
        assert!(validate_config(&input, "test").is_err(), "{input}");
    }
    input["roles"] = json!({
        "mcp-user": [SECRET_PERMISSION],
        "reader": ["mcp:read"]
    });
    input["mcp"] = json!({
        "servers": [{"name": "echo", "command": "hans", "permission": "MCP:read"}]
    });
    assert!(
        validate_config(&input, "test").is_err(),
        "mcp permission format"
    );
    input["mcp"]["servers"][0]["permission"] = json!(SECRET_PERMISSION);
    let config = validate_config(&input, "test").unwrap();
    assert_eq!(
        config.mcp.servers[0].permission.as_deref(),
        Some(SECRET_PERMISSION)
    );
}

#[test]
fn session_create_rejects_selection_the_creator_may_not_use() {
    // #78: creation-time intersection with the creator's role rights.
    let dir = temp_dir("selforbid");
    let mcp = json!({
        "servers": [{"name": "secret", "url": "http://127.0.0.1:9", "permission": SECRET_PERMISSION}],
        "agents": {"general": ["secret"]}
    });
    let server = start(config(&dir, mcp, json!([])));
    let bob = basic("bob", "bob-password");
    let carol = basic("carol", "carol-password");
    let body = json!({"title": "x", "mcpServers": ["secret"]}).to_string();
    let (status, text) = request(server.port, "POST", "/api/sessions", &bob, Some(&body));
    assert_eq!(status, 400, "{text}");
    assert!(text.contains("not permitted"), "{text}");
    let (status, text) = request(server.port, "POST", "/api/sessions", &carol, Some(&body));
    assert_eq!(status, 201, "{text}");
    let parsed: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(parsed["mcpServers"], json!(["secret"]), "{parsed}");
}
