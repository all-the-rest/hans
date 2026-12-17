//! #58: sanitized MCP inventory + runtime connect/disconnect toggles.

use base64::Engine;
use hans::auth::hash_password;
use hans::config::{validate_config, Config};
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const SECRET_ENV: &str = "MARKERSECRET-env-9f27d1";
const SECRET_ARG: &str = "MARKERSECRET-arg-51bd02";

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    #[allow(dead_code)]
    dir: PathBuf,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hans-mcp-inventory-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ))
}

fn start(name: &str) -> TestServer {
    let dir = temp_dir(name);
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "port": 8787,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"},
            {"username": "carol", "passwordHash": hash_password("carol-password").unwrap(), "role": "mcpuser"}
        ],
        "roles": {"mcpuser": ["mcp:gated"]},
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 31000},
        "provider": {"type": "fake", "script": [
            {"tool": "mcp__echo__add", "args": {"a": 19, "b": 23}},
            {"content": "first done"},
            {"tool": "mcp__echo__add", "args": {"a": 1, "b": 2}},
            {"content": "second done"},
            {"tool": "mcp__echo__add", "args": {"a": 2, "b": 3}},
            {"content": "third done"}
        ]},
        "agent": {"maxSteps": 4, "historyMessages": 20},
        "limits": {"messagesPerMinute": 1000, "loginPerMinute": 1000, "toolCallsPerMinute": 1000},
        "mcp": {
            "timeoutMs": 10000,
            "servers": [
                {
                    "name": "echo",
                    "command": env!("CARGO_BIN_EXE_hans"),
                    "args": ["mcp-echo", SECRET_ARG],
                    "env": {"HANS_TEST_SECRET": SECRET_ENV},
                    "url": null
                },
                {
                    "name": "gated",
                    "command": env!("CARGO_BIN_EXE_hans"),
                    "args": ["mcp-echo", SECRET_ARG],
                    "env": {"HANS_TEST_SECRET": SECRET_ENV},
                    "permission": "mcp:gated"
                }
            ],
            "agents": {"general": ["echo", "gated"]}
        }
    });
    let config: Config = validate_config(&input, "mcp-inventory-test").unwrap();
    let app = App::create(config, &mut |_| {}).unwrap();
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
        .set_read_timeout(Some(std::time::Duration::from_secs(20)))
        .unwrap();
    let body = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAuthorization: {auth}\r\n\r\n{body}",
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

fn json_body(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

fn events(body: &str) -> Vec<Value> {
    body.lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn assert_sanitized(body: &str) {
    for marker in [SECRET_ENV, SECRET_ARG, "mcp-echo"] {
        assert!(!body.contains(marker), "response leaked {marker}: {body}");
    }
}

fn entry<'a>(data: &'a [Value], name: &str) -> &'a Value {
    data.iter()
        .find(|server| server["name"] == name)
        .unwrap_or_else(|| panic!("no inventory entry {name} in {data:?}"))
}

#[test]
fn manager_statuses_are_deterministic() {
    use hans::config::{McpConfig, McpServerConfig};
    use std::collections::BTreeMap;
    let echo = McpConfig {
        servers: vec![McpServerConfig {
            name: "echo".to_string(),
            command: Some(env!("CARGO_BIN_EXE_hans").to_string()),
            args: vec!["mcp-echo".to_string()],
            env: BTreeMap::from([("HANS_TEST_SECRET".to_string(), SECRET_ENV.to_string())]),
            url: None,
            permission: None,
            description: None,
            managed_by: None,
            auth: None,
            principal_secret: None,
            idle_ttl_seconds: None,
            sandbox: false,
            sandbox_env: Vec::new(),
            sandbox_allow_network: false,
            hardened_egress: false,
        }],
        agents: BTreeMap::from([("general".to_string(), vec!["echo".to_string()])]),
        timeout_ms: 10_000,
        user_servers_enabled: true,
    };
    let manager = hans::mcp::McpManager::new(&echo);
    assert_eq!(manager.server_info("echo").unwrap().status, "ready");
    let cancel = Arc::new(AtomicBool::new(false));
    let info = manager.set_enabled("echo", false).unwrap();
    assert_eq!((info.status.as_str(), info.disabled), ("disabled", true));
    assert!(manager.tool_definitions("general", &[], None).is_empty());
    assert_eq!(
        manager
            .call(
                "general",
                "mcp__echo__add",
                &json!({}),
                &cancel,
                &[],
                None,
                None
            )
            .unwrap_err(),
        "MCP server echo is disconnected"
    );
    assert_eq!(
        manager.set_enabled("nope", true).unwrap_err(),
        "MCP server not found"
    );
    assert_eq!(manager.set_enabled("echo", true).unwrap().status, "ready");
    assert_eq!(
        manager
            .call(
                "general",
                "mcp__echo__add",
                &json!({"a": 19, "b": 23}),
                &cancel,
                &[],
                None,
                None
            )
            .unwrap(),
        "42"
    );
    assert_eq!(
        manager.agents_for_server("echo"),
        vec!["general".to_string()]
    );

    let dead = McpConfig {
        servers: vec![McpServerConfig {
            name: "dead".to_string(),
            command: Some("/nonexistent/hans-no-such-mcp-server".to_string()),
            args: Vec::new(),
            env: BTreeMap::new(),
            url: None,
            permission: None,
            description: None,
            managed_by: None,
            auth: None,
            principal_secret: None,
            idle_ttl_seconds: None,
            sandbox: false,
            sandbox_env: Vec::new(),
            sandbox_allow_network: false,
            hardened_egress: false,
        }],
        agents: BTreeMap::new(),
        timeout_ms: 10_000,
        user_servers_enabled: true,
    };
    let manager = hans::mcp::McpManager::new(&dead);
    let info = manager.server_info("dead").unwrap();
    assert_eq!(info.status, "backing-off", "{info:?}");
    assert!(manager.agents_for_server("dead").is_empty());
}

#[test]
fn inventory_is_sanitized_and_permission_shaped_per_caller() {
    let server = start("inventory");
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let carol = basic("carol", "carol-password");

    // Admin (permission "*") sees both servers fully sanitized.
    let (status, body) = request(server.port, "GET", "/api/mcp/servers", &alice, None);
    assert_eq!(status, 200, "{body}");
    assert_sanitized(&body);
    let parsed = json_body(&body);
    assert_eq!(parsed["skills"], json!([]), "{body}");
    let data = parsed["data"].as_array().unwrap().clone();
    assert_eq!(data.len(), 2, "{body}");
    let echo = entry(&data, "echo");
    assert_eq!(echo["status"], "ready", "{echo}");
    assert_eq!(echo["disabled"], false, "{echo}");
    assert_eq!(echo["protocolVersion"], "2024-11-05", "{echo}");
    assert_eq!(echo["agents"], json!(["general"]), "{echo}");
    let tools = echo["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 1, "{echo}");
    assert_eq!(tools[0]["name"], "add", "{echo}");
    assert!(
        tools[0]["description"]
            .as_str()
            .unwrap()
            .contains("Add two numbers"),
        "{echo}"
    );
    for forbidden in ["command", "args", "env", "url"] {
        assert!(echo.get(forbidden).is_none(), "{forbidden} leaked: {echo}");
    }

    // Bob (user role, no permissions): gated server is permission-minimal.
    let (status, body) = request(server.port, "GET", "/api/mcp/servers", &bob, None);
    assert_eq!(status, 200, "{body}");
    assert_sanitized(&body);
    let data = json_body(&body)["data"].as_array().unwrap().clone();
    let gated = entry(&data, "gated");
    assert_eq!(gated["status"], "permission", "{gated}");
    assert_eq!(gated["protocolVersion"], Value::Null, "{gated}");
    assert_eq!(gated["eventsCapable"], false, "{gated}");
    assert_eq!(gated["tools"], json!([]), "{gated}");
    assert_eq!(gated["agents"], json!([]), "{gated}");
    assert_eq!(entry(&data, "echo")["status"], "ready", "{body}");

    // Carol holds mcp:gated: she sees the gated server's tools.
    let (status, body) = request(server.port, "GET", "/api/mcp/servers", &carol, None);
    assert_eq!(status, 200, "{body}");
    let data = json_body(&body)["data"].as_array().unwrap().clone();
    let gated = entry(&data, "gated");
    assert_eq!(gated["status"], "ready", "{gated}");
    assert_eq!(gated["tools"].as_array().unwrap().len(), 1, "{gated}");
}

#[test]
fn toggles_are_admin_only_audited_and_hide_tools_from_new_turns() {
    let server = start("toggle");
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");

    // Non-admin toggle is 403; unknown server is 404 (after admin check).
    let (status, body) = request(
        server.port,
        "POST",
        "/api/mcp/servers/echo/disconnect",
        &bob,
        None,
    );
    assert_eq!(status, 403, "{body}");
    let (status, body) = request(
        server.port,
        "POST",
        "/api/mcp/servers/nope/connect",
        &alice,
        None,
    );
    assert_eq!(status, 404, "{body}");

    // First turn: the MCP tool works.
    let (status, body) = request(server.port, "POST", "/api/sessions", &alice, Some("{}"));
    assert_eq!(status, 201, "{body}");
    let session = json_body(&body)["id"].as_str().unwrap().to_string();
    let turn = |content: &str| {
        let (status, body) = request(
            server.port,
            "POST",
            &format!("/api/sessions/{session}/messages"),
            &alice,
            Some(&json!({"content": content}).to_string()),
        );
        assert_eq!(status, 200, "{body}");
        events(&body)
            .into_iter()
            .find(|event| event["type"] == "tool_result" && event["name"] == "mcp__echo__add")
            .unwrap_or_else(|| panic!("no MCP tool result: {body}"))
            .clone()
    };
    let result = turn("add 19 and 23");
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(result["output"], "42", "{result}");

    // Disconnect: sanitized response, inventory shows disabled with no tools.
    let (status, body) = request(
        server.port,
        "POST",
        "/api/mcp/servers/echo/disconnect",
        &alice,
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_sanitized(&body);
    let parsed = json_body(&body);
    assert_eq!(parsed["status"], "disabled", "{body}");
    assert_eq!(parsed["disabled"], true, "{body}");
    assert!(
        parsed["stoppedAt"].is_null(),
        "trusted disconnect must not stamp #79 stoppedAt: {body}"
    );
    let (status, body) = request(server.port, "GET", "/api/mcp/servers", &alice, None);
    assert_eq!(status, 200, "{body}");
    let data = json_body(&body)["data"].as_array().unwrap().clone();
    let echo = entry(&data, "echo");
    assert_eq!(echo["status"], "disabled", "{echo}");
    assert_eq!(echo["tools"], json!([]), "{echo}");
    assert!(
        echo["stoppedAt"].is_null(),
        "trusted inventory must not expose stoppedAt after disconnect: {echo}"
    );

    // The next turn cannot call the disconnected server's tools.
    let result = turn("add 1 and 2");
    assert_eq!(result["ok"], false, "{result}");
    assert!(
        result["output"]
            .as_str()
            .unwrap_or("")
            .contains("is disconnected"),
        "{result}"
    );

    // Reconnect (idempotent) restores the tool for following turns.
    let (status, body) = request(
        server.port,
        "POST",
        "/api/mcp/servers/echo/connect",
        &alice,
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["status"], "ready", "{body}");
    let (status, body) = request(
        server.port,
        "POST",
        "/api/mcp/servers/echo/connect",
        &alice,
        None,
    );
    assert_eq!(status, 200, "{body}");
    let result = turn("add 2 and 3");
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(result["output"], "5", "{result}");

    // Audit carries name:action only — never secrets or payloads.
    let (status, body) = request(server.port, "GET", "/api/audit?limit=50", &alice, None);
    assert_eq!(status, 200, "{body}");
    assert_sanitized(&body);
    assert!(body.contains("mcp.toggle"), "{body}");
    assert!(body.contains("echo:disconnect"), "{body}");
    assert!(body.contains("echo:connect"), "{body}");
}
