//! #62: API-created MCP servers (create/test/connect/reconnect/delete).
//! Marker discipline: the credential must never appear in any response,
//! audit row, error body or inventory output — the fake upstream even
//! echoes it in its 401 body to prove errors stay sanitized.

use base64::Engine;
use hans::auth::hash_password;
use hans::config::{load_config, validate_config, Config};
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const MARKER: &str = "MARKER-MCP-CRED-9f27d1";
const MARKER2: &str = "MARKER-MCP-HEADER-51bd02";

#[path = "mcp_admin/fake.rs"]
mod fake;

use fake::{spawn_fake, FakeState};

// ---------- hans fixture ----------

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    config_file: PathBuf,
    api_url: String,
    head_url: String,
    api_fake: Arc<FakeState>,
    head_fake: Arc<FakeState>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hans-mcp-admin-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ))
}

fn start(name: &str, with_file: bool, script: Value) -> TestServer {
    start_configured(name, with_file, script, true)
}

/// Same fixture with `mcp.userServers.enabled` toggled: the kill-switch
/// answer must be checked on the wire, before body parsing.
fn start_with_user_servers(name: &str, enabled: bool) -> TestServer {
    start_configured(name, true, json!([]), enabled)
}

fn start_configured(
    name: &str,
    with_file: bool,
    script: Value,
    user_servers_enabled: bool,
) -> TestServer {
    let dir = temp_dir(name);
    std::fs::create_dir_all(&dir).unwrap();
    let (api_url, api_fake) = spawn_fake(
        Some(("authorization".to_string(), format!("Bearer {MARKER}"))),
        MARKER.to_string(),
    );
    let (head_url, head_fake) = spawn_fake(
        Some(("x-api-key".to_string(), MARKER2.to_string())),
        MARKER.to_string(),
    );
    let (op_url, _op_fake) = spawn_fake(None, MARKER.to_string());
    let value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1", "port": 8787,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"},
            {"username": "carol", "passwordHash": hash_password("carol-password").unwrap(), "role": "mcpuser"}
        ],
        "roles": {"mcpuser": ["mcp:op"]},
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 31000},
        "operatorNote": "keep-me",
        "provider": {"type": "fake", "script": script},
        "agent": {"maxSteps": 4, "historyMessages": 20},
        "limits": {"messagesPerMinute": 1000, "loginPerMinute": 1000, "toolCallsPerMinute": 1000},
        "mcp": {
            "timeoutMs": 10000,
            "userServers": {"enabled": user_servers_enabled},
            "servers": [{"name": "opweb", "url": op_url, "permission": "mcp:op"}],
            "agents": {"general": ["opweb"]}
        }
    });
    let config_file = dir.join("hans.json");
    let config: Config = if with_file {
        std::fs::write(&config_file, serde_json::to_string_pretty(&value).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&config_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        load_config(&config_file).unwrap()
    } else {
        validate_config(&value, &config_file.display().to_string()).unwrap()
    };
    let app = App::create(config, &mut |_| {}).unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || serve_listener(app, listener, flag));
    TestServer {
        port,
        shutdown,
        config_file,
        api_url,
        head_url,
        api_fake,
        head_fake,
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
    auth: &str,
    body: Option<&str>,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let body = body.map(str::to_string).unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAuthorization: {auth}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, payload) = text.split_once("\r\n\r\n").unwrap_or(("", &text));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (status, head.to_ascii_lowercase(), payload.to_string())
}

fn json_body(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

fn alice() -> String {
    basic("alice", "alice-password")
}
fn bob() -> String {
    basic("bob", "bob-password")
}
fn carol() -> String {
    basic("carol", "carol-password")
}

fn assert_no_marker(bodies: &[String]) {
    for body in bodies {
        assert!(!body.contains(MARKER), "marker leaked: {body}");
        assert!(!body.contains(MARKER2), "header marker leaked: {body}");
    }
}

fn inventory(port: u16, auth: &str) -> Vec<Value> {
    let (status, _, body) = request(port, "GET", "/api/mcp/servers", auth, None);
    assert_eq!(status, 200, "{body}");
    json_body(&body)["data"].as_array().unwrap().clone()
}

fn turn(port: u16, auth: &str, tool: &str) -> Value {
    let (status, _, body) = request(port, "POST", "/api/sessions", auth, Some("{}"));
    assert_eq!(status, 201, "{body}");
    let session = json_body(&body)["id"].as_str().unwrap().to_string();
    let (status, _, body) = request(
        port,
        "POST",
        &format!("/api/sessions/{session}/messages"),
        auth,
        Some(&json!({"content": "add"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    body.lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|event| event["type"] == "tool_result" && event["name"] == tool)
        .unwrap_or_else(|| panic!("no tool result for {tool}: {body}"))
        .clone()
}

fn seen(bodies: &mut Vec<String>, status: u16, head: String, body: String, expect: u16) -> String {
    bodies.push(body.clone());
    bodies.push(head);
    assert_eq!(status, expect, "{body}");
    body
}

fn file_servers(server: &TestServer) -> Value {
    serde_json::from_str(&std::fs::read_to_string(&server.config_file).unwrap()).unwrap()
}

#[test]
fn lifecycle_create_test_connect_reconnect_delete() {
    let script = json!([
        {"tool": "mcp__opweb__add", "args": {"a": 2, "b": 3}},
        {"content": "gated done"},
        {"tool": "mcp__opweb__add", "args": {"a": 2, "b": 3}},
        {"content": "bob done"},
        {"tool": "mcp__apiweb__add", "args": {"a": 19, "b": 23}},
        {"content": "api done"},
        {"tool": "mcp__apiweb__add", "args": {"a": 1, "b": 2}},
        {"content": "api again"}
    ]);
    let server = start("lifecycle", true, script);
    let api_url = server.api_url.clone();
    let head_url = server.head_url.clone();
    let mut bodies: Vec<String> = Vec::new();

    // Non-admin: 403 on every admin route (before any name lookup).
    let create_body = json!({
        "name": "apiweb", "description": "API web", "transport": "url",
        "url": api_url, "auth": {"kind": "bearer", "value": MARKER}
    })
    .to_string();
    for (method, path, body) in [
        ("POST", "/api/mcp/servers", Some(create_body.as_str())),
        ("POST", "/api/mcp/servers/opweb/test", None),
        ("POST", "/api/mcp/servers/opweb/reconnect", None),
        ("DELETE", "/api/mcp/servers/apiweb", None),
    ] {
        let (s, h, b) = request(server.port, method, path, &bob(), body);
        seen(&mut bodies, s, h, b, 403);
    }

    // Invalid creates: fixed 400s, nothing echoed (attempts 1-6 of 10).
    for bad in [
        json!({"name": "x1", "transport": "stdio", "command": "evil", "url": api_url}).to_string(),
        json!({"name": "x2", "transport": "url", "url": api_url, "bogus": 1}).to_string(),
        json!({"name": "x3", "transport": "url", "url": "http://example.com/mcp"}).to_string(),
        json!({"name": "x4", "transport": "url", "url": "https://user:pass@example.com/mcp"})
            .to_string(),
        json!({"name": "bad__name", "transport": "url", "url": api_url}).to_string(),
        json!({"name": "x5", "transport": "url", "url": api_url, "auth": {"kind": "bearer"}})
            .to_string(),
    ] {
        let (s, h, b) = request(
            server.port,
            "POST",
            "/api/mcp/servers",
            &alice(),
            Some(&bad),
        );
        seen(&mut bodies, s, h, b, 400);
    }
    assert!(
        !bodies.iter().any(|b| b.contains("user:pass")),
        "{bodies:?}"
    );

    // Operator-owned delete is 409; unknown names are 404.
    let (s, h, b) = request(
        server.port,
        "DELETE",
        "/api/mcp/servers/opweb",
        &alice(),
        None,
    );
    let body = seen(&mut bodies, s, h, b, 409);
    assert!(body.contains("operator-managed"), "{body}");
    for (method, path) in [
        ("DELETE", "/api/mcp/servers/nope"),
        ("POST", "/api/mcp/servers/nope/test"),
        ("POST", "/api/mcp/servers/nope/reconnect"),
    ] {
        let (s, h, b) = request(server.port, method, path, &alice(), None);
        seen(&mut bodies, s, h, b, 404);
    }

    // Existing role gate: carol (mcp:op) may call opweb, bob may not.
    let result = turn(server.port, &carol(), "mcp__opweb__add");
    assert_eq!(
        (result["ok"].clone(), result["output"].clone()),
        (json!(true), json!("5")),
        "{result}"
    );
    bodies.push(result.to_string());
    let result = turn(server.port, &bob(), "mcp__opweb__add");
    assert_eq!(result["ok"], false, "{result}");
    assert!(
        result["output"]
            .as_str()
            .unwrap()
            .contains("requires permission"),
        "{result}"
    );
    bodies.push(result.to_string());

    // Create (attempt 7): 201, sanitized, persisted 0600, reloadable.
    let (s, h, b) = request(
        server.port,
        "POST",
        "/api/mcp/servers",
        &alice(),
        Some(&create_body),
    );
    let body = seen(&mut bodies, s, h, b, 201);
    let created = json_body(&body);
    assert_eq!(created["status"], "disabled", "{body}");
    assert_eq!(created["managedBy"], "api", "{body}");
    assert!(!body.contains("127.0.0.1"), "url leaked: {body}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&server.config_file)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let on_disk = file_servers(&server);
    let entry = on_disk["mcp"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "apiweb")
        .expect("apiweb in file")
        .clone();
    assert_eq!(entry["auth"]["value"], MARKER);
    assert_eq!(entry["managedBy"], "api");
    assert_eq!(on_disk["operatorNote"], "keep-me");
    assert!(on_disk["mcp"]["agents"]["general"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a == "apiweb"));
    let reloaded = load_config(&server.config_file).unwrap();
    let restored = reloaded
        .mcp
        .servers
        .iter()
        .find(|s| s.name == "apiweb")
        .unwrap();
    assert_eq!(restored.description.as_deref(), Some("API web"));
    assert_eq!(
        restored.auth.as_ref().unwrap().value.as_deref(),
        Some(MARKER)
    );

    // Inventory: present, disabled, sanitized.
    let data = inventory(server.port, &alice());
    bodies.push(format!("{data:?}"));
    let apiweb = data.iter().find(|e| e["name"] == "apiweb").unwrap();
    assert_eq!(apiweb["status"], "disabled", "{apiweb}");
    assert_eq!(apiweb["description"], "API web", "{apiweb}");
    assert_eq!(apiweb["tools"], json!([]), "{apiweb}");
    assert!(
        apiweb["stoppedAt"].is_null(),
        "API-created trusted server must not stamp stoppedAt: {apiweb}"
    );

    // Test: ready + tool names, credential actually sent, still disabled.
    let (s, h, b) = request(
        server.port,
        "POST",
        "/api/mcp/servers/apiweb/test",
        &alice(),
        None,
    );
    let body = seen(&mut bodies, s, h, b, 200);
    let tested = json_body(&body);
    assert_eq!(tested["status"], "ready", "{body}");
    assert_eq!(tested["toolCount"], 1, "{body}");
    assert_eq!(tested["tools"], json!(["add"]), "{body}");
    assert!(server
        .api_fake
        .seen
        .lock()
        .unwrap()
        .iter()
        .any(|h| h.contains(&format!(
            "authorization: bearer {}",
            MARKER.to_ascii_lowercase()
        ))));
    let data = inventory(server.port, &alice());
    assert_eq!(
        data.iter().find(|e| e["name"] == "apiweb").unwrap()["status"],
        "disabled"
    );

    // Connect: tools reach the agent per mcp.agents.
    let (s, h, b) = request(
        server.port,
        "POST",
        "/api/mcp/servers/apiweb/connect",
        &alice(),
        None,
    );
    seen(&mut bodies, s, h, b, 200);
    // API-created server: first sync is pending-review, not bootstrap.
    let data = inventory(server.port, &alice());
    let apiweb = data.iter().find(|e| e["name"] == "apiweb").unwrap();
    let add_tool = apiweb["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "add")
        .expect("add tool pending in inventory");
    assert_eq!(add_tool["pending"], true, "{add_tool}");
    assert_eq!(add_tool["enabled"], false, "{add_tool}");
    // Approve and allow it before agent use.
    let (s, h, b) = request(
        server.port,
        "POST",
        "/api/mcp/servers/apiweb/approve",
        &alice(),
        Some(&json!({"all": true}).to_string()),
    );
    seen(&mut bodies, s, h, b, 200);
    let (s, h, b) = request(
        server.port,
        "PATCH",
        "/api/mcp/servers/apiweb/tools/add",
        &alice(),
        Some(&json!({"mode": "allow"}).to_string()),
    );
    seen(&mut bodies, s, h, b, 200);
    let result = turn(server.port, &alice(), "mcp__apiweb__add");
    assert_eq!(
        (result["ok"].clone(), result["output"].clone()),
        (json!(true), json!("42")),
        "{result}"
    );
    bodies.push(result.to_string());

    // Auth expiry: upstream 401 (body echoes the marker) -> needs_auth.
    *server.api_fake.reject.lock().unwrap() = true;
    for path in [
        "/api/mcp/servers/apiweb/disconnect",
        "/api/mcp/servers/apiweb/connect",
    ] {
        let (s, h, b) = request(server.port, "POST", path, &alice(), None);
        seen(&mut bodies, s, h, b, 200);
    }
    let data = inventory(server.port, &alice());
    bodies.push(format!("{data:?}"));
    assert_eq!(
        data.iter().find(|e| e["name"] == "apiweb").unwrap()["status"],
        "needs_auth"
    );
    let (s, h, b) = request(
        server.port,
        "POST",
        "/api/mcp/servers/apiweb/test",
        &alice(),
        None,
    );
    let body = seen(&mut bodies, s, h, b, 200);
    let tested = json_body(&body);
    assert_eq!(tested["status"], "needs_auth", "{body}");
    assert_eq!(tested["error"], "authentication_failed", "{body}");

    // Reconnect after the upstream accepts the credential again.
    *server.api_fake.reject.lock().unwrap() = false;
    let (s, h, b) = request(
        server.port,
        "POST",
        "/api/mcp/servers/apiweb/reconnect",
        &alice(),
        None,
    );
    let body = seen(&mut bodies, s, h, b, 200);
    assert_eq!(json_body(&body)["status"], "ready", "{body}");
    let result = turn(server.port, &alice(), "mcp__apiweb__add");
    assert_eq!(
        (result["ok"].clone(), result["output"].clone()),
        (json!(true), json!("3")),
        "{result}"
    );
    bodies.push(result.to_string());

    // Header-kind auth on a second server (attempt 8), then delete both.
    let head_body = json!({
        "name": "apihead", "transport": "url", "url": head_url,
        "auth": {"kind": "header", "name": "X-Api-Key", "value": MARKER2}
    })
    .to_string();
    let (s, h, b) = request(
        server.port,
        "POST",
        "/api/mcp/servers",
        &alice(),
        Some(&head_body),
    );
    seen(&mut bodies, s, h, b, 201);
    let (s, h, b) = request(
        server.port,
        "POST",
        "/api/mcp/servers/apihead/test",
        &alice(),
        None,
    );
    seen(&mut bodies, s, h, b, 200);
    assert!(server
        .head_fake
        .seen
        .lock()
        .unwrap()
        .iter()
        .any(|h| h.contains(&format!("x-api-key: {}", MARKER2.to_ascii_lowercase()))));
    let (s, h, b) = request(
        server.port,
        "DELETE",
        "/api/mcp/servers/apihead",
        &alice(),
        None,
    );
    seen(&mut bodies, s, h, b, 200);

    // Delete: config + runtime both gone; second delete is 404.
    let (s, h, b) = request(
        server.port,
        "DELETE",
        "/api/mcp/servers/apiweb",
        &alice(),
        None,
    );
    let body = seen(&mut bodies, s, h, b, 200);
    assert_eq!(json_body(&body)["deleted"], true, "{body}");
    let data = inventory(server.port, &alice());
    bodies.push(format!("{data:?}"));
    assert!(!data.iter().any(|e| e["name"] == "apiweb"), "{data:?}");
    let on_disk = file_servers(&server);
    assert!(!on_disk["mcp"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["name"] == "apiweb"));
    assert!(!on_disk["mcp"]["agents"]["general"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a == "apiweb"));
    load_config(&server.config_file).unwrap();
    let (s, h, b) = request(
        server.port,
        "DELETE",
        "/api/mcp/servers/apiweb",
        &alice(),
        None,
    );
    seen(&mut bodies, s, h, b, 404);

    // Audit: actions + name only.
    let (s, h, b) = request(server.port, "GET", "/api/audit?limit=200", &alice(), None);
    let body = seen(&mut bodies, s, h, b, 200);
    for action in [
        "mcp.server.create",
        "mcp.server.test",
        "mcp.server.reconnect",
        "mcp.server.delete",
    ] {
        assert!(body.contains(action), "{action} missing: {body}");
    }
    assert_no_marker(&bodies);
}

#[test]
fn creation_is_rate_limited_and_missing_config_path_conflicts() {
    let server = start("ratelimit", true, json!([{"content": "done"}]));
    let mut saw_429 = false;
    for i in 0..40 {
        let body = json!({"name": format!("rate{i}"), "transport": "url", "url": "https://example.com/mcp"}).to_string();
        let (status, head, _) = request(
            server.port,
            "POST",
            "/api/mcp/servers",
            &alice(),
            Some(&body),
        );
        if status == 429 {
            assert!(head.contains("retry-after"), "{head}");
            saw_429 = true;
            break;
        }
        assert_eq!(status, 201, "{status}");
    }
    assert!(saw_429, "creation attempts must be rate limited");

    let server = start("nopath", false, json!([{"content": "done"}]));
    let body = json!({
        "name": "apiweb", "transport": "url", "url": "https://example.com/mcp",
        "auth": {"kind": "bearer", "value": MARKER}
    })
    .to_string();
    let (status, _, text) = request(
        server.port,
        "POST",
        "/api/mcp/servers",
        &alice(),
        Some(&body),
    );
    assert_eq!(status, 409, "{text}");
    assert!(
        text.contains("runtime configuration is unavailable"),
        "{text}"
    );
    assert!(!text.contains(MARKER), "{text}");
}

#[test]
fn manual_stop_endpoint_stops_and_reports() {
    // #79: admin-only manual stop of a live MCP connection.
    let server = start("stop", true, json!([]));
    let (status, _, body) = request(
        server.port,
        "POST",
        "/api/mcp/servers/opweb/stop",
        &alice(),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let parsed = json_body(&body);
    assert_eq!(parsed["name"], "opweb", "{parsed}");
    assert_eq!(parsed["status"], "stopped", "{parsed}");
    assert!(parsed["stoppedAt"].is_number(), "{parsed}");
    // Non-admin: 403 before any lookup.
    let (status, _, _) = request(
        server.port,
        "POST",
        "/api/mcp/servers/opweb/stop",
        &bob(),
        None,
    );
    assert_eq!(status, 403);
    // Unknown server: 404.
    let (status, _, _) = request(
        server.port,
        "POST",
        "/api/mcp/servers/nope/stop",
        &alice(),
        None,
    );
    assert_eq!(status, 404);
}

#[test]
fn inventory_emits_managed_by_for_api_created_servers() {
    // #80: the inventory must carry managedBy so consumers can tell
    // UI-created (removable) rows from operator rows after a reload.
    // Operator rows omit the field entirely.
    let server = start("managedby", true, json!([]));
    let create_body = json!({
        "name": "apiweb", "description": "API web", "transport": "url",
        "url": server.api_url.clone(), "auth": {"kind": "bearer", "value": MARKER}
    })
    .to_string();
    let (status, _, body) = request(
        server.port,
        "POST",
        "/api/mcp/servers",
        &alice(),
        Some(&create_body),
    );
    assert_eq!(status, 201, "{body}");

    let entries = inventory(server.port, &alice());
    let apiweb = entries
        .iter()
        .find(|entry| entry["name"] == "apiweb")
        .expect("apiweb in inventory");
    assert_eq!(apiweb["managedBy"], "api", "{apiweb}");
    assert_eq!(apiweb["status"], "disabled", "{apiweb}");
    let opweb = entries
        .iter()
        .find(|entry| entry["name"] == "opweb")
        .expect("opweb in inventory");
    assert!(
        opweb.get("managedBy").is_none(),
        "operator rows omit managedBy: {opweb}"
    );
    assert!(
        !serde_json::to_string(&entries).unwrap().contains(MARKER),
        "credential leaked into inventory"
    );
}

#[test]
fn operator_create_is_409_when_any_owner_holds_the_name() {
    // #103: operator-name reservation is bidirectional. Bob (a non-admin)
    // creates a user-owned server over the real per-user route; the admin
    // create path must then refuse the name with the same fixed 409 for
    // every owner.
    let server = start("reservation", true, json!([]));
    let user_create = json!({"name": "shared-name", "url": "https://example.com/mcp"}).to_string();
    let (status, _, payload) = request(
        server.port,
        "POST",
        "/api/mcp/user-servers",
        &basic("bob", "bob-password"),
        Some(&user_create),
    );
    assert_eq!(status, 201, "{payload}");
    let create = json!({
        "name": "shared-name",
        "description": "must be refused",
        "transport": "url",
        "url": server.api_url.as_str()
    })
    .to_string();
    let (status, _, payload) = request(
        server.port,
        "POST",
        "/api/mcp/servers",
        &alice(),
        Some(&create),
    );
    assert_eq!(status, 409, "{payload}");
    let body = json_body(&payload);
    assert_eq!(body["_tag"], "Conflict", "{body}");
    assert_eq!(body["message"], "MCP server already exists", "{body}");
    // No foreign owner or config is revealed in the conflict response.
    assert!(!payload.contains("bob"), "{payload}");
}

#[test]
fn kill_switch_403_wins_over_body_parsing_on_the_wire() {
    let server = start_with_user_servers("kill-switch-http", false);
    for body in [
        "not json at all",
        r#"{"name":"x","url":"https://example.com/mcp"}"#,
    ] {
        let (status, _, payload) = request(
            server.port,
            "POST",
            "/api/mcp/user-servers",
            &alice(),
            Some(body),
        );
        assert_eq!(status, 403, "{body}: {payload}");
        let parsed = json_body(&payload);
        assert_eq!(parsed["_tag"], "UserServersDisabled", "{parsed}");
    }
}

#[test]
fn wrong_method_on_a_known_route_is_405_not_a_body_error() {
    let server = start("method-405", true, json!([]));
    // PUT is not a collection method; the malformed body must not turn the
    // method mismatch into a 400 from JSON parsing.
    let (status, _, payload) = request(
        server.port,
        "PUT",
        "/api/mcp/user-servers",
        &alice(),
        Some("not json"),
    );
    assert_eq!(status, 405, "{payload}");
    assert_eq!(json_body(&payload)["_tag"], "MethodNotAllowed");
}
