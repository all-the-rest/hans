//! Issue #19: agent policy and owner-scoped session API — search, interrupt, rename.
//! All fixtures are local; no credentials, network or external data.

use base64::Engine;
use hans::agents::{find, READ_TOOLS};
use hans::auth::hash_password;
use hans::config::{validate_config, Config};
use hans::db::{now_ms, Store};
use hans::http::{bind, serve_listener, App};
use hans::tools::{tool_definitions, tool_definitions_for};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    store: Arc<Store>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn config(dir: &Path, script: Value) -> Config {
    let alice = hash_password("alice-password").unwrap();
    let bob = hash_password("bob-password").unwrap();
    validate_config(
        &json!({
            "secret": "0123456789abcdef0123456789abcdef",
            "host": "127.0.0.1",
            "port": 8787,
            "db": dir.join("hans.db"),
            "users": [
                {"username": "alice", "passwordHash": alice, "role": "admin"},
                {"username": "bob", "passwordHash": bob, "role": "user"}
            ],
            "sandbox": {
                "runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 23000,
                "commandTimeoutMs": 10_000, "maxOutputBytes": 65_536,
                "codeTimeoutMs": 5_000, "codeMaxOutputBytes": 65_536,
                "codeMaxHeapBytes": 33_554_432
            },
            "provider": {"type": "fake", "script": script},
            "agent": {"maxSteps": 5, "historyMessages": 20}
        }),
        "parity-test",
    )
    .unwrap()
}

fn start(name: &str, script: Value) -> TestServer {
    let dir = std::env::temp_dir().join(format!(
        "hans-parity-http-{name}-{}-{}",
        std::process::id(),
        now_ms()
    ));
    let app = App::create(config(&dir, script), &mut |_| {}).unwrap();
    let store = app.store.clone();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || serve_listener(app, listener, flag));
    TestServer {
        port,
        shutdown,
        store,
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
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body}",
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
    (
        status,
        text.split_once("\r\n\r\n")
            .map(|(_, body)| body.to_string())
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

fn session_ids(body: &str) -> Vec<String> {
    json_body(body)["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| row["id"].as_str())
        .map(str::to_string)
        .collect()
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

#[test]
fn agent_policy_offers_search_tools_to_planners_but_no_write_or_rename() {
    assert_eq!(
        tool_definitions().len(),
        14,
        "10 base schemas plus app_bundle, question, document, mcp_config_propose and conditional task"
    );
    assert_eq!(find("general").unwrap().tools.len(), 11);
    assert_eq!(find("build").unwrap().tools.len(), 11);
    assert_eq!(READ_TOOLS.len(), 4);
    let names: Vec<String> = tool_definitions_for(READ_TOOLS, false)
        .iter()
        .filter_map(|tool| tool["function"]["name"].as_str())
        .map(str::to_string)
        .collect();
    assert!(
        names.iter().any(|name| name == "glob") && names.iter().any(|name| name == "grep"),
        "{names:?}"
    );
    for forbidden in [
        "shell",
        "write_file",
        "edit_file",
        "code",
        "rename_session",
        "ui",
        "app_bundle",
        "document",
        "mcp_config_propose",
    ] {
        assert!(
            !names.iter().any(|name| name == forbidden),
            "plan must not get {forbidden}"
        );
    }
    for id in ["general", "build"] {
        let tools = find(id).unwrap().tools;
        // App helpers are appended by tool_definitions_for_agent and gated by
        // app_tool_allowed(spec); they are intentionally not in the registry's
        // static tool list (tools.rs unit tests cover their schemas).
        for expected in ["glob", "grep", "edit_file", "rename_session"] {
            assert!(tools.contains(&expected), "{id} must get {expected}");
        }
    }
    assert!(!find("plan").unwrap().tools.contains(&"rename_session"));
}

#[test]
fn session_search_filters_only_the_authenticated_users_sessions() {
    let server = start("search", json!([]));
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let parent = session(&server, &alice, "alpha report");
    session(&server, &alice, "beta report");
    let child = server
        .store
        .create_agent_session("alice", "alpha child", "build", Some(&parent))
        .unwrap();
    let foreign = session(&server, &bob, "alpha secret");

    let (_, body) = request(
        server.port,
        "GET",
        "/api/sessions?search=alpha",
        &alice,
        None,
    );
    let ids = session_ids(&body);
    assert!(ids.contains(&parent) && ids.contains(&child.id), "{ids:?}");
    assert!(!ids.contains(&foreign), "{ids:?}");

    let (_, body) = request(server.port, "GET", "/api/sessions?search=ALPHA", &bob, None);
    assert_eq!(session_ids(&body), vec![foreign.clone()]);

    let path = format!("/api/sessions?parentID={parent}");
    let (_, body) = request(server.port, "GET", &path, &alice, None);
    assert_eq!(session_ids(&body), vec![child.id.clone()]);
    let (_, body) = request(server.port, "GET", &path, &bob, None);
    assert!(
        json_body(&body)["data"].as_array().unwrap().is_empty(),
        "foreign parent reveals nothing"
    );
    let path = format!("/api/sessions?parentID={foreign}");
    let (_, body) = request(server.port, "GET", &path, &alice, None);
    assert!(json_body(&body)["data"].as_array().unwrap().is_empty());
}

#[test]
fn interrupt_is_owner_scoped_and_stops_a_running_turn() {
    let server = start(
        "interrupt",
        json!([{"tool": "shell",
        "args": {"command": "sleep 10; echo late"}}, {"content": "should not run"}]),
    );
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let id = session(&server, &alice, "long turn");
    let (status, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/interrupt"),
        &bob,
        None,
    );
    assert_eq!(status, 404, "bob must not interrupt alice's turn");

    let mut stream = BufReader::new({
        let mut socket = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let body = json!({"content": "run it"}).to_string();
        let request = format!(
            "POST /api/sessions/{id}/messages HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: {alice}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len());
        socket.write_all(request.as_bytes()).unwrap();
        socket
    });
    let mut line = String::new();
    let mut saw_call = false;
    while stream.read_line(&mut line).unwrap_or(0) > 0 {
        if line.contains("\"type\":\"tool_call\"") {
            saw_call = true;
            break;
        }
        line.clear();
    }
    assert!(
        saw_call,
        "the scripted shell call must start before interrupt"
    );

    let started = Instant::now();
    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/interrupt"),
        &alice,
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["interrupted"], true, "{body}");
    let mut rest = String::new();
    stream.read_to_string(&mut rest).unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "sleep 10 must be cancelled"
    );
    let all = format!("{line}{rest}");
    let emitted = events(&all);
    assert!(
        emitted.iter().any(|event| event["type"] == "tool_result"),
        "{all}"
    );
    assert!(
        !emitted
            .iter()
            .any(|event| event["type"] == "assistant"
                && event["message"]["content"] == "should not run"),
        "{all}"
    );
    assert!(
        !emitted.iter().any(|event| event["type"] == "done"),
        "{all}"
    );
}

#[test]
fn rename_session_tool_changes_only_the_owners_title_and_planners_cannot_call_it() {
    let server = start(
        "rename",
        json!([
            {"tool": "rename_session", "args": {"title": "renamed by tool"}},
            {"content": "done"}
        ]),
    );
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let id = session(&server, &alice, "original");
    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/messages"),
        &alice,
        Some(&json!({"content": "rename it"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let result = events(&body)
        .into_iter()
        .find(|event| event["type"] == "tool_result")
        .unwrap();
    assert_eq!(result["ok"], true, "{result}");
    let (_, body) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}"),
        &alice,
        None,
    );
    assert_eq!(json_body(&body)["title"], "renamed by tool", "{body}");
    let (status, _) = request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{id}"),
        &bob,
        Some(&json!({"title": "stolen"}).to_string()),
    );
    assert_eq!(status, 404, "bob must not rename alice's session");

    let planner = start(
        "rename-plan",
        json!([
            {"tool": "rename_session", "args": {"title": "hijacked"}},
            {"tool": "glob", "args": {"pattern": "*.rs"}},
            {"content": "plan done"}
        ]),
    );
    let (_, body) = request(
        planner.port,
        "POST",
        "/api/sessions",
        &alice,
        Some(&json!({"agent": "plan", "title": ""}).to_string()),
    );
    let plan_id = json_body(&body)["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        planner.port,
        "POST",
        &format!("/api/sessions/{plan_id}/messages"),
        &alice,
        Some(&json!({"content": "try rename"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let results: Vec<Value> = events(&body)
        .into_iter()
        .filter(|event| event["type"] == "tool_result")
        .collect();
    assert_eq!(results.len(), 2, "{results:?}");
    assert_eq!(results[0]["ok"], false);
    assert!(results[0]["output"]
        .as_str()
        .unwrap()
        .contains("not available to the plan agent"));
    assert_eq!(results[1]["ok"], true, "plan keeps read-only glob");
    let (_, body) = request(
        planner.port,
        "GET",
        &format!("/api/sessions/{plan_id}"),
        &alice,
        None,
    );
    assert_eq!(
        json_body(&body)["title"],
        "try rename",
        "title only from the user message"
    );
}
