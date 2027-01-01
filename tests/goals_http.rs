//! Slash-command API and verified goal state over HTTP (issue #42).
//! Local fixtures only: fake provider, temp config/DB, local sandbox, basic
//! auth. A command must never reach the model or be executable by a non-owner.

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

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hans-goals-http-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ))
}

fn config(dir: &Path) -> Config {
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "admin", "passwordHash": hash_password("admin-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {
            "runtime": "local",
            "dataDir": dir.join("sandboxes"),
            "uidBase": 28_000,
            "commandTimeoutMs": 10_000,
            "maxOutputBytes": 65_536,
            "codeTimeoutMs": 5_000,
            "codeMaxOutputBytes": 65_536,
            "codeMaxHeapBytes": 33_554_432
        },
        "provider": {"type": "fake", "script": [{"content": "done"}]},
        "agent": {"maxSteps": 4, "historyMessages": 20},
        "limits": {"messagesPerMinute": 1000}
    });
    validate_config(&input, "goals-http-test").unwrap()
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

fn session(server: &TestServer, auth: &str) -> String {
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        auth,
        Some(&json!({"agent": "general"}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    json_body(&body)["id"].as_str().unwrap().to_string()
}

fn command(
    server: &TestServer,
    auth: &str,
    id: &str,
    name: &str,
    arguments: &str,
) -> (u16, String) {
    request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/command"),
        auth,
        Some(&json!({"command": name, "arguments": arguments}).to_string()),
    )
}

fn detail(server: &TestServer, auth: &str, id: &str) -> Value {
    let (status, body) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}"),
        auth,
        None,
    );
    assert_eq!(status, 200, "{body}");
    json_body(&body)
}

fn goal_event(body: &str) -> Value {
    events(body)
        .into_iter()
        .find(|event| event["type"] == "goal")
        .map(|event| event["goal"].clone())
        .unwrap_or_else(|| panic!("no goal event: {body}"))
}

#[test]
fn command_sets_a_goal_visible_in_detail_and_transcript() {
    let dir = temp_dir("set");
    let server = start(config(&dir));
    let admin = basic("admin", "admin-password");
    let id = session(&server, &admin);

    let (status, body) = command(&server, &admin, &id, "goal", "ship v0.6.0");
    assert_eq!(status, 200, "{body}");
    let goal = goal_event(&body);
    assert_eq!(goal["text"], "ship v0.6.0");
    assert_eq!(goal["status"], "active");
    assert_eq!(goal["verify"], Value::Null);
    assert_eq!(goal["lastCheck"], Value::Null);
    assert!(events(&body).iter().any(|event| event["type"] == "done"));

    let detail = detail(&server, &admin, &id);
    assert_eq!(detail["goal"], goal, "{detail}");
    let roles = detail["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|message| message["role"].as_str().unwrap_or(""))
        .collect::<Vec<_>>();
    assert!(roles.contains(&"command"), "{roles:?}");
    assert!(roles.contains(&"note"), "{roles:?}");
}

#[test]
fn pause_resume_and_clear_change_state() {
    let dir = temp_dir("states");
    let server = start(config(&dir));
    let admin = basic("admin", "admin-password");
    let id = session(&server, &admin);
    assert_eq!(
        goal_event(&command(&server, &admin, &id, "goal", "ship it").1)["status"],
        "active"
    );

    let (status, body) = command(&server, &admin, &id, "goal", "pause");
    assert_eq!(status, 200, "{body}");
    assert_eq!(goal_event(&body)["status"], "paused");
    assert_eq!(detail(&server, &admin, &id)["goal"]["status"], "paused");

    let (status, body) = command(&server, &admin, &id, "goal", "resume");
    assert_eq!(status, 200, "{body}");
    assert_eq!(goal_event(&body)["status"], "active");
    assert_eq!(detail(&server, &admin, &id)["goal"]["status"], "active");

    // A status query is a note, not a state change.
    let (status, body) = command(&server, &admin, &id, "goal", "status");
    assert_eq!(status, 200, "{body}");
    assert!(!events(&body).iter().any(|event| event["type"] == "goal"));
    assert_eq!(detail(&server, &admin, &id)["goal"]["status"], "active");

    let (status, body) = command(&server, &admin, &id, "goal", "clear");
    assert_eq!(status, 200, "{body}");
    assert_eq!(goal_event(&body), Value::Null);
    assert_eq!(detail(&server, &admin, &id)["goal"], Value::Null);
}

#[test]
fn passing_verification_marks_the_goal_verified() {
    let dir = temp_dir("verify-ok");
    let server = start(config(&dir));
    let admin = basic("admin", "admin-password");
    let id = session(&server, &admin);
    command(&server, &admin, &id, "goal", "ship v0.6.0");

    let (status, body) = command(&server, &admin, &id, "goal", "verify true");
    assert_eq!(status, 200, "{body}");
    assert_eq!(goal_event(&body)["verify"], "true");
    assert_eq!(goal_event(&body)["status"], "active");

    let (status, body) = command(&server, &admin, &id, "goal", "verify");
    assert_eq!(status, 200, "{body}");
    let goal = goal_event(&body);
    assert_eq!(goal["status"], "verified");
    assert_eq!(goal["lastCheck"]["ok"], true);
    assert_eq!(goal["lastCheck"]["code"], 0);
    assert_eq!(detail(&server, &admin, &id)["goal"], goal);
}

#[test]
fn failing_verification_pauses_the_goal() {
    let dir = temp_dir("verify-fail");
    let server = start(config(&dir));
    let admin = basic("admin", "admin-password");
    let id = session(&server, &admin);
    command(&server, &admin, &id, "goal", "ship v0.6.0");
    command(&server, &admin, &id, "goal", "verify false");

    let (status, body) = command(&server, &admin, &id, "goal", "verify");
    assert_eq!(status, 200, "{body}");
    let goal = goal_event(&body);
    assert_eq!(goal["status"], "paused");
    assert_eq!(goal["lastCheck"]["ok"], false);
    assert_ne!(goal["lastCheck"]["code"], 0);
    assert_eq!(detail(&server, &admin, &id)["goal"], goal);
}

#[test]
fn a_second_user_cannot_command_the_owners_session() {
    let dir = temp_dir("non-owner");
    let server = start(config(&dir));
    let admin = basic("admin", "admin-password");
    let bob = basic("bob", "bob-password");
    let id = session(&server, &admin);
    command(&server, &admin, &id, "goal", "owner only");

    let (status, body) = command(&server, &bob, &id, "goal", "hijack");
    assert!(status == 403 || status == 404, "{status}: {body}");
    let goal = detail(&server, &admin, &id)["goal"].clone();
    assert_eq!(goal["text"], "owner only");
    assert_eq!(goal["status"], "active");
}

#[test]
fn messages_endpoint_treats_slash_goal_as_plain_text() {
    let dir = temp_dir("messages");
    let server = start(config(&dir));
    let admin = basic("admin", "admin-password");
    let id = session(&server, &admin);

    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/messages"),
        &admin,
        Some(&json!({"content": "/goal hijack"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let events = events(&body);
    assert!(events.iter().any(|event| event["type"] == "user"));
    assert!(!events.iter().any(|event| event["type"] == "goal"));
    let detail = detail(&server, &admin, &id);
    assert_eq!(detail["goal"], Value::Null, "{detail}");
    assert!(!detail["messages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|message| message["role"] == "command"));
}

#[test]
fn a_successful_turn_automatically_verifies_the_goal() {
    let dir = temp_dir("auto");
    let server = start(config(&dir));
    let admin = basic("admin", "admin-password");
    let id_ok = session(&server, &admin);
    command(&server, &admin, &id_ok, "goal", "finish the release");
    command(&server, &admin, &id_ok, "goal", "verify true");

    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id_ok}/messages"),
        &admin,
        Some(&json!({"content": "continue"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let goal = goal_event(&body);
    assert_eq!(goal["status"], "verified");
    assert_eq!(goal["lastCheck"]["ok"], true);
    // The after-turn verification frame precedes the single terminal frame,
    // so a client that stops at `done` has already seen the goal update.
    let events = events(&body);
    let goal_at = events
        .iter()
        .position(|event| event["type"] == "goal")
        .unwrap();
    let done_at: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(|(_, event)| event["type"] == "done")
        .map(|(index, _)| index)
        .collect();
    assert_eq!(done_at.len(), 1, "exactly one done: {events:?}");
    assert!(goal_at < done_at[0], "goal before done: {events:?}");

    let id_fail = session(&server, &admin);
    command(&server, &admin, &id_fail, "goal", "finish the release");
    command(&server, &admin, &id_fail, "goal", "verify false");
    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id_fail}/messages"),
        &admin,
        Some(&json!({"content": "continue"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let goal = goal_event(&body);
    assert_eq!(goal["status"], "paused");
    assert_eq!(goal["lastCheck"]["ok"], false);
}

#[test]
fn unknown_command_is_rejected_without_a_transcript_entry() {
    let dir = temp_dir("unknown");
    let server = start(config(&dir));
    let admin = basic("admin", "admin-password");
    let id = session(&server, &admin);
    let before = detail(&server, &admin, &id)["messages"].clone();

    let (status, body) = command(&server, &admin, &id, "bogus", "");
    assert_eq!(status, 400, "{body}");
    assert_eq!(
        json_body(&body)["message"],
        "unknown command: /bogus (known: /automation, /function, /help, /goal)"
    );

    let (status, body) = command(&server, &admin, &id, "", "");
    assert_eq!(status, 400, "{body}");
    assert_eq!(detail(&server, &admin, &id)["messages"], before);
}

#[test]
fn corrupt_goal_state_is_a_500_for_the_owner_not_a_masked_null() {
    let dir = temp_dir("corrupt");
    let server = start(config(&dir));
    let admin = basic("admin", "admin-password");
    let id = session(&server, &admin);

    // A plaintext JSON row is not valid state in an encrypted database: a
    // database writer must not be able to forge a verified goal.
    let conn = rusqlite::Connection::open(dir.join("hans.db")).unwrap();
    conn.busy_timeout(Duration::from_secs(5)).unwrap();
    conn.execute(
        "INSERT INTO session_plugin_state (session_id, plugin, owner, state, updated_at)
         VALUES (?1, 'goal', 'admin', '{\"status\":\"verified\",\"verify\":\"true\"}', 1)",
        rusqlite::params![id],
    )
    .unwrap();
    let (status, body) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}"),
        &admin,
        None,
    );
    assert_eq!(status, 500, "{body}");

    // Null keeps meaning "no goal": without the row the field is explicit null.
    conn.execute(
        "DELETE FROM session_plugin_state WHERE session_id = ?1",
        rusqlite::params![id],
    )
    .unwrap();
    assert_eq!(detail(&server, &admin, &id)["goal"], Value::Null);
}

#[path = "support/durable_goal_cases.rs"]
mod durable_goal_cases;
