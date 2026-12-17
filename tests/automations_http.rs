//! Automation HTTP API and slash command: fail-closed switch, owner scope and
//! pending delivery count. Local fixtures only.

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

fn config(dir: &Path, enabled: bool) -> Config {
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
            "uidBase": 30_000,
            "commandTimeoutMs": 10_000,
            "codeTimeoutMs": 5_000,
            "codeMaxOutputBytes": 65_536,
            "codeMaxHeapBytes": 33_554_432
        },
        "provider": {"type": "fake", "script": [{"content": "done"}]},
        "agent": {"maxSteps": 2, "historyMessages": 10},
        "limits": {"messagesPerMinute": 1000, "loginPerMinute": 1000, "toolCallsPerMinute": 1000},
        "automations": {"enabled": enabled},
    });
    validate_config(&input, "automations-http-test").unwrap()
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
    let payload = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or(text);
    (status, payload)
}

fn json_body(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

fn sse_events(text: &str) -> Vec<Value> {
    text.lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn create_body(session_id: &str) -> String {
    json!({
        "name": "reminder",
        "trigger": {"type": "at", "at": "2099-01-01T00:00:00Z"},
        "action": {"type": "prompt", "prompt": "secret reminder"},
        "sessionId": session_id,
    })
    .to_string()
}

#[test]
fn disabled_feature_has_no_api_and_no_slash_command() {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!(
        "hans-automation-off-{}-{suffix}",
        std::process::id()
    ));
    let server = start(config(&dir, false));
    let admin = basic("admin", "admin-password");
    let (status, body) = request(server.port, "GET", "/api/automations", &admin, None);
    assert_eq!(status, 403);
    // #72: distinct stable code, not a generic authz 403.
    assert_eq!(json_body(&body)["_tag"], "AutomationsDisabled");
    let (status, body) = request(server.port, "POST", "/api/automations", &admin, Some("{}"));
    assert_eq!(status, 403);
    assert_eq!(json_body(&body)["_tag"], "AutomationsDisabled");

    // A session is still available; its command reports the disabled gate.
    let (_, body) = request(server.port, "POST", "/api/sessions", &admin, Some("{}"));
    let session_id = json_body(&body)["id"].as_str().unwrap().to_string();
    let command = json!({"command": "automation", "arguments": "list"}).to_string();
    let (_, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{session_id}/command"),
        &admin,
        Some(&command),
    );
    assert!(sse_events(&body)
        .iter()
        .any(|event| event["type"] == "error"
            && event["message"].as_str().unwrap_or("").contains("disabled")));
}

#[test]
fn automations_are_owner_scoped_and_reported_on_sessions() {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!(
        "hans-automation-on-{}-{suffix}",
        std::process::id()
    ));
    let server = start(config(&dir, true));
    let admin = basic("admin", "admin-password");
    let bob = basic("bob", "bob-password");
    let (status, body) = request(server.port, "POST", "/api/sessions", &admin, Some("{}"));
    assert_eq!(status, 201);
    let session_id = json_body(&body)["id"].as_str().unwrap().to_string();

    let (status, body) = request(
        server.port,
        "POST",
        "/api/automations",
        &admin,
        Some(&create_body(&session_id)),
    );
    assert_eq!(status, 201, "{body}");
    let id = json_body(&body)["id"].as_str().unwrap().to_string();

    let (status, body) = request(server.port, "GET", "/api/automations", &admin, None);
    assert_eq!(status, 200);
    assert_eq!(json_body(&body)["data"].as_array().unwrap().len(), 1);
    let (status, body) = request(server.port, "GET", "/api/automations", &bob, None);
    assert_eq!(status, 200);
    assert!(json_body(&body)["data"].as_array().unwrap().is_empty());

    for (method, path) in [
        ("GET", format!("/api/automations/{id}")),
        ("POST", format!("/api/automations/{id}/pause")),
        ("POST", format!("/api/automations/{id}/resume")),
        ("POST", format!("/api/automations/{id}/run")),
        ("DELETE", format!("/api/automations/{id}")),
    ] {
        let (status, _) = request(server.port, method, &path, &bob, None);
        assert_eq!(status, 404, "{method} {path} must not reveal a foreign id");
    }

    let (status, _) = request(
        server.port,
        "POST",
        &format!("/api/automations/{id}/pause"),
        &admin,
        None,
    );
    assert_eq!(status, 200);
    let (_, body) = request(
        server.port,
        "GET",
        &format!("/api/automations/{id}"),
        &admin,
        None,
    );
    assert_eq!(json_body(&body)["status"], "paused");
    let (status, _) = request(
        server.port,
        "POST",
        &format!("/api/automations/{id}/resume"),
        &admin,
        None,
    );
    assert_eq!(status, 200);

    // A manual run queues one deterministic inbox delivery.
    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/automations/{id}/run"),
        &admin,
        None,
    );
    assert_eq!(status, 200, "{body}");
    let (_, body) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{session_id}"),
        &admin,
        None,
    );
    assert_eq!(json_body(&body)["pendingAutomations"], 1);
    let (_, body) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{session_id}"),
        &bob,
        None,
    );
    assert!(json_body(&body).get("pendingAutomations").is_none());

    let (status, _) = request(
        server.port,
        "DELETE",
        &format!("/api/automations/{id}"),
        &admin,
        None,
    );
    assert_eq!(status, 200);
    let (status, _) = request(
        server.port,
        "GET",
        &format!("/api/automations/{id}"),
        &admin,
        None,
    );
    assert_eq!(status, 404);
}

#[test]
fn slash_command_manages_automations_without_client_changes() {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!(
        "hans-automation-slash-{}-{suffix}",
        std::process::id()
    ));
    let server = start(config(&dir, true));
    let admin = basic("admin", "admin-password");
    let (_, body) = request(server.port, "POST", "/api/sessions", &admin, Some("{}"));
    let session_id = json_body(&body)["id"].as_str().unwrap().to_string();
    let path = format!("/api/sessions/{session_id}/command");

    let create = json!({
        "command": "automation",
        "arguments": format!("create {}", create_body(&session_id)),
    })
    .to_string();
    let (status, body) = request(server.port, "POST", &path, &admin, Some(&create));
    assert_eq!(status, 200);
    let notes = sse_events(&body);
    assert!(notes.iter().any(|event| event["type"] == "note"
        && event["message"]["content"]
            .as_str()
            .unwrap_or("")
            .contains("created aut_")));

    let id = notes
        .iter()
        .find(|event| event["type"] == "note")
        .and_then(|event| event["message"]["content"].as_str())
        .and_then(|text| text.split_whitespace().nth(1))
        .unwrap()
        .to_string();
    for action in ["list".to_string(), format!("status {id}")] {
        let command = json!({"command": "automation", "arguments": action}).to_string();
        let (status, body) = request(server.port, "POST", &path, &admin, Some(&command));
        assert_eq!(status, 200);
        assert!(sse_events(&body)
            .iter()
            .any(|event| event["type"] == "note"));
    }
    let invalid = json!({"command": "automation", "arguments": "nope"}).to_string();
    let (_, body) = request(server.port, "POST", &path, &admin, Some(&invalid));
    assert!(sse_events(&body)
        .iter()
        .any(|event| event["type"] == "error"
            && event["message"]
                .as_str()
                .unwrap_or("")
                .contains("unknown /automation action")));
}

#[test]
fn runs_route_over_http_validates_limit_and_owner_scope() {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!(
        "hans-automation-runs-http-{}-{suffix}",
        std::process::id()
    ));
    let server = start(config(&dir, true));
    let admin = basic("admin", "admin-password");
    let bob = basic("bob", "bob-password");
    let (_, body) = request(server.port, "POST", "/api/sessions", &admin, Some("{}"));
    let session_id = json_body(&body)["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        server.port,
        "POST",
        "/api/automations",
        &admin,
        Some(&create_body(&session_id)),
    );
    assert_eq!(status, 201, "{body}");
    let id = json_body(&body)["id"].as_str().unwrap().to_string();
    for _ in 0..2 {
        let (status, _) = request(
            server.port,
            "POST",
            &format!("/api/automations/{id}/run"),
            &admin,
            None,
        );
        assert_eq!(status, 200);
    }

    // The query string reaches the handler through real HTTP dispatch.
    let (status, body) = request(
        server.port,
        "GET",
        &format!("/api/automations/{id}/runs?limit=1"),
        &admin,
        None,
    );
    assert_eq!(status, 200, "{body}");
    let data = json_body(&body)["data"].as_array().unwrap().clone();
    assert_eq!(data.len(), 1);
    assert_eq!(data[0]["run"], 2);
    assert_eq!(data[0]["outcome"], "done");
    assert_eq!(data[0]["messageId"], format!("msg_aut_{id}_2"));

    let (status, _) = request(
        server.port,
        "GET",
        &format!("/api/automations/{id}/runs?limit=abc"),
        &admin,
        None,
    );
    assert_eq!(status, 400);
    let (status, _) = request(
        server.port,
        "GET",
        &format!("/api/automations/{id}/runs"),
        &bob,
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = request(
        server.port,
        "GET",
        &format!("/api/automations/{id}/runs?limit=999"),
        &admin,
        None,
    );
    assert_eq!(status, 200);
}

#[test]
fn patch_updates_in_place_and_keeps_untouched_fields() {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!(
        "hans-automation-patch-{}-{suffix}",
        std::process::id()
    ));
    let server = start(config(&dir, true));
    let admin = basic("admin", "admin-password");
    let bob = basic("bob", "bob-password");
    let (status, body) = request(server.port, "POST", "/api/sessions", &admin, Some("{}"));
    assert_eq!(status, 201);
    let session_id = json_body(&body)["id"].as_str().unwrap().to_string();

    let create = json!({
        "name": "reminder",
        "trigger": {"type": "at", "at": "2099-01-01T00:00:00Z"},
        "action": {"type": "prompt", "prompt": "secret reminder"},
        "sessionId": session_id,
        "expires": "2099-02-01T00:00:00Z",
    })
    .to_string();
    let (status, body) = request(
        server.port,
        "POST",
        "/api/automations",
        &admin,
        Some(&create),
    );
    assert_eq!(status, 201, "{body}");
    let created = json_body(&body);
    let id = created["id"].as_str().unwrap().to_string();
    let expires_at = created["expiresAt"].clone();
    assert!(!expires_at.is_null());

    // A partial update keeps trigger, action, tz and expiresAt.
    let (status, body) = request(
        server.port,
        "PATCH",
        &format!("/api/automations/{id}"),
        &admin,
        Some(&json!({"name": "renamed"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let patched = json_body(&body);
    assert_eq!(patched["id"], id.as_str());
    assert_eq!(patched["name"], "renamed");
    assert_eq!(patched["trigger"], created["trigger"]);
    assert_eq!(patched["action"], created["action"]);
    assert_eq!(patched["tz"], created["tz"]);
    assert_eq!(patched["expiresAt"], expires_at);
    assert_eq!(patched["nextDueAt"], created["nextDueAt"]);

    // Foreign ids stay a fixed 404, before any body validation.
    let (status, _) = request(
        server.port,
        "PATCH",
        &format!("/api/automations/{id}"),
        &bob,
        Some(&json!({"name": "stolen"}).to_string()),
    );
    assert_eq!(status, 404);

    // Unknown and invalid fields answer 400 and change nothing.
    for bad in [
        json!({"sessionId": session_id}),
        json!({"status": "paused"}),
        json!({"trigger": {"type": "every", "seconds": 0}}),
        json!({"name": ""}),
    ] {
        let (status, _) = request(
            server.port,
            "PATCH",
            &format!("/api/automations/{id}"),
            &admin,
            Some(&bad.to_string()),
        );
        assert_eq!(status, 400, "{bad}");
    }
    let (_, body) = request(
        server.port,
        "GET",
        &format!("/api/automations/{id}"),
        &admin,
        None,
    );
    assert_eq!(json_body(&body)["name"], "renamed");

    // A trigger change reschedules the row.
    let (status, body) = request(
        server.port,
        "PATCH",
        &format!("/api/automations/{id}"),
        &admin,
        Some(&json!({"trigger": {"type": "every", "seconds": 3600}}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    assert_ne!(json_body(&body)["nextDueAt"], created["nextDueAt"]);
}
