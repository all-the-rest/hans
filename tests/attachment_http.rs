//! Issue #89: session-bound client attachment control plane over HTTP.
//! Fixtures use test-only password hashes; no real provider or sandbox is used.

use base64::Engine;
use hans::attachment::{AttachmentRegistry, DISCONNECT_GRACE_MS, MAX_RESULT_BYTES};
use hans::config::{validate_config, Config};
use hans::db::Store;
use hans::events::EventBus;
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, Default)]
struct Options {
    sharing_enabled: bool,
    allow_public: bool,
    idle_ttl_seconds: Option<u64>,
}

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
    store: Arc<Store>,
    attachments: Arc<AttachmentRegistry>,
    events: Arc<EventBus>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hans-attachment-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ))
}

// Test-only low-cost scrypt verifiers (cost 16) with the exact production
// hash format; avoids ~90s of repeated scrypt work in this HTTP-heavy suite.
const ALICE_HASH: &str = "scrypt$16$test-salt-alice$PD5g5MXSF24JN7QKJ19OriT_q48tuOyOVOYeaCgJSPU";
const BOB_HASH: &str = "scrypt$16$test-salt-bob$7MCNcKUH6fd9hirS3dcnN7BLQKuDS0_Fol-aTFHalqQ";
const CAROL_HASH: &str = "scrypt$16$test-salt-carol$IUNgp-dmIp_ki85qm76sq8WvtRQsmLpYSyQBAjObF8k";

fn config_value(dir: &Path, options: Options) -> Value {
    let hash = |name: &str| match name {
        "alice" => ALICE_HASH.to_string(),
        "bob" => BOB_HASH.to_string(),
        _ => CAROL_HASH.to_string(),
    };
    let mut value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "port": 8787,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash("alice"), "role": "admin"},
            {"username": "bob", "passwordHash": hash("bob"), "role": "user"},
            {"username": "carol", "passwordHash": hash("carol"), "role": "user"}
        ],
        "sandbox": {
            "runtime": "local",
            "dataDir": dir.join("sandboxes"),
            "uidBase": 23000,
            "commandTimeoutMs": 10000,
            "maxOutputBytes": 65536,
            "codeTimeoutMs": 5000,
            "codeMaxOutputBytes": 65536,
            "codeMaxHeapBytes": 33554432
        },
        "provider": {"type": "fake"},
        "agent": {"maxSteps": 4, "historyMessages": 20},
        "limits": {
            "loginPerMinute": 10000,
            "messagesPerMinute": 10000,
            "toolCallsPerMinute": 10000
        },
        "sharing": {
            "enabled": options.sharing_enabled,
            "allowPublic": options.allow_public,
            "allowedUsers": ["bob", "carol"]
        }
    });
    if let Some(ttl) = options.idle_ttl_seconds {
        value["attachments"] = json!({"idleTtlSeconds": ttl});
    }
    value
}

fn config(dir: &Path, options: Options) -> Config {
    validate_config(&config_value(dir, options), "test").unwrap()
}

fn start(name: &str, options: Options) -> TestServer {
    let dir = temp_dir(name);
    let app = App::create(config(&dir, options), &mut |_| {}).unwrap();
    let store = app.store.clone();
    let attachments = app.attachments.clone();
    let events = app.events.clone();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || serve_listener(app, listener, flag));
    TestServer {
        port,
        shutdown,
        dir,
        store,
        attachments,
        events,
    }
}

fn basic(user: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{user}-password"))
    )
}

fn request(
    port: u16,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let body = body.unwrap_or("");
    let mut text = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(auth) = auth {
        text.push_str(&format!("Authorization: {auth}\r\n"));
    }
    text.push_str("\r\n");
    text.push_str(body);
    stream.write_all(text.as_bytes()).unwrap();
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

fn create(port: u16, auth: &str, title: &str) -> String {
    let (status, body) = request(
        port,
        "POST",
        "/api/sessions",
        Some(auth),
        Some(&json!({"title": title}).to_string()),
    );
    assert_eq!(status, 201);
    json_body(&body)["id"].as_str().unwrap().to_string()
}

fn attach(
    port: u16,
    auth: &str,
    session_id: &str,
    surface: &str,
    version: i64,
    capabilities: Value,
) -> (u16, Value) {
    let (status, body) = request(
        port,
        "POST",
        &format!("/api/sessions/{session_id}/attachments"),
        Some(auth),
        Some(
            &json!({"surface": surface, "version": version, "capabilities": capabilities})
                .to_string(),
        ),
    );
    (status, json_body(&body))
}

fn grant(port: u16, auth: &str, id: &str, target: &str) {
    let (status, _) = request(
        port,
        "POST",
        &format!("/api/sessions/{id}/shares"),
        Some(auth),
        Some(&json!({"username": target}).to_string()),
    );
    assert_eq!(status, 200);
}

fn drain_events(bus: &EventBus, owner: &str) -> Vec<Value> {
    let subscription = bus.subscribe(owner, Some(0));
    let mut events = Vec::new();
    while let Ok(event) = subscription.rx.try_recv() {
        events.push(event.as_ref().clone());
    }
    events
}

fn event_text(events: &[Value]) -> String {
    serde_json::to_string(events).unwrap()
}

#[test]
fn config_block_is_strict_and_defaulted() {
    let dir = temp_dir("config");
    let value = config_value(&dir, Options::default());
    let config = validate_config(&value, "test").unwrap();
    assert_eq!(config.attachments.idle_ttl_seconds, 300);

    let mut value = config_value(
        &dir,
        Options {
            idle_ttl_seconds: Some(1),
            ..Options::default()
        },
    );
    let config = validate_config(&value, "test").unwrap();
    assert_eq!(config.attachments.idle_ttl_seconds, 1);
    for bad in [
        json!({"idleTtlSeconds": 0}),
        json!({"idleTtlSeconds": 3601}),
        json!({"idleTtlSeconds": "300"}),
        json!({"idleTtlSeconds": 300, "unknown": true}),
    ] {
        value["attachments"] = bad.clone();
        let error = validate_config(&value, "test").unwrap_err();
        assert!(
            error.contains("attachments"),
            "unexpected error for {bad}: {error}"
        );
    }
    value["attachments"] = json!("nope");
    assert!(validate_config(&value, "test")
        .unwrap_err()
        .contains("attachments"));
}

#[test]
fn owner_only_foreign_404_grantee_403_and_sanitized_list() {
    let server = start(
        "isolation",
        Options {
            sharing_enabled: true,
            ..Options::default()
        },
    );
    let alice = basic("alice");
    let bob = basic("bob");
    let carol = basic("carol");
    let id = create(server.port, &alice, "attachments session");

    // Invisible foreign session id: 404 on every attachment route.
    for (method, path, body) in [
        ("GET", format!("/api/sessions/{id}/attachments"), None),
        (
            "POST",
            format!("/api/sessions/{id}/attachments"),
            Some(json!({"surface": "browser", "version": 4, "capabilities": {}}).to_string()),
        ),
        (
            "DELETE",
            format!("/api/sessions/{id}/attachments/att_1"),
            None,
        ),
        (
            "GET",
            format!("/api/sessions/{id}/attachments/att_1/command"),
            None,
        ),
        (
            "POST",
            format!("/api/sessions/{id}/attachments/att_1/result"),
            Some(json!({"requestID": "atr_1", "ok": true, "result": {}}).to_string()),
        ),
    ] {
        let (status, _) = request(server.port, method, &path, Some(&bob), body.as_deref());
        assert_eq!(status, 404, "{method} {path}");
    }
    assert_eq!(
        request(
            server.port,
            "GET",
            &format!("/api/sessions/{id}/attachments"),
            None,
            None
        )
        .0,
        401
    );

    // Readable grantee can read the session but never attachment routes.
    grant(server.port, &alice, &id, "bob");
    let (status, _) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}"),
        Some(&bob),
        None,
    );
    assert_eq!(status, 200);
    for (method, path, body) in [
        ("GET", format!("/api/sessions/{id}/attachments"), None),
        (
            "POST",
            format!("/api/sessions/{id}/attachments"),
            Some(json!({"surface": "browser", "version": 4, "capabilities": {}}).to_string()),
        ),
        (
            "DELETE",
            format!("/api/sessions/{id}/attachments/att_1"),
            None,
        ),
        (
            "GET",
            format!("/api/sessions/{id}/attachments/att_1/command"),
            None,
        ),
        (
            "POST",
            format!("/api/sessions/{id}/attachments/att_1/result"),
            Some(json!({"requestID": "atr_1", "ok": true, "result": {}}).to_string()),
        ),
    ] {
        let (status, _) = request(server.port, method, &path, Some(&bob), body.as_deref());
        assert_eq!(status, 403, "grantee {method} {path}");
    }
    // Non-grantee stays 404 even with sharing enabled.
    assert_eq!(
        request(
            server.port,
            "GET",
            &format!("/api/sessions/{id}/attachments"),
            Some(&carol),
            None
        )
        .0,
        404
    );

    // Owner attach with a capability marker; the marker never appears in the
    // sanitized list or events.
    let marker = "capability-secret-9898";
    let (status, body) = attach(
        server.port,
        &alice,
        &id,
        "browser",
        4,
        json!({"feature": marker, "url": "https://user:pass@example.invalid"}),
    );
    assert_eq!(status, 200);
    assert!(body["attachmentID"].as_str().unwrap().starts_with("att_"));
    assert_eq!(body["seq"], 1);
    assert!(!body.to_string().contains(marker));
    let attached_id = body["attachmentID"].clone();

    let (status, list_body) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}/attachments"),
        Some(&alice),
        None,
    );
    assert_eq!(status, 200);
    let list = json_body(&list_body);
    let rows = list["data"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    let keys: Vec<&str> = rows[0]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    for key in &keys {
        assert!(matches!(
            *key,
            "surface" | "id" | "role" | "connected" | "lastSeen"
        ));
    }
    assert_eq!(keys.len(), 5);
    assert_eq!(rows[0]["surface"], "browser");
    assert_eq!(rows[0]["id"], attached_id);
    assert_eq!(rows[0]["role"], "controller");
    assert_eq!(rows[0]["connected"], true);
    assert!(rows[0]["lastSeen"].as_i64().unwrap() > 0);
    assert!(!list_body.contains(marker));
    let events = drain_events(&server.events, "alice");
    assert!(events.iter().any(|e| e["type"] == "attachment.attached"));
    let text = event_text(&events);
    assert!(!text.contains(marker));
    assert!(!text.contains("user:pass"));
    assert!(!text.contains("https://"));
}

#[test]
fn strict_attach_and_result_bodies() {
    let server = start("strict", Options::default());
    let alice = basic("alice");
    let id = create(server.port, &alice, "strict");
    for bad in [
        json!({}),
        json!({"surface": "browser"}),
        json!({"surface": "browser", "version": 0}),
        json!({"surface": "browser", "version": -1}),
        json!({"surface": "browser", "version": 101}),
        json!({"surface": "browser", "version": "4"}),
        json!({"surface": "bad space", "version": 4}),
        json!({"surface": "browser", "version": 4}),
        json!({"surface": "browser", "version": 4, "capabilities": "nope"}),
        json!({"surface": "browser", "version": 4, "capabilities": null}),
        json!({"surface": "browser", "version": 4, "extra": true}),
    ] {
        let (status, _) = request(
            server.port,
            "POST",
            &format!("/api/sessions/{id}/attachments"),
            Some(&alice),
            Some(&bad.to_string()),
        );
        assert_eq!(status, 400, "must reject {bad}");
    }
    let huge = json!({"surface": "browser", "version": 4, "capabilities": {"x": "y".repeat(5000)}});
    assert_eq!(
        request(
            server.port,
            "POST",
            &format!("/api/sessions/{id}/attachments"),
            Some(&alice),
            Some(&huge.to_string())
        )
        .0,
        413
    );
    // Raw padded/duplicate-key bodies over 4 KiB are rejected before parsing.
    let padded_attach = format!(
        "{{\"surface\":\"browser\",\"version\":4,\"capabilities\":{{}}}}{}",
        " ".repeat(5000)
    );
    assert_eq!(
        request(
            server.port,
            "POST",
            &format!("/api/sessions/{id}/attachments"),
            Some(&alice),
            Some(&padded_attach)
        )
        .0,
        413
    );

    let (status, body) = attach(server.port, &alice, &id, "browser", 4, json!({}));
    assert_eq!(status, 200);
    let att = body["attachmentID"].as_str().unwrap().to_string();
    let result_path = format!("/api/sessions/{id}/attachments/{att}/result");
    for bad in [
        json!({}),
        json!({"requestID": "", "ok": true, "result": {}}),
        json!({"requestID": "atr_1", "ok": "yes", "result": {}}),
        json!({"requestID": "atr_1", "ok": true}),
        json!({"requestID": "atr_1", "ok": false}),
        json!({"requestID": "atr_1", "ok": false, "error": ""}),
        json!({"requestID": "atr_1", "ok": true, "result": 1, "error": "x"}),
        json!({"requestID": "atr_1", "ok": true, "result": 1, "extra": 1}),
    ] {
        let (status, _) = request(
            server.port,
            "POST",
            &result_path,
            Some(&alice),
            Some(&bad.to_string()),
        );
        assert_eq!(status, 400, "must reject result {bad}");
    }
    let oversized = json!({
        "requestID": "atr_1",
        "ok": true,
        "result": {"data": "x".repeat(MAX_RESULT_BYTES + 1024)}
    });
    assert_eq!(
        request(
            server.port,
            "POST",
            &result_path,
            Some(&alice),
            Some(&oversized.to_string())
        )
        .0,
        413
    );
    let padded_result = format!(
        "{{\"requestID\":\"atr_1\",\"ok\":true,\"result\":{{}}}}{}",
        " ".repeat(MAX_RESULT_BYTES + 1)
    );
    assert_eq!(
        request(
            server.port,
            "POST",
            &result_path,
            Some(&alice),
            Some(&padded_result)
        )
        .0,
        413
    );
    // Unknown request ids and unknown attachment tokens are 404.
    assert_eq!(
        request(
            server.port,
            "POST",
            &result_path,
            Some(&alice),
            Some(&json!({"requestID": "atr_missing", "ok": true, "result": {}}).to_string())
        )
        .0,
        404
    );
    // Empty long-poll answers 204 quickly when timeoutMs requests it.
    assert_eq!(
        request(
            server.port,
            "GET",
            &format!("/api/sessions/{id}/attachments/{att}/command?timeoutMs=20"),
            Some(&alice),
            None
        )
        .0,
        204
    );
}

#[test]
fn replace_invalidates_old_token_and_pending_request() {
    let server = start("replace", Options::default());
    let alice = basic("alice");
    let id = create(server.port, &alice, "replace");
    let (_, first) = attach(server.port, &alice, &id, "browser", 4, json!({}));
    let old_id = first["attachmentID"].as_str().unwrap().to_string();

    // Live subscription for the control event of the old pending request.
    let live = server.events.subscribe("alice", None);
    let runner = {
        let registry = server.attachments.clone();
        let session_id = id.clone();
        std::thread::spawn(move || {
            registry.request(
                "alice",
                &session_id,
                "browser",
                "browser_open",
                &json!({"url": "https://user:pass@example.invalid/arg-secret"}),
                Duration::from_secs(60),
            )
        })
    };
    let control = live.rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(control["type"], "attachment.control");
    let request_id = control["data"]["requestId"].as_str().unwrap().to_string();

    let (status, second) = attach(server.port, &alice, &id, "browser", 4, json!({}));
    assert_eq!(status, 200);
    assert_eq!(second["seq"], 2);
    let new_id = second["attachmentID"].as_str().unwrap().to_string();
    assert_ne!(new_id, old_id);
    let failed = runner.join().unwrap();
    assert!(failed.is_err(), "replaced attachment fails pending request");
    assert!(failed.unwrap_err().contains("replaced"));

    // Old token cannot poll command or submit result (404).
    assert_eq!(
        request(
            server.port,
            "GET",
            &format!("/api/sessions/{id}/attachments/{old_id}/command?timeoutMs=0"),
            Some(&alice),
            None
        )
        .0,
        404
    );
    assert_eq!(
        request(
            server.port,
            "POST",
            &format!("/api/sessions/{id}/attachments/{old_id}/result"),
            Some(&alice),
            Some(&json!({"requestID": request_id, "ok": true, "result": {"x": 1}}).to_string())
        )
        .0,
        404
    );
    assert_eq!(
        request(
            server.port,
            "DELETE",
            &format!("/api/sessions/{id}/attachments/{old_id}"),
            Some(&alice),
            None
        )
        .0,
        404
    );
    // New token is active and listed once.
    let (_, list) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}/attachments"),
        Some(&alice),
        None,
    );
    let list = json_body(&list);
    assert_eq!(list["data"].as_array().unwrap().len(), 1);
    assert_eq!(list["data"][0]["id"], new_id);
    let events = drain_events(&server.events, "alice");
    assert!(events.iter().any(|e| e["type"] == "attachment.replaced"));
    let text = event_text(&events);
    assert!(!text.contains("arg-secret"));
    assert!(!text.contains("user:pass"));
    assert!(!text.contains("example.invalid"));
}

#[test]
fn command_result_roundtrip_is_bounded_and_events_never_leak_payloads() {
    let server = start("roundtrip", Options::default());
    let alice = basic("alice");
    let id = create(server.port, &alice, "roundtrip");
    let (_, attached) = attach(
        server.port,
        &alice,
        &id,
        "browser",
        4,
        json!({"token": "capability-marker-777"}),
    );
    let att = attached["attachmentID"].as_str().unwrap().to_string();

    let args_marker = "args-secret-marker";
    let result_marker = "result-secret-marker";
    let runner = {
        let registry = server.attachments.clone();
        let session_id = id.clone();
        std::thread::spawn(move || {
            registry.request(
                "alice",
                &session_id,
                "browser",
                "browser_eval",
                &json!({"url": format!("https://alice:pw@example.invalid/{args_marker}")}),
                Duration::from_secs(60),
            )
        })
    };
    let (status, body) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}/attachments/{att}/command?timeoutMs=2000"),
        Some(&alice),
        None,
    );
    assert_eq!(status, 200, "command poll: {body}");
    let command = json_body(&body);
    let request_id = command["requestID"].as_str().unwrap().to_string();
    assert!(request_id.starts_with("atr_"));
    assert_eq!(command["tool"], "browser_eval");
    assert!(command["args"]
        .to_string()
        .contains("https://alice:pw@example.invalid"));
    assert!(!command.to_string().contains("capability-marker"));
    // Delivered at most once: second poll does not replay.
    assert_eq!(
        request(
            server.port,
            "GET",
            &format!("/api/sessions/{id}/attachments/{att}/command?timeoutMs=30"),
            Some(&alice),
            None
        )
        .0,
        204
    );
    // Wrong request id rejected.
    assert_eq!(
        request(
            server.port,
            "POST",
            &format!("/api/sessions/{id}/attachments/{att}/result"),
            Some(&alice),
            Some(&json!({"requestID": "atr_wrong", "ok": true, "result": {"x": 1}}).to_string())
        )
        .0,
        404
    );
    // Oversized result rejected and does not complete the request.
    let oversized = json!({
        "requestID": request_id,
        "ok": true,
        "result": {"blob": "z".repeat(MAX_RESULT_BYTES + 2048)}
    });
    assert_eq!(
        request(
            server.port,
            "POST",
            &format!("/api/sessions/{id}/attachments/{att}/result"),
            Some(&alice),
            Some(&oversized.to_string())
        )
        .0,
        413
    );
    // Valid result completes the waiting request exactly once.
    let (status, result_body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/attachments/{att}/result"),
        Some(&alice),
        Some(
            &json!({
                "requestID": request_id,
                "ok": true,
                "result": {"value": result_marker, "count": 2}
            })
            .to_string(),
        ),
    );
    assert_eq!(status, 200, "valid result response: {result_body}");
    let value = runner.join().unwrap().unwrap();
    assert_eq!(value["value"], result_marker);
    assert_eq!(value["count"], 2);
    // Retry after completion is rejected (no replay of results).
    assert_eq!(
        request(
            server.port,
            "POST",
            &format!("/api/sessions/{id}/attachments/{att}/result"),
            Some(&alice),
            Some(&json!({"requestID": request_id, "ok": true, "result": {}}).to_string())
        )
        .0,
        404
    );

    let events = drain_events(&server.events, "alice");
    assert!(events.iter().any(|e| e["type"] == "attachment.attached"));
    assert!(events.iter().any(|e| e["type"] == "attachment.control"));
    let text = event_text(&events);
    for marker in [
        args_marker,
        result_marker,
        "capability-marker-777",
        "https://",
        "alice:pw",
        "browser_eval",
    ] {
        assert!(!text.contains(marker), "event leaked {marker}: {text}");
    }
    for event in &events {
        assert!(
            event["data"].to_string().len() <= 8192,
            "event data exceeds bus cap: {event}"
        );
    }
}

#[test]
fn detach_fails_pending_and_old_token_cannot_retry() {
    let server = start("detach", Options::default());
    let alice = basic("alice");
    let id = create(server.port, &alice, "detach");
    let (_, attached) = attach(server.port, &alice, &id, "browser", 4, json!({}));
    let att = attached["attachmentID"].as_str().unwrap().to_string();
    let live = server.events.subscribe("alice", None);
    let runner = {
        let registry = server.attachments.clone();
        let session_id = id.clone();
        std::thread::spawn(move || {
            registry.request(
                "alice",
                &session_id,
                "browser",
                "browser_open",
                &json!({}),
                Duration::from_secs(60),
            )
        })
    };
    let control = live.rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let request_id = control["data"]["requestId"].as_str().unwrap().to_string();
    let (status, _) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}/attachments/{att}/command?timeoutMs=1000"),
        Some(&alice),
        None,
    );
    assert_eq!(status, 200);
    let (status, _) = request(
        server.port,
        "DELETE",
        &format!("/api/sessions/{id}/attachments/{att}"),
        Some(&alice),
        None,
    );
    assert_eq!(status, 204);
    let failed = runner.join().unwrap();
    assert!(failed.unwrap_err().contains("detached"));
    assert_eq!(
        request(
            server.port,
            "POST",
            &format!("/api/sessions/{id}/attachments/{att}/result"),
            Some(&alice),
            Some(&json!({"requestID": request_id, "ok": true, "result": {"x": 1}}).to_string())
        )
        .0,
        404
    );
    assert_eq!(
        request(
            server.port,
            "GET",
            &format!("/api/sessions/{id}/attachments/{att}/command?timeoutMs=0"),
            Some(&alice),
            None
        )
        .0,
        404
    );
    let (_, list) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}/attachments"),
        Some(&alice),
        None,
    );
    assert!(json_body(&list)["data"].as_array().unwrap().is_empty());
    let events = drain_events(&server.events, "alice");
    let detached = events
        .iter()
        .find(|e| e["type"] == "attachment.detached")
        .unwrap();
    assert_eq!(detached["data"]["reason"], "requested");
}

#[test]
fn ttl_reaps_pending_request_and_emits_detached() {
    let server = start(
        "ttl",
        Options {
            idle_ttl_seconds: Some(1),
            ..Options::default()
        },
    );
    let alice = basic("alice");
    let id = create(server.port, &alice, "ttl");
    let (_, attached) = attach(server.port, &alice, &id, "browser", 4, json!({}));
    let att = attached["attachmentID"].as_str().unwrap().to_string();
    let live = server.events.subscribe("alice", None);
    let runner = {
        let registry = server.attachments.clone();
        let session_id = id.clone();
        std::thread::spawn(move || {
            registry.request(
                "alice",
                &session_id,
                "browser",
                "browser_open",
                &json!({}),
                Duration::from_secs(60),
            )
        })
    };
    let control = live.rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(control["type"], "attachment.control");
    // The server reaper runs every ~200 ms; wait for idle TTL (1 s) to fire.
    let failed = runner.join().unwrap();
    assert!(failed.is_err(), "idle expiry must fail pending request");
    // The attachment is gone (lazy list also sweeps).
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let (status, body) = request(
            server.port,
            "GET",
            &format!("/api/sessions/{id}/attachments"),
            Some(&alice),
            None,
        );
        assert_eq!(status, 200);
        if json_body(&body)["data"].as_array().unwrap().is_empty() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "attachment was not reaped: {body}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    // Old token cannot poll or post a result after expiry.
    assert_eq!(
        request(
            server.port,
            "GET",
            &format!("/api/sessions/{id}/attachments/{att}/command?timeoutMs=0"),
            Some(&alice),
            None
        )
        .0,
        404
    );
    let events = drain_events(&server.events, "alice");
    let detached = events
        .iter()
        .find(|e| e["type"] == "attachment.detached")
        .unwrap();
    assert_eq!(detached["data"]["reason"], "idle");
}

#[test]
fn disconnect_fails_pending_and_detaches_after_grace() {
    let server = start("disconnect", Options::default());
    let alice = basic("alice");
    let id = create(server.port, &alice, "disconnect");
    let (_, attached) = attach(server.port, &alice, &id, "browser", 4, json!({}));
    let att = attached["attachmentID"].as_str().unwrap().to_string();
    let live = server.events.subscribe("alice", None);
    let runner = {
        let registry = server.attachments.clone();
        let session_id = id.clone();
        std::thread::spawn(move || {
            registry.request(
                "alice",
                &session_id,
                "browser",
                "browser_open",
                &json!({}),
                Duration::from_secs(60),
            )
        })
    };
    let control = live.rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let request_id = control["data"]["requestId"].as_str().unwrap().to_string();
    server.attachments.disconnect("alice", &id, &att).unwrap();
    let failed = runner.join().unwrap();
    assert!(failed.unwrap_err().contains("disconnected"));
    assert_eq!(
        request(
            server.port,
            "POST",
            &format!("/api/sessions/{id}/attachments/{att}/result"),
            Some(&alice),
            Some(&json!({"requestID": request_id, "ok": true, "result": {}}).to_string())
        )
        .0,
        404
    );
    let (_, list) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}/attachments"),
        Some(&alice),
        None,
    );
    let list = json_body(&list);
    assert_eq!(list["data"][0]["connected"], false);
    let last_seen = list["data"][0]["lastSeen"].as_i64().unwrap();
    // The live reaper runs concurrently; only assert eventual removal here.
    // The exact grace boundary is covered deterministically by the registry
    // unit test (timeout_detach_disconnect_and_old_token_fail_without_replay).
    let _ = server
        .attachments
        .reap_at(last_seen + DISCONNECT_GRACE_MS + 1);
    let (_, list) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}/attachments"),
        Some(&alice),
        None,
    );
    assert!(json_body(&list)["data"].as_array().unwrap().is_empty());
    let events = drain_events(&server.events, "alice");
    let detached = events
        .iter()
        .find(|e| e["type"] == "attachment.detached")
        .unwrap();
    assert_eq!(detached["data"]["reason"], "disconnected");
}

#[test]
fn attachment_routes_stay_owner_scoped_and_revoke_on_detach() {
    let server = start("tools", Options::default());
    let alice = basic("alice");
    let id = create(server.port, &alice, "tools");
    let registry = &server.attachments;
    // Headless agent tools do not consult the attachment registry; the
    // visible-surface HTTP routes do (see `browser_http`).
    assert!(registry
        .require_attachment("alice", &id, "browser")
        .is_err());
    let (status, body) = attach(server.port, &alice, &id, "browser", 4, json!({}));
    assert_eq!(status, 200);
    let att = body["attachmentID"].as_str().unwrap().to_string();
    assert!(registry.require_attachment("alice", &id, "browser").is_ok());
    // Wrong owner or wrong session does not authorize.
    assert!(registry.require_attachment("bob", &id, "browser").is_err());
    assert!(registry
        .require_attachment("alice", "ses_other", "browser")
        .is_err());
    // Replacement keeps authorization only for the new active token.
    let (_, second) = attach(server.port, &alice, &id, "browser", 4, json!({}));
    let new_att = second["attachmentID"].as_str().unwrap().to_string();
    assert_ne!(new_att, att);
    assert!(registry.require_attachment("alice", &id, "browser").is_ok());
    // Detach revokes authorization.
    assert_eq!(
        request(
            server.port,
            "DELETE",
            &format!("/api/sessions/{id}/attachments/{new_att}"),
            Some(&alice),
            None
        )
        .0,
        204
    );
    assert!(registry
        .require_attachment("alice", &id, "browser")
        .is_err());
    // Foreign session remains hidden on attachment routes.
    let (status, _) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}/attachments"),
        Some(&basic("bob")),
        None,
    );
    assert_eq!(status, 404);
    let _ = &server.store;
    let _ = &server.dir;
}

#[test]
fn failed_long_poll_write_marks_attachment_disconnected() {
    use std::os::fd::AsRawFd;
    let server = start("peer-loss", Options::default());
    let alice = basic("alice");
    let id = create(server.port, &alice, "peer-loss");
    let (_, attached) = attach(server.port, &alice, &id, "browser", 4, json!({}));
    let att = attached["attachmentID"].as_str().unwrap().to_string();
    let mut stream = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
    let req = format!(
        "GET /api/sessions/{id}/attachments/{att}/command?timeoutMs=200 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: {alice}\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).unwrap();
    // Abort the TCP connection with RST while the server is long-polling so
    // the response write fails and the server-side peer-loss hook runs.
    unsafe {
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        assert_eq!(
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                &linger as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            ),
            0
        );
    }
    drop(stream);
    let mut saw_disconnected = false;
    for _ in 0..100 {
        let (_, list) = request(
            server.port,
            "GET",
            &format!("/api/sessions/{id}/attachments"),
            Some(&alice),
            None,
        );
        let value = json_body(&list);
        if value["data"][0]["connected"] == json!(false) {
            saw_disconnected = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        saw_disconnected,
        "failed long-poll write must mark disconnected"
    );
}

#[test]
fn viewer_coexists_with_controller_and_cannot_take_its_slot() {
    let server = start("viewer", Options::default());
    let alice = basic("alice");
    let id = create(server.port, &alice, "viewer");
    let (status, controller) = attach(server.port, &alice, &id, "browser", 4, json!({}));
    assert_eq!(status, 200);
    assert_eq!(controller["role"], "controller");
    assert_eq!(controller["protocol"], 1);
    let controller_id = controller["attachmentID"].as_str().unwrap().to_string();

    let (status, viewer) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/attachments"),
        Some(&alice),
        Some(
            &json!({"surface": "browser", "version": 4, "capabilities": {},
                    "role": "viewer"})
            .to_string(),
        ),
    );
    assert_eq!(status, 200);
    let viewer = json_body(&viewer);
    assert_eq!(viewer["role"], "viewer");
    let viewer_id = viewer["attachmentID"].as_str().unwrap().to_string();
    assert_ne!(viewer_id, controller_id);

    let (_, list) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}/attachments"),
        Some(&alice),
        None,
    );
    let list = json_body(&list);
    let entries = list["data"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().any(|entry| entry["role"] == "viewer"));
    assert!(entries.iter().any(|entry| entry["role"] == "controller"));

    // Detaching the viewer must not clear the controller slot.
    assert_eq!(
        request(
            server.port,
            "DELETE",
            &format!("/api/sessions/{id}/attachments/{viewer_id}"),
            Some(&alice),
            None
        )
        .0,
        204
    );
    let active = server
        .attachments
        .require_attachment("alice", &id, "browser")
        .unwrap();
    assert_eq!(active.id, controller_id);

    // Unknown roles are rejected before anything is registered.
    let (status, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/attachments"),
        Some(&alice),
        Some(
            &json!({"surface": "browser", "version": 4, "capabilities": {},
                    "role": "admin"})
            .to_string(),
        ),
    );
    assert_eq!(status, 400);
}
