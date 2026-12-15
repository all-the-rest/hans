//! #65: session pause/resume gate — owner scoping, 409 blocking of
//! messages/command (including queued), interrupt-then-pause of an
//! active turn, held automation/queued deliveries after resume, child
//! sessions unaffected, restart persistence, content-free audit/events.

use base64::Engine;
use hans::config::{validate_config, Config};
use hans::crypto::Crypto;
use hans::db::{now_ms, Store};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

struct Fixture {
    port: u16,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
    store: Arc<Store>,
    agent: Arc<hans::agent::Agent>,
    events: Arc<hans::events::EventBus>,
    secret: String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture(script: Value) -> Fixture {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!(
        "hans-session-pause-{}-{}-{suffix}",
        std::process::id(),
        now_ms()
    ));
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hans::auth::hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hans::auth::hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 29600},
        "providers": {"main": {"type": "fake", "model": "m1", "script": script}},
        "models": [{"id": "m1", "provider": "main", "default": true}],
        "agent": {"maxSteps": 4, "historyMessages": 20},
        "limits": {"loginPerMinute": 10000, "messagesPerMinute": 10000, "toolCallsPerMinute": 10000},
        "sharing": {"enabled": true, "allowPublic": false, "allowedUsers": ["bob"]},
        "automations": {"enabled": true},
        "queue": {"maxDepthPerSession": 10}
    });
    let config: Config = validate_config(&input, "session-pause-test").unwrap();
    let secret = config.secret.clone();
    let app = hans::http::App::create(config, &mut |_| {}).unwrap();
    let store = app.store.clone();
    let agent = app.agent.clone();
    let events = app.events.clone();
    let (listener, port) = hans::http::bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || hans::http::serve_listener(app, listener, flag));
    Fixture {
        port,
        shutdown,
        dir,
        store,
        agent,
        events,
        secret,
    }
}

fn basic(user: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{user}-password"))
    )
}

fn request(port: u16, method: &str, path: &str, auth: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let raw = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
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
        .unwrap_or_default();
    (status, payload)
}

fn rj(f: &Fixture, method: &str, path: &str, auth: &str, body: &str) -> (u16, Value) {
    let (status, text) = request(f.port, method, path, auth, body);
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

fn messages_of(f: &Fixture, id: &str, auth: &str) -> Vec<Value> {
    let (status, body) = rj(f, "GET", &format!("/api/sessions/{id}"), auth, "");
    assert_eq!(status, 200, "{body}");
    body["messages"].as_array().unwrap().clone()
}

fn contents(messages: &[Value]) -> Vec<String> {
    messages
        .iter()
        .map(|m| m["content"].as_str().unwrap_or("").to_string())
        .collect()
}

fn collect_events(sub: &hans::events::Subscription) -> Vec<Value> {
    let mut out = Vec::new();
    while let Ok(event) = sub.rx.recv_timeout(Duration::from_millis(200)) {
        out.push(event.as_ref().clone());
    }
    out
}

fn wait_busy(f: &Fixture, session_id: &str) {
    for _ in 0..250 {
        if f.agent.is_busy(session_id) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("session never became busy");
}

#[test]
#[rustfmt::skip]
fn pause_resume_scoping_blocking_payload_and_held_automation() {
    let f = fixture(json!([{"content": "wake reply"}]));
    let alice = basic("alice");
    let bob = basic("bob");
    let sub = f.events.subscribe("alice", Some(0));

    let (status, body) = rj(&f, "POST", "/api/sessions", &alice, "{\"title\":\"pausable\"}");
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["paused"], false);
    assert_eq!(body["pausedAt"], Value::Null);
    let id = body["id"].as_str().unwrap().to_string();

    // Foreign and unknown ids are indistinguishable 404s.
    let (status, _) = rj(&f, "POST", &format!("/api/sessions/{id}/pause"), &bob, "");
    assert_eq!(status, 404);
    let (status, _) = rj(&f, "POST", "/api/sessions/ses_missing/pause", &alice, "");
    assert_eq!(status, 404);
    let (status, _) = rj(&f, "POST", "/api/sessions/ses_missing/resume", &alice, "");
    assert_eq!(status, 404);
    // A shared reader can read but not pause/resume (403).
    let (status, _) = rj(&f, "POST", &format!("/api/sessions/{id}/shares"), &alice, "{\"username\":\"bob\"}");
    assert_eq!(status, 200);
    let (status, _) = rj(&f, "POST", &format!("/api/sessions/{id}/pause"), &bob, "");
    assert_eq!(status, 403);
    let (status, _) = rj(&f, "POST", &format!("/api/sessions/{id}/resume"), &bob, "");
    assert_eq!(status, 403);

    // Strict body: no arguments are defined for pause/resume.
    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{id}/pause"), &alice, "{\"bogus\":1}");
    assert_eq!(status, 400, "{body}");

    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{id}/pause"), &alice, "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["paused"], true);
    let paused_at = body["pausedAt"].as_i64().unwrap();
    assert!(paused_at > 0);
    // Idempotent: same pausedAt, no duplicate side effects (asserted below).
    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{id}/pause"), &alice, "{}");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["pausedAt"], paused_at);

    // Payloads expose the state without a second call.
    let (status, body) = rj(&f, "GET", &format!("/api/sessions/{id}"), &alice, "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["paused"], true);
    assert_eq!(body["pausedAt"], paused_at);
    let (status, body) = rj(&f, "GET", "/api/sessions", &alice, "");
    assert_eq!(status, 200, "{body}");
    let listed = body["data"].as_array().unwrap().iter().find(|s| s["id"] == id).unwrap();
    assert_eq!(listed["paused"], true);
    assert_eq!(listed["pausedAt"], paused_at);

    // Messages and commands are blocked with the fixed 409 body, even
    // queue requests: nothing is persisted, queued or audited as a message.
    for payload in ["{\"content\":\"blocked text\"}", "{\"content\":\"blocked queued\",\"queue\":true}", "{\"content\":\"blocked queued2\",\"delivery\":\"queue\"}"] {
        let (status, body) = rj(&f, "POST", &format!("/api/sessions/{id}/messages"), &alice, payload);
        assert_eq!(status, 409, "{payload}: {body}");
        assert_eq!(body, json!({"_tag": "Conflict", "message": "session is paused"}), "{payload}");
    }
    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{id}/command"), &alice, "{\"command\":\"help\"}");
    assert_eq!(status, 409, "{body}");
    assert_eq!(body, json!({"_tag": "Conflict", "message": "session is paused"}));
    let texts = contents(&messages_of(&f, &id, &alice));
    assert!(texts.is_empty(), "nothing persisted while paused: {texts:?}");
    assert!(f.store.list_pending_queue("alice", &id).unwrap().is_empty());

    // Interrupt still answers while paused.
    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{id}/interrupt"), &alice, "");
    assert_eq!(status, 200, "{body}");

    // An automation delivery enqueues into the inbox while paused but is
    // held: pending, not in the transcript.
    f.store.enqueue_inbox("msg_aut_pause_1", "alice", &id, "aut_pause_1", "AUTOMATION_HELD_TEXT", &json!({"automationId": "aut_pause_1", "kind": "prompt"})).unwrap();
    assert_eq!(f.store.pending_inbox_count(&id, "alice").unwrap(), 1);
    assert!(!contents(&messages_of(&f, &id, &alice)).iter().any(|t| t == "AUTOMATION_HELD_TEXT"));

    // Audit/events so far: exactly one pause (the repeat was a no-op),
    // ids only, and no content anywhere.
    let audits = f.store.list_audit(100).unwrap();
    let pauses: Vec<_> = audits.iter().filter(|a| a.action == "session.pause").collect();
    assert_eq!(pauses.len(), 1, "{audits:?}");
    assert_eq!(pauses[0].detail, id);
    assert!(audits.iter().all(|a| a.action != "message"), "blocked message must not audit as a message");
    let events = collect_events(&sub);
    let paused_events: Vec<_> = events.iter().filter(|e| e["type"] == "session.updated" && e["data"]["fields"] == json!(["paused"])).collect();
    assert_eq!(paused_events.len(), 1, "{events:?}");
    let joined = events.iter().map(Value::to_string).collect::<Vec<_>>().join("\n");
    assert!(!joined.contains("blocked text") && !joined.contains("AUTOMATION_HELD_TEXT") && !joined.contains("pausable"), "no content on the bus");

    // Resume (idempotent) re-enables commands and messages.
    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{id}/resume"), &alice, "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["paused"], false);
    assert_eq!(body["pausedAt"], Value::Null);
    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{id}/resume"), &alice, "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["paused"], false);

    let (status, text) = request(f.port, "POST", &format!("/api/sessions/{id}/command"), &alice, "{\"command\":\"help\"}");
    assert_eq!(status, 200, "{text}");
    assert!(text.contains("\"done\""), "{text}");

    let (status, text) = request(f.port, "POST", &format!("/api/sessions/{id}/messages"), &alice, "{\"content\":\"wake up\"}");
    assert_eq!(status, 200, "{text}");
    assert!(text.contains("wake reply"), "{text}");
    // Held automation delivered exactly once on that next run, metadata kept.
    let msgs = messages_of(&f, &id, &alice);
    let texts = contents(&msgs);
    assert_eq!(texts.iter().filter(|t| *t == "AUTOMATION_HELD_TEXT").count(), 1, "{texts:?}");
    let delivered = msgs.iter().find(|m| m["content"] == "AUTOMATION_HELD_TEXT").unwrap();
    assert_eq!(delivered["metadata"]["automationId"], "aut_pause_1");
    assert_eq!(f.store.pending_inbox_count(&id, "alice").unwrap(), 0);

    // Exactly one resume audit/event despite the repeat.
    let audits = f.store.list_audit(100).unwrap();
    assert_eq!(audits.iter().filter(|a| a.action == "session.resume").count(), 1);
    assert_eq!(audits.iter().filter(|a| a.action == "session.pause").count(), 1);
    let events = collect_events(&sub);
    assert_eq!(events.iter().filter(|e| e["type"] == "session.updated" && e["data"]["fields"] == json!(["paused"])).count(), 1, "{events:?}");

    // Pin/archive still work on a paused session; state survives a reopen.
    let (status, _) = rj(&f, "POST", &format!("/api/sessions/{id}/pause"), &alice, "");
    assert_eq!(status, 200);
    let (status, body) = rj(&f, "PATCH", &format!("/api/sessions/{id}"), &alice, "{\"pinned\":true,\"archived\":true}");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["pinned"], true);
    let reopened = Store::open_with_crypto(&f.dir.join("hans.db"), Crypto::from_config(None, &f.secret, false).unwrap()).unwrap();
    let stored = reopened.get_session(&id, "alice").unwrap().unwrap();
    assert!(stored.paused && stored.paused_at.is_some(), "{stored:?}");
    assert!(stored.pinned && stored.archived);
}

#[test]
#[rustfmt::skip]
fn pause_interrupts_active_turn_and_holds_queued_prompt() {
    let f = fixture(json!([
        {"tool": "shell", "args": {"command": "sleep 10"}},
        {"content": "resumed reply"}
    ]));
    let alice = basic("alice");
    let sub = f.events.subscribe("alice", Some(0));
    let (status, body) = rj(&f, "POST", "/api/sessions", &alice, "{\"title\":\"slow\"}");
    assert_eq!(status, 201, "{body}");
    let id = body["id"].as_str().unwrap().to_string();

    let port = f.port;
    let auth = alice.clone();
    let slow_id = id.clone();
    let first = std::thread::spawn(move || request(port, "POST", &format!("/api/sessions/{slow_id}/messages"), &auth, "{\"content\":\"slow start\"}"));
    wait_busy(&f, &id);

    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{id}/messages"), &alice, "{\"content\":\"keep me queued\",\"queue\":true}");
    assert_eq!(status, 202, "{body}");

    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{id}/pause"), &alice, "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["paused"], true);

    let (first_status, first_body) = first.join().unwrap();
    assert_eq!(first_status, 200, "{first_body}");
    assert!(!first_body.contains("resumed reply"), "{first_body}");

    // The turn ended as interrupted, not failed; the queued prompt is
    // retained pending (not delivered, not dropped).
    let events = collect_events(&sub);
    assert!(events.iter().any(|e| e["type"] == "run.interrupted" && e["data"]["sessionId"] == id), "{events:?}");
    assert!(!events.iter().any(|e| e["type"] == "run.failed" && e["data"]["sessionId"] == id), "{events:?}");
    assert_eq!(f.store.list_pending_queue("alice", &id).unwrap().len(), 1);
    assert!(!contents(&messages_of(&f, &id, &alice)).iter().any(|t| t == "keep me queued"));

    // While paused a new message is refused; after resume the next run
    // drains the retained queue entry exactly once.
    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{id}/messages"), &alice, "{\"content\":\"too soon\"}");
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["message"], "session is paused");

    let (status, _) = rj(&f, "POST", &format!("/api/sessions/{id}/resume"), &alice, "");
    assert_eq!(status, 200);
    let (status, text) = request(f.port, "POST", &format!("/api/sessions/{id}/messages"), &alice, "{\"content\":\"resume now\"}");
    assert_eq!(status, 200, "{text}");
    assert!(text.contains("resumed reply"), "{text}");
    let texts = contents(&messages_of(&f, &id, &alice));
    assert_eq!(texts.iter().filter(|t| *t == "keep me queued").count(), 1, "{texts:?}");
    assert!(f.store.list_pending_queue("alice", &id).unwrap().is_empty());
}

#[test]
#[rustfmt::skip]
fn child_session_unaffected_by_parent_pause() {
    let f = fixture(json!([{"content": "child reply"}]));
    let alice = basic("alice");
    let parent = f.store.create_session("alice", "parent").unwrap();
    let child = f.store.create_agent_session("alice", "kid", "general", Some(&parent.id)).unwrap();

    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{}/pause", parent.id), &alice, "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["paused"], true);

    // The child row is unpaused and addressable directly.
    let (status, body) = rj(&f, "GET", &format!("/api/sessions/{}", child.id), &alice, "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["paused"], false);
    assert_eq!(body["pausedAt"], Value::Null);

    let (status, text) = request(f.port, "POST", &format!("/api/sessions/{}/messages", child.id), &alice, "{\"content\":\"child prompt\"}");
    assert_eq!(status, 200, "{text}");
    assert!(text.contains("child reply"), "{text}");
    assert_eq!(contents(&messages_of(&f, &child.id, &alice)).iter().filter(|t| *t == "child prompt").count(), 1);

    // Defense in depth: the agent itself refuses a paused session before
    // adding any message row, even bypassing HTTP.
    let paused_parent = f.store.get_session(&parent.id, "alice").unwrap().unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let before = f.store.list_messages(&parent.id, "alice", 50).unwrap().len();
    let error = f.agent.run(&paused_parent, "alice", "direct prompt", &mut |_| true, &cancel, None).unwrap_err();
    assert!(error.contains("paused"), "{error}");
    assert_eq!(f.store.list_messages(&parent.id, "alice", 50).unwrap().len(), before);
}
