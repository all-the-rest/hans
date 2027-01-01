//! Wave 3 / #57: queued user prompts while a run is active — 202 enqueue,
//! bounded depth, inbox list/cancel, exactly-once delivery when the run
//! finishes, deterministic interleave with the automation inbox, and
//! retention across interrupt (documented choice).

use base64::Engine;
use hans::agent::Agent;
use hans::config::{validate_config, Config};
use hans::crypto::Crypto;
use hans::db::{now_ms, Store};
use hans::provider::{ChatResponse, Provider};
use hans::ratelimit::RateLimiter;
use hans::sandbox::Sandbox;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ---------- providers for direct-agent tests ----------

#[derive(Clone)]
struct ScriptedProvider {
    calls: Arc<AtomicUsize>,
    replies: Arc<Mutex<VecDeque<String>>>,
}

impl ScriptedProvider {
    fn new() -> Self {
        Self {
            calls: Arc::new(AtomicUsize::new(0)),
            replies: Arc::new(Mutex::new(VecDeque::new())),
        }
    }
    fn arc(&self) -> Arc<dyn Provider> {
        Arc::new(self.clone())
    }
    fn push_reply(&self, reply: &str) {
        self.replies.lock().unwrap().push_back(reply.to_string());
    }
}

impl Provider for ScriptedProvider {
    fn chat(
        &self,
        _messages: &[Value],
        _tools: &[Value],
        _cancel: &AtomicBool,
    ) -> Result<ChatResponse, String> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let content = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| "done".to_string());
        Ok(ChatResponse {
            content,
            tool_calls: Vec::new(),
            usage: json!({}),
        })
    }
}

#[derive(Clone)]
struct BlockingProvider {
    entered: Arc<AtomicBool>,
    block: Arc<AtomicBool>,
}

impl Provider for BlockingProvider {
    fn chat(
        &self,
        _messages: &[Value],
        _tools: &[Value],
        cancel: &AtomicBool,
    ) -> Result<ChatResponse, String> {
        self.entered.store(true, Ordering::Relaxed);
        if self.block.load(Ordering::Relaxed) {
            while !cancel.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(5));
            }
            return Err("aborted".to_string());
        }
        Ok(ChatResponse {
            content: "resumed reply".to_string(),
            tool_calls: Vec::new(),
            usage: json!({}),
        })
    }
}

// ---------- fixtures ----------

struct HttpFixture {
    port: u16,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
    store: Arc<Store>,
    agent: Arc<Agent>,
    events: Arc<hans::events::EventBus>,
}

impl Drop for HttpFixture {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn http_fixture(script: Value) -> HttpFixture {
    http_fixture_with_limit(script, 10000)
}

fn http_fixture_with_limit(script: Value, messages_per_minute: u32) -> HttpFixture {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!(
        "hans-queue-http-{}-{}-{suffix}",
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
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 29800, "commandTimeoutMs": 15000},
        "providers": {"main": {"type": "fake", "model": "m1", "script": script}},
        "models": [{"id": "m1", "provider": "main", "default": true}],
        "agent": {"maxSteps": 4, "historyMessages": 20},
        "limits": {"loginPerMinute": 10000, "messagesPerMinute": messages_per_minute, "toolCallsPerMinute": 10000},
        "sharing": {"enabled": true, "allowPublic": false, "allowedUsers": ["bob"]},
        "automations": {"enabled": true},
        "queue": {"maxDepthPerSession": 2}
    });
    let config: Config = validate_config(&input, "queue-http-test").unwrap();
    let app = hans::http::App::create(config, &mut |_| {}).unwrap();
    let store = app.store.clone();
    let agent = app.agent.clone();
    let events = app.events.clone();
    let (listener, port) = hans::http::bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || hans::http::serve_listener(app, listener, flag));
    HttpFixture {
        port,
        shutdown,
        dir,
        store,
        agent,
        events,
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

fn rj(f: &HttpFixture, method: &str, path: &str, auth: &str, body: &str) -> (u16, Value) {
    let (status, text) = request(f.port, method, path, auth, body);
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

fn wait_busy(f: &HttpFixture, session_id: &str) {
    for _ in 0..250 {
        if f.agent.is_busy(session_id) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("session never became busy");
}

fn contents(f: &HttpFixture, session_id: &str, auth: &str) -> Vec<String> {
    let (status, body) = rj(f, "GET", &format!("/api/sessions/{session_id}"), auth, "");
    assert_eq!(status, 200, "{body}");
    body["messages"]
        .as_array()
        .unwrap()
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

// ---------- HTTP busy-queue flow ----------

#[test]
#[rustfmt::skip]
fn queue_http_semantics_while_reserved() {
    let f = http_fixture(json!([{"content": "idle reply"}]));
    let alice = basic("alice");
    let bob = basic("bob");
    let sub = f.events.subscribe("alice", Some(0));
    let (status, body) = rj(&f, "POST", "/api/sessions", &alice, "{\"title\":\"q\"}");
    assert_eq!(status, 201, "{body}");
    let id = body["id"].as_str().unwrap().to_string();

    // Hold the reservation directly: every queue semantic below keys off
    // the same busy state a running turn would hold.
    let token = f.agent.reserve(&id).unwrap();
    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{id}/messages"), &alice, "{\"content\":\"queued alpha\",\"queue\":true}");
    assert_eq!(status, 202, "{body}");
    assert_eq!(body["status"], "queued");
    assert_eq!(body["position"], 1);
    let alpha_id = body["id"].as_str().unwrap().to_string();
    assert!(alpha_id.starts_with("que_"), "{alpha_id}");

    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{id}/messages"), &alice, "{\"content\":\"second queued\",\"delivery\":\"queue\"}");
    assert_eq!(status, 202, "{body}");
    assert_eq!(body["position"], 2);
    let second_id = body["id"].as_str().unwrap().to_string();

    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{id}/messages"), &alice, "{\"content\":\"overflow\",\"queue\":true}");
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["_tag"], "Conflict");
    assert_eq!(body["message"], "queue is full");

    // Without the flag the pre-existing busy error is unchanged.
    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{id}/messages"), &alice, "{\"content\":\"no flag\"}");
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["_tag"], "SessionBusy");

    let (status, body) = rj(&f, "GET", &format!("/api/sessions/{id}/inbox"), &alice, "");
    assert_eq!(status, 200, "{body}");
    let data = body["data"].as_array().unwrap();
    assert_eq!(data.len(), 2);
    assert_eq!(data[0]["text"], "queued alpha");
    assert_eq!(data[0]["model"], Value::Null);
    assert_eq!(data[1]["text"], "second queued");

    let (status, _) = rj(&f, "GET", &format!("/api/sessions/{id}/inbox"), &bob, "");
    assert_eq!(status, 404);
    let (status, _) = rj(&f, "DELETE", &format!("/api/sessions/{id}/inbox/{alpha_id}"), &bob, "");
    assert_eq!(status, 404);

    let (status, body) = rj(&f, "DELETE", &format!("/api/sessions/{id}/inbox/{alpha_id}"), &alice, "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["cancelled"], true);
    let (status, _) = rj(&f, "DELETE", &format!("/api/sessions/{id}/inbox/{alpha_id}"), &alice, "");
    assert_eq!(status, 404);
    let (status, _) = rj(&f, "DELETE", &format!("/api/sessions/{id}/inbox/que_missing"), &alice, "");
    assert_eq!(status, 404);
    let (_status, body) = rj(&f, "GET", &format!("/api/sessions/{id}/inbox"), &alice, "");
    assert_eq!(body["data"].as_array().unwrap().len(), 1);
    assert_eq!(body["data"][0]["id"], second_id);
    f.agent.release(&id, token);

    // Queue flag while idle keeps the normal streaming turn behavior.
    let (status, body) = request(f.port, "POST", &format!("/api/sessions/{id}/messages"), &alice, "{\"content\":\"idle prompt\",\"queue\":true}");
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("idle reply"), "{body}");
    // The surviving entry was drained at that run's start, exactly once.
    let texts = contents(&f, &id, &alice);
    assert_eq!(texts.iter().filter(|t| *t == "second queued").count(), 1, "{texts:?}");
    assert!(!texts.iter().any(|t| t == "queued alpha"), "{texts:?}");

    let events = collect_events(&sub);
    let types: Vec<&str> = events.iter().map(|e| e["type"].as_str().unwrap()).collect();
    assert_eq!(types.iter().filter(|t| **t == "queue.enqueued").count(), 2, "{types:?}");
    assert!(types.contains(&"queue.cancelled"));
    let delivered: Vec<&Value> = events.iter().filter(|e| e["type"] == "queue.delivered").collect();
    assert_eq!(delivered.len(), 1, "{types:?}");
    assert_eq!(delivered[0]["data"]["entryId"], second_id);
    let joined = events.iter().map(Value::to_string).collect::<Vec<_>>().join("\n");
    assert!(!joined.contains("queued alpha") && !joined.contains("second queued"), "no queued text on the bus");
}

#[test]
#[rustfmt::skip]
fn queue_delivers_when_active_run_finishes() {
    let f = http_fixture(json!([
        {"tool": "shell", "args": {"command": "sleep 10"}},
        {"content": "first done"}
    ]));
    let alice = basic("alice");
    let sub = f.events.subscribe("alice", Some(0));
    let (status, body) = rj(&f, "POST", "/api/sessions", &alice, "{\"title\":\"q2\"}");
    assert_eq!(status, 201, "{body}");
    let id = body["id"].as_str().unwrap().to_string();

    let port = f.port;
    let auth = alice.clone();
    let first_id = id.clone();
    let first = std::thread::spawn(move || request(port, "POST", &format!("/api/sessions/{first_id}/messages"), &auth, "{\"content\":\"start slow\"}"));
    wait_busy(&f, &id);
    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{id}/messages"), &alice, "{\"content\":\"deliver me\",\"queue\":true}");
    assert_eq!(status, 202, "{body}");
    let entry_id = body["id"].as_str().unwrap().to_string();

    let (first_status, first_body) = first.join().unwrap();
    assert_eq!(first_status, 200, "{first_body}");
    assert!(first_body.contains("first done"), "{first_body}");

    let texts = contents(&f, &id, &alice);
    assert_eq!(texts.iter().filter(|t| *t == "deliver me").count(), 1, "{texts:?}");
    assert!(f.store.list_pending_queue("alice", &id).unwrap().is_empty());
    let events = collect_events(&sub);
    let delivered: Vec<&Value> = events.iter().filter(|e| e["type"] == "queue.delivered").collect();
    assert_eq!(delivered.len(), 1, "{events:?}");
    assert_eq!(delivered[0]["data"]["entryId"], entry_id);
    assert!(delivered[0]["data"]["messageId"].as_i64().is_some());
}

// ---------- HTTP interrupt retains queued entries ----------

#[test]
#[rustfmt::skip]
fn interrupt_retains_queued_entries_until_next_run() {
    let f = http_fixture(json!([
        {"tool": "shell", "args": {"command": "sleep 20"}},
        {"content": "resumed reply"},
        {"content": "final reply"}
    ]));
    let alice = basic("alice");
    let (status, body) = rj(&f, "POST", "/api/sessions", &alice, "{\"title\":\"irq\"}");
    assert_eq!(status, 201, "{body}");
    let id = body["id"].as_str().unwrap().to_string();

    let port = f.port;
    let auth = alice.clone();
    let slow_id = id.clone();
    let first = std::thread::spawn(move || request(port, "POST", &format!("/api/sessions/{slow_id}/messages"), &auth, "{\"content\":\"slow start\"}"));
    wait_busy(&f, &id);

    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{id}/messages"), &alice, "{\"content\":\"keep me\",\"queue\":true}");
    assert_eq!(status, 202, "{body}");

    let (status, _) = rj(&f, "POST", &format!("/api/sessions/{id}/interrupt"), &alice, "");
    assert_eq!(status, 200);
    let _ = first.join().unwrap();

    // Documented choice: RETAIN on interrupt. Still pending, not delivered.
    let (status, body) = rj(&f, "GET", &format!("/api/sessions/{id}/inbox"), &alice, "");
    assert_eq!(status, 200, "{body}");
    let data = body["data"].as_array().unwrap();
    assert_eq!(data.len(), 1, "{body}");
    assert_eq!(data[0]["text"], "keep me");
    assert!(!contents(&f, &id, &alice).iter().any(|t| t == "keep me"));

    // Next run drains it at run start and delivers exactly once.
    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{id}/messages"), &alice, "{\"content\":\"resume now\"}");
    assert_eq!(status, 200, "{body}");
    let texts = contents(&f, &id, &alice);
    assert_eq!(texts.iter().filter(|t| *t == "keep me").count(), 1, "{texts:?}");
    let (_status, body) = rj(&f, "GET", &format!("/api/sessions/{id}/inbox"), &alice, "");
    assert!(body["data"].as_array().unwrap().is_empty());
}

// ---------- direct agent: interleave, interrupt, rekey ----------

struct DirectFixture {
    dir: PathBuf,
    store: Arc<Store>,
    sandbox: Arc<Sandbox>,
    config: Arc<Config>,
}

fn direct_fixture() -> DirectFixture {
    // Several direct lifecycle cases can start in the same process/ms.
    static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "hans-queue-direct-{}-{}-{}",
        std::process::id(),
        now_ms(),
        NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
    ));
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": "scrypt$test", "role": "admin"}],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes")},
        "providers": {"main": {"type": "fake", "model": "m1"}},
        "models": [{"id": "m1", "provider": "main", "default": true}],
        "agent": {"maxSteps": 2, "historyMessages": 20},
        "limits": {"messagesPerMinute": 1000, "toolCallsPerMinute": 1000},
        "automations": {"enabled": true},
        "queue": {"maxDepthPerSession": 10}
    });
    let config = validate_config(&input, "queue-direct-test").unwrap();
    let crypto = Crypto::from_config(None, &config.secret, false).unwrap();
    let store = Arc::new(Store::open_with_crypto(&config.db, crypto).unwrap());
    let sandbox = Arc::new(Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap());
    DirectFixture {
        dir,
        store,
        sandbox,
        config: Arc::new(config),
    }
}

fn direct_agent(f: &DirectFixture, provider: Arc<dyn Provider>) -> Agent {
    Agent::new(
        f.store.clone(),
        f.sandbox.clone(),
        provider,
        f.config.agent.clone(),
        f.config.clone(),
        f.config.limits.clone(),
        Arc::new(RateLimiter::new()),
        Arc::new(hans::mcp::McpManager::new(&f.config.mcp)),
    )
}

#[test]
#[rustfmt::skip]
fn direct_interleave_interrupt_retention_and_rekey() {
    let f = direct_fixture();
    let provider = ScriptedProvider::new();
    let agent = direct_agent(&f, provider.arc());
    let session = f.store.create_session("alice", "direct").unwrap();

    // Automation entry first, user queue second: merged drain preserves
    // created_at order across both sources.
    f.store.enqueue_inbox("msg_aut_q_1", "alice", &session.id, "aut_q", "AUTOMATION_FIRST", &json!({"automation": true})).unwrap();
    std::thread::sleep(Duration::from_millis(15));
    let (entry, position) = f.store.enqueue_queue("alice", &session.id, "USER_QUEUE_SECOND", None, 10).unwrap();
    assert_eq!(position, 1);
    provider.push_reply("reply one");
    let cancel = Arc::new(AtomicBool::new(false));
    agent.run(&session, "alice", "trigger prompt", &mut |_| true, &cancel, None).unwrap();
    let texts: Vec<String> = f.store.list_messages(&session.id, "alice", 50).unwrap().iter().map(|m| m.content.clone()).collect();
    let auto_at = texts.iter().position(|t| t == "AUTOMATION_FIRST").expect("automation delivered");
    let queue_at = texts.iter().position(|t| t == "USER_QUEUE_SECOND").expect("queue delivered");
    assert!(auto_at < queue_at, "created_at order across sources: {texts:?}");
    assert!(f.store.list_pending_queue("alice", &session.id).unwrap().is_empty());
    drop(entry);

    // A second run does not redeliver.
    provider.push_reply("reply two");
    let cancel = Arc::new(AtomicBool::new(false));
    agent.run(&session, "alice", "another prompt", &mut |_| true, &cancel, None).unwrap();
    let texts: Vec<String> = f.store.list_messages(&session.id, "alice", 50).unwrap().iter().map(|m| m.content.clone()).collect();
    assert_eq!(texts.iter().filter(|t| *t == "USER_QUEUE_SECOND").count(), 1);

    // Interrupt retention with a blocking provider.
    let blocking = BlockingProvider { entered: Arc::new(AtomicBool::new(false)), block: Arc::new(AtomicBool::new(true)) };
    let agent2 = direct_agent(&f, Arc::new(blocking.clone()));
    let session2 = f.store.create_session("alice", "blocked").unwrap();
    let cancel2 = agent2.begin_turn(&session2.id);
    let agent2_clone = agent2.clone();
    let session2_clone = session2.clone();
    let cancel2_clone = cancel2.clone();
    let handle = std::thread::spawn(move || agent2_clone.run(&session2_clone, "alice", "blocking prompt", &mut |_| true, &cancel2_clone, None));
    for _ in 0..250 {
        if blocking.entered.load(Ordering::Relaxed) { break; }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(blocking.entered.load(Ordering::Relaxed), "provider entered");
    f.store.enqueue_queue("alice", &session2.id, "RETAINED_PROMPT", None, 10).unwrap();
    assert!(agent2.interrupt(&session2.id));
    assert!(handle.join().unwrap().is_err());
    let pending = f.store.list_pending_queue("alice", &session2.id).unwrap();
    assert_eq!(pending.len(), 1, "entry retained after interrupt");
    assert_eq!(pending[0].text, "RETAINED_PROMPT");

    blocking.block.store(false, Ordering::Relaxed);
    let cancel3 = Arc::new(AtomicBool::new(false));
    agent2.run(&session2, "alice", "next prompt", &mut |_| true, &cancel3, None).unwrap();
    let texts: Vec<String> = f.store.list_messages(&session2.id, "alice", 50).unwrap().iter().map(|m| m.content.clone()).collect();
    assert_eq!(texts.iter().filter(|t| *t == "RETAINED_PROMPT").count(), 1, "{texts:?}");
    assert!(f.store.list_pending_queue("alice", &session2.id).unwrap().is_empty());

    // Rekey re-encrypts queued text; the new key opens it after reopen.
    f.store.enqueue_queue("alice", &session2.id, "REKEY_ME_PROMPT", None, 10).unwrap();
    let old = Crypto::from_config(None, &f.config.secret, false).unwrap();
    f.store.rekey(&old, &Crypto::new([9u8; 32])).unwrap();
    let reopened = Store::open_with_crypto(&f.dir.join("hans.db"), Crypto::new([9u8; 32])).unwrap();
    let pending = reopened.list_pending_queue("alice", &session2.id).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].text, "REKEY_ME_PROMPT");
    let _ = std::fs::remove_dir_all(&f.dir);
}

include!("support/queue_run_cases.rs");

#[path = "support/durable_text_http_cases.rs"]
mod durable_text_http_cases;
