//! Wave 3 / #54: persisted usage + context read, manual compaction
//! (one provider call, sealed summary, idempotency, conflict), owner
//! scoping, and survival of goals/automation inbox across compaction.

use base64::Engine;
use hans::agent::Agent;
use hans::config::{validate_config, Config};
use hans::crypto::Crypto;
use hans::db::{now_ms, NewMessage, Store, ToolCall};
use hans::models::ModelRegistry;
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

// ---------- capturing scripted provider (agent-level tests) ----------

#[derive(Clone)]
struct ScriptedProvider {
    calls: Arc<AtomicUsize>,
    captured: Arc<Mutex<Vec<Value>>>,
    replies: Arc<Mutex<VecDeque<ChatResponse>>>,
}

impl ScriptedProvider {
    fn new() -> Self {
        Self {
            calls: Arc::new(AtomicUsize::new(0)),
            captured: Arc::new(Mutex::new(Vec::new())),
            replies: Arc::new(Mutex::new(VecDeque::new())),
        }
    }
    fn arc(&self) -> Arc<dyn Provider> {
        Arc::new(self.clone())
    }
    fn push_reply(&self, reply: &str) {
        self.replies.lock().unwrap().push_back(ChatResponse {
            content: reply.to_string(),
            tool_calls: Vec::new(),
            usage: json!({}),
        });
    }
    fn push_calls(&self, calls: Vec<ToolCall>) {
        self.replies.lock().unwrap().push_back(ChatResponse {
            content: String::new(),
            tool_calls: calls,
            usage: json!({}),
        });
    }
    fn call_count(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
    fn captured(&self) -> Vec<Value> {
        self.captured.lock().unwrap().clone()
    }
}

impl Provider for ScriptedProvider {
    fn chat(
        &self,
        messages: &[Value],
        tools: &[Value],
        _cancel: &AtomicBool,
    ) -> Result<ChatResponse, String> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.captured
            .lock()
            .unwrap()
            .push(json!({"messages": messages, "tools": tools}));
        Ok(self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| ChatResponse {
                content: "done".to_string(),
                tool_calls: Vec::new(),
                usage: json!({}),
            }))
    }
}

// ---------- direct agent fixture ----------

struct DirectFixture {
    dir: PathBuf,
    store: Arc<Store>,
    agent: Arc<Agent>,
    plugins: Arc<hans::plugins::Plugins>,
    provider: ScriptedProvider,
    sandbox: Arc<Sandbox>,
}

impl Drop for DirectFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn direct_fixture() -> DirectFixture {
    direct_fixture_with_history(2)
}

fn direct_fixture_with_history(history: u32) -> DirectFixture {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!(
        "hans-compact-direct-{}-{suffix}",
        std::process::id()
    ));
    let config = http_config(&dir, json!([]), history);
    let crypto = Crypto::from_config(None, &config.secret, false).unwrap();
    let store = Arc::new(Store::open_with_crypto(&config.db, crypto).unwrap());
    let sandbox = Arc::new(Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap());
    let provider = ScriptedProvider::new();
    let limiter = Arc::new(RateLimiter::new());
    let mcp = Arc::new(hans::mcp::McpManager::new(&config.mcp));
    let mut agent = Agent::new(
        store.clone(),
        sandbox.clone(),
        provider.arc(),
        config.agent.clone(),
        Arc::new(config.clone()),
        config.limits.clone(),
        limiter,
        mcp,
    );
    agent.set_models(Some(Arc::new(ModelRegistry::from_parts(
        vec![("m1".to_string(), provider.arc())],
        None,
    ))));
    // The shipped goal plugin is enabled by default: its prompt section must
    // reach the agent, exactly like the app-wide registry does at startup.
    let plugins = Arc::new(
        hans::plugins::Plugins::from_config(&hans::config_plugins::PluginsConfig::default())
            .unwrap(),
    );
    agent.set_plugins(plugins.clone());
    DirectFixture {
        dir,
        store,
        agent: Arc::new(agent),
        plugins,
        provider,
        sandbox,
    }
}

fn run_turn(fixture: &DirectFixture, session: &hans::db::Session, text: &str) {
    let cancel = Arc::new(AtomicBool::new(false));
    fixture
        .agent
        .run(session, "alice", text, &mut |_| true, &cancel, None)
        .unwrap();
}

// ---------- HTTP fixture ----------

struct HttpFixture {
    port: u16,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
    agent: Arc<Agent>,
    secret: String,
}

impl Drop for HttpFixture {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn http_config(dir: &std::path::Path, script: Value, history: u32) -> Config {
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hans::auth::hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hans::auth::hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 29500},
        "providers": {"main": {"type": "fake", "model": "m1", "script": script}},
        "models": [{"id": "m1", "provider": "main", "contextLimit": 32000, "default": true}],
        "agent": {"maxSteps": 4, "historyMessages": history},
        "limits": {"loginPerMinute": 10000, "messagesPerMinute": 10000, "toolCallsPerMinute": 10000},
        "sharing": {"enabled": true, "allowPublic": false, "allowedUsers": ["bob"]},
        "automations": {"enabled": true}
    });
    validate_config(&input, "compact-http-test").unwrap()
}

fn http_fixture(script: Value, history: u32) -> HttpFixture {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!(
        "hans-compact-http-{}-{}-{suffix}",
        std::process::id(),
        now_ms()
    ));
    let config = http_config(&dir, script, history);
    let secret = config.secret.clone();
    let app = hans::http::App::create(config, &mut |_| {}).unwrap();
    let agent = app.agent.clone();
    let (listener, port) = hans::http::bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || hans::http::serve_listener(app, listener, flag));
    HttpFixture {
        port,
        shutdown,
        dir,
        agent,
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
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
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
        .unwrap_or_default();
    (status, payload)
}

fn json_body(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

fn rj(f: &HttpFixture, method: &str, path: &str, auth: &str, body: &str) -> (u16, Value) {
    let (status, text) = request(f.port, method, path, auth, body);
    (status, json_body(&text))
}

fn create_session(fixture: &HttpFixture, auth: &str) -> String {
    let (status, body) = request(
        fixture.port,
        "POST",
        "/api/sessions",
        auth,
        "{\"title\":\"ctx\"}",
    );
    assert_eq!(status, 201, "{body}");
    json_body(&body)["id"].as_str().unwrap().to_string()
}

fn say(fixture: &HttpFixture, auth: &str, id: &str, content: &str) -> String {
    let (status, body) = request(
        fixture.port,
        "POST",
        &format!("/api/sessions/{id}/messages"),
        auth,
        &json!({"content": content}).to_string(),
    );
    assert_eq!(status, 200, "{body}");
    body
}

// ---------- tests ----------

#[test]
#[rustfmt::skip]
fn context_shape_usage_active_and_scoping() {
    let fixture = http_fixture(
        json!([{"content": "reply-one", "usage": {
            "input_tokens": 11, "output_tokens": 7,
            "reasoning_tokens": 2, "cache_read_input_tokens": 3
        }}]),
        10,
    );
    let alice = basic("alice");
    let bob = basic("bob");
    let id = create_session(&fixture, &alice);

    let (status, body) = rj(&fixture, "GET", &format!("/api/sessions/{id}/context"), &alice, "");
    assert_eq!(status, 200, "{body}");
    let context = body;
    assert_eq!(context["sessionId"], id);
    assert_eq!(context["usage"], Value::Null, "absent usage stays null");
    assert_eq!(context["active"], false);
    assert_eq!(context["streaming"], false, "consumer streaming flag mirrors active");
    assert_eq!(context["model"], "m1");
    assert_eq!(context["contextLimit"], 32000);
    assert_eq!(context["compaction"], Value::Null);

    // Nothing older than the keep window: 400 and nothing recorded.
    let (status, body) = rj(&fixture, "POST", &format!("/api/sessions/{id}/compact"), &alice, "{}");
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["message"], "nothing to compact");
    assert_eq!(body["status"], "nothing_to_compact");
    assert_eq!(body["error"], "nothing to compact");

    let (status, _) = rj(&fixture, "GET", &format!("/api/sessions/{id}/context"), &bob, "");
    assert_eq!(status, 404, "foreign session context is invisible");

    // A shared reader may read context like the session itself.
    let (status, body) = rj(&fixture, "POST", &format!("/api/sessions/{id}/shares"), &alice, "{\"username\":\"bob\"}");
    assert_eq!(status, 200, "{body}");
    let (status, body) = rj(&fixture, "GET", &format!("/api/sessions/{id}/context"), &bob, "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["model"], "m1");

    let (status, _) = rj(&fixture, "POST", &format!("/api/sessions/{id}/compact"), &bob, "{}");
    assert_eq!(status, 403, "readable non-owner cannot compact");

    let sse = say(&fixture, &alice, &id, "hello one");
    assert!(sse.contains("reply-one"), "{sse}");

    let (status, body) = rj(&fixture, "GET", &format!("/api/sessions/{id}/context"), &alice, "");
    assert_eq!(status, 200);
    let context = body;
    assert_eq!(context["usage"]["input"], 11, "{context}");
    assert_eq!(context["usage"]["output"], 7);
    assert_eq!(context["usage"]["reasoning"], 2);
    assert_eq!(context["usage"]["cache"]["read"], 3);

    // Usage is visible on the assistant message in the session detail.
    let (status, body) = rj(&fixture, "GET", &format!("/api/sessions/{id}"), &alice, "");
    assert_eq!(status, 200);
    let detail = body;
    let assistant = detail["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|message| message["role"] == "assistant")
        .expect("assistant row");
    assert_eq!(assistant["usage"]["inputTokens"], 11, "{assistant}");

    // Reserved session reports active in a single context read.
    let token = fixture.agent.reserve(&id).expect("reserve");
    let (status, body) = rj(&fixture, "GET", &format!("/api/sessions/{id}/context"), &alice, "");
    assert_eq!(status, 200);
    assert_eq!(body["active"], true);
    assert_eq!(body["streaming"], true);
    fixture.agent.release(&id, token);

    // A session without any turn keeps usage null (never invented zeroes).
    let empty_id = create_session(&fixture, &alice);
    let (status, body) = rj(&fixture, "GET", &format!("/api/sessions/{empty_id}/context"), &alice, "");
    assert_eq!(status, 200);
    assert_eq!(body["usage"], Value::Null);
}

#[test]
#[rustfmt::skip]
fn compact_happy_idempotent_restart_and_originals_intact() {
    let fixture = http_fixture(
        json!([
            {"content": "turn-one"},
            {"content": "turn-two"},
            {"content": "turn-three"},
            {"content": "SUMMARY_MARKER consolidated facts"},
            {"content": "turn-four"}
        ]),
        2,
    );
    let alice = basic("alice");
    let id = create_session(&fixture, &alice);
    say(&fixture, &alice, &id, "question one");
    say(&fixture, &alice, &id, "question two");
    say(&fixture, &alice, &id, "question three");

    let (status, body) = rj(&fixture, "GET", &format!("/api/sessions/{id}"), &alice, "");
    assert_eq!(status, 200);
    let messages = body["messages"].as_array().unwrap().clone();
    assert_eq!(messages.len(), 6);
    // keep=2 newest rows, so the summary covers up to the 4th row.
    let upto = messages[3]["id"].as_i64().unwrap();

    let (status, body) = rj(&fixture, "POST", &format!("/api/sessions/{id}/compact"), &alice, "{\"reason\":\"manual\",\"idempotencyKey\":\"k1\"}");
    assert_eq!(status, 201, "{body}");
    let created = body;
    assert_eq!(created["uptoMessageId"], upto);
    assert_eq!(created["coverageVerified"], true);
    assert_eq!(created["sessionId"], id);
    assert_eq!(created["status"], "compacted");
    assert!(created["summary"].as_str().unwrap().contains("SUMMARY_MARKER"), "{created}");
    let compaction_id = created["id"].as_str().unwrap().to_string();
    assert!(compaction_id.starts_with("cmp_"));

    // Repeated key: same record, no second provider call (the next script
    // entry must still be turn-four's reply below).
    let (status, body) = rj(&fixture, "POST", &format!("/api/sessions/{id}/compact"), &alice, "{\"idempotencyKey\":\"k1\"}");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["id"], compaction_id);

    // While a run holds the reservation, a fresh compaction conflicts.
    let token = fixture.agent.reserve(&id).expect("reserve");
    let (status, body) = rj(&fixture, "POST", &format!("/api/sessions/{id}/compact"), &alice, "{\"idempotencyKey\":\"other\"}");
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["_tag"], "Conflict");
    assert_eq!(body["status"], "conflict");
    assert!(body["error"].as_str().unwrap().contains("already running"));
    fixture.agent.release(&id, token);

    // Strict body validation.
    for body_text in [
        "{\"bogus\":1}",
        "{\"idempotencyKey\":\"\"}",
        "{\"idempotencyKey\":123}",
        "{\"reason\":42}",
    ] {
        let (status, _) = rj(&fixture, "POST", &format!("/api/sessions/{id}/compact"), &alice, body_text);
        assert_eq!(status, 400, "{body_text}");
    }
    let long_reason = json!({"reason": "x".repeat(501)}).to_string();
    let (status, _) = rj(&fixture, "POST", &format!("/api/sessions/{id}/compact"), &alice, &long_reason);
    assert_eq!(status, 400, "reason over 500 chars");

    // Context now reports the compaction metadata (no summary text).
    let (status, body) = rj(&fixture, "GET", &format!("/api/sessions/{id}/context"), &alice, "");
    assert_eq!(status, 200);
    let context = body;
    assert_eq!(context["compaction"]["id"], compaction_id);
    assert_eq!(context["compaction"]["uptoMessageId"], upto);
    assert_eq!(context["compaction"]["coverageVerified"], true);
    assert!(!context.to_string().contains("SUMMARY_MARKER"), "summary text stays sealed");

    // Persisted across a reopen with the same key material.
    let reopened = Store::open_with_crypto(
        &fixture.dir.join("hans.db"),
        Crypto::from_config(None, &fixture.secret, false).unwrap(),
    )
    .unwrap();
    let stored = reopened
        .compaction_by_key(&id, "alice", "k1")
        .unwrap()
        .expect("stored compaction");
    assert_eq!(stored.id, compaction_id);
    assert!(stored.summary.contains("SUMMARY_MARKER"));

    let sse = say(&fixture, &alice, &id, "question four");
    assert!(sse.contains("turn-four"), "{sse}");
    assert!(
        !sse.contains("Echo:"),
        "idempotent replay consumed no entry"
    );

    // Original rows were never rewritten or deleted.
    let (status, body) = rj(&fixture, "GET", &format!("/api/sessions/{id}"), &alice, "");
    assert_eq!(status, 200);
    let messages = body["messages"].as_array().unwrap().clone();
    assert_eq!(messages.len(), 8);
    assert_eq!(messages[0]["content"], "question one");
}

#[test]
#[rustfmt::skip]
fn compact_agent_history_goals_automation_subagent_and_rekey() {
    let fixture = direct_fixture();
    let session = fixture.store.create_session("alice", "compact me").unwrap();
    fixture.provider.push_reply("answer one");
    fixture.provider.push_reply("answer two");
    fixture.provider.push_reply("answer three");
    run_turn(&fixture, &session, "first question");
    run_turn(&fixture, &session, "second question");
    run_turn(&fixture, &session, "third question");
    assert_eq!(fixture.provider.call_count(), 3);
    // Providers that report no usage leave the field absent end-to-end.
    let assistant = fixture
        .store
        .list_messages(&session.id, "alice", 10)
        .unwrap()
        .into_iter()
        .find(|message| message.role == "assistant")
        .unwrap();
    assert!(assistant.usage.is_none(), "no usage invented");
    assert_eq!(
        fixture
            .store
            .latest_assistant_usage(&session.id, "alice")
            .unwrap(),
        None
    );

    // Goal via the real command path.
    {
        let mut sink = |_: &Value| true;
        let mut ctx = hans::commands::CommandContext {
            store: &fixture.store,
            sandbox: &fixture.sandbox,
            session: &session,
            username: "alice",
            automation: None,
            plugins: Some(fixture.plugins.as_ref()),
            queue_max_depth: 10,
            emit: &mut sink,
        };
        hans::commands::run(&mut ctx, "goal", "ship the widget").unwrap();
    }
    assert_eq!(
        fixture.provider.call_count(),
        3,
        "goal command makes no provider call"
    );

    // Automation inbox entry queued before compaction must survive it.
    fixture
        .store
        .enqueue_inbox(
            "msg_aut_c_1",
            "alice",
            &session.id,
            "aut_c",
            "AUTOMATION_MARKER please run",
            &json!({"automation": true}),
        )
        .unwrap();
    assert_eq!(
        fixture
            .store
            .pending_inbox_count(&session.id, "alice")
            .unwrap(),
        1
    );

    fixture.provider.push_reply("SUMMARY_MARKER consolidated");
    let outcome = fixture
        .agent
        .compact_session(&session, "alice", Some("k1"))
        .unwrap();
    let hans::compaction_store::CompactOutcome::Created(record) = outcome else {
        panic!("expected Created, got {outcome:?}");
    };
    assert!(record.summary.contains("SUMMARY_MARKER"));
    assert_eq!(fixture.provider.call_count(), 4, "exactly one summary call");
    let captured = fixture.provider.captured();
    let summary_call = &captured[3];
    assert_eq!(summary_call["tools"], json!([]));
    let summary_text = summary_call["messages"][1]["content"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(summary_text.contains("first question"));
    assert!(summary_text.contains("answer two"));
    assert!(
        !summary_text.contains("third question"),
        "recent window is not summarized: {summary_text}"
    );

    let outcome = fixture.agent.compact_session(&session, "alice", Some("k1")).unwrap();
    match outcome {
        hans::compaction_store::CompactOutcome::Existing(existing) => assert_eq!(existing.id, record.id),
        other => panic!("expected Existing, got {other:?}"),
    }
    assert_eq!(fixture.provider.call_count(), 4);
    let outcome = fixture.agent.compact_session(&session, "alice", Some("k2")).unwrap();
    assert!(matches!(outcome, hans::compaction_store::CompactOutcome::NothingToCompact));
    assert_eq!(fixture.provider.call_count(), 4, "no provider call without new coverage");
    fixture.provider.push_reply("answer four");
    run_turn(&fixture, &session, "fourth question");
    let last_messages = fixture.provider.captured().last().unwrap()["messages"].to_string();
    assert!(last_messages.contains("[Compacted conversation summary (messages up to #"), "summary block: {last_messages}");
    assert!(last_messages.contains("SUMMARY_MARKER"));
    assert!(last_messages.contains("AUTOMATION_MARKER"));
    assert!(last_messages.contains("fourth question"));
    assert!(!last_messages.contains("first question"), "compacted rows leave window: {last_messages}");
    assert!(last_messages.contains("ship the widget"), "goal prompt still appended");
    assert_eq!(fixture.store.pending_inbox_count(&session.id, "alice").unwrap(), 0);
    fixture.provider.push_reply("SUMMARY2_MARKER");
    let outcome = fixture.agent.compact_session(&session, "alice", Some("k2")).unwrap();
    let hans::compaction_store::CompactOutcome::Created(second) = outcome else { panic!("expected incremental compaction, got {outcome:?}") };
    assert_ne!(second.id, record.id);
    assert!(second.upto_message_id > record.upto_message_id);
    assert_eq!(fixture.provider.call_count(), 6);
    let captures = fixture.provider.captured();
    let incremental = captures[5]["messages"][1]["content"].as_str().unwrap();
    assert!(incremental.contains("SUMMARY_MARKER"));
    assert!(incremental.contains("third question"));
    assert!(!incremental.contains("first question"));
    let child = fixture.store.create_agent_session("alice", "kid", "general", Some(&session.id)).unwrap();
    for index in 0..3 {
        fixture.store.add_message(&child.id, "alice", NewMessage { role: "user", content: &format!("child question {index}"), ..Default::default() }).unwrap();
        fixture.store.add_message(&child.id, "alice", NewMessage { role: "assistant", content: &format!("child answer {index}"), ..Default::default() }).unwrap();
    }
    fixture.provider.push_reply("CHILD_SUMMARY_MARKER");
    let outcome = fixture.agent.compact_session(&child, "alice", None).unwrap();
    let hans::compaction_store::CompactOutcome::Created(child_record) = outcome else { panic!("expected child Created, got {outcome:?}") };
    assert!(child_record.summary.contains("CHILD_SUMMARY_MARKER"));
    assert_eq!(fixture.store.latest_compaction(&session.id, "alice").unwrap().unwrap().id, second.id);
    let old = Crypto::from_config(None, "0123456789abcdef0123456789abcdef", false).unwrap();
    fixture.store.rekey(&old, &Crypto::new([9u8; 32])).unwrap();
    let reopened = Store::open_with_crypto(&fixture.dir.join("hans.db"), Crypto::new([9u8; 32])).unwrap();
    assert!(reopened.latest_compaction(&child.id, "alice").unwrap().unwrap().summary.contains("CHILD_SUMMARY_MARKER"));
    assert_eq!(reopened.list_messages(&child.id, "alice", 10).unwrap()[0].content, "child question 0");
}

#[test]
fn compact_consumes_oversized_rows_and_later_decisions_before_advancing() {
    use hans::compaction_store::CompactOutcome;

    let fixture = direct_fixture();
    let session = fixture
        .store
        .create_session("alice", "long history")
        .unwrap();
    let giant = format!("{}ROW_END", "ä".repeat(110_000));
    let add = |content: &str| {
        fixture
            .store
            .add_message(
                &session.id,
                "alice",
                NewMessage {
                    role: "user",
                    content,
                    ..Default::default()
                },
            )
            .unwrap()
    };
    add(&giant);
    let decision = add("DECISION_MARKER");
    add("TAIL_ONE");
    add("TAIL_TWO");

    fixture.provider.push_reply("FIRST_SUMMARY");
    fixture
        .provider
        .push_reply("DECISION_MARKER merged summary");
    let CompactOutcome::Created(record) = fixture
        .agent
        .compact_session(&session, "alice", Some("oversized"))
        .unwrap()
    else {
        panic!("compaction should succeed")
    };
    assert_eq!(record.upto_message_id, decision.id);
    let captured = fixture.provider.captured();
    assert_eq!(captured.len(), 2);
    assert!(!captured[0]["messages"][1]["content"]
        .as_str()
        .unwrap()
        .contains("ROW_END"));
    let second = captured[1]["messages"][1]["content"].as_str().unwrap();
    assert!(second.contains("FIRST_SUMMARY"));
    assert!(second.contains("ROW_END"));
    assert!(second.contains("DECISION_MARKER"));
    for call in &captured {
        assert!(
            call["messages"][1]["content"]
                .as_str()
                .unwrap()
                .chars()
                .count()
                <= 100_000
        );
        assert_eq!(call["tools"], json!([]));
    }
    let outcome = fixture
        .agent
        .compact_session(&session, "alice", Some("oversized"))
        .unwrap();
    assert!(matches!(outcome, CompactOutcome::Existing(existing) if existing.id == record.id));
    assert_eq!(fixture.provider.call_count(), 2);

    fixture.provider.push_reply("answer");
    run_turn(&fixture, &session, "new turn");
    let last = fixture.provider.captured().last().unwrap()["messages"].to_string();
    assert!(last.contains("DECISION_MARKER"));
    assert!(last.contains("TAIL_ONE"));
    assert!(last.contains("TAIL_TWO"));
    assert!(!last.contains("ROW_END"));
}

#[test]
fn failed_later_fragment_does_not_store_a_boundary_and_retry_is_possible() {
    use hans::compaction_store::CompactOutcome;

    let fixture = direct_fixture();
    let session = fixture
        .store
        .create_session("alice", "partial failure")
        .unwrap();
    let large = format!("{}LAST_FRAGMENT", "x".repeat(120_000));
    for content in [large.as_str(), "tail one", "tail two"] {
        fixture
            .store
            .add_message(
                &session.id,
                "alice",
                NewMessage {
                    role: "user",
                    content,
                    ..Default::default()
                },
            )
            .unwrap();
    }
    fixture.provider.push_reply("first chunk");
    fixture.provider.push_reply("");
    assert!(fixture
        .agent
        .compact_session(&session, "alice", Some("retry"))
        .is_err());
    assert!(fixture
        .store
        .latest_compaction(&session.id, "alice")
        .unwrap()
        .is_none());

    fixture.provider.push_reply("first chunk retried");
    fixture.provider.push_reply("complete");
    let CompactOutcome::Created(record) = fixture
        .agent
        .compact_session(&session, "alice", Some("retry"))
        .unwrap()
    else {
        panic!("failed idempotency key should be retryable")
    };
    assert_eq!(record.summary, "complete");
    assert!(fixture.provider.captured()[3]["messages"][1]["content"]
        .as_str()
        .unwrap()
        .contains("LAST_FRAGMENT"));
    assert_eq!(fixture.provider.call_count(), 4);
}

#[test]
fn compacted_history_over_safety_limit_fails_before_a_provider_call() {
    let fixture = direct_fixture();
    let session = fixture
        .store
        .create_session("alice", "bounded tail")
        .unwrap();
    let add = |content: &str| {
        fixture
            .store
            .add_message(
                &session.id,
                "alice",
                NewMessage {
                    role: "user",
                    content,
                    ..Default::default()
                },
            )
            .unwrap()
    };
    add("old");
    add("tail one");
    add("tail two");
    fixture.provider.push_reply("summary");
    fixture
        .agent
        .compact_session(&session, "alice", None)
        .unwrap();
    for _ in 0..256 {
        add("still unsummarized");
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let err = fixture
        .agent
        .run(&session, "alice", "new", &mut |_| true, &cancel, None)
        .unwrap_err();
    assert!(err.contains("compaction required"), "{err}");
    assert_eq!(fixture.provider.call_count(), 1);
}

#[test]
fn compact_recovers_from_a_single_oversized_recent_turn_without_dropping_fragments() {
    use hans::compaction_store::CompactOutcome;

    let fixture = direct_fixture();
    let session = fixture.store.create_session("alice", "giant tail").unwrap();
    let add = |role: &str, content: &str| {
        fixture
            .store
            .add_message(
                &session.id,
                "alice",
                NewMessage {
                    role,
                    content,
                    ..Default::default()
                },
            )
            .unwrap()
    };
    add("user", "OLD_DECISION");
    add("user", "small tail");
    add("assistant", "small response");
    fixture.provider.push_reply("OLD_SUMMARY");
    let CompactOutcome::Created(old) = fixture
        .agent
        .compact_session(&session, "alice", Some("initial"))
        .unwrap()
    else {
        panic!("expected initial compact")
    };
    assert!(old.coverage_verified);
    // Escaping alone makes this turn exceed the hard 512 KiB history limit.
    // It is the newest turn and must not be pinned forever by historyMessages.
    let giant = format!("{}GIANT_TAIL_END", "\u{0001}".repeat(100_000));
    add("user", &giant);
    let last = add("assistant", "GIANT_RESPONSE_END");
    fixture.provider.push_reply("partial carry");
    fixture
        .provider
        .push_reply("GIANT_TAIL_END and response summarized");
    let CompactOutcome::Created(new) = fixture
        .agent
        .compact_session(&session, "alice", Some("giant"))
        .unwrap()
    else {
        panic!("oversized final turn must be compactable")
    };
    assert_eq!(new.upto_message_id, last.id);
    assert!(new.coverage_verified);
    let calls = fixture.provider.captured();
    assert_eq!(calls.len(), 3);
    assert!(calls[1]["messages"][1]["content"]
        .as_str()
        .unwrap()
        .contains("OLD_SUMMARY"));
    assert!(!calls[1]["messages"][1]["content"]
        .as_str()
        .unwrap()
        .contains("OLD_DECISION"));
    let last_fragment = calls[2]["messages"][1]["content"].as_str().unwrap();
    assert!(last_fragment.contains("GIANT_TAIL_END"));
    assert!(last_fragment.contains("GIANT_RESPONSE_END"));
    for call in &calls[1..] {
        assert!(serde_json::to_vec(&call["messages"]).unwrap().len() <= 512 * 1024);
    }
    fixture.provider.push_reply("resumed");
    run_turn(&fixture, &session, "new ordinary question");
    let history = fixture.provider.captured().last().unwrap()["messages"].to_string();
    assert!(history.contains("GIANT_TAIL_END and response summarized"));
    assert!(history.contains("new ordinary question"));
    assert!(history.len() < 512 * 1024);
    assert!(fixture
        .store
        .list_messages(&session.id, "alice", 100)
        .unwrap()
        .iter()
        .any(|message| message.content == giant));
}

#[test]
fn legacy_watermark_is_rebuilt_from_originals_before_being_trusted() {
    use hans::compaction_store::CompactOutcome;
    let fixture = direct_fixture();
    let session = fixture
        .store
        .create_session("alice", "legacy coverage")
        .unwrap();
    let add = |content: &str| {
        fixture
            .store
            .add_message(
                &session.id,
                "alice",
                NewMessage {
                    role: "user",
                    content,
                    ..Default::default()
                },
            )
            .unwrap()
    };
    let omitted = add("LEGACY_OMITTED_DECISION");
    add("tail one");
    add("tail two");
    let legacy = fixture
        .store
        .insert_compaction(
            "alice",
            &session.id,
            "LEGACY_MISLEADING_SUMMARY",
            omitted.id,
            Some("old"),
        )
        .unwrap();
    assert!(!legacy.coverage_verified);
    let cancel = Arc::new(AtomicBool::new(false));
    let err = fixture
        .agent
        .run(&session, "alice", "attempt", &mut |_| true, &cancel, None)
        .unwrap_err();
    assert!(err.contains("legacy summary coverage"));
    assert_eq!(fixture.provider.call_count(), 0);
    fixture
        .provider
        .push_reply("LEGACY_OMITTED_DECISION recovered");
    let CompactOutcome::Created(verified) = fixture
        .agent
        .compact_session(&session, "alice", Some("repair"))
        .unwrap()
    else {
        panic!("legacy compaction repair should succeed")
    };
    assert!(verified.coverage_verified);
    assert!(verified.upto_message_id >= omitted.id);
    let captures = fixture.provider.captured();
    let transcript = captures[0]["messages"][1]["content"].as_str().unwrap();
    assert!(transcript.contains("LEGACY_OMITTED_DECISION"));
    assert!(!transcript.contains("LEGACY_MISLEADING_SUMMARY"));
    fixture.provider.push_reply("recovered turn");
    run_turn(&fixture, &session, "follow up");
    assert!(fixture.provider.captured().last().unwrap()["messages"]
        .to_string()
        .contains("LEGACY_OMITTED_DECISION recovered"));
}

#[test]
fn overlarge_summary_does_not_replace_verified_checkpoint() {
    use hans::compaction_store::CompactOutcome;
    let fixture = direct_fixture();
    let session = fixture
        .store
        .create_session("alice", "overlarge summary")
        .unwrap();
    let add = |content: &str| {
        fixture
            .store
            .add_message(
                &session.id,
                "alice",
                NewMessage {
                    role: "user",
                    content,
                    ..Default::default()
                },
            )
            .unwrap()
    };
    for content in ["old", "tail one", "tail two"] {
        add(content);
    }
    fixture.provider.push_reply("verified summary");
    let CompactOutcome::Created(verified) = fixture
        .agent
        .compact_session(&session, "alice", Some("valid"))
        .unwrap()
    else {
        panic!("initial compact")
    };
    add("another");
    fixture.provider.push_reply(&"x".repeat(16 * 1024 + 1));
    let error = fixture
        .agent
        .compact_session(&session, "alice", Some("invalid"))
        .unwrap_err();
    assert!(error.contains("summary over 16 KiB"));
    assert_eq!(
        fixture
            .store
            .latest_compaction(&session.id, "alice")
            .unwrap()
            .unwrap()
            .id,
        verified.id
    );
    assert!(fixture
        .store
        .compaction_by_key(&session.id, "alice", "invalid")
        .unwrap()
        .is_none());
}

#[path = "compact_context/recovery.rs"]
mod recovery;

#[test]
fn automatic_compaction_preference_is_owner_only_and_strict() {
    let f = http_fixture(json!([]), 2);
    let alice = basic("alice");
    let bob = basic("bob");
    let id = create_session(&f, &alice);
    let route = format!("/api/sessions/{id}/auto-compaction");
    let (status, body) = rj(&f, "GET", &route, &alice, "");
    assert_eq!(status, 200);
    assert_eq!(body["enabled"], false);
    assert!(body["ownerOverride"].is_null());
    for invalid in ["{}", "{\"enabled\":1}", "{\"enabled\":true,\"extra\":1}"] {
        assert_eq!(rj(&f, "PATCH", &route, &alice, invalid).0, 400);
    }
    assert_eq!(rj(&f, "PATCH", &route, &bob, "{\"enabled\":true}").0, 404);
    assert_eq!(rj(&f, "GET", &route, &bob, "").0, 404);
    let (status, body) = rj(&f, "PATCH", &route, &alice, "{\"enabled\":true}");
    assert_eq!(status, 200);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["ownerOverride"], true);
    assert_eq!(rj(&f, "GET", &route, &alice, "").1["enabled"], true);
    let (status, body) = rj(&f, "PATCH", &route, &alice, "{\"enabled\":null}");
    assert_eq!(status, 200);
    assert_eq!(body["enabled"], false);
    assert!(body["ownerOverride"].is_null());
}
