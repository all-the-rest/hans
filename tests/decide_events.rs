//! Wave 2 integration: `decide` automation action (exactly one provider
//! call, strict label dispatch) and global event publishing (`#51`:
//! owner routing, envelope, sanitized run failures, replay).

use base64::Engine;
use hans::agent::Agent;
use hans::automation_store::NewAutomation;
use hans::automations::AutomationRuntime;
use hans::config::validate_config;
use hans::crypto::Crypto;
use hans::db::Store;
use hans::mcp::McpManager;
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

// ---------- scripted provider (counts, captures, replies / errors) ----------

#[derive(Clone)]
struct ScriptedProvider {
    calls: Arc<AtomicUsize>,
    captured: Arc<Mutex<Vec<Value>>>,
    replies: Arc<Mutex<VecDeque<String>>>,
    error: Arc<Mutex<Option<String>>>,
}

impl ScriptedProvider {
    fn new() -> Self {
        Self {
            calls: Arc::new(AtomicUsize::new(0)),
            captured: Arc::new(Mutex::new(Vec::new())),
            replies: Arc::new(Mutex::new(VecDeque::new())),
            error: Arc::new(Mutex::new(None)),
        }
    }
    fn arc(&self) -> Arc<dyn Provider> {
        Arc::new(self.clone())
    }
    fn push_reply(&self, reply: &str) {
        self.replies.lock().unwrap().push_back(reply.to_string());
    }
    fn set_error(&self, error: &str) {
        *self.error.lock().unwrap() = Some(error.to_string());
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
        if let Some(error) = self.error.lock().unwrap().clone() {
            return Err(error);
        }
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

// ---------- runtime fixture ----------

struct Fixture {
    dir: PathBuf,
    store: Arc<Store>,
    runtime: AutomationRuntime,
    decide: ScriptedProvider,
    agent_provider: ScriptedProvider,
    events: Arc<hans::events::EventBus>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture(with_decision: bool) -> Fixture {
    fixture_opts(with_decision, false)
}

fn fixture_opts(with_decision: bool, restricted: bool) -> Fixture {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!(
        "hans-decide-events-{}-{with_decision}-{suffix}",
        std::process::id()
    ));
    let mut input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": "scrypt$test", "role": "admin"},
            {"username": "bob", "passwordHash": "scrypt$test", "role": "user"}
        ],
        "sandbox": {
            "runtime": "local",
            "dataDir": dir.join("sandboxes"),
            "uidBase": 29000,
            "commandTimeoutMs": 10000,
            "codeTimeoutMs": 5000,
            "codeMaxOutputBytes": 65536,
            "codeMaxHeapBytes": 33554432
        },
        "providers": {
            "main": {"type": "fake", "model": "main-model"},
            "dec": {"type": "fake", "model": "dec-model"}
        },
        "models": [
            {"id": "main-model", "provider": "main"},
            {"id": "dec-model", "provider": "dec"}
        ],
        "agent": {"maxSteps": 2, "historyMessages": 10, "maxSubagentDepth": 2},
        "limits": {"messagesPerMinute": 1000, "toolCallsPerMinute": 1000},
        "mcp": {
            "timeoutMs": 1000,
            "servers": [{"name": "web", "url": "http://127.0.0.1:1/mcp"}],
            "agents": {"general": ["web"]}
        },
        "automations": {
            "enabled": true,
            "minIntervalSecs": 60,
            "codeMinIntervalSecs": 15,
            "tickSecs": 5,
            "codeTimeoutMs": 4000
        }
    });
    if restricted {
        input["providers"]["dec"]["allowedUsers"] = json!(["alice"]);
    }
    let config = validate_config(&input, "decide-events-test").unwrap();
    let crypto = Crypto::from_config(None, &config.secret, false).unwrap();
    let store = Arc::new(Store::open_with_crypto(&config.db, crypto).unwrap());
    let sandbox = Arc::new(Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap());
    let agent_provider = ScriptedProvider::new();
    let decide = ScriptedProvider::new();
    let limiter = Arc::new(RateLimiter::new());
    let mcp = Arc::new(McpManager::new(&config.mcp));
    let events = Arc::new(hans::events::EventBus::new());
    let mut agent = Agent::new(
        store.clone(),
        sandbox.clone(),
        agent_provider.arc(),
        config.agent.clone(),
        Arc::new(config.clone()),
        config.limits.clone(),
        limiter.clone(),
        mcp.clone(),
    );
    agent.set_events(events.clone());
    let models = if restricted {
        Some(Arc::new(ModelRegistry::from_config(&config).unwrap()))
    } else {
        with_decision.then(|| {
            Arc::new(ModelRegistry::from_parts(
                vec![("dec-model".to_string(), decide.arc())],
                Some(decide.arc()),
            ))
        })
    };
    let runtime = AutomationRuntime {
        store: store.clone(),
        sandbox,
        agent: Arc::new(agent),
        config: Arc::new(config),
        limiter,
        doorbell: Arc::new(hans::automations::Doorbell::new()),
        mcp,
        listeners: hans::automation_events::ListenerRegistry::new(),
        models,
        events: events.clone(),
        jobs: None,
    };
    Fixture {
        dir,
        store,
        runtime,
        decide,
        agent_provider,
        events,
    }
}

fn decide_action() -> Value {
    json!({
        "type": "decide",
        "decisionPrompt": "Classify the input into a or b.",
        "labels": ["a", "b"],
        "branches": {
            "a": {"type": "prompt", "prompt": "branch A arrived"},
            "b": {"type": "prompt", "prompt": "branch B arrived"}
        },
        "fallback": null,
        "input": "prompt",
        "prompt": "SECRET_INPUT classify me",
        "model": "dec-model"
    })
}

fn body(session_id: &str, action: Value) -> Value {
    json!({
        "name": "router",
        "trigger": {"type": "every", "seconds": 60},
        "action": action,
        "sessionId": session_id,
    })
}

fn collect(sub: &hans::events::Subscription) -> Vec<Value> {
    let mut out = Vec::new();
    while let Ok(event) = sub.rx.recv_timeout(Duration::from_millis(250)) {
        out.push(event.as_ref().clone());
    }
    out
}

// ---------- decide tests ----------

#[test]
fn decide_prompt_branch_one_call_no_turn_and_delivery_event() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "router").unwrap();
    let alice_sub = fixture.events.subscribe("alice", None);
    let bob_sub = fixture.events.subscribe("bob", None);
    fixture.decide.push_reply("a");
    let created = fixture
        .runtime
        .create("alice", &session, &body(&session.id, decide_action()), None)
        .unwrap();
    let after = fixture.runtime.run_now(&created.id, "alice", None).unwrap();

    assert_eq!(fixture.decide.call_count(), 1, "exactly one decision call");
    assert_eq!(fixture.agent_provider.call_count(), 0, "no agent turn");
    let captured = fixture.decide.captured();
    assert_eq!(captured.len(), 1);
    let messages = &captured[0]["messages"];
    assert_eq!(
        messages.as_array().unwrap().len(),
        2,
        "no history/system extras: {messages}"
    );
    assert_eq!(messages[0]["role"], "system");
    assert_eq!(messages[0]["content"], "Classify the input into a or b.");
    assert_eq!(messages[1]["role"], "user");
    assert!(messages[1]["content"]
        .as_str()
        .unwrap()
        .contains("SECRET_INPUT classify me"));
    assert_eq!(captured[0]["tools"], json!([]), "no tools offered");
    assert_eq!(after.last_outcome.as_deref(), Some("ok"));
    assert_eq!(after.last_output.as_deref(), Some("decide:a"));
    assert!(
        !after
            .last_output
            .as_deref()
            .unwrap()
            .contains("SECRET_INPUT"),
        "output carries no input payload"
    );
    // Branch prompt only enqueued: inbox pending, transcript still empty.
    assert_eq!(
        fixture
            .store
            .pending_inbox_count(&session.id, "alice")
            .unwrap(),
        1
    );
    assert!(fixture
        .store
        .list_messages(&session.id, "alice", 100)
        .unwrap()
        .is_empty());
    let drained = fixture.store.drain_inbox(&session.id, "alice").unwrap();
    assert_eq!(drained.len(), 1);
    assert!(drained[0].text.contains("branch A arrived"));
    assert!(!drained[0].text.contains("branch B"));

    let alice_events = collect(&alice_sub);
    assert!(alice_events.iter().any(|event| {
        event["type"] == "automation.delivered"
            && event["data"]["automationId"] == created.id
            && event["data"]["sessionId"] == session.id
    }));
    assert!(collect(&bob_sub).is_empty(), "bob receives no alice events");
}

#[test]
fn decide_branch_notify_rule_takes_precedence() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "router").unwrap();
    let sub = fixture.events.subscribe("alice", None);
    fixture.decide.push_reply("a");
    let mut action = decide_action();
    action["branches"]["a"]["notify"] = json!({"on": "always"});
    // The decide-level rule is the fallback, not an override of the branch.
    action["notify"] = json!({"on": "failed"});
    let created = fixture
        .runtime
        .create("alice", &session, &body(&session.id, action), None)
        .unwrap();
    fixture.runtime.run_now(&created.id, "alice", None).unwrap();
    let events = collect(&sub);
    let notify = events
        .iter()
        .find(|event| event["type"] == "automation.notify")
        .expect("branch rule publishes a notification");
    assert_eq!(notify["data"]["on"], "always");
    assert_eq!(notify["data"]["outcome"], "finished");
    assert_eq!(notify["data"]["sessionId"], session.id);
}

#[test]
fn decide_level_notify_rule_applies_when_the_branch_has_none() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "router").unwrap();
    let sub = fixture.events.subscribe("alice", None);
    fixture.decide.push_reply("a");
    let mut action = decide_action();
    action["notify"] = json!({"on": "always"});
    let created = fixture
        .runtime
        .create("alice", &session, &body(&session.id, action), None)
        .unwrap();
    fixture.runtime.run_now(&created.id, "alice", None).unwrap();
    let events = collect(&sub);
    let notify = events
        .iter()
        .find(|event| event["type"] == "automation.notify")
        .expect("decide-level rule is the fallback");
    assert_eq!(notify["data"]["on"], "always");
    assert_eq!(notify["data"]["outcome"], "finished");
}

#[test]
fn decide_branch_notify_rule_survives_a_failed_branch() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "router").unwrap();
    let target = fixture
        .store
        .create_session("alice", "branch-target")
        .unwrap();
    let sub = fixture.events.subscribe("alice", None);
    fixture.decide.push_reply("a");
    let mut action = decide_action();
    // Branch rule differs from the decide-level rule: a failure must report
    // the rule that actually governed the run (the branch's `always`).
    action["branches"]["a"]["notify"] = json!({"on": "always"});
    action["notify"] = json!({"on": "finished"});
    let created = fixture
        .runtime
        .create("alice", &session, &body(&target.id, action), None)
        .unwrap();
    // The branch target vanishes after creation: dispatch fails.
    fixture.store.delete_session(&target.id, "alice").unwrap();
    let _ = fixture.runtime.run_now(&created.id, "alice", None);
    let events = collect(&sub);
    let notify = events
        .iter()
        .find(|event| event["type"] == "automation.notify")
        .expect("branch rule publishes on the failure path");
    assert_eq!(notify["data"]["on"], "always");
    assert_eq!(notify["data"]["outcome"], "skipped");
    assert_eq!(notify["data"]["sessionId"], Value::Null);
}

#[test]
fn decide_invalid_label_fallback_and_error_without_fallback() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "fallback").unwrap();
    let mut action = decide_action();
    action["fallback"] = json!("b");
    fixture.decide.push_reply("not-a-label");
    let created = fixture
        .runtime
        .create("alice", &session, &body(&session.id, action), None)
        .unwrap();
    let after = fixture.runtime.run_now(&created.id, "alice", None).unwrap();
    assert_eq!(fixture.decide.call_count(), 1);
    assert_eq!(after.last_output.as_deref(), Some("decide:b"));
    let drained = fixture.store.drain_inbox(&session.id, "alice").unwrap();
    assert!(drained[0].text.contains("branch B arrived"));

    let mut strict = decide_action();
    strict["name"] = json!("x");
    fixture.decide.push_reply("still-not-a-label");
    let created2 = fixture
        .runtime
        .create("alice", &session, &body(&session.id, strict), None)
        .unwrap();
    let failed = fixture
        .runtime
        .run_now(&created2.id, "alice", None)
        .unwrap();
    assert_eq!(fixture.decide.call_count(), 2);
    assert_eq!(failed.last_outcome.as_deref(), Some("error"));
    assert_eq!(
        failed.last_output.as_deref(),
        Some("decision: invalid label")
    );
    assert_eq!(
        fixture
            .store
            .pending_inbox_count(&session.id, "alice")
            .unwrap(),
        0,
        "no branch invented on invalid label"
    );
}

#[test]
fn decide_strict_json_label_and_extra_key_rejected() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "json").unwrap();
    fixture.decide.push_reply("{\"label\":\"b\"}");
    let created = fixture
        .runtime
        .create("alice", &session, &body(&session.id, decide_action()), None)
        .unwrap();
    let after = fixture.runtime.run_now(&created.id, "alice", None).unwrap();
    assert_eq!(after.last_output.as_deref(), Some("decide:b"));

    let mut action = decide_action();
    action["fallback"] = json!("a");
    fixture.decide.push_reply("{\"label\":\"b\",\"extra\":1}");
    let created2 = fixture
        .runtime
        .create("alice", &session, &body(&session.id, action), None)
        .unwrap();
    let after2 = fixture
        .runtime
        .run_now(&created2.id, "alice", None)
        .unwrap();
    assert_eq!(
        after2.last_output.as_deref(),
        Some("decide:a"),
        "extra keys reject the object, so the fallback branch runs"
    );
    assert_eq!(fixture.decide.call_count(), 2);
}

#[test]
fn decide_validation_rejects_bad_shapes() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "bad").unwrap();
    let create_err = |action: Value| {
        fixture
            .runtime
            .create("alice", &session, &body(&session.id, action), None)
            .unwrap_err()
    };

    let mut missing = decide_action();
    missing["branches"].as_object_mut().unwrap().remove("b");
    assert!(create_err(missing).contains("branches"), "missing branch");

    let mut extra = decide_action();
    extra["branches"]["c"] = json!({"type": "prompt", "prompt": "c"});
    assert!(create_err(extra).contains("branches"), "extra branch");

    let mut nested = decide_action();
    nested["branches"]["a"] = decide_action();
    assert!(
        create_err(nested).contains("nested decide"),
        "nested decide"
    );

    let mut unknown_model = decide_action();
    unknown_model["model"] = json!("nope-model");
    assert!(
        create_err(unknown_model).contains("unknown model"),
        "unknown model"
    );

    let mut bad_input = decide_action();
    bad_input["input"] = json!("history");
    assert!(create_err(bad_input).contains("input"), "bad input");

    let mut bad_fallback = decide_action();
    bad_fallback["fallback"] = json!("c");
    assert!(
        create_err(bad_fallback).contains("fallback"),
        "fallback not a label"
    );
}

#[test]
fn decide_branches_cannot_override_run_options() {
    let fixture = fixture(true);
    let session = fixture
        .store
        .create_session("alice", "branch options")
        .unwrap();
    for key in ["mcpServers", "systemPrompt"] {
        let mut action = decide_action();
        action["branches"]["a"][key] = if key == "mcpServers" {
            json!([])
        } else {
            json!("agent")
        };
        let error = fixture
            .runtime
            .create("alice", &session, &body(&session.id, action), None)
            .unwrap_err();
        assert!(
            error.contains("inherit the top-level"),
            "{key} must be rejected: {error}"
        );
    }
    // The top-level options remain valid and are persisted for the run.
    let mut action = decide_action();
    action["mcpServers"] = json!([]);
    action["systemPrompt"] = json!("agent");
    let created = fixture
        .runtime
        .create("alice", &session, &body(&session.id, action), None)
        .unwrap();
    assert_eq!(created.action["systemPrompt"], json!("agent"));
    // The delivered branch inherits the top-level options as its run pin.
    fixture.decide.push_reply("a");
    fixture.runtime.run_now(&created.id, "alice", None).unwrap();
    let drained = fixture.store.drain_inbox(&session.id, "alice").unwrap();
    assert_eq!(drained.len(), 1);
    let pins = hans::run_pins::RunPins::from_metadata(drained[0].metadata.as_ref())
        .expect("branch delivery carries the inherited pin");
    assert_eq!(pins.mcp_servers, Some(Vec::new()));
    assert_eq!(
        pins.system_prompt,
        Some(hans::run_pins::SystemPromptMode::Agent)
    );
}

#[test]
fn decide_validation_rejects_without_provider_and_shell_on_event() {
    let fixture = fixture(false);
    let session = fixture.store.create_session("alice", "none").unwrap();
    let mut action = decide_action();
    action.as_object_mut().unwrap().remove("model");
    let error = fixture
        .runtime
        .create("alice", &session, &body(&session.id, action), None)
        .unwrap_err();
    assert!(
        error.contains("decision model is not configured"),
        "fail closed: {error}"
    );

    let shell_action = {
        let mut shell = decide_action();
        shell["branches"]["a"] = json!({"type": "shell", "command": "echo hi"});
        shell
    };
    let mut event_body = json!({
        "name": "on ping",
        "trigger": {"type": "event", "server": "web", "event": "ping"},
        "action": shell_action,
        "sessionId": session.id,
    });
    // The shell-branch rejection fires before any MCP server lookup.
    let mut with_model = decide_action();
    with_model["branches"]["a"] = json!({"type": "shell", "command": "echo hi"});
    event_body["action"] = with_model;
    let error = fixture
        .runtime
        .create("alice", &session, &event_body, None)
        .unwrap_err();
    assert!(
        error.contains("shell is not allowed"),
        "event shell ban: {error}"
    );
    let _ = &shell_action;
}

#[test]
fn decide_code_branch_and_time_trigger_scheduling() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "code").unwrap();
    let mut action = decide_action();
    action["branches"] = json!({
        "a": {"type": "code", "source": "return {state: {x: 1}}"},
        "b": {"type": "prompt", "prompt": "branch B arrived"}
    });
    fixture.decide.push_reply("a");
    let created = fixture
        .runtime
        .create("alice", &session, &body(&session.id, action), None)
        .unwrap();
    let after = fixture.runtime.run_now(&created.id, "alice", None).unwrap();
    assert_eq!(fixture.decide.call_count(), 1);
    assert_eq!(fixture.agent_provider.call_count(), 0);
    assert_eq!(after.state["x"], 1, "code branch state preserved");
    assert_eq!(after.last_output.as_deref(), Some("decide:a"));

    // `decide` is prompt-class for intervals: every=15 is below the 60 s floor.
    let mut fast = body(&session.id, decide_action());
    fast["trigger"] = json!({"type": "every", "seconds": 15});
    let error = fixture
        .runtime
        .create("alice", &session, &fast, None)
        .unwrap_err();
    assert!(
        error.contains(">= 60 seconds"),
        "prompt-class minimum: {error}"
    );

    // An `at` trigger keeps its ordinary schedule.
    let mut at = body(&session.id, decide_action());
    at["trigger"] = json!({"type": "at", "at": "2099-01-01T00:00:00Z"});
    let scheduled = fixture
        .runtime
        .create("alice", &session, &at, None)
        .unwrap();
    assert!(scheduled.next_due_at > hans::db::now_ms());
}

#[test]
fn decide_args_input_and_default_decision_provider() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "args").unwrap();
    let mut action = decide_action();
    action["input"] = json!("args");
    action.as_object_mut().unwrap().remove("prompt");
    action.as_object_mut().unwrap().remove("model");
    let mut body = body(&session.id, action);
    body["args"] = json!({"text": "ARGS_MARKER payload"});
    fixture.decide.push_reply("b");
    let created = fixture
        .runtime
        .create("alice", &session, &body, None)
        .unwrap();
    let after = fixture.runtime.run_now(&created.id, "alice", None).unwrap();
    assert_eq!(fixture.decide.call_count(), 1);
    let captured = fixture.decide.captured();
    assert_eq!(captured[0]["messages"][1]["content"], "ARGS_MARKER payload");
    assert_eq!(after.last_output.as_deref(), Some("decide:b"));
}

#[test]
fn decide_event_input_uses_untrusted_event_payload() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "evt").unwrap();
    let mut action = decide_action();
    action["input"] = json!("event");
    action.as_object_mut().unwrap().remove("prompt");
    action["branches"] = json!({
        "a": {"type": "prompt", "prompt": "branch A arrived"},
        "b": {"type": "prompt", "prompt": "branch B arrived"}
    });
    fixture
        .store
        .insert_automation(NewAutomation {
            id: "aut_evt_decide".to_string(),
            username: "alice",
            session_id: &session.id,
            name: "on ping",
            trigger: &json!({"type": "event", "server": "web", "event": "ping", "args": {}}),
            action: &action,
            tz: "UTC",
            next_due_at: i64::MAX,
            expires_at: None,
            args: &json!({}),
        })
        .unwrap();
    fixture
        .store
        .ensure_event_subscription("aut_evt_decide", "web", "ping")
        .unwrap();
    fixture
        .store
        .record_event(
            "aut_evt_decide",
            "alice",
            "web",
            "ping",
            "e1",
            "2026-12-15T00:00:00Z",
            &json!({"message": "EVENT_MARKER"}),
            None,
            &json!({}),
        )
        .unwrap();
    fixture.decide.push_reply("b");
    fixture.runtime.tick().unwrap();
    assert_eq!(fixture.decide.call_count(), 1);
    let captured = fixture.decide.captured();
    let user = captured[0]["messages"][1]["content"].as_str().unwrap();
    assert!(
        user.contains("[Untrusted MCP event from web ping (e1)"),
        "{user}"
    );
    assert!(user.contains("EVENT_MARKER"), "{user}");
    let after = fixture
        .store
        .get_automation("aut_evt_decide", "alice")
        .unwrap()
        .unwrap();
    assert_eq!(after.last_output.as_deref(), Some("decide:b"));
    let drained = fixture.store.drain_inbox(&session.id, "alice").unwrap();
    assert_eq!(drained.len(), 1);
    assert!(drained[0].text.contains("branch B arrived"));
}

// ---------- global event tests ----------

#[test]
fn run_events_sequence_envelope_and_no_content() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "run").unwrap();
    let sub = fixture.events.subscribe("alice", None);
    let cancel = Arc::new(AtomicBool::new(false));
    fixture
        .runtime
        .agent
        .run(
            &session,
            "alice",
            "USER_CONTENT_MARKER hello",
            &mut |_| true,
            &cancel,
            None,
        )
        .unwrap();
    let events = collect(&sub);
    let types: Vec<&str> = events
        .iter()
        .map(|event| event["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        vec![
            "run.started",
            "message.added",
            "message.added",
            "run.finished"
        ],
        "{types:?}"
    );
    assert_eq!(events[1]["data"]["role"], "user");
    assert_eq!(events[2]["data"]["role"], "assistant");
    assert_eq!(events[3]["data"]["sessionId"], session.id);
    assert!(events[3]["data"]["messageId"].as_i64().is_some());
    let mut last_seq = 0u64;
    for event in &events {
        let seq = event["seq"].as_u64().unwrap();
        assert!(seq > last_seq, "monotonic seq");
        last_seq = seq;
        assert_eq!(event["id"], format!("evt_{seq}"));
        assert!(event["created"].as_i64().is_some());
    }
    let joined = events
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !joined.contains("USER_CONTENT_MARKER"),
        "no content in events"
    );
}

#[test]
fn run_failed_category_is_sanitized() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "fail").unwrap();
    fixture
        .agent_provider
        .set_error("provider exploded SECRET_PROVIDER_MARKER");
    let sub = fixture.events.subscribe("alice", None);
    let cancel = Arc::new(AtomicBool::new(false));
    let result =
        fixture
            .runtime
            .agent
            .run(&session, "alice", "hello", &mut |_| true, &cancel, None);
    assert!(result.is_err());
    let events = collect(&sub);
    let failed = events
        .iter()
        .find(|event| event["type"] == "run.failed")
        .expect("run.failed published");
    assert_eq!(failed["data"]["category"], "provider");
    assert_eq!(failed["data"]["sessionId"], session.id);
    let joined = events
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !joined.contains("SECRET_PROVIDER_MARKER"),
        "provider error text never reaches the bus: {joined}"
    );
    assert!(!events
        .iter()
        .any(|event| event["type"] == "run.interrupted"));
}

#[test]
fn run_interrupted_on_cancel() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "cancel").unwrap();
    let sub = fixture.events.subscribe("alice", None);
    let cancel = Arc::new(AtomicBool::new(true));
    let result =
        fixture
            .runtime
            .agent
            .run(&session, "alice", "hello", &mut |_| true, &cancel, None);
    assert!(result.is_err());
    let events = collect(&sub);
    assert!(events
        .iter()
        .any(|event| event["type"] == "run.interrupted"));
    assert!(!events.iter().any(|event| event["type"] == "run.failed"));
}

#[test]
fn resync_required_when_since_older_than_ring() {
    let bus = hans::events::EventBus::new();
    for _ in 0..2100 {
        bus.publish("alice", "session.updated", json!({"sessionId": "ses_x"}));
    }
    let sub = bus.subscribe("alice", Some(0));
    let first = sub.rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(first["type"], "resync_required");
}

// ---------- HTTP two-user isolation ----------

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    events: Arc<hans::events::EventBus>,
    dir: PathBuf,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

fn request(port: u16, method: &str, path: &str, auth: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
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

#[test]
fn http_session_events_are_owner_scoped_and_content_free() {
    let dir = std::env::temp_dir().join(format!(
        "hans-decide-events-http-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ));
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hans::auth::hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hans::auth::hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes")},
        "provider": {"type": "fake", "script": [{"content": "done"}]},
        "automations": {"enabled": true}
    });
    let config = validate_config(&input, "decide-events-http").unwrap();
    let app = hans::http::App::create(config, &mut |_| {}).unwrap();
    let events = app.events.clone();
    let (listener, port) = hans::http::bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || hans::http::serve_listener(app, listener, flag));
    let server = TestServer {
        port,
        shutdown,
        events,
        dir,
    };
    let alice = basic("alice", "alice-password");

    let (status, created) = request(
        server.port,
        "POST",
        "/api/sessions",
        &alice,
        "{\"title\":\"SECRET_TITLE\",\"agent\":\"general\"}",
    );
    assert_eq!(status, 201, "{created}");
    let session_id = serde_json::from_str::<Value>(&created).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _) = request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{session_id}"),
        &alice,
        "{\"title\":\"SECRET_TITLE_2\"}",
    );
    assert_eq!(status, 200);
    let (status, _) = request(
        server.port,
        "DELETE",
        &format!("/api/sessions/{session_id}"),
        &alice,
        "",
    );
    assert_eq!(status, 204);

    let alice_sub = server.events.subscribe("alice", Some(0));
    let alice_events = collect(&alice_sub);
    let types: Vec<&str> = alice_events
        .iter()
        .map(|event| event["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        vec!["session.created", "session.updated", "session.deleted"],
        "{types:?}"
    );
    assert_eq!(alice_events[0]["data"]["agent"], "general");
    assert_eq!(alice_events[1]["data"]["fields"], json!(["title"]));
    for event in &alice_events {
        assert_eq!(event["data"]["sessionId"], session_id);
    }
    let joined = alice_events
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    // #73: the owner's own bus carries the new title value; bob below
    // still receives nothing at all.
    assert_eq!(alice_events[1]["data"]["title"], "SECRET_TITLE_2");
    assert!(joined.contains("SECRET_TITLE_2"), "{joined}");

    let bob_sub = server.events.subscribe("bob", Some(0));
    assert!(
        collect(&bob_sub).is_empty(),
        "bob receives zero of alice's events (no ids leak)"
    );
}

#[test]
fn decide_restricted_model_denied_for_non_admin_allowed_for_admin() {
    let fixture = fixture_opts(true, true);
    let bob_session = fixture.store.create_session("bob", "bob-router").unwrap();
    let err = fixture
        .runtime
        .create(
            "bob",
            &bob_session,
            &body(&bob_session.id, decide_action()),
            None,
        )
        .unwrap_err();
    assert!(
        err.contains("unknown model"),
        "bob denied restricted model: {err}"
    );
    let alice_session = fixture
        .store
        .create_session("alice", "alice-router")
        .unwrap();
    let created = fixture
        .runtime
        .create(
            "alice",
            &alice_session,
            &body(&alice_session.id, decide_action()),
            None,
        )
        .unwrap();
    assert!(!created.id.is_empty());
}
