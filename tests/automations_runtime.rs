//! Automation runtime integration: no hidden model loop, inbox delivery and
//! silent subagent escalation. Local fixtures only.

use chrono::{TimeZone, Timelike, Utc};
use hans::agent::Agent;
use hans::automation_store::NewAutomation;
use hans::automations::AutomationRuntime;
use hans::config::validate_config;
use hans::crypto::Crypto;
use hans::db::{now_ms, Store};
use hans::mcp::McpManager;
use hans::provider::{ChatResponse, Provider};
use hans::ratelimit::RateLimiter;
use hans::sandbox::Sandbox;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

struct CountingProvider {
    calls: Arc<AtomicUsize>,
    systems: Arc<std::sync::Mutex<Vec<String>>>,
}

impl Provider for CountingProvider {
    fn chat(
        &self,
        messages: &[Value],
        _tools: &[Value],
        _cancel: &AtomicBool,
    ) -> Result<ChatResponse, String> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let system = messages
            .first()
            .and_then(|message| message.get("content"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        self.systems
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(system);
        Ok(ChatResponse {
            content: "done".to_string(),
            tool_calls: Vec::new(),
            usage: json!({}),
        })
    }
}

struct Fixture {
    dir: PathBuf,
    store: Arc<Store>,
    runtime: AutomationRuntime,
    calls: Arc<AtomicUsize>,
    systems: Arc<std::sync::Mutex<Vec<String>>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture(enabled: bool) -> Fixture {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!(
        "hans-automation-runtime-{}-{enabled}-{suffix}",
        std::process::id()
    ));
    let input = json!({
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
        "provider": {"type": "fake", "script": [{"content": "done"}]},
        "agent": {"maxSteps": 2, "historyMessages": 10, "maxSubagentDepth": 2},
        "limits": {"messagesPerMinute": 1000, "toolCallsPerMinute": 1000},
        "automations": {
            "enabled": enabled,
            "minIntervalSecs": 60,
            "codeMinIntervalSecs": 15,
            "tickSecs": 5,
            "codeTimeoutMs": 4000
        }
    });
    let config = validate_config(&input, "automations-runtime-test").unwrap();
    let crypto = Crypto::from_config(None, &config.secret, false).unwrap();
    let store = Arc::new(Store::open_with_crypto(&config.db, crypto).unwrap());
    let sandbox = Arc::new(Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let systems = Arc::new(std::sync::Mutex::new(Vec::new()));
    let provider = Arc::new(CountingProvider {
        calls: calls.clone(),
        systems: systems.clone(),
    });
    let limiter = Arc::new(RateLimiter::new());
    let mcp = Arc::new(McpManager::new(&config.mcp));
    let agent = Arc::new(Agent::new(
        store.clone(),
        sandbox.clone(),
        provider,
        config.agent.clone(),
        Arc::new(config.clone()),
        config.limits.clone(),
        limiter.clone(),
        mcp.clone(),
    ));
    let runtime = AutomationRuntime {
        store: store.clone(),
        sandbox,
        agent,
        config: Arc::new(config.clone()),
        limiter,
        doorbell: Arc::new(hans::automations::Doorbell::new()),
        mcp,
        listeners: hans::automation_events::ListenerRegistry::new(),
        models: None,
        events: Arc::new(hans::events::EventBus::new()),
        jobs: None,
    };
    Fixture {
        dir,
        store,
        runtime,
        calls,
        systems,
    }
}

/// Insert a job already due, bypassing creation-time validation so runtime
/// error paths can be exercised deterministically.
fn insert_due(fixture: &Fixture, id: &str, session_id: &str, action: Value, due_at: i64) {
    fixture
        .store
        .insert_automation(NewAutomation {
            id: id.to_string(),
            username: "alice",
            session_id,
            name: "due job",
            trigger: &json!({"type": "every", "seconds": 60}),
            action: &action,
            tz: "UTC",
            next_due_at: due_at,
            expires_at: None,
            args: &json!({}),
        })
        .unwrap();
}

#[test]
fn code_action_neither_calls_a_provider_nor_creates_a_session() {
    let fixture = fixture(true);
    let session = fixture
        .store
        .create_session("alice", "code automation")
        .unwrap();
    let body = json!({
        "name": "counter",
        "trigger": {"type": "every", "seconds": 15},
        "action": {
            "type": "code",
            "source": "return {state: {count: (state.count || 0) + 1}, done: false, now: now, runs: runs}"
        },
        "sessionId": session.id,
    });
    let created = fixture
        .runtime
        .create("alice", &session, &body, Some("127.0.0.1"))
        .unwrap();
    assert_eq!(fixture.calls.load(Ordering::Relaxed), 0);
    assert_eq!(fixture.store.list_sessions("alice").unwrap().len(), 1);

    let after = fixture
        .runtime
        .run_now(&created.id, "alice", Some("127.0.0.1"))
        .unwrap();
    assert_eq!(
        fixture.calls.load(Ordering::Relaxed),
        0,
        "no model call in code mode"
    );
    assert_eq!(
        fixture.store.list_sessions("alice").unwrap().len(),
        1,
        "no new session"
    );
    assert_eq!(after.run_count, 1);
    assert_eq!(after.last_outcome.as_deref(), Some("ok"));
    assert_eq!(after.state["count"], 1);
    assert_eq!(after.args, json!({}));

    // runNow leaves the schedule alone.
    assert_eq!(after.next_due_at, created.next_due_at);
    let second = fixture.runtime.run_now(&created.id, "alice", None).unwrap();
    assert_eq!(second.state["count"], 2);
    assert_eq!(second.next_due_at, created.next_due_at);
}

#[test]
fn plan_agent_switched_after_creation_blocks_the_code_run() {
    let fixture = fixture(true);
    let session = fixture
        .store
        .create_session("alice", "code automation")
        .unwrap();
    let body = json!({
        "name": "counter",
        "trigger": {"type": "every", "seconds": 15},
        "action": {"type": "code", "source": "return {};"},
        "sessionId": session.id,
    });
    let created = fixture
        .runtime
        .create("alice", &session, &body, None)
        .unwrap();
    // The creation gate saw a normal session; the producing session then
    // turns read-only (`plan`). The run-time re-authorization must refuse the
    // shell-backed code action instead of trusting the stored row.
    fixture
        .store
        .set_session_agent(&session.id, "plan")
        .unwrap();
    let after = fixture.runtime.run_now(&created.id, "alice", None).unwrap();
    assert_eq!(after.last_outcome.as_deref(), Some("error"));
    assert!(
        after
            .last_output
            .as_deref()
            .unwrap_or("")
            .contains("shell permission"),
        "{:?}",
        after.last_output
    );
}

#[test]
fn done_result_ends_the_schedule() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "done").unwrap();
    let body = json!({
        "name": "once",
        "trigger": {"type": "every", "seconds": 15},
        "action": {"type": "code", "source": "return {done: true, state: {finished: true}}"},
        "sessionId": session.id,
    });
    let item = fixture
        .runtime
        .create("alice", &session, &body, None)
        .unwrap();
    let after = fixture.runtime.run_now(&item.id, "alice", None).unwrap();
    assert_eq!(after.status, "done");
    assert_eq!(after.state["finished"], true);
    assert!(fixture.runtime.run_now(&item.id, "alice", None).is_err());
}

#[test]
fn code_action_can_use_sandbox_globals_but_no_automation_tools() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "globals").unwrap();
    let body = json!({
        "name": "globals",
        "trigger": {"type": "every", "seconds": 15},
        "action": {"type": "code", "source": "const r = shell({command: \"printf hello\"}); return {state: {out: r.stdout.trim()}}"},
        "sessionId": session.id,
    });
    let item = fixture
        .runtime
        .create("alice", &session, &body, None)
        .unwrap();
    let after = fixture.runtime.run_now(&item.id, "alice", None).unwrap();
    assert_eq!(after.state["out"], "hello");
    assert_eq!(fixture.calls.load(Ordering::Relaxed), 0);

    let mut forbidden = body.clone();
    forbidden["action"]["source"] = json!("return automation.list()");
    assert!(fixture
        .runtime
        .create("alice", &session, &forbidden, None)
        .unwrap_err()
        .contains("automation tools"));
    forbidden["action"]["source"] = json!("return code.execute('x')");
    assert!(fixture
        .runtime
        .create("alice", &session, &forbidden, None)
        .is_err());
    forbidden["action"]["source"] = json!("return ui.render()");
    assert!(fixture
        .runtime
        .create("alice", &session, &forbidden, None)
        .is_err());
}

#[test]
fn prompt_delivery_is_user_attributed_metadata_bearing_and_idempotent() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "prompt").unwrap();
    let body = json!({
        "name": "prompted",
        "trigger": {"type": "at", "at": "2099-01-01T00:00:00Z"},
        "action": {"type": "prompt", "prompt": "secret reminder", "to": {"session": session.id}},
        "sessionId": session.id,
        "runNow": true,
    });
    let item = fixture
        .runtime
        .create("alice", &session, &body, None)
        .unwrap();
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

    let cancel = Arc::new(AtomicBool::new(false));
    let mut events = Vec::new();
    fixture
        .runtime
        .agent
        .run(
            &session,
            "alice",
            "continue",
            &mut |event: &Value| {
                events.push(event.clone());
                true
            },
            &cancel,
            None,
        )
        .unwrap();
    let messages = fixture
        .store
        .list_messages(&session.id, "alice", 100)
        .unwrap();
    let delivered: Vec<&Value> = messages
        .iter()
        .filter_map(|message| message.metadata.as_ref())
        .collect();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0]["automation"]["id"], item.id);
    assert_eq!(delivered[0]["automation"]["run"], 1);
    // #106: the run pin is metadata-only and defaults to no MCP servers and
    // the standard Hans prompt.
    assert_eq!(delivered[0]["runPins"]["mcpServers"], json!([]));
    assert_eq!(delivered[0]["runPins"]["systemPrompt"], json!("default"));
    let prompt_message = messages
        .iter()
        .find(|message| message.content == "secret reminder")
        .unwrap();
    assert_eq!(prompt_message.role, "user");
    assert!(events
        .iter()
        .any(|event| event["automation"] == json!(true)));

    // A repeated delivery cannot create a second transcript row.
    assert_eq!(
        fixture
            .store
            .pending_inbox_count(&session.id, "alice")
            .unwrap(),
        0
    );
    let cancel = Arc::new(AtomicBool::new(false));
    fixture
        .runtime
        .agent
        .run(&session, "alice", "again", &mut |_| true, &cancel, None)
        .unwrap();
    assert_eq!(
        fixture
            .store
            .list_messages(&session.id, "alice", 100)
            .unwrap()
            .iter()
            .filter(|message| message.content == "secret reminder")
            .count(),
        1
    );
}

#[test]
fn run_pins_fix_the_prompt_choice_for_delivered_turns() {
    let fixture = fixture(true);
    let spec = hans::agents::find("general").unwrap();
    let run = |title: &str, action: Value| -> String {
        let session = fixture.store.create_session("alice", title).unwrap();
        let body = json!({
            "name": title,
            "trigger": {"type": "at", "at": "2099-01-01T00:00:00Z"},
            "action": action,
            "sessionId": session.id,
            "runNow": true,
        });
        fixture
            .runtime
            .create("alice", &session, &body, None)
            .unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        fixture
            .runtime
            .agent
            .run(&session, "alice", "continue", &mut |_| true, &cancel, None)
            .unwrap();
        fixture
            .systems
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .last()
            .cloned()
            .unwrap()
    };
    let agent_prompt = run(
        "agent",
        json!({"type": "prompt", "prompt": "x", "systemPrompt": "agent"}),
    );
    assert!(agent_prompt.contains(spec.prompt));
    let default_prompt = run("default", json!({"type": "prompt", "prompt": "y"}));
    assert!(!default_prompt.trim().is_empty(), "never an empty prompt");
    assert!(!default_prompt.contains(spec.prompt));
}

#[test]
fn notify_new_thread_delivers_into_a_fresh_thread_with_a_metadata_event() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "root").unwrap();
    let sub = fixture.runtime.events.subscribe("alice", None);
    insert_due(
        &fixture,
        "aut_notify",
        &session.id,
        json!({
            "type": "prompt",
            "prompt": "secret result",
            "notify": {"on": "always", "destination": "new-thread"}
        }),
        now_ms() - 1,
    );
    fixture.runtime.tick().unwrap();
    let sessions = fixture.store.list_sessions("alice").unwrap();
    assert_eq!(sessions.len(), 2);
    let thread = sessions.iter().find(|item| item.id != session.id).unwrap();
    assert!(thread.title.contains("run 1"), "title: {}", thread.title);
    assert_eq!(
        fixture
            .store
            .pending_inbox_count(&thread.id, "alice")
            .unwrap(),
        1
    );
    assert_eq!(
        fixture
            .store
            .pending_inbox_count(&session.id, "alice")
            .unwrap(),
        0
    );
    let mut notify = None;
    while let Ok(event) = sub.rx.try_recv() {
        if event["type"] == "automation.notify" {
            notify = Some(event.as_ref().clone());
        }
    }
    let notify = notify.expect("automation.notify event");
    assert_eq!(notify["data"]["notificationId"], "ntf_aut_notify_1");
    assert_eq!(notify["data"]["automationId"], "aut_notify");
    assert_eq!(notify["data"]["destination"], "new-thread");
    assert_eq!(notify["data"]["sessionId"], thread.id);
    assert_eq!(notify["data"]["outcome"], "finished");
    assert!(!notify.to_string().contains("secret result"));
}

#[test]
fn runs_without_a_notify_rule_publish_no_notification() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "root").unwrap();
    let sub = fixture.runtime.events.subscribe("alice", None);
    insert_due(
        &fixture,
        "aut_plain",
        &session.id,
        json!({"type": "prompt", "prompt": "hello"}),
        now_ms() - 1,
    );
    // A rule that does not match the successful outcome stays silent too.
    insert_due(
        &fixture,
        "aut_failed_only",
        &session.id,
        json!({"type": "prompt", "prompt": "hello", "notify": {"on": "failed"}}),
        now_ms() - 1,
    );
    fixture.runtime.tick().unwrap();
    while let Ok(event) = sub.rx.try_recv() {
        assert_ne!(event["type"], "automation.notify");
    }
}

#[test]
fn notify_round_trips_through_create_and_update_responses() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "root").unwrap();
    let body = json!({
        "name": "notified",
        "trigger": {"type": "at", "at": "2099-01-01T00:00:00Z"},
        "action": {"type": "prompt", "prompt": "hello", "notify": {"on": "failed"}},
    });
    let item = fixture
        .runtime
        .create("alice", &session, &body, None)
        .unwrap();
    // The effective default destination is persisted, not just implied.
    assert_eq!(item.action["notify"]["on"], "failed");
    assert_eq!(item.action["notify"]["destination"], "same");
    let patched = fixture
        .runtime
        .update(
            &item.id,
            "alice",
            &json!({"action": {"type": "prompt", "prompt": "hello", "notify": {"on": "always", "destination": "new-thread"}}}),
            None,
        )
        .unwrap()
        .unwrap();
    assert_eq!(patched.action["notify"]["on"], "always");
    assert_eq!(patched.action["notify"]["destination"], "new-thread");
}

#[test]
fn subagent_send_creates_exactly_one_silent_child() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "parent").unwrap();
    let body = json!({
        "name": "delegate",
        "trigger": {"type": "every", "seconds": 60},
        "action": {
            "type": "code",
            "source": "return {send: {prompt: \"do work\", to: {subagent: \"build\"}}}"
        },
        "sessionId": session.id,
        "runNow": true,
    });
    let item = fixture
        .runtime
        .create("alice", &session, &body, None)
        .unwrap();
    let children = fixture.store.child_sessions(&session.id, "alice").unwrap();
    assert_eq!(children.len(), 1);
    assert_eq!(children[0].agent, "build");
    assert!(fixture
        .store
        .list_messages(&children[0].id, "alice", 100)
        .unwrap()
        .iter()
        .any(|message| message.role == "user" && message.content == "do work"));
    let after = fixture
        .store
        .get_automation(&item.id, "alice")
        .unwrap()
        .unwrap();
    assert!(after
        .last_output
        .as_deref()
        .unwrap_or("")
        .contains("sent to subagent"));
    assert!(fixture
        .store
        .child_sessions(&session.id, "bob")
        .unwrap()
        .is_empty());
}

#[test]
fn tick_runs_a_due_automation_once_then_waits_for_the_next_slot() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "scheduler").unwrap();
    let now = now_ms();
    insert_due(
        &fixture,
        "aut_tick",
        &session.id,
        json!({"type": "code", "source": "return {state: {count: (state.count || 0) + 1}}"}),
        now - 1000,
    );

    fixture.runtime.tick().unwrap();
    let after = fixture
        .store
        .get_automation("aut_tick", "alice")
        .unwrap()
        .unwrap();
    assert_eq!(after.run_count, 1);
    assert_eq!(after.last_outcome.as_deref(), Some("ok"));
    assert_eq!(after.state["count"], 1);
    assert!(after.next_due_at > now, "the next slot was written");
    assert_eq!(fixture.calls.load(Ordering::Relaxed), 0);
    assert_eq!(fixture.store.list_sessions("alice").unwrap().len(), 1);

    fixture.runtime.tick().unwrap();
    let again = fixture
        .store
        .get_automation("aut_tick", "alice")
        .unwrap()
        .unwrap();
    assert_eq!(again.run_count, 1);
    assert_eq!(again.next_due_at, after.next_due_at);
    assert_eq!(fixture.calls.load(Ordering::Relaxed), 0);
}

#[test]
fn tick_releases_an_expired_claim_and_runs_the_job_once() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "leased").unwrap();
    let now = now_ms();
    insert_due(
        &fixture,
        "aut_lease",
        &session.id,
        json!({"type": "code", "source": "return {state: {count: (state.count || 0) + 1}}"}),
        now - 1000,
    );
    fixture.runtime.tick().unwrap();
    assert_eq!(
        fixture
            .store
            .get_automation("aut_lease", "alice")
            .unwrap()
            .unwrap()
            .run_count,
        1
    );

    // Simulate a runner that died while holding the claim.
    let conn = rusqlite::Connection::open(&fixture.runtime.config.db).unwrap();
    conn.execute(
        "UPDATE automations SET claim='orphan', lease_until=?1, next_due_at=?2 WHERE id='aut_lease'",
        rusqlite::params![now - 1, now - 1000],
    )
    .unwrap();
    drop(conn);
    assert!(fixture
        .store
        .due_automation_ids(now, 10)
        .unwrap()
        .is_empty());

    fixture.runtime.tick().unwrap();
    let after = fixture
        .store
        .get_automation("aut_lease", "alice")
        .unwrap()
        .unwrap();
    assert_eq!(after.run_count, 2);
    assert_eq!(after.state["count"], 2);
    assert!(after.claim.is_none());
    assert!(after.lease_until.is_none());
    assert!(after.next_due_at > now);
}

#[test]
fn lease_expired_run_publishes_a_failed_notification() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "leased").unwrap();
    let now = now_ms();
    insert_due(
        &fixture,
        "aut_crash",
        &session.id,
        json!({"type": "prompt", "prompt": "hello", "notify": {"on": "failed"}}),
        now - 1000,
    );
    // Simulate a runner that died while holding the claim; run_count was
    // already bumped by the reservation before the crash.
    let conn = rusqlite::Connection::open(&fixture.runtime.config.db).unwrap();
    conn.execute(
        "UPDATE automations SET claim='orphan', lease_until=?1, run_count=1 WHERE id='aut_crash'",
        rusqlite::params![now - 1],
    )
    .unwrap();
    drop(conn);
    let sub = fixture.runtime.events.subscribe("alice", None);
    fixture.runtime.tick().unwrap();
    let mut notify = None;
    while let Ok(event) = sub.rx.try_recv() {
        if event["type"] == "automation.notify" {
            notify = Some(event.as_ref().clone());
        }
    }
    let notify = notify.expect("lease expiry must fire a failed rule");
    assert_eq!(notify["data"]["notificationId"], "ntf_aut_crash_1");
    assert_eq!(notify["data"]["outcome"], "failed");
    assert_eq!(notify["data"]["sessionId"], Value::Null);
}

#[test]
fn failed_run_publishes_a_failed_notification() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "nofail").unwrap();
    let sub = fixture.runtime.events.subscribe("alice", None);
    // Denied by shell_policy at runtime (creation-time validation bypassed).
    insert_due(
        &fixture,
        "aut_notify_fail",
        &session.id,
        json!({"type": "shell", "command": "sudo echo denied", "notify": {"on": "failed"}}),
        now_ms() - 1,
    );
    fixture.runtime.tick().unwrap();
    let mut notify = None;
    while let Ok(event) = sub.rx.try_recv() {
        if event["type"] == "automation.notify" {
            notify = Some(event.as_ref().clone());
        }
    }
    let notify = notify.expect("failed rule must fire on a failed run");
    assert_eq!(notify["data"]["on"], "failed");
    assert_eq!(notify["data"]["outcome"], "failed");
    assert_eq!(notify["data"]["sessionId"], Value::Null);
}

#[test]
fn a_failed_run_keeps_the_due_slot_and_waits_for_retry_at() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "retry").unwrap();
    let before = now_ms();
    // Denied by shell_policy at runtime; creation-time validation is bypassed.
    insert_due(
        &fixture,
        "aut_retry",
        &session.id,
        json!({"type": "shell", "command": "sudo echo denied"}),
        before - 1000,
    );

    fixture.runtime.tick().unwrap();
    let after = fixture
        .store
        .get_automation("aut_retry", "alice")
        .unwrap()
        .unwrap();
    assert_eq!(after.run_count, 1);
    assert_eq!(after.next_due_at, before - 1000);
    assert_eq!(after.last_outcome.as_deref(), Some("error"));
    let retry = after.retry_at.expect("retry was scheduled");
    assert!(retry >= before + 5 * 60 * 1000 && retry < before + 5 * 60 * 1000 + 5000);

    fixture.runtime.tick().unwrap();
    let again = fixture
        .store
        .get_automation("aut_retry", "alice")
        .unwrap()
        .unwrap();
    assert_eq!(again.run_count, 1, "retry_at blocks the old due slot");
    assert_eq!(again.next_due_at, before - 1000);
}

#[test]
fn a_deleted_owner_session_pauses_every_action_type() {
    let fixture = fixture(true);
    let now = now_ms();
    let actions = [
        json!({"type": "shell", "command": "echo hi"}),
        json!({"type": "prompt", "prompt": "hello"}),
        json!({"type": "code", "source": "return {state: {count: 1}}"}),
    ];
    let ids: Vec<String> = (0..actions.len())
        .map(|index| format!("aut_orphan_session_{index}"))
        .collect();
    for (id, action) in ids.iter().zip(actions) {
        insert_due(&fixture, id, "ses_deleted", action, now - 1000);
    }
    fixture.runtime.tick().unwrap();
    for id in &ids {
        let after = fixture.store.get_automation(id, "alice").unwrap().unwrap();
        assert_eq!(after.status, "paused", "{id}");
        assert_eq!(after.last_outcome.as_deref(), Some("skipped"), "{id}");
        assert_eq!(after.run_count, 1, "{id}");
        assert!(after.retry_at.is_some(), "{id}");
    }
}

#[test]
fn disabled_feature_refuses_creation_and_audit_has_no_message_text() {
    let disabled = fixture(false);
    let session = disabled.store.create_session("alice", "off").unwrap();
    let mut body = json!({
        "name": "secret name",
        "trigger": {"type": "every", "seconds": 60},
        "action": {"type": "prompt", "prompt": "secret reminder"},
        "sessionId": session.id,
    });
    assert!(disabled
        .runtime
        .create("alice", &session, &body, None)
        .unwrap_err()
        .contains("disabled"));
    drop(disabled);

    let enabled = fixture(true);
    let session = enabled.store.create_session("alice", "audit").unwrap();
    body["name"] = json!("audited");
    body["sessionId"] = json!(session.id);
    let item = enabled
        .runtime
        .create("alice", &session, &body, Some("127.0.0.1"))
        .unwrap();
    enabled
        .runtime
        .run_now(&item.id, "alice", Some("127.0.0.1"))
        .unwrap();
    enabled
        .store
        .set_automation_status(&item.id, "alice", "paused")
        .unwrap();
    enabled
        .store
        .audit_best_effort("alice", "automation.pause", &item.id, None);
    enabled.store.delete_automation(&item.id, "alice").unwrap();
    enabled
        .store
        .audit_best_effort("alice", "automation.delete", &item.id, None);
    let entries = enabled.store.list_audit(100).unwrap();
    assert!(entries
        .iter()
        .any(|entry| entry.action == "automation.create"));
    assert!(entries.iter().any(|entry| entry.action == "automation.run"));
    assert!(entries
        .iter()
        .any(|entry| entry.action == "automation.pause"));
    assert!(entries
        .iter()
        .any(|entry| entry.action == "automation.delete"));
    for entry in &entries {
        assert!(
            !entry.detail.contains("secret reminder"),
            "{}",
            entry.detail
        );
    }
}

#[test]
fn a_live_claim_survives_past_the_old_40s_lease() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "live-lease").unwrap();
    let now = now_ms();
    let due = now - 1000;
    insert_due(
        &fixture,
        "aut_live_lease",
        &session.id,
        json!({"type": "code", "source": "return {state: {count: 1}}"}),
        due,
    );
    // An escalated turn reserves the slot with a lease well beyond the old
    // five-minute cap, so it cannot be mistaken for a crashed runner.
    let lease = 6 * 60 * 1000;
    let claim = fixture
        .store
        .reserve_automation("aut_live_lease", "alice", 0, due, now, lease)
        .unwrap()
        .expect("slot reserved");
    assert_eq!(
        fixture.store.release_stale_claims(now + 40_000).unwrap(),
        0,
        "a still-running turn must not lose its claim"
    );
    let held = fixture
        .store
        .automation_any("aut_live_lease")
        .unwrap()
        .unwrap();
    assert_eq!(held.claim.as_deref(), Some(claim.as_str()));
    assert!(held.lease_until.expect("lease set") > now + 40_000);
}

#[test]
fn an_expired_retry_runs_the_slot_and_advances_next_due() {
    let fixture = fixture(true);
    let before = now_ms();
    let due = before - 1000;
    // The owner session is missing on the first tick: a skipped run keeps the
    // old due slot and schedules a one-hour retry.
    insert_due(
        &fixture,
        "aut_retry_advance",
        "ses_missing_retry",
        json!({"type": "code", "source": "return {state: {count: (state.count || 0) + 1}}"}),
        due,
    );
    fixture.runtime.tick().unwrap();
    let paused = fixture
        .store
        .get_automation("aut_retry_advance", "alice")
        .unwrap()
        .unwrap();
    assert_eq!(paused.status, "paused");
    assert_eq!(paused.run_count, 1);
    assert_eq!(paused.next_due_at, due);
    assert!(paused.retry_at.expect("retry_at set") > before);

    // Restore the owner session and move retry_at into the past to simulate
    // its expiry; the next tick must actually run the slot and advance it.
    let session = fixture
        .store
        .create_session("alice", "retry-advance")
        .unwrap();
    let conn = rusqlite::Connection::open(&fixture.runtime.config.db).unwrap();
    conn.execute(
        "UPDATE automations SET session_id=?1, retry_at=?2 WHERE id='aut_retry_advance'",
        rusqlite::params![session.id, now_ms() - 1000],
    )
    .unwrap();
    drop(conn);

    fixture.runtime.tick().unwrap();
    let after = fixture
        .store
        .get_automation("aut_retry_advance", "alice")
        .unwrap()
        .unwrap();
    assert_eq!(after.status, "active");
    assert_eq!(after.run_count, 2);
    assert_eq!(after.last_outcome.as_deref(), Some("ok"));
    assert_eq!(after.state["count"], 1);
    assert!(
        after.next_due_at > due,
        "next_due_at advanced past the old slot"
    );
    assert!(after.retry_at.is_none());
}

#[test]
fn create_accepts_iana_tz_and_aligns_due_to_local_wall_clock() {
    let fixture = fixture(true);
    let session = fixture
        .store
        .create_session("alice", "iana-create")
        .unwrap();
    let before = now_ms();
    let body = json!({
        "name": "berlin morning",
        "trigger": {"type": "cron", "expr": "0 9 * * *"},
        "action": {"type": "prompt", "prompt": "hello"},
        "sessionId": session.id,
        "tz": "Europe/Berlin",
    });
    let created = fixture
        .runtime
        .create("alice", &session, &body, None)
        .unwrap();
    assert_eq!(created.tz, "Europe/Berlin");
    assert!(created.next_due_at > before);
    let local = Utc
        .timestamp_millis_opt(created.next_due_at)
        .single()
        .unwrap()
        .with_timezone(&chrono_tz::Europe::Berlin);
    assert_eq!(
        (local.hour(), local.minute(), local.second()),
        (9, 0, 0),
        "cron slot stays 09:00 local in Europe/Berlin (#81)"
    );

    let mut bad = body;
    bad["name"] = json!("bad tz");
    bad["tz"] = json!("Mars/Olympus");
    let error = fixture
        .runtime
        .create("alice", &session, &bad, None)
        .unwrap_err();
    assert!(error.contains("IANA timezone"), "{error}");
}

#[test]
fn tick_reschedules_cron_in_iana_zone_at_local_time() {
    let fixture = fixture(true);
    let session = fixture.store.create_session("alice", "iana-tick").unwrap();
    let now = now_ms();
    fixture
        .store
        .insert_automation(NewAutomation {
            id: "aut_tick_iana".to_string(),
            username: "alice",
            session_id: &session.id,
            name: "berlin tick",
            trigger: &json!({"type": "cron", "expr": "0 9 * * *"}),
            action: &json!({"type": "prompt", "prompt": "hello"}),
            tz: "Europe/Berlin",
            next_due_at: now - 1000,
            expires_at: None,
            args: &json!({}),
        })
        .unwrap();
    fixture.runtime.tick().unwrap();
    let after = fixture
        .store
        .get_automation("aut_tick_iana", "alice")
        .unwrap()
        .unwrap();
    assert_eq!(after.run_count, 1);
    assert_eq!(after.last_outcome.as_deref(), Some("ok"));
    assert!(after.next_due_at > now);
    let local = Utc
        .timestamp_millis_opt(after.next_due_at)
        .single()
        .unwrap()
        .with_timezone(&chrono_tz::Europe::Berlin);
    assert_eq!((local.hour(), local.minute(), local.second()), (9, 0, 0));
}

#[test]
fn runtime_next_due_honors_iana_dst_expiry_and_invalid_fallback() {
    let fixture = fixture(true);
    let session = fixture
        .store
        .create_session("alice", "iana-runtime")
        .unwrap();
    let insert = |id: &str, tz: &str, next_due_at: i64, expires_at: Option<i64>| {
        fixture
            .store
            .insert_automation(NewAutomation {
                id: id.to_string(),
                username: "alice",
                session_id: &session.id,
                name: "cron",
                trigger: &json!({"type": "cron", "expr": "0 9 * * *"}),
                action: &json!({"type": "prompt", "prompt": "hello"}),
                tz,
                next_due_at,
                expires_at,
                args: &json!({}),
            })
            .unwrap()
    };
    let spring = insert(
        "aut_iana_spring",
        "Europe/Berlin",
        hans::cron::parse_at("2026-03-28T08:00:00Z").unwrap(),
        None,
    );
    assert_eq!(
        hans::automations::next_due(
            &spring,
            hans::cron::parse_at("2026-03-28T08:00:00Z").unwrap()
        ),
        Some(hans::cron::parse_at("2026-03-29T07:00:00Z").unwrap()),
        "spring-forward keeps 09:00 local (07:00 UTC, #81)"
    );
    assert_eq!(
        hans::automations::next_due(
            &spring,
            hans::cron::parse_at("2026-10-24T07:00:00Z").unwrap()
        ),
        Some(hans::cron::parse_at("2026-10-25T08:00:00Z").unwrap()),
        "fall-back keeps 09:00 local (08:00 UTC, #81)"
    );

    let mut expired = spring.clone();
    expired.expires_at = Some(hans::cron::parse_at("2026-03-29T06:59:59Z").unwrap());
    assert_eq!(
        hans::automations::next_due(
            &expired,
            hans::cron::parse_at("2026-03-28T08:00:00Z").unwrap()
        ),
        None,
        "next slot past expires_at ends the schedule"
    );

    let fixed = insert(
        "aut_fixed_tz",
        "+02:00",
        hans::cron::parse_at("2026-12-07T07:00:00Z").unwrap(),
        None,
    );
    assert_eq!(
        hans::automations::next_due(
            &fixed,
            hans::cron::parse_at("2026-12-07T06:59:00Z").unwrap()
        ),
        Some(hans::cron::parse_at("2026-12-07T07:00:00Z").unwrap()),
        "stored fixed offsets stay compatible"
    );

    let invalid = insert(
        "aut_invalid_tz",
        "Not/AZone",
        hans::cron::parse_at("2026-12-07T09:00:00Z").unwrap(),
        None,
    );
    assert_eq!(
        hans::automations::next_due(
            &invalid,
            hans::cron::parse_at("2026-12-07T08:59:00Z").unwrap()
        ),
        Some(hans::cron::parse_at("2026-12-07T09:00:00Z").unwrap()),
        "invalid stored tz falls back to UTC"
    );
}
