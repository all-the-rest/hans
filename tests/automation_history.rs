//! Automation per-run history (#61): sealed rows per claimed run, retention,
//! outcome mapping, owner-scoped runs route, payload-free events, rekey.

use hans::auth::hash_password;
use hans::automation_history::{AutomationRun, NewAutomationRun};
use hans::automation_store::NewAutomation;
use hans::config::validate_config;
use hans::crypto::Crypto;
use hans::db::{now_ms, Store};
use hans::http::App;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;

struct Fixture {
    dir: PathBuf,
    app: App,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture(history_max: Option<u32>) -> Fixture {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!(
        "hans-automation-history-{}-{suffix}",
        std::process::id()
    ));
    let mut automations = json!({
        "enabled": true,
        "minIntervalSecs": 60,
        "codeMinIntervalSecs": 15,
        "tickSecs": 5,
        "codeTimeoutMs": 4000
    });
    if let Some(max) = history_max {
        automations["historyMaxPerAutomation"] = json!(max);
    }
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 31000},
        "provider": {"type": "fake", "script": [{"content": "done"}]},
        "agent": {"maxSteps": 2, "historyMessages": 10, "maxSubagentDepth": 2},
        "limits": {"messagesPerMinute": 1000, "loginPerMinute": 1000, "toolCallsPerMinute": 1000},
        "automations": automations,
    });
    let config = validate_config(&input, "automation-history-test").unwrap();
    let app = App::create(config, &mut |_| {}).unwrap();
    Fixture { dir, app }
}

fn session(fixture: &Fixture) -> hans::db::Session {
    fixture
        .app
        .store
        .create_session("alice", "history")
        .unwrap()
}

fn run_now(fixture: &Fixture, id: &str) -> hans::automation_store::Automation {
    fixture.app.automation.run_now(id, "alice", None).unwrap()
}

fn create(
    fixture: &Fixture,
    session_id: &str,
    name: &str,
    trigger: Value,
    action: Value,
) -> String {
    let body = json!({
        "name": name,
        "trigger": trigger,
        "action": action,
        "sessionId": session_id,
    });
    let session = fixture
        .app
        .store
        .get_session(session_id, "alice")
        .unwrap()
        .unwrap();
    let created = fixture
        .app
        .automation
        .create("alice", &session, &body, None)
        .unwrap();
    created.id
}

fn prompt_automation(fixture: &Fixture, session_id: &str) -> String {
    create(
        fixture,
        session_id,
        "reminder",
        json!({"type": "at", "at": "2099-01-01T00:00:00Z"}),
        json!({"type": "prompt", "prompt": "secret reminder"}),
    )
}

fn runs(fixture: &Fixture, id: &str, user: &str) -> Vec<AutomationRun> {
    fixture
        .app
        .store
        .list_automation_runs(id, user, 100)
        .unwrap()
}

fn insert_due(fixture: &Fixture, id: &str, session_id: &str, action: Value, due_at: i64) {
    fixture
        .app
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

fn get_runs(fixture: &Fixture, id: &str, user: &str, query: &str) -> (u16, Value) {
    let response = hans::automation_http::handle(
        &fixture.app,
        &format!("/api/automations/{id}/runs"),
        "GET",
        &json!({}),
        user,
        None,
        query,
    )
    .unwrap();
    (response.status, response.body)
}

fn collect(sub: &hans::events::Subscription) -> Vec<Value> {
    let mut out = Vec::new();
    while let Ok(event) = sub.rx.recv_timeout(Duration::from_millis(200)) {
        out.push(event.as_ref().clone());
    }
    out
}

fn raw_conn(fixture: &Fixture) -> rusqlite::Connection {
    rusqlite::Connection::open(fixture.app.config.db.clone()).unwrap()
}

fn raw_text(fixture: &Fixture, sql: &str, param: Option<&str>) -> String {
    let conn = raw_conn(fixture);
    match param {
        Some(value) => conn
            .query_row(sql, rusqlite::params![value], |row| row.get(0))
            .unwrap(),
        None => conn.query_row(sql, [], |row| row.get(0)).unwrap(),
    }
}

#[test]
fn two_runs_recorded_newest_first_with_message_link_and_last_fields_unchanged() {
    let fixture = fixture(None);
    let session = session(&fixture);
    let id = prompt_automation(&fixture, &session.id);
    run_now(&fixture, &id);
    let after = run_now(&fixture, &id);

    let history = runs(&fixture, &id, "alice");
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].run_index, 2, "newest first");
    assert_eq!(history[1].run_index, 1);
    for run in &history {
        assert_eq!(run.trigger_kind, "manual");
        assert_eq!(run.action_type, "prompt");
        assert_eq!(run.outcome, "done");
        assert!(run.finished_at >= run.started_at);
        assert!(run.error.is_none());
        assert!(run.output.as_deref().unwrap().contains("queued to"));
    }
    assert_eq!(
        history[0].message_id.as_deref(),
        Some(format!("msg_aut_{id}_2").as_str())
    );

    let (status, body) = get_runs(&fixture, &id, "alice", "");
    assert_eq!(status, 200);
    let data = body["data"].as_array().unwrap();
    assert_eq!(data.len(), 2);
    assert_eq!(data[0]["run"], 2);
    assert_eq!(data[0]["trigger"], "manual");
    assert_eq!(data[0]["action"], "prompt");
    assert_eq!(data[0]["outcome"], "done");
    assert_eq!(data[0]["messageId"], format!("msg_aut_{id}_2"));
    assert!(data[0]["durationMs"].as_i64().is_some());
    assert!(data[0]["error"].is_null());

    // The automation row keeps its current last-run fields unchanged.
    assert_eq!(after.run_count, 2);
    assert_eq!(after.last_outcome.as_deref(), Some("ok"));
    assert!(after.last_output.as_deref().unwrap().contains("queued to"));
    assert!(after.last_run_at.is_some());

    // Deleting the automation removes its history; a foreign delete does not.
    assert!(!fixture.app.store.delete_automation(&id, "bob").unwrap());
    assert_eq!(runs(&fixture, &id, "alice").len(), 2);
    assert!(fixture.app.store.delete_automation(&id, "alice").unwrap());
    assert!(runs(&fixture, &id, "alice").is_empty());
    let (status, _) = get_runs(&fixture, &id, "alice", "");
    assert_eq!(status, 404);
    let remaining = raw_text(
        &fixture,
        "SELECT CAST(COUNT(*) AS TEXT) FROM automation_runs WHERE automation_id=?1",
        Some(&id),
    );
    assert_eq!(remaining, "0");
}

#[test]
fn runs_route_is_owner_scoped_and_validates_limit() {
    let fixture = fixture(None);
    let session = session(&fixture);
    let id = prompt_automation(&fixture, &session.id);
    run_now(&fixture, &id);
    run_now(&fixture, &id);

    // Foreign and unknown ids are indistinguishable 404s.
    for (who, target) in [("bob", id.as_str()), ("alice", "aut_missing")] {
        let (status, _) = get_runs(&fixture, target, who, "");
        assert_eq!(status, 404, "{who} {target}");
        assert!(runs(&fixture, target, who).is_empty());
    }
    for bad in ["limit=abc", "limit=0", "limit=-1", "limit=1.5", "limit="] {
        let (status, _) = get_runs(&fixture, &id, "alice", bad);
        assert_eq!(status, 400, "{bad}");
    }
    // Over-cap limits clamp to 100 rather than erroring.
    let (status, body) = get_runs(&fixture, &id, "alice", "limit=999");
    assert_eq!(status, 200);
    assert_eq!(body["data"].as_array().unwrap().len(), 2);
    let (status, body) = get_runs(&fixture, &id, "alice", "limit=1");
    assert_eq!(status, 200);
    assert_eq!(body["data"].as_array().unwrap()[0]["run"], 2);
}

#[test]
fn retention_pruning_keeps_newest_and_never_touches_counters() {
    let fixture = fixture(Some(2));
    let session = session(&fixture);
    let id = prompt_automation(&fixture, &session.id);
    for _ in 0..3 {
        run_now(&fixture, &id);
    }
    let history = runs(&fixture, &id, "alice");
    assert_eq!(history.len(), 2, "only the newest 2 runs survive");
    assert_eq!(history[0].run_index, 3);
    assert_eq!(history[1].run_index, 2);
    let row = fixture
        .app
        .store
        .get_automation(&id, "alice")
        .unwrap()
        .unwrap();
    assert_eq!(row.run_count, 3, "pruning never touches counters");
    assert_eq!(row.last_outcome.as_deref(), Some("ok"));
}

#[test]
fn outcome_mapping_for_code_shell_skipped_and_retry() {
    let fixture = fixture(None);
    let session = session(&fixture);
    let code_id = create(
        &fixture,
        &session.id,
        "coder",
        json!({"type": "every", "seconds": 60}),
        json!({"type": "code", "source": "return {state: {x: 1}}"}),
    );
    run_now(&fixture, &code_id);
    let code_runs = runs(&fixture, &code_id, "alice");
    assert_eq!(code_runs[0].outcome, "done");
    assert_eq!(code_runs[0].action_type, "code");
    assert_eq!(code_runs[0].trigger_kind, "manual");
    assert!(code_runs[0].message_id.is_none());

    // Code `send.prompt` records the delivered message id like `prompt`.
    let send_id = create(
        &fixture,
        &session.id,
        "sender",
        json!({"type": "every", "seconds": 60}),
        json!({"type": "code", "source": "return {send: {prompt: \"hi there\"}}"}),
    );
    run_now(&fixture, &send_id);
    let send_runs = runs(&fixture, &send_id, "alice");
    assert_eq!(send_runs[0].outcome, "done");
    assert_eq!(
        send_runs[0].message_id.as_deref(),
        Some(format!("msg_aut_{send_id}_1").as_str())
    );

    // Shell success is `done` with the capped output preview.
    let shell_id = create(
        &fixture,
        &session.id,
        "shelly",
        json!({"type": "every", "seconds": 60}),
        json!({"type": "shell", "command": "echo MARKER_OUT_HIST"}),
    );
    run_now(&fixture, &shell_id);
    let shell_runs = runs(&fixture, &shell_id, "alice");
    assert_eq!(shell_runs[0].outcome, "done");
    assert_eq!(shell_runs[0].action_type, "shell");
    assert!(shell_runs[0]
        .output
        .as_deref()
        .unwrap()
        .contains("MARKER_OUT_HIST"));

    // A failing code action is `retry` (the row settled with a retry_at).
    let fail_id = create(
        &fixture,
        &session.id,
        "broken",
        json!({"type": "every", "seconds": 60}),
        json!({"type": "code", "source": "const r = shell({command: \"false\"}); if (r) { boom(); } return {};"}),
    );
    run_now(&fixture, &fail_id);
    let fail_runs = runs(&fixture, &fail_id, "alice");
    assert_eq!(fail_runs[0].outcome, "retry", "{fail_runs:?}");
    assert!(fail_runs[0].error.is_some());
    let fail_row = fixture
        .app
        .store
        .get_automation(&fail_id, "alice")
        .unwrap()
        .unwrap();
    assert!(fail_row.retry_at.is_some() || fail_row.last_outcome.as_deref() == Some("error"));

    // A vanished owner session is `skipped` and pauses the automation.
    let now = now_ms();
    insert_due(
        &fixture,
        "aut_hist_gone",
        "ses_MARKER_MISSING",
        json!({"type": "shell", "command": "echo hi"}),
        now - 1000,
    );
    fixture.app.automation.tick().unwrap();
    let gone = runs(&fixture, "aut_hist_gone", "alice");
    assert_eq!(gone.len(), 1);
    assert_eq!(gone[0].outcome, "skipped");
    assert_eq!(gone[0].trigger_kind, "every");
    assert!(gone[0]
        .error
        .as_deref()
        .unwrap()
        .contains("session not found"));
    let gone_row = fixture
        .app
        .store
        .get_automation("aut_hist_gone", "alice")
        .unwrap()
        .unwrap();
    assert_eq!(gone_row.status, "paused");
    assert_eq!(gone_row.last_outcome.as_deref(), Some("skipped"));
}

#[test]
fn lease_expiry_settles_crashed_run_as_failed_exactly_once() {
    let fixture = fixture(None);
    let session = session(&fixture);
    let now = now_ms();
    insert_due(
        &fixture,
        "aut_hist_crash",
        &session.id,
        json!({"type": "code", "source": "return {state: {count: (state.count || 0) + 1}}"}),
        now - 1000,
    );
    // A runner claimed run 1 with a lease that has already expired and
    // then vanished (no settle ever happened).
    fixture
        .app
        .store
        .reserve_automation(
            "aut_hist_crash",
            "alice",
            0,
            now - 1000,
            now - 100_000,
            1_000,
        )
        .unwrap()
        .expect("claim reserved");
    let alice_sub = fixture.app.events.subscribe("alice", None);

    fixture.app.automation.tick().unwrap();
    let history = runs(&fixture, "aut_hist_crash", "alice");
    assert_eq!(history.len(), 2, "crashed run plus the reclaimed rerun");
    assert_eq!(history[0].run_index, 2);
    assert_eq!(
        history[0].outcome, "done",
        "the slot reruns once after reclaim"
    );
    assert_eq!(history[1].run_index, 1);
    assert_eq!(history[1].outcome, "failed");
    assert_eq!(history[1].trigger_kind, "every");
    assert!(history[1]
        .error
        .as_deref()
        .unwrap()
        .contains("lease expired"));
    assert!(history[1].output.is_none(), "absent preview stays absent");

    // A later tick must not duplicate the failed row.
    fixture.app.automation.tick().unwrap();
    let again = runs(&fixture, "aut_hist_crash", "alice");
    assert_eq!(again.len(), 2);
    assert_eq!(
        again.iter().filter(|run| run.outcome == "failed").count(),
        1
    );
    let row = fixture
        .app
        .store
        .get_automation("aut_hist_crash", "alice")
        .unwrap()
        .unwrap();
    assert_eq!(row.run_count, 2);

    // The lease-expiry settlement published a payload-free finished event.
    let events: Vec<Value> = collect(&alice_sub)
        .into_iter()
        .filter(|event| event["type"] == "automation.run.finished")
        .collect();
    assert!(events.iter().any(|event| {
        event["data"]["automationId"] == "aut_hist_crash"
            && event["data"]["run"] == 1
            && event["data"]["outcome"] == "failed"
    }));
}

#[test]
fn previews_are_sealed_at_rest_and_survive_rekey() {
    let fixture = fixture(None);
    let session = session(&fixture);
    let shell_id = create(
        &fixture,
        &session.id,
        "shelly",
        json!({"type": "every", "seconds": 60}),
        json!({"type": "shell", "command": "echo MARKER_OUT_HIST"}),
    );
    run_now(&fixture, &shell_id);
    // Sealed error text: a missing-session run names the (marker) session id.
    insert_due(
        &fixture,
        "aut_hist_err",
        "ses_MARKER_ERR_HIST",
        json!({"type": "shell", "command": "echo hi"}),
        now_ms() - 1000,
    );
    fixture.app.automation.tick().unwrap();

    let output = raw_text(
        &fixture,
        "SELECT output_preview FROM automation_runs WHERE automation_id=?1",
        Some(&shell_id),
    );
    assert!(output.starts_with(hans::crypto::PREFIX), "{output}");
    assert!(!output.contains("MARKER_OUT_HIST"));
    let error = raw_text(
        &fixture,
        "SELECT error_preview FROM automation_runs WHERE automation_id='aut_hist_err'",
        None,
    );
    assert!(error.starts_with(hans::crypto::PREFIX));
    assert!(!error.contains("MARKER_ERR_HIST"));

    // Rekey re-encrypts the previews; a store on the new key still opens them.
    let old = Crypto::from_config(None, &fixture.app.config.secret, false).unwrap();
    let new_key = Crypto::new([9u8; 32]);
    fixture.app.store.rekey(&old, &new_key).unwrap();
    let reopened = Store::open_with_crypto(&fixture.app.config.db, new_key).unwrap();
    let reread = reopened
        .list_automation_runs(&shell_id, "alice", 10)
        .unwrap();
    assert!(reread[0]
        .output
        .as_deref()
        .unwrap()
        .contains("MARKER_OUT_HIST"));
    let reread_err = reopened
        .list_automation_runs("aut_hist_err", "alice", 10)
        .unwrap();
    assert!(reread_err[0]
        .error
        .as_deref()
        .unwrap()
        .contains("MARKER_ERR_HIST"));
}

#[test]
fn run_finished_event_carries_no_payload_and_is_owner_routed() {
    let fixture = fixture(None);
    let session = session(&fixture);
    let shell_id = create(
        &fixture,
        &session.id,
        "shelly",
        json!({"type": "every", "seconds": 60}),
        json!({"type": "shell", "command": "echo EVENT_MARKER_OUT"}),
    );
    let alice_sub = fixture.app.events.subscribe("alice", None);
    let bob_sub = fixture.app.events.subscribe("bob", None);
    run_now(&fixture, &shell_id);

    let events: Vec<Value> = collect(&alice_sub)
        .into_iter()
        .filter(|event| event["type"] == "automation.run.finished")
        .collect();
    assert_eq!(events.len(), 1, "{events:?}");
    let data = &events[0]["data"];
    assert_eq!(data["automationId"], shell_id);
    assert_eq!(data["run"], 1);
    assert_eq!(data["outcome"], "done");
    assert_eq!(data["trigger"], "manual");
    assert_eq!(data["action"], "shell");
    assert!(data["durationMs"].as_i64().is_some());
    for key in ["output", "error", "messageId"] {
        assert!(data.get(key).is_none(), "event must not carry {key}");
    }
    assert!(!events[0].to_string().contains("EVENT_MARKER_OUT"));
    assert!(collect(&bob_sub).is_empty(), "bob receives no alice events");

    // Audit carries no payload text either.
    let entries = fixture.app.store.list_audit(100).unwrap();
    assert!(entries.iter().any(|entry| entry.action == "automation.run"));
    for entry in &entries {
        assert!(
            !entry.detail.contains("EVENT_MARKER_OUT"),
            "audit detail leaked payload: {}",
            entry.detail
        );
    }
}

#[test]
fn direct_record_is_idempotent_per_run_index() {
    let fixture = fixture(None);
    let session = session(&fixture);
    let id = prompt_automation(&fixture, &session.id);
    let make = || NewAutomationRun {
        automation_id: id.clone(),
        username: "alice".to_string(),
        run_index: 7,
        trigger_kind: "every".to_string(),
        action_type: "prompt".to_string(),
        started_at: 100,
        finished_at: 250,
        outcome: "done".to_string(),
        output: Some("x".repeat(40 * 1024)),
        error: None,
        message_id: None,
    };
    assert!(fixture
        .app
        .store
        .record_automation_run(&make(), 100)
        .unwrap());
    assert!(!fixture
        .app
        .store
        .record_automation_run(&make(), 100)
        .unwrap());
    let history = runs(&fixture, &id, "alice");
    assert_eq!(history.len(), 1, "duplicate recording is a no-op");
    assert_eq!(
        history[0].output.as_ref().unwrap().len(),
        32 * 1024,
        "preview capped before sealing"
    );
    assert_eq!(history[0].duration_ms(), 150);
}
