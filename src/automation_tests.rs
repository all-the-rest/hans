//! Unit tests for automations: config, validation, claim reservation, backoff,
//! encryption and inbox idempotency. Kept outside the ratcheted modules.

use crate::automation_notify::parse_notify;
use crate::automation_store::{Automation, NewAutomation};
use crate::automations::{authorize_action, compute_lease_ms, next_due, parse_config, prepare};
use crate::config::validate_config;
use crate::crypto::Crypto;
use crate::db::{now_ms, Store};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use tear_pbt::prelude::*;

static TEMP_DB_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_db(name: &str) -> PathBuf {
    // The counter matters, not the timestamp: parallel tests calling
    // store() within the same millisecond would otherwise share one path
    // and fail Store::open with "database is locked" (CI flake).
    std::env::temp_dir().join(format!(
        "hans-automation-unit-{name}-{}-{}-{}",
        std::process::id(),
        now_ms(),
        TEMP_DB_COUNTER.fetch_add(1, Ordering::Relaxed)
    ))
}

fn minimal_config() -> Value {
    json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": "/tmp/hans-automation-unit.sqlite",
        "users": [{"username": "alice", "passwordHash": "scrypt$test", "role": "admin"}],
        "provider": {"type": "none"},
    })
}

fn store() -> Store {
    Store::open(&temp_db("store")).unwrap()
}

fn automation_row(store: &Store, id: &str, next_due_at: i64, trigger: &Value) -> Automation {
    store
        .insert_automation(NewAutomation {
            id: id.to_string(),
            username: "alice",
            session_id: "ses_test",
            name: "check",
            trigger,
            action: &json!({"type": "prompt", "prompt": "hello"}),
            tz: "UTC",
            next_due_at,
            expires_at: None,
            args: &json!({}),
        })
        .unwrap()
}

#[test]
fn config_is_fail_closed_and_validates_shapes() {
    let config = validate_config(&minimal_config(), "unit").unwrap();
    assert!(!config.automations.enabled);
    assert_eq!(config.automations.max_per_user, 20);
    assert_eq!(config.automations.min_interval_secs, 60);
    assert_eq!(config.automations.code_min_interval_secs, 15);
    assert_eq!(config.automations.tick_secs, 5);
    assert_eq!(config.automations.code_timeout_ms, 30_000);
    assert_eq!(config.automations.history_max_per_automation, 100);

    let mut bad = minimal_config();
    bad["automations"] = json!({"enabled": "yes"});
    assert!(validate_config(&bad, "unit").is_err());
    bad["automations"] = json!({"maxPerUser": 0});
    assert!(validate_config(&bad, "unit").is_err());
    bad["automations"] = json!({"tickSecs": 31});
    assert!(validate_config(&bad, "unit").is_err());
    bad["automations"] = json!({"minIntervalSecs": 60, "codeMinIntervalSecs": 61});
    assert!(validate_config(&bad, "unit").is_err());
    bad["automations"] = json!({"historyMaxPerAutomation": 0});
    assert!(validate_config(&bad, "unit").is_err());
    bad["automations"] = json!({"historyMaxPerAutomation": 1001});
    assert!(validate_config(&bad, "unit").is_err());
    bad["automations"] = json!({"historyMaxPerAutomation": "100"});
    assert!(validate_config(&bad, "unit").is_err());
    bad["automations"] = json!({"historyMaxPerAutomation": 7});
    assert_eq!(
        validate_config(&bad, "unit")
            .unwrap()
            .automations
            .history_max_per_automation,
        7
    );
    let root = json!({"automations": {"enabled": true, "maxPerUser": 3, "tickSecs": 10}});
    let parsed = parse_config(&root).unwrap();
    assert!(parsed.enabled);
    assert_eq!(parsed.max_per_user, 3);
    assert_eq!(parsed.tick_secs, 10);
}

#[test]
fn trigger_and_action_validation_is_strict() {
    let store = store();
    let session = store.create_session("alice", "root").unwrap();
    let config = validate_config(&minimal_config(), "unit").unwrap();
    let body = json!({
        "name": "test",
        "trigger": {"type": "event", "server": "web", "event": "ping"},
        "action": {"type": "prompt", "prompt": "hello"}
    });
    // An empty MCP manager knows no servers: event creation fails closed.
    assert!(prepare(
        &body,
        &session,
        &store,
        &config,
        &crate::mcp::McpManager::empty()
    )
    .unwrap_err()
    .contains("unknown MCP server"));

    let mut body = json!({
        "name": "test",
        "trigger": {"type": "every", "seconds": 10},
        "action": {"type": "prompt", "prompt": "hello"}
    });
    assert!(prepare(
        &body,
        &session,
        &store,
        &config,
        &crate::mcp::McpManager::empty()
    )
    .unwrap_err()
    .contains(">= 60 seconds"));

    body["trigger"] = json!({"type": "every", "seconds": 60});
    body["action"] = json!({"type": "code", "source": "return automation.run()"});
    assert!(prepare(
        &body,
        &session,
        &store,
        &config,
        &crate::mcp::McpManager::empty()
    )
    .unwrap_err()
    .contains("automation tools"));

    body["action"] = json!({"type": "code", "source": "return state.count + 1"});
    let prepared = prepare(
        &body,
        &session,
        &store,
        &config,
        &crate::mcp::McpManager::empty(),
    )
    .unwrap();
    assert_eq!(prepared.action_type, "code");
    assert!(prepared.next_due_at > now_ms());

    let foreign = store.create_session("bob", "other").unwrap();
    let mut body = json!({
        "name": "test",
        "trigger": {"type": "at", "at": "2099-01-01T00:00:00Z"},
        "action": {"type": "prompt", "prompt": "hello"},
        "sessionId": foreign.id,
    });
    assert!(prepare(
        &body,
        &session,
        &store,
        &config,
        &crate::mcp::McpManager::empty()
    )
    .is_err());
    body["sessionId"] = json!(session.id);
    assert!(prepare(
        &body,
        &session,
        &store,
        &config,
        &crate::mcp::McpManager::empty()
    )
    .is_ok());
}

#[test]
fn notify_fields_are_strict_and_default_to_off() {
    let store = store();
    let session = store.create_session("alice", "root").unwrap();
    let config = validate_config(&minimal_config(), "unit").unwrap();
    let mcp = crate::mcp::McpManager::empty();
    let mut body = json!({
        "name": "notify",
        "trigger": {"type": "every", "seconds": 60},
        "action": {"type": "prompt", "prompt": "hello"},
    });
    let prepared = prepare(&body, &session, &store, &config, &mcp).unwrap();
    assert!(prepared.action.get("notify").is_none());

    for notify in [
        json!({"on": "sometimes"}),
        json!({"destination": "same"}),
        json!({"on": "finished", "extra": true}),
        json!({"on": "finished", "destination": "elsewhere"}),
        json!("finished"),
    ] {
        body["action"] = json!({"type": "prompt", "prompt": "hello", "notify": notify});
        assert!(
            prepare(&body, &session, &store, &config, &mcp).is_err(),
            "notify {notify} must be rejected"
        );
    }
    body["action"] = json!({
        "type": "code",
        "source": "return 1",
        "notify": {"on": "always", "destination": "new-thread"}
    });
    assert!(prepare(&body, &session, &store, &config, &mcp).is_err());

    body["action"] = json!({
        "type": "prompt",
        "prompt": "hello",
        "notify": {"on": "finished", "destination": "new-thread"}
    });
    let prepared = prepare(&body, &session, &store, &config, &mcp).unwrap();
    assert_eq!(prepared.action["notify"]["on"], "finished");
    assert_eq!(prepared.action["notify"]["destination"], "new-thread");
    body["action"] = json!({"type": "prompt", "prompt": "hello", "notify": {"on": "failed"}});
    let prepared = prepare(&body, &session, &store, &config, &mcp).unwrap();
    assert_eq!(prepared.action["notify"]["on"], "failed");
}

#[test]
fn action_run_options_are_strict_owner_scoped_and_defaulted() {
    let store = store();
    let session = store.create_session("alice", "root").unwrap();
    let bob_session = store.create_session("bob", "root").unwrap();
    let mut input = minimal_config();
    input["users"] = json!([
        {"username": "alice", "passwordHash": "scrypt$test", "role": "admin"},
        {"username": "bob", "passwordHash": "scrypt$test", "role": "user"}
    ]);
    input["roles"] = json!({"mcp-user": ["mcp:secret"]});
    input["mcp"] = json!({
        "servers": [{"name": "secret", "command": "hans", "permission": "mcp:secret"}],
        "agents": {"general": ["secret"]}
    });
    let config = validate_config(&input, "unit").unwrap();
    let mcp = crate::mcp::McpManager::empty();
    mcp.add_server(config.mcp.servers[0].clone(), &["general"])
        .unwrap();
    let mut body = json!({
        "name": "options",
        "trigger": {"type": "every", "seconds": 60},
        "action": {"type": "prompt", "prompt": "hello"},
    });
    // Defaults: no MCP servers and the standard Hans prompt.
    let prepared = prepare(&body, &session, &store, &config, &mcp).unwrap();
    assert_eq!(prepared.action["mcpServers"], json!([]));
    assert_eq!(prepared.action["systemPrompt"], json!("default"));

    body["action"] = json!({
        "type": "prompt", "prompt": "hello",
        "mcpServers": ["secret", "secret"], "systemPrompt": "agent"
    });
    let prepared = prepare(&body, &session, &store, &config, &mcp).unwrap();
    assert_eq!(prepared.action["mcpServers"], json!(["secret"]));
    assert_eq!(prepared.action["systemPrompt"], json!("agent"));

    // Owner scope: bob's role lacks the operator server's permission.
    let mut bob_body = body.clone();
    bob_body["action"] = json!({"type": "prompt", "prompt": "hi", "mcpServers": ["secret"]});
    let error = prepare(&bob_body, &bob_session, &store, &config, &mcp).unwrap_err();
    assert!(error.contains("not permitted"), "{error}");

    // Strict shapes and unknown names fail closed.
    for bad in [
        json!({"type": "prompt", "prompt": "hi", "mcpServers": "secret"}),
        json!({"type": "prompt", "prompt": "hi", "mcpServers": [1]}),
        json!({"type": "prompt", "prompt": "hi", "mcpServers": ["nope"]}),
        // Explicit null is rejected like the session PATCH, not "absent".
        json!({"type": "prompt", "prompt": "hi", "mcpServers": null}),
        json!({"type": "prompt", "prompt": "hi", "systemPrompt": "other"}),
        json!({"type": "prompt", "prompt": "hi", "systemPrompt": null}),
        json!({"type": "prompt", "prompt": "hi", "systemPrompt": 1}),
    ] {
        body["action"] = bad.clone();
        assert!(
            prepare(&body, &session, &store, &config, &mcp).is_err(),
            "{bad} must be rejected"
        );
    }
}

#[test]
fn run_pins_resolve_once_and_drop_revoked_servers() {
    let mut input = minimal_config();
    input["users"] = json!([
        {"username": "alice", "passwordHash": "scrypt$test", "role": "admin"},
        {"username": "bob", "passwordHash": "scrypt$test", "role": "user"}
    ]);
    input["roles"] = json!({"mcp-user": ["mcp:secret"]});
    input["mcp"] = json!({
        "servers": [{"name": "secret", "command": "hans", "permission": "mcp:secret"}],
        "agents": {"general": ["secret"]}
    });
    let config = validate_config(&input, "unit").unwrap();
    let mcp = crate::mcp::McpManager::empty();
    mcp.add_server(config.mcp.servers[0].clone(), &["general"])
        .unwrap();
    let action = json!({"type": "prompt", "prompt": "hi", "mcpServers": ["secret", "gone"], "systemPrompt": "agent"});
    let pins = crate::run_pins::from_action(&action, &mcp, &config, "alice");
    // Stale names drop out; nothing widens.
    assert_eq!(pins.mcp_servers, Some(vec!["secret".to_string()]));
    assert_eq!(
        pins.system_prompt,
        Some(crate::run_pins::SystemPromptMode::Agent)
    );
    // bob may not use the operator server, so his run resolves to none.
    let pins = crate::run_pins::from_action(&action, &mcp, &config, "bob");
    assert_eq!(pins.mcp_servers, Some(Vec::new()));
    // Absent options pin the empty set and the standard prompt.
    let pins = crate::run_pins::from_action(&json!({"type": "prompt"}), &mcp, &config, "alice");
    assert_eq!(pins.mcp_servers, Some(Vec::new()));
    assert_eq!(
        pins.system_prompt,
        Some(crate::run_pins::SystemPromptMode::Default)
    );
}

#[test]
fn legacy_actions_upgrade_to_the_new_run_defaults() {
    // Owner decision (default none): a stored action without the #106
    // fields gets the new defaults on its next run - the empty MCP subset
    // and the standard prompt - even though it was created before #106.
    // Only an inbox row queued before the upgrade carries no pin and keeps
    // the old per-step behavior.
    let config = validate_config(&minimal_config(), "unit").unwrap();
    let mcp = crate::mcp::McpManager::empty();
    let legacy = json!({"type": "prompt", "prompt": "old"});
    let pins = crate::run_pins::from_action(&legacy, &mcp, &config, "alice");
    assert_eq!(pins.mcp_servers, Some(Vec::new()));
    assert_eq!(
        pins.system_prompt,
        Some(crate::run_pins::SystemPromptMode::Default)
    );
    let queued = json!({"automation": {"id": "aut", "run": 1}});
    assert!(crate::run_pins::RunPins::from_metadata(Some(&queued)).is_none());
}

#[test]
fn shell_and_subagent_actions_use_existing_agent_gates() {
    let store = store();
    let admin = validate_config(&minimal_config(), "unit").unwrap();
    let read_only = store
        .create_agent_session("alice", "plan", "plan", None)
        .unwrap();
    let code = json!({"type": "code", "source": "return state"});
    assert!(authorize_action(&code, &admin, "alice", &read_only).is_err());
    let shell = json!({"type": "shell", "command": "echo hi"});
    assert!(authorize_action(&shell, &admin, "alice", &read_only).is_err());
    let bad_shell = json!({"type": "shell", "command": "sudo rm -rf /"});
    let full = store.create_session("alice", "full").unwrap();
    assert!(authorize_action(&bad_shell, &admin, "alice", &full).is_err());
    assert!(authorize_action(&shell, &admin, "alice", &full).is_ok());

    let mut config = admin.clone();
    config.agent.max_subagent_depth = 0;
    let with_child = json!({"type": "code", "source": "return send.subagent"});
    assert!(authorize_action(&with_child, &config, "alice", &full).is_err());
}

#[test]
fn claim_reservation_and_settle_are_guarded() {
    let store = store();
    let now = now_ms();
    let lease = 30_000;
    let row = automation_row(
        &store,
        "aut_claim",
        now - 1000,
        &json!({"type": "every", "seconds": 60}),
    );
    let claim = store
        .reserve_automation(
            "aut_claim",
            "alice",
            row.run_count,
            row.next_due_at,
            now,
            lease,
        )
        .unwrap()
        .expect("first reservation wins");
    // A second contender with the same observed state loses: the claim, not
    // the incremented run_count, is the stable owner marker.
    assert!(store
        .reserve_automation(
            "aut_claim",
            "alice",
            row.run_count,
            row.next_due_at,
            now,
            lease,
        )
        .unwrap()
        .is_none());
    // Re-reading does not help either: the row is claimed.
    let reserved = store.get_automation("aut_claim", "alice").unwrap().unwrap();
    assert_eq!(reserved.run_count, 1);
    assert_eq!(reserved.claim.as_deref(), Some(claim.as_str()));
    assert_eq!(reserved.lease_until, Some(now + lease));
    assert!(store.due_automation_ids(now, 10).unwrap().is_empty());
    assert!(store
        .reserve_automation(
            "aut_claim",
            "alice",
            reserved.run_count,
            reserved.next_due_at,
            now,
            lease,
        )
        .unwrap()
        .is_none());
    // A wrong token (or a stale run count) cannot write a result.
    assert!(!store
        .settle_automation(
            "aut_claim",
            "alice",
            row.run_count + 1,
            "wrong-token",
            None,
            None,
            "ok",
            None,
            None,
            None
        )
        .unwrap());
    assert_eq!(
        store
            .get_automation("aut_claim", "alice")
            .unwrap()
            .unwrap()
            .last_outcome,
        None
    );
    assert!(store
        .settle_automation(
            "aut_claim",
            "alice",
            row.run_count + 1,
            &claim,
            None,
            None,
            "ok",
            Some("done"),
            Some("{\"x\":1}"),
            None
        )
        .unwrap());
    let after = store.get_automation("aut_claim", "alice").unwrap().unwrap();
    assert_eq!(after.run_count, 1);
    assert_eq!(after.last_outcome.as_deref(), Some("ok"));
    assert_eq!(after.last_output.as_deref(), Some("done"));
    assert_eq!(after.state, json!({"x": 1}));
    assert!(after.claim.is_none());
    assert!(after.lease_until.is_none());
}

#[test]
fn stale_claims_are_released_after_the_lease() {
    let store = store();
    let now = now_ms();
    let lease = 30_000;
    let row = automation_row(
        &store,
        "aut_lease",
        now - 1000,
        &json!({"type": "every", "seconds": 60}),
    );
    let claim = store
        .reserve_automation(
            "aut_lease",
            "alice",
            row.run_count,
            row.next_due_at,
            now,
            lease,
        )
        .unwrap()
        .unwrap();
    assert_eq!(store.release_stale_claims(now + lease - 1).unwrap(), 0);
    assert_eq!(store.release_stale_claims(now + lease).unwrap(), 1);
    let fresh = store.get_automation("aut_lease", "alice").unwrap().unwrap();
    assert!(fresh.claim.is_none());
    assert!(fresh.lease_until.is_none());
    assert_eq!(
        store.due_automation_ids(now + lease, 10).unwrap(),
        vec!["aut_lease"]
    );
    let replacement = store
        .reserve_automation(
            "aut_lease",
            "alice",
            fresh.run_count,
            fresh.next_due_at,
            now + lease,
            lease,
        )
        .unwrap()
        .expect("released row can be reserved again");
    assert_ne!(replacement, claim);
    assert_eq!(
        store
            .reserve_automation(
                "aut_lease",
                "alice",
                fresh.run_count + 1,
                fresh.next_due_at,
                now + lease,
                lease,
            )
            .unwrap(),
        None
    );
}

#[test]
fn user_pause_discards_a_run_result_from_the_old_claim() {
    let store = store();
    let now = now_ms();
    let row = automation_row(
        &store,
        "aut_pause",
        now - 1000,
        &json!({"type": "every", "seconds": 60}),
    );
    let claim = store
        .reserve_automation(
            "aut_pause",
            "alice",
            row.run_count,
            row.next_due_at,
            now,
            30_000,
        )
        .unwrap()
        .unwrap();
    assert!(store
        .set_automation_status("aut_pause", "alice", "paused")
        .unwrap());
    let paused = store.get_automation("aut_pause", "alice").unwrap().unwrap();
    assert!(paused.claim.is_none());
    assert!(paused.lease_until.is_none());
    assert!(!store
        .settle_automation(
            "aut_pause",
            "alice",
            row.run_count + 1,
            &claim,
            None,
            None,
            "ok",
            None,
            None,
            None
        )
        .unwrap());
    let after = store.get_automation("aut_pause", "alice").unwrap().unwrap();
    assert_eq!(after.status, "paused");
    assert_eq!(after.last_outcome.as_deref(), Some("paused"));
}

#[test]
fn system_paused_jobs_revive_after_an_hour_but_user_pauses_do_not() {
    let store = store();
    let now = now_ms();
    let row = automation_row(
        &store,
        "aut_revive",
        now,
        &json!({"type": "every", "seconds": 60}),
    );
    let first = store
        .reserve_automation(
            "aut_revive",
            "alice",
            row.run_count,
            row.next_due_at,
            now,
            30_000,
        )
        .unwrap()
        .unwrap();
    assert!(store
        .settle_automation(
            "aut_revive",
            "alice",
            row.run_count + 1,
            &first,
            None,
            Some("paused"),
            "skipped",
            None,
            None,
            Some(now + 60 * 60 * 1000),
        )
        .unwrap());
    assert_eq!(store.revive_paused(now + 1).unwrap(), 0);
    assert_eq!(store.revive_paused(now + 60 * 60 * 1000).unwrap(), 1);
    assert_eq!(
        store
            .get_automation("aut_revive", "alice")
            .unwrap()
            .unwrap()
            .status,
        "active"
    );
    // A user pause must win over a pending system retry even when the last
    // outcome was "skipped": no leftover retry_at, no later resurrection.
    let revived = store
        .get_automation("aut_revive", "alice")
        .unwrap()
        .unwrap();
    let second = store
        .reserve_automation(
            "aut_revive",
            "alice",
            revived.run_count,
            revived.next_due_at,
            now + 60 * 60 * 1000,
            30_000,
        )
        .unwrap()
        .unwrap();
    assert!(store
        .settle_automation(
            "aut_revive",
            "alice",
            revived.run_count + 1,
            &second,
            None,
            Some("paused"),
            "skipped",
            None,
            None,
            Some(now + 2 * 60 * 60 * 1000),
        )
        .unwrap());
    store
        .set_automation_status("aut_revive", "alice", "paused")
        .unwrap();
    let paused = store
        .get_automation("aut_revive", "alice")
        .unwrap()
        .unwrap();
    assert_eq!(paused.last_outcome.as_deref(), Some("paused"));
    assert!(paused.retry_at.is_none());
    assert_eq!(store.revive_paused(now + 10 * 60 * 60 * 1000).unwrap(), 0);
}

#[test]
fn missed_slots_are_skipped_and_expiration_ends_the_schedule() {
    let store = store();
    let now = now_ms();
    let row = automation_row(
        &store,
        "aut_every",
        now - 60 * 60 * 1000,
        &json!({"type": "every", "seconds": 60}),
    );
    let due = next_due(&row, now).unwrap();
    assert!(due > now);
    assert!(due - now <= 60_000);

    let mut expired = row.clone();
    expired.expires_at = Some(now + 10_000);
    assert!(next_due(&expired, now).is_none());
    let at = automation_row(
        &store,
        "aut_at",
        now - 1000,
        &json!({"type": "at", "at": "2020-01-01T00:00:00Z"}),
    );
    assert!(next_due(&at, now).is_none());
}

#[test]
fn inbox_delivery_is_deterministic_owner_scoped_and_drained_once() {
    let store = store();
    let session = store.create_session("alice", "inbox").unwrap();
    let metadata = json!({"automation": {"id": "aut_test", "name": "n", "run": 1}});
    assert!(store
        .enqueue_inbox(
            "msg_aut_aut_test_1",
            "alice",
            &session.id,
            "aut_test",
            "hello",
            &metadata
        )
        .unwrap());
    assert!(!store
        .enqueue_inbox(
            "msg_aut_aut_test_1",
            "alice",
            &session.id,
            "aut_test",
            "hello",
            &metadata
        )
        .unwrap());
    assert_eq!(store.pending_inbox_count(&session.id, "alice").unwrap(), 1);
    assert_eq!(store.pending_inbox_count(&session.id, "bob").unwrap(), 0);
    let drained = store.drain_inbox(&session.id, "alice").unwrap();
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].id, "msg_aut_aut_test_1");
    assert_eq!(drained[0].text, "hello");
    assert_eq!(
        drained[0].metadata.as_ref().unwrap()["automation"]["run"],
        1
    );
    assert!(store.drain_inbox(&session.id, "alice").unwrap().is_empty());
}

#[test]
fn inbox_delivery_rolls_back_failed_message_insert_and_is_recoverable() {
    let path = temp_db("inbox-rollback");
    let store = Store::open_with_crypto(&path, Crypto::new([7u8; 32])).unwrap();
    let session = store.create_session("alice", "inbox").unwrap();
    let metadata = json!({"automation": {"id": "test", "run": 2}, "fixture": "owner-only"});
    store
        .enqueue_inbox("entry", "alice", &session.id, "test", "notice", &metadata)
        .unwrap();
    // Simulate persistence failure at the exact write which previously
    // followed the already-committed status change.
    store
        .lock()
        .execute_batch(
            "CREATE TRIGGER reject_notice BEFORE INSERT ON messages
              BEGIN SELECT RAISE(FAIL, 'fixture insert failed'); END;",
        )
        .unwrap();
    assert!(store
        .deliver_inbox_entry("entry", &session.id, "alice")
        .is_err());
    assert_eq!(store.pending_inbox_count(&session.id, "alice").unwrap(), 1);
    assert!(store
        .recent_messages(&session.id, "alice", 10)
        .unwrap()
        .is_empty());
    drop(store);

    let store = Store::open_with_crypto(&path, Crypto::new([7u8; 32])).unwrap();
    store
        .lock()
        .execute_batch("DROP TRIGGER reject_notice")
        .unwrap();
    assert!(store
        .deliver_inbox_entry("entry", &session.id, "bob")
        .unwrap()
        .is_none());
    store.set_paused("alice", &session.id, true).unwrap();
    assert!(store
        .deliver_inbox_entry("entry", &session.id, "alice")
        .unwrap()
        .is_none());
    assert_eq!(store.pending_inbox_count(&session.id, "alice").unwrap(), 1);
    store.set_paused("alice", &session.id, false).unwrap();
    let store = std::sync::Arc::new(store);
    let id = session.id.clone();
    let other = store.clone();
    let thread =
        std::thread::spawn(move || other.deliver_inbox_entry("entry", &id, "alice").unwrap());
    let local = store
        .deliver_inbox_entry("entry", &session.id, "alice")
        .unwrap();
    let remote = thread.join().unwrap();
    let delivered: Vec<_> = [local, remote].into_iter().flatten().collect();
    assert_eq!(delivered.len(), 1);
    let message = &delivered[0];
    assert_eq!(message.content, "notice");
    assert_eq!(message.metadata.as_ref(), Some(&metadata));
    assert_eq!(store.pending_inbox_count(&session.id, "alice").unwrap(), 0);
    let history = store.recent_messages(&session.id, "alice", 10).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].id, message.id);
}

#[test]
fn automation_secrets_are_bound_to_the_owner_key() {
    let path = temp_db("encrypted");
    let crypto = Crypto::new([7u8; 32]);
    let store = Store::open_with_crypto(&path, crypto).unwrap();
    let session = store.create_session("alice", "title").unwrap();
    let args = json!({"token": "secret"});
    let action = json!({"type": "prompt", "prompt": "secret prompt"});
    let row = store
        .insert_automation(NewAutomation {
            id: "aut_enc".to_string(),
            username: "alice",
            session_id: &session.id,
            name: "secret name",
            trigger: &json!({"type": "every", "seconds": 60}),
            action: &action,
            tz: "UTC",
            next_due_at: now_ms() + 60_000,
            expires_at: None,
            args: &args,
        })
        .unwrap();
    assert_eq!(row.name, "secret name");
    let raw = rusqlite::Connection::open(&path).unwrap();
    let stored: String = raw
        .query_row("SELECT name FROM automations WHERE id='aut_enc'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(stored.starts_with(crate::crypto::PREFIX));
    assert!(!stored.contains("secret name"));
    assert!(store.get_automation("aut_enc", "bob").unwrap().is_none());
    raw.execute(
        "UPDATE automations SET username='bob' WHERE id='aut_enc'",
        [],
    )
    .unwrap();
    assert!(store.automation_any("aut_enc").is_err());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn claim_columns_are_migrated_in_place() {
    let path = temp_db("legacy-claim");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE automations (
               id TEXT PRIMARY KEY, username TEXT NOT NULL, session_id TEXT NOT NULL,
               name TEXT NOT NULL DEFAULT '', trigger TEXT NOT NULL DEFAULT '{}',
               action TEXT NOT NULL DEFAULT '{}', tz TEXT NOT NULL DEFAULT 'UTC',
               status TEXT NOT NULL DEFAULT 'active', next_due_at INTEGER NOT NULL,
               expires_at INTEGER, retry_at INTEGER, run_count INTEGER NOT NULL DEFAULT 0,
               last_run_at INTEGER, last_outcome TEXT, last_output TEXT,
               state TEXT NOT NULL DEFAULT '', args TEXT NOT NULL DEFAULT '{}',
               created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);",
        )
        .unwrap();
    }
    let store = Store::open(&path).unwrap();
    let row = automation_row(
        &store,
        "aut_legacy",
        now_ms() + 60_000,
        &json!({"type": "at", "at": "2099-01-01T00:00:00Z"}),
    );
    assert!(row.claim.is_none());
    assert!(row.lease_until.is_none());
    let claim = store
        .reserve_automation(
            "aut_legacy",
            "alice",
            row.run_count,
            row.next_due_at,
            now_ms(),
            30_000,
        )
        .unwrap()
        .unwrap();
    let after = store
        .get_automation("aut_legacy", "alice")
        .unwrap()
        .unwrap();
    assert_eq!(after.claim.as_deref(), Some(claim.as_str()));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn metadata_column_is_migrated_in_place() {
    let path = temp_db("legacy");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE messages (id INTEGER PRIMARY KEY, session_id TEXT, role TEXT,
             content TEXT, tool_calls TEXT, tool_call_id TEXT, name TEXT, created_at INTEGER);",
        )
        .unwrap();
    }
    let store = Store::open(&path).unwrap();
    let session = store.create_session("alice", "after migration").unwrap();
    let message = store
        .add_message(
            &session.id,
            "alice",
            crate::db::NewMessage {
                role: "user",
                content: "hi",
                metadata: Some(&json!({"automation": {"id": "aut_1"}})),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        message.metadata,
        Some(json!({"automation": {"id": "aut_1"}}))
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn lease_covers_a_fully_escalated_turn_and_caps_at_24h() {
    // Config defaults: provider.timeoutMs=120000, agent.maxSteps=16,
    // agent.maxSubagentDepth=2, sandbox.commandTimeoutMs=120000,
    // automations.codeTimeoutMs=30000.
    let worst_case_turn = 120_000u64 * 16 * (2 + 1);
    let lease = compute_lease_ms(120_000, 16, 2, 30_000, 120_000);
    assert!(
        lease >= worst_case_turn as i64,
        "lease {lease} must outlive the worst-case model turn {worst_case_turn}"
    );
    assert!(lease <= 24 * 60 * 60 * 1000);
    // Saturating arithmetic leaves the 24 h cap authoritative even on overflow.
    assert_eq!(
        compute_lease_ms(u64::MAX, u32::MAX, u32::MAX, u64::MAX, u64::MAX),
        24 * 60 * 60 * 1000
    );
}

#[test]
fn internal_claim_fields_are_not_serialized() {
    let store = store();
    let item = automation_row(
        &store,
        "aut_hidden",
        now_ms() + 60_000,
        &json!({"type": "every", "seconds": 60}),
    );
    let value = serde_json::to_value(&item).unwrap();
    assert!(value.get("claim").is_none(), "claim leaked into the API");
    assert!(
        value.get("leaseUntil").is_none(),
        "leaseUntil leaked into the API"
    );
    // The fields remain readable internally for the scheduler.
    assert!(item.claim.is_none());
    assert!(item.lease_until.is_none());
}

#[test]
fn update_refuses_a_claimed_row_and_keeps_previous_values() {
    use crate::automation_store::UpdateAutomation;
    let store = store();
    let due = now_ms() + 60_000;
    automation_row(
        &store,
        "aut_claimed",
        due,
        &json!({"type": "every", "seconds": 60}),
    );
    let claim = store
        .reserve_automation("aut_claimed", "alice", 0, due, now_ms(), 60_000)
        .unwrap();
    assert!(claim.is_some());
    let updated = store
        .update_automation(
            UpdateAutomation {
                id: "aut_claimed",
                username: "alice",
                name: "renamed",
                trigger: &json!({"type": "every", "seconds": 60}),
                action: &json!({"type": "prompt", "prompt": "hello"}),
                tz: "UTC",
                next_due_at: due,
                expires_at: None,
                args: &json!({}),
            },
            None,
        )
        .unwrap();
    assert!(!updated, "claimed automation must not be overwritten");
    let stored = store
        .get_automation("aut_claimed", "alice")
        .unwrap()
        .unwrap();
    assert_eq!(stored.name, "check");
    assert_eq!(stored.next_due_at, due);
}

#[test]
fn update_validation_skips_create_time_checks_for_unchanged_trigger() {
    let store = store();
    let session = store.create_session("alice", "root").unwrap();
    let config = validate_config(&minimal_config(), "unit").unwrap();
    let mcp = crate::mcp::McpManager::new(&config.mcp);
    let body = json!({
        "sessionId": session.id,
        "name": "renamed",
        "trigger": {"type": "at", "at": "2020-01-01T00:00:00Z"},
        "action": {"type": "prompt", "prompt": "hello"},
        "tz": "UTC",
        "args": {},
        "runNow": false
    });
    // Renaming a past `at` automation must not fail with a create-time error.
    let prepared = crate::automations::prepare_update_with_models(
        &body, &session, &store, &config, &mcp, None, true, true,
    )
    .unwrap();
    assert_eq!(prepared.name, "renamed");
    // A new/changed trigger still has to be in the future.
    assert!(crate::automations::prepare_update_with_models(
        &body, &session, &store, &config, &mcp, None, false, true
    )
    .is_err());
}

#[test]
fn renaming_an_automation_does_not_revalidate_stale_mcp_options() {
    let store = store();
    let session = store.create_session("alice", "root").unwrap();
    let config = validate_config(&minimal_config(), "unit").unwrap();
    let mcp = crate::mcp::McpManager::new(&config.mcp);
    let body = json!({
        "sessionId": session.id,
        "name": "renamed",
        "trigger": {"type": "every", "seconds": 60},
        "action": {
            "type": "prompt", "prompt": "hello",
            "mcpServers": ["gone"], "systemPrompt": "default"
        },
        "tz": "UTC",
        "args": {},
        "runNow": false
    });
    // The unchanged action is kept verbatim: a server that disappeared since
    // the automation was stored must not block a rename (run time drops it).
    let prepared = crate::automations::prepare_update_with_models(
        &body, &session, &store, &config, &mcp, None, true, true,
    )
    .unwrap();
    assert_eq!(prepared.name, "renamed");
    assert_eq!(prepared.action["mcpServers"], json!(["gone"]));
    // A changed action is validated strictly and rejects the stale name.
    assert!(crate::automations::prepare_update_with_models(
        &body, &session, &store, &config, &mcp, None, true, false
    )
    .is_err());
}

#[tear_pbt::test]
fn notify_parser_is_strict_under_generated_values() {
    property(
        (
            gens::string(),
            gens::string(),
            gens::u32_range(0..=2),
            gens::bool(),
        ),
        |cx, (on, destination, kind_index, include_destination)| {
            cx.collect("notify-parser");
            let kind = ["prompt", "code", "shell"][kind_index as usize];
            let mut notify = serde_json::Map::new();
            notify.insert("on".to_string(), json!(on));
            if include_destination {
                notify.insert("destination".to_string(), json!(destination));
            }
            let action = json!({"type": kind, "notify": Value::Object(notify)});
            let result = parse_notify(&action, kind);
            let on_ok = matches!(on.as_str(), "finished" | "failed" | "always");
            let destination = if include_destination {
                destination.as_str()
            } else {
                "same"
            };
            let destination_ok = matches!(destination, "same" | "new-thread");
            let expected =
                on_ok && destination_ok && (destination != "new-thread" || kind == "prompt");
            prop_assert_eq!(
                result.is_ok(),
                expected,
                "on={:?} destination={:?} kind={}",
                on,
                destination,
                kind
            );
            if let Ok(Some(rule)) = result {
                prop_assert_eq!(rule.on.as_str(), on.as_str());
                prop_assert_eq!(rule.destination.as_str(), destination);
                prop_assert!(matches!(rule.on.as_str(), "finished" | "failed" | "always"));
                prop_assert!(matches!(rule.destination.as_str(), "same" | "new-thread"));
            }
        },
    );
}
