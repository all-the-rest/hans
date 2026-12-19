//! Integration tests for the per-step context (#117 follow-up): a failed
//! session read must not freeze a pinned run's offer.

use super::*;
use crate::run_pins::{RunPins, SystemPromptMode};

#[test]
fn a_failed_session_read_does_not_freeze_a_pinned_offer() {
    let dir = std::env::temp_dir().join(format!(
        "hans-agent-context-{}-{}",
        std::process::id(),
        crate::db::now_ms()
    ));
    let input = serde_json::json!({
        "secret": "0123456789abcdef0123456789abcdef", "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": "scrypt$test", "role": "admin"}],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 33000, "commandTimeoutMs": 5000, "codeTimeoutMs": 5000, "codeMaxOutputBytes": 65536, "codeMaxHeapBytes": 33554432},
        "provider": {"type": "fake", "script": []},
        "agent": {"maxSteps": 2, "historyMessages": 10},
        "limits": {"messagesPerMinute": 1000, "toolCallsPerMinute": 1000},
    });
    let config = crate::config::validate_config(&input, "agent-context-test").unwrap();
    let crypto = crate::crypto::Crypto::from_config(None, &config.secret, false).unwrap();
    let store =
        std::sync::Arc::new(crate::db::Store::open_with_crypto(&config.db, crypto).unwrap());
    let sandbox = std::sync::Arc::new(
        crate::sandbox::Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap(),
    );
    let agent = Agent::new(
        store.clone(),
        sandbox,
        std::sync::Arc::new(crate::provider::FakeProvider::new(&config.provider)),
        config.agent.clone(),
        std::sync::Arc::new(config.clone()),
        config.limits.clone(),
        std::sync::Arc::new(crate::ratelimit::RateLimiter::new()),
        std::sync::Arc::new(crate::mcp::McpManager::new(&config.mcp)),
    );
    let session = store.create_session("alice", "pinned").unwrap();
    let mut pins = RunPins::new(vec!["fake".to_string()], SystemPromptMode::Default);
    // Hide the table to force a read error (not a missing row).
    store
        .lock()
        .execute("ALTER TABLE sessions RENAME TO sessions_hidden", [])
        .unwrap();
    let context = agent.context_for_step_with_pins(&session, "alice", 0, None, None, &mut pins);
    assert!(
        pins.tools.is_none(),
        "a failed read must not freeze the offer"
    );
    assert_eq!(
        context.mcp_servers,
        Some(Vec::new()),
        "a failed read fails closed"
    );
    // The next successful read captures the offer.
    store
        .lock()
        .execute("ALTER TABLE sessions_hidden RENAME TO sessions", [])
        .unwrap();
    let context = agent.context_for_step_with_pins(&session, "alice", 0, None, None, &mut pins);
    assert!(pins.tools.is_some(), "a successful read freezes the offer");
    assert_eq!(
        context.mcp_servers,
        Some(vec!["fake".to_string()]),
        "the pin resolves against the restored row"
    );
    // A vanished row is not a successful read either: it fails closed and
    // does not freeze a fresh offer (only `Stored` is authoritative).
    store.delete_session(&session.id, "alice").unwrap();
    let mut pins = RunPins::new(vec!["fake".to_string()], SystemPromptMode::Default);
    let context = agent.context_for_step_with_pins(&session, "alice", 0, None, None, &mut pins);
    assert!(
        pins.tools.is_none(),
        "a vanished row must not freeze the offer"
    );
    assert_eq!(context.mcp_servers, Some(Vec::new()));
    drop(agent);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}
