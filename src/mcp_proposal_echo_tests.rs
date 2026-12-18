//! A credential smuggled into an `mcp_config_propose` call never reaches the
//! streamed `tool_call` echo or the stored transcript (#93 follow-up).

use super::*;
use serde_json::json;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

const LEAK: &str = "sentinel-echo-credential-9a1f";

#[test]
fn credential_never_reaches_the_tool_call_echo_or_transcript() {
    let dir = std::env::temp_dir().join(format!(
        "hans-echo-{}-{}",
        std::process::id(),
        crate::db::random_id("t")
    ));
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": "scrypt$test", "role": "admin"}],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"),
                    "uidBase": 43001, "commandTimeoutMs": 5000},
        "provider": {"type": "fake", "script": [
            {"tool": "mcp_config_propose", "args": {
                "target": "user", "action": "create", "name": "mine",
                "url": "https://mcp.example.com/mcp",
                "auth": {"kind": "bearer", "value": LEAK}
            }},
            {"content": "done"}
        ]},
        "agent": {"maxSteps": 3, "historyMessages": 10},
        "limits": {"messagesPerMinute": 1000, "toolCallsPerMinute": 1000},
    });
    let config = crate::config::validate_config(&input, "echo-test").unwrap();
    let crypto = crate::crypto::Crypto::from_config(None, &config.secret, false).unwrap();
    let store = Arc::new(crate::db::Store::open_with_crypto(&config.db, crypto).unwrap());
    let sandbox = Arc::new(
        crate::sandbox::Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap(),
    );
    let agent = crate::agent::Agent::new(
        store.clone(),
        sandbox,
        Arc::new(crate::provider::FakeProvider::new(&config.provider)),
        config.agent.clone(),
        Arc::new(config.clone()),
        config.limits.clone(),
        Arc::new(crate::ratelimit::RateLimiter::new()),
        Arc::new(crate::mcp::McpManager::new(&config.mcp)),
    );
    let session = store.create_session("alice", "echo").unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let mut events = Vec::new();
    agent
        .run(
            &session,
            "alice",
            "go",
            &mut |event| {
                events.push(event.clone());
                true
            },
            &cancel,
            None,
        )
        .unwrap();
    let stream = events
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !stream.contains(LEAK),
        "stream leaked the credential: {stream}"
    );
    // The echo keeps the documented arguments and marks the dropped ones.
    let call = events
        .iter()
        .find(|event| event["type"] == "tool_call")
        .unwrap();
    assert_eq!(call["arguments"]["target"], "user");
    assert_eq!(call["arguments"]["_redacted"], true);
    assert!(call["arguments"].get("auth").is_none());
    // The persisted transcript is clean too.
    let stored = store.list_messages(&session.id, "alice", 100).unwrap();
    let stored = stored
        .iter()
        .map(|message| format!("{message:?}"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !stored.contains(LEAK),
        "transcript leaked the credential: {stored}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
