//! A credential smuggled into an `mcp_config_propose` call never reaches the
//! streamed `tool_call` echo, the `tool_args_delta` stream or the stored
//! transcript (#93 follow-up).

use super::*;
use crate::agent_stream::stream_tool_args;
use crate::provider::{DeltaKind, ProviderDelta};
use serde_json::json;
use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

const LEAK: &str = "sentinel-echo-credential-9a1f";

/// Removes the fixture directory on drop, so a failing assertion cannot leave
/// it behind.
struct TempDir(std::path::PathBuf);

impl std::ops::Deref for TempDir {
    type Target = std::path::PathBuf;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run one fake-provider script and return `(turn events, stored transcript)`.
fn run_script(script: Value) -> (Vec<Value>, String) {
    let dir = TempDir(std::env::temp_dir().join(format!(
        "hans-echo-{}-{}",
        std::process::id(),
        crate::db::random_id("t")
    )));
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": "scrypt$test", "role": "admin"}],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"),
                    "uidBase": 43001, "commandTimeoutMs": 5000},
        "provider": {"type": "fake", "script": script},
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
    let stored = store
        .list_messages(&session.id, "alice", 100)
        .unwrap()
        .iter()
        .map(|message| format!("{message:?}"))
        .collect::<Vec<_>>()
        .join("\n");
    (events, stored)
}

fn stream_text(events: &[Value]) -> String {
    events
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

fn tool_call(events: &[Value]) -> &Value {
    events
        .iter()
        .find(|event| event["type"] == "tool_call")
        .expect("tool_call event")
}

#[test]
fn credential_never_reaches_the_tool_call_echo_or_transcript() {
    let (events, stored) = run_script(json!([
        {"tool": "mcp_config_propose", "args": {
            "target": "user", "action": "create", "name": "mine",
            "url": "https://mcp.example.com/mcp",
            "auth": {"kind": "bearer", "value": LEAK}
        }, "tool_args_deltas": [
            "{\"target\":\"user\",\"auth\":{\"value\":\"", LEAK, "\"}}"
        ]},
        {"content": "done"}
    ]));
    let stream = stream_text(&events);
    assert!(
        !stream.contains(LEAK),
        "stream leaked the credential: {stream}"
    );
    // The proposal's raw argument fragments are never streamed.
    assert!(
        !events
            .iter()
            .any(|event| event["type"] == "tool_args_delta"),
        "{stream}"
    );
    // The echo keeps the documented arguments and marks the dropped ones.
    let call = tool_call(&events);
    assert_eq!(call["arguments"]["target"], "user");
    assert_eq!(call["arguments"]["_redacted"], true);
    assert!(call["arguments"].get("auth").is_none());
    // The persisted transcript is clean too.
    assert!(
        !stored.contains(LEAK),
        "transcript leaked the credential: {stored}"
    );
}

#[test]
fn invalid_documented_values_are_not_echoed_either() {
    let (events, stored) = run_script(json!([
        {"tool": "mcp_config_propose", "args": {
            "target": "user", "action": "create", "name": "mine",
            "url": format!("https://user:{LEAK}@mcp.example.com/mcp"),
            "description": format!("note\u{7}{LEAK}")
        }, "tool_args_deltas": [
            "{\"url\":\"https://user:", LEAK, "@mcp.example.com/mcp\"}"
        ]},
        {"content": "done"}
    ]));
    let stream = stream_text(&events);
    assert!(
        !stream.contains(LEAK),
        "stream leaked the credential: {stream}"
    );
    let call = tool_call(&events);
    assert_eq!(call["arguments"]["_redacted"], true);
    assert!(call["arguments"].get("url").is_none(), "{call}");
    assert!(call["arguments"].get("description").is_none(), "{call}");
    assert!(
        !stored.contains(LEAK),
        "transcript leaked the credential: {stored}"
    );
}

#[test]
fn ordinary_tool_deltas_still_stream_while_the_proposal_tool_is_offered() {
    let (events, _) = run_script(json!([
        {"tool": "list_files", "args": {"path": "."},
         "tool_args_deltas": ["{\"path\":", "\".\"}"]},
        {"tool": "mcp_config_propose", "args": {
            "target": "user", "action": "create", "name": "mine",
            "url": "https://mcp.example.com/mcp"
        }, "tool_args_deltas": ["{\"target\":\"user\",", "\"action\":\"create\"}"]},
        {"content": "done"}
    ]));
    let deltas: Vec<&Value> = events
        .iter()
        .filter(|event| event["type"] == "tool_args_delta")
        .collect();
    // Offering the proposal tool must not mute every other tool ...
    assert!(
        deltas.iter().any(|event| event["delta"]
            .as_str()
            .is_some_and(|text| text.contains("path"))),
        "{events:?}"
    );
    // ... while the proposal's own fragments stay unstreamed.
    assert!(
        deltas
            .iter()
            .all(|event| !event["delta"].as_str().unwrap_or("").contains("target")),
        "{events:?}"
    );
}

fn delta(id: Option<&str>, name: Option<&str>) -> ProviderDelta {
    ProviderDelta {
        kind: DeltaKind::ToolArgs,
        text: "x".to_string(),
        tool_call_id: id.map(str::to_string),
        tool_name: name.map(str::to_string),
        ordinal: 0,
    }
}

#[test]
fn unnamed_tool_deltas_fail_closed_only_while_a_proposal_is_offered() {
    let mut names = HashMap::new();
    // No tool named yet and the proposal is offered: drop the fragment.
    assert!(!stream_tool_args(
        true,
        &mut names,
        &delta(Some("call-1"), None)
    ));
    // Once the id was named, later unnamed fragments inherit the decision.
    assert!(stream_tool_args(
        true,
        &mut names,
        &delta(Some("call-1"), Some("shell"))
    ));
    assert!(stream_tool_args(
        true,
        &mut names,
        &delta(Some("call-1"), None)
    ));
    // The proposal tool's own fragments stay dropped even when named.
    assert!(!stream_tool_args(
        true,
        &mut names,
        &delta(Some("call-2"), Some("mcp_config_propose"))
    ));
    // Without the proposal tool offered, unnamed deltas stream as before.
    assert!(stream_tool_args(
        false,
        &mut names,
        &delta(Some("call-3"), None)
    ));
}
