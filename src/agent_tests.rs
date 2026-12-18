use super::*;
use crate::db::ToolCall;

#[test]
fn provider_messages_keep_tool_pairs() {
    let history = vec![
        Message {
            id: 1,
            role: "user".to_string(),
            content: "hi".to_string(),
            tool_calls: None,
            tool_call_id: None,
            name: None,
            tool_ok: None,
            metadata: None,
            blocks: None,
            model: None,
            usage: None,
            created_at: 0,
        },
        Message {
            id: 2,
            role: "assistant".to_string(),
            content: String::new(),
            tool_calls: Some(vec![ToolCall {
                id: "call_1".to_string(),
                name: "shell".to_string(),
                arguments: json!({"command": "pwd"}),
            }]),
            tool_call_id: None,
            name: None,
            tool_ok: None,
            metadata: None,
            blocks: None,
            model: None,
            usage: None,
            created_at: 0,
        },
        Message {
            id: 3,
            role: "tool".to_string(),
            content: "/workspace".to_string(),
            tool_calls: None,
            tool_call_id: Some("call_1".to_string()),
            name: Some("shell".to_string()),
            tool_ok: Some(true),
            metadata: None,
            blocks: None,
            model: None,
            usage: None,
            created_at: 0,
        },
    ];
    let messages = to_provider_messages(&history);
    assert_eq!(messages.len(), 3);
    assert_eq!(messages[1]["tool_calls"][0]["function"]["name"], "shell");
    assert_eq!(messages[2]["tool_call_id"], "call_1");
}

#[test]
fn plan_hooks_deny_save_and_invoke_function() {
    // Direct hook-level test (issue #45): the chat loop stops `plan`
    // at the `code` tool itself, so exercise the CodeHooks callbacks
    // the VM would dispatch to and prove they refuse on their own.
    #[rustfmt::skip]
        let dir = std::env::temp_dir().join(format!("hans-agent-plan-hooks-{}-{}", std::process::id(), crate::db::now_ms()));
    #[rustfmt::skip]
        let input = json!({
            "secret": "0123456789abcdef0123456789abcdef", "db": dir.join("hans.db"),
            "users": [{"username": "alice", "passwordHash": "scrypt$test", "role": "admin"}],
            "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 33000, "commandTimeoutMs": 5000, "codeTimeoutMs": 5000, "codeMaxOutputBytes": 65536, "codeMaxHeapBytes": 33554432},
            "provider": {"type": "fake", "script": []},
            "agent": {"maxSteps": 2, "historyMessages": 10, "maxSubagentDepth": 2},
            "limits": {"messagesPerMinute": 1000, "toolCallsPerMinute": 1000},
            "functions": {"enabled": true, "maxPerUser": 20},
        });
    let config = crate::config::validate_config(&input, "agent-plan-test").unwrap();
    let crypto = crate::crypto::Crypto::from_config(None, &config.secret, false).unwrap();
    let store = Arc::new(crate::db::Store::open_with_crypto(&config.db, crypto).unwrap());
    let sandbox = Arc::new(
        crate::sandbox::Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap(),
    );
    #[rustfmt::skip]
        let agent = Agent::new(store.clone(), sandbox.clone(), Arc::new(crate::provider::FakeProvider::new(&config.provider)), config.agent.clone(), Arc::new(config.clone()), config.limits.clone(), Arc::new(crate::ratelimit::RateLimiter::new()), Arc::new(crate::mcp::McpManager::new(&config.mcp)));
    let session = store.create_session("alice", "plan hooks").unwrap();
    crate::functions::save_named(&store, "alice", "", "seed", "return 1", 20).unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let hooks = agent.code_hooks(
        &session,
        "alice",
        crate::agents::find("plan").unwrap(),
        0,
        &cancel,
        &Arc::new(Mutex::new(Vec::new())),
        &crate::run_pins::RunPins::default(),
    );
    let save_err = (hooks.save_function)(&json!({"name": "x", "source": "return 1"})).unwrap_err();
    assert!(
        save_err.contains("tool 'code' is not available to the plan agent"),
        "{save_err}"
    );
    let invoke = hooks
        .invoke_function
        .as_ref()
        .expect("invoke hook installed");
    let call_err = invoke(&json!({"name": "seed"})).unwrap_err();
    assert!(
        call_err.contains("tool 'code' is not available to the plan agent"),
        "{call_err}"
    );
    assert_eq!(
        store.count_functions("alice").unwrap(),
        1,
        "plan saved nothing"
    );
    let seeded = store
        .get_function_by_name("alice", "", "seed")
        .unwrap()
        .unwrap();
    assert_eq!(seeded.call_count, 0, "plan invoked nothing");
    drop(agent);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn agent_gate_allows_headless_browser_tools_without_attachment() {
    let dir = std::env::temp_dir().join(format!(
        "hans-agent-attach-gate-{}-{}",
        std::process::id(),
        crate::db::now_ms()
    ));
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": "scrypt$test", "role": "admin"}],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 33000, "commandTimeoutMs": 5000, "codeTimeoutMs": 5000, "codeMaxOutputBytes": 65536, "codeMaxHeapBytes": 33554432},
        "provider": {"type": "fake", "script": []},
        "agent": {"maxSteps": 2, "historyMessages": 10},
        "limits": {"messagesPerMinute": 1000, "toolCallsPerMinute": 1000}
    });
    let config = crate::config::validate_config(&input, "agent-attach-gate-test").unwrap();
    let crypto = crate::crypto::Crypto::from_config(None, &config.secret, false).unwrap();
    let store = Arc::new(crate::db::Store::open_with_crypto(&config.db, crypto).unwrap());
    let sandbox = Arc::new(
        crate::sandbox::Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap(),
    );
    let agent = Agent::new(
        store.clone(),
        sandbox.clone(),
        Arc::new(crate::provider::FakeProvider::new(&config.provider)),
        config.agent.clone(),
        Arc::new(config.clone()),
        config.limits.clone(),
        Arc::new(crate::ratelimit::RateLimiter::new()),
        Arc::new(crate::mcp::McpManager::new(&config.mcp)),
    );
    let registry = Arc::new(crate::attachment::AttachmentRegistry::new(
        Arc::new(crate::events::EventBus::new()),
        300,
    ));
    let session = store.create_session("alice", "attachment gate").unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let mut emit = |_: &Value| true;
    let browser = ToolCall {
        id: "call_browser".to_string(),
        name: "browser_open".to_string(),
        arguments: json!({"url": "https://example.invalid"}),
    };
    let shell = ToolCall {
        id: "call_shell".to_string(),
        name: "shell".to_string(),
        arguments: json!({"command": "pwd"}),
    };

    // Headless browser tools and non-browser tools pass the agent gate
    // without any client attachment; only the visible-surface HTTP routes
    // require one.
    assert!(registry
        .require_attachment("alice", &session.id, "browser")
        .is_err());
    assert!(agent
        .gate_denied_for(&session, "alice", &browser, &cancel, &mut emit)
        .is_none());
    assert!(agent
        .gate_denied_for(&session, "alice", &shell, &cancel, &mut emit)
        .is_none());

    drop(agent);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}
