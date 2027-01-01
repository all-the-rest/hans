use super::tool_recovery_impl::to_provider_messages;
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
    let messages = to_provider_messages(&history).unwrap();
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
        &agent.context_for_step(&session, "alice", 0, None),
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

#[test]
fn model_layer_update_reaches_the_next_step_of_the_same_turn() {
    let dir = std::env::temp_dir().join(format!(
        "hans-agent-model-layer-{}-{}",
        std::process::id(),
        crate::db::now_ms()
    ));
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": "scrypt$test", "role": "admin"}],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 33004, "commandTimeoutMs": 5000},
        "providers": {"main": {"type": "fake", "script": []}},
        "models": [{"id": "m1", "provider": "main", "model": "gpt-6.3-astra"}],
        "agent": {"maxSteps": 2, "historyMessages": 10},
        "limits": {"messagesPerMinute": 1000, "toolCallsPerMinute": 1000},
    });
    let config = crate::config::validate_config(&input, "agent-model-layer").unwrap();
    let crypto = crate::crypto::Crypto::from_config(None, &config.secret, false).unwrap();
    let store = Arc::new(crate::db::Store::open_with_crypto(&config.db, crypto).unwrap());
    let sandbox = Arc::new(
        crate::sandbox::Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap(),
    );
    let registry = Arc::new(crate::models::ModelRegistry::from_config(&config).unwrap());
    let mut agent = Agent::new(
        store.clone(),
        sandbox,
        Arc::new(crate::provider::FakeProvider::new(&config.provider)),
        config.agent.clone(),
        Arc::new(config.clone()),
        config.limits.clone(),
        Arc::new(crate::ratelimit::RateLimiter::new()),
        Arc::new(crate::mcp::McpManager::new(&config.mcp)),
    );
    agent.set_models(Some(registry.clone()));
    let session = store.create_session("alice", "model layer").unwrap();

    // Step 1 sees the built-in family layer.
    let first = agent.context_for_step(&session, "alice", 0, Some("m1"));
    let first_text = first.system_message["content"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(first_text.contains("Model guidance (GPT family):"));

    // An operator override hot-applied to the registry between steps reaches
    // the next step of the same turn. The step-1 prompt is an owned String
    // snapshot handed to the provider: the in-flight request is never
    // rewritten, so only the next step sees the new layer.
    let mut updated = input.clone();
    updated["models"][0]["promptGuidance"] = json!("Operator layer v2.");
    let config2 = crate::config::validate_config(&updated, "agent-model-layer-2").unwrap();
    registry.apply_config(&config2).unwrap();
    let second = agent.context_for_step(&session, "alice", 0, Some("m1"));
    let second_text = second.system_message["content"].as_str().unwrap();
    assert!(second_text.contains("Operator layer v2."));
    assert!(!second_text.contains("Model guidance (GPT family):"));

    // Both automation prompt modes still carry the model layer; the #106
    // mode only controls the agent addendum.
    let spec = crate::agents::find("general").unwrap();
    for mode in [
        crate::run_pins::SystemPromptMode::Default,
        crate::run_pins::SystemPromptMode::Agent,
    ] {
        let mut pins = crate::run_pins::RunPins::new(Vec::new(), mode);
        let context = agent.context_for_step_with_pins(&session, "alice", 0, Some("m1"), &mut pins);
        let text = context.system_message["content"].as_str().unwrap();
        assert!(text.contains("Operator layer v2."), "{mode:?}");
        assert_eq!(text.contains(spec.prompt), mode.includes_agent_prompt());
    }
    drop(agent);
    drop(registry);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}
