use super::*;
use crate::db::ToolCall;

#[test]
fn inbox_pins_are_adopted_once_and_never_replaced() {
    let dir = std::env::temp_dir().join(format!(
        "hans-agent-pins-{}-{}",
        std::process::id(),
        crate::db::now_ms()
    ));
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": "scrypt$test", "role": "admin"}],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 33001, "commandTimeoutMs": 5000, "codeTimeoutMs": 5000, "codeMaxOutputBytes": 65536, "codeMaxHeapBytes": 33554432},
        "provider": {"type": "fake", "script": []},
        "agent": {"maxSteps": 2, "historyMessages": 10},
        "limits": {"messagesPerMinute": 1000, "toolCallsPerMinute": 1000},
        "automations": {"enabled": true},
    });
    let config = crate::config::validate_config(&input, "agent-pins-test").unwrap();
    let crypto = crate::crypto::Crypto::from_config(None, &config.secret, false).unwrap();
    let store = Arc::new(crate::db::Store::open_with_crypto(&config.db, crypto).unwrap());
    let sandbox = Arc::new(
        crate::sandbox::Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap(),
    );
    let agent = Agent::new(
        store.clone(),
        sandbox,
        Arc::new(crate::provider::FakeProvider::new(&config.provider)),
        config.agent.clone(),
        Arc::new(config.clone()),
        config.limits.clone(),
        Arc::new(crate::ratelimit::RateLimiter::new()),
        Arc::new(crate::mcp::McpManager::new(&config.mcp)),
    );
    let session = store.create_session("alice", "pins").unwrap();
    let mut emit = |_: &Value| true;
    let metadata = |servers: Value, prompt: &str| {
        json!({
            "automation": {"id": "aut", "run": 1},
            "runPins": {"mcpServers": servers, "systemPrompt": prompt},
        })
    };
    store
        .enqueue_inbox(
            "msg_aut_1",
            "alice",
            &session.id,
            "aut",
            "one",
            &metadata(json!(["a"]), "agent"),
        )
        .unwrap();
    let mut pins = agent
        .drain_automation_inbox(&session, "alice", &mut emit)
        .unwrap();
    assert_eq!(pins.mcp_servers, Some(vec!["a".to_string()]));
    assert_eq!(
        pins.system_prompt,
        Some(crate::run_pins::SystemPromptMode::Agent)
    );
    // A later delivery in the same run never replaces an adopted pin.
    store
        .enqueue_inbox(
            "msg_aut_2",
            "alice",
            &session.id,
            "aut",
            "two",
            &metadata(json!(["b"]), "default"),
        )
        .unwrap();
    pins.absorb(
        agent
            .drain_automation_inbox(&session, "alice", &mut emit)
            .unwrap(),
    );
    assert_eq!(pins.mcp_servers, Some(vec!["a".to_string()]));
    assert_eq!(
        pins.system_prompt,
        Some(crate::run_pins::SystemPromptMode::Agent)
    );
    // A legacy row without runPins cannot clear the adopted pin either.
    store
        .enqueue_inbox(
            "msg_aut_3",
            "alice",
            &session.id,
            "aut",
            "three",
            &json!({"automation": {"id": "aut", "run": 2}}),
        )
        .unwrap();
    pins.absorb(
        agent
            .drain_automation_inbox(&session, "alice", &mut emit)
            .unwrap(),
    );
    assert_eq!(pins.mcp_servers, Some(vec!["a".to_string()]));
    assert_eq!(
        pins.system_prompt,
        Some(crate::run_pins::SystemPromptMode::Agent)
    );
    // Child sessions store `parent ∩ pin`: never the union, never the pin
    // alone, and an empty parent subset stays empty.
    store
        .set_session_mcp_servers(
            &session.id,
            "alice",
            None,
            &["a".to_string(), "b".to_string()],
        )
        .unwrap();
    let pin = crate::run_pins::RunPins::new(
        vec!["b".to_string(), "c".to_string()],
        crate::run_pins::SystemPromptMode::Default,
    );
    assert_eq!(
        agent.child_mcp_subset(&session, "alice", &pin),
        Some(vec!["b".to_string()])
    );
    assert_eq!(
        agent.child_mcp_subset(&session, "alice", &crate::run_pins::RunPins::default()),
        Some(vec!["a".to_string(), "b".to_string()])
    );
    store
        .set_session_mcp_servers(
            &session.id,
            "alice",
            Some(&["a".to_string(), "b".to_string()]),
            &[],
        )
        .unwrap();
    assert_eq!(
        agent.child_mcp_subset(&session, "alice", &pin),
        Some(Vec::new())
    );
    drop(agent);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Provider whose script can enqueue an inbox pin between steps, so the real
/// run loop drives the run-start, step-boundary and terminal drains.
struct PinStepProvider {
    store: Arc<crate::db::Store>,
    session_id: String,
    script: Mutex<std::collections::VecDeque<(crate::provider::ChatResponse, Option<Value>)>>,
    seen: Mutex<Vec<String>>,
    delivered: AtomicU64,
}

impl crate::provider::Provider for PinStepProvider {
    fn chat(
        &self,
        messages: &[Value],
        _tools: &[Value],
        _cancel: &AtomicBool,
    ) -> Result<crate::provider::ChatResponse, String> {
        let prompt = messages
            .first()
            .and_then(|message| message["content"].as_str())
            .unwrap_or("")
            .to_string();
        self.seen.lock().unwrap().push(prompt);
        let (reply, pin) = self
            .script
            .lock()
            .unwrap()
            .pop_front()
            .ok_or("script exhausted")?;
        if let Some(metadata) = pin {
            let n = self.delivered.fetch_add(1, Ordering::Relaxed) + 1;
            self.store
                .enqueue_inbox(
                    &format!("msg_pin_{n}"),
                    "alice",
                    &self.session_id,
                    "aut",
                    &format!("delivered {n}"),
                    &metadata,
                )
                .unwrap();
        }
        Ok(reply)
    }
}

#[test]
fn pin_lifecycle_spans_step_boundaries_and_terminal_drains() {
    let dir = std::env::temp_dir().join(format!(
        "hans-agent-pin-lifecycle-{}-{}",
        std::process::id(),
        crate::db::now_ms()
    ));
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": "scrypt$test", "role": "admin"}],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 33002, "commandTimeoutMs": 5000},
        "provider": {"type": "fake", "script": []},
        "agent": {"maxSteps": 3, "historyMessages": 10},
        "limits": {"messagesPerMinute": 1000, "toolCallsPerMinute": 1000},
        "automations": {"enabled": true},
    });
    let config = crate::config::validate_config(&input, "agent-pin-lifecycle").unwrap();
    let crypto = crate::crypto::Crypto::from_config(None, &config.secret, false).unwrap();
    let store = Arc::new(crate::db::Store::open_with_crypto(&config.db, crypto).unwrap());
    let sandbox = Arc::new(
        crate::sandbox::Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap(),
    );
    let session = store.create_session("alice", "pin lifecycle").unwrap();
    let pin = |servers: Value, prompt: &str| json!({"runPins": {"mcpServers": servers, "systemPrompt": prompt}});
    // Pin A is queued before the run: adopted at run start (`"default"`).
    store
        .enqueue_inbox(
            "msg_pin_0",
            "alice",
            &session.id,
            "aut",
            "start pin",
            &pin(json!([]), "default"),
        )
        .unwrap();
    let reply = |content: &str, tool_calls: Vec<ToolCall>| crate::provider::ChatResponse {
        content: content.to_string(),
        tool_calls,
        usage: json!({}),
    };
    let provider = Arc::new(PinStepProvider {
        store: store.clone(),
        session_id: session.id.clone(),
        script: Mutex::new(std::collections::VecDeque::from(vec![
            // Step 1: a tool call keeps the run going; pin B arrives for the
            // step-boundary drain.
            (
                reply(
                    "",
                    vec![ToolCall {
                        id: "call_1".to_string(),
                        name: "shell".to_string(),
                        arguments: json!({"command": "true"}),
                    }],
                ),
                Some(pin(json!(["x"]), "agent")),
            ),
            // Step 2: final answer; pin C arrives right before the terminal
            // drain (no step follows).
            (reply("done", Vec::new()), Some(pin(json!(["y"]), "agent"))),
        ])),
        seen: Mutex::new(Vec::new()),
        delivered: AtomicU64::new(0),
    });
    let agent = Agent::new(
        store.clone(),
        sandbox,
        provider.clone(),
        config.agent.clone(),
        Arc::new(config.clone()),
        config.limits.clone(),
        Arc::new(crate::ratelimit::RateLimiter::new()),
        Arc::new(crate::mcp::McpManager::new(&config.mcp)),
    );
    let cancel = Arc::new(AtomicBool::new(false));
    agent
        .run(&session, "alice", "go", &mut |_| true, &cancel, None)
        .unwrap();
    let spec = crate::agents::find("general").unwrap();
    let seen = provider.seen.lock().unwrap();
    assert_eq!(seen.len(), 2, "expected two model steps");
    // Pin A was adopted at run start; pin B at the step boundary cannot
    // replace it (first pin wins), so both steps use the `default` prompt.
    for (step, prompt) in seen.iter().enumerate() {
        assert!(
            !prompt.contains(spec.prompt),
            "first pin wins: step {step} carried the agent prompt layer"
        );
    }
    // Pin C was delivered by the terminal drain and is then lost: the row is
    // claimed (no longer pending), so the next step starts without a pin.
    assert_eq!(store.pending_inbox_count(&session.id, "alice").unwrap(), 0);
    assert!(store
        .list_messages(&session.id, "alice", 100)
        .unwrap()
        .iter()
        .any(|message| message.content == "delivered 2"));
    let next = agent.context_for_step(&session, "alice", 0, None);
    assert!(next.system_message["content"]
        .as_str()
        .unwrap()
        .contains(spec.prompt));
    drop(seen);
    drop(agent);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pin_delivered_mid_run_is_adopted_at_the_step_boundary_without_a_start_pin() {
    let dir = std::env::temp_dir().join(format!(
        "hans-agent-pin-midrun-{}-{}",
        std::process::id(),
        crate::db::now_ms()
    ));
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": "scrypt$test", "role": "admin"}],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 33003, "commandTimeoutMs": 5000},
        "provider": {"type": "fake", "script": []},
        "agent": {"maxSteps": 3, "historyMessages": 10},
        "limits": {"messagesPerMinute": 1000, "toolCallsPerMinute": 1000},
        "automations": {"enabled": true},
    });
    let config = crate::config::validate_config(&input, "agent-pin-midrun").unwrap();
    let crypto = crate::crypto::Crypto::from_config(None, &config.secret, false).unwrap();
    let store = Arc::new(crate::db::Store::open_with_crypto(&config.db, crypto).unwrap());
    let sandbox = Arc::new(
        crate::sandbox::Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap(),
    );
    let session = store.create_session("alice", "pin midrun").unwrap();
    let reply = |content: &str, tool_calls: Vec<ToolCall>| crate::provider::ChatResponse {
        content: content.to_string(),
        tool_calls,
        usage: json!({}),
    };
    // No pin is queued before the run: step 1 starts unpinned. The provider
    // delivers pin B while step 1 runs, so only the step-boundary drain can
    // adopt it before step 2.
    let provider = Arc::new(PinStepProvider {
        store: store.clone(),
        session_id: session.id.clone(),
        script: Mutex::new(std::collections::VecDeque::from(vec![
            (
                reply(
                    "",
                    vec![ToolCall {
                        id: "call_1".to_string(),
                        name: "shell".to_string(),
                        arguments: json!({"command": "true"}),
                    }],
                ),
                Some(json!({"runPins": {"mcpServers": ["x"], "systemPrompt": "default"}})),
            ),
            (reply("done", Vec::new()), None),
        ])),
        seen: Mutex::new(Vec::new()),
        delivered: AtomicU64::new(0),
    });
    let agent = Agent::new(
        store.clone(),
        sandbox,
        provider.clone(),
        config.agent.clone(),
        Arc::new(config.clone()),
        config.limits.clone(),
        Arc::new(crate::ratelimit::RateLimiter::new()),
        Arc::new(crate::mcp::McpManager::new(&config.mcp)),
    );
    let cancel = Arc::new(AtomicBool::new(false));
    agent
        .run(&session, "alice", "go", &mut |_| true, &cancel, None)
        .unwrap();
    let spec = crate::agents::find("general").unwrap();
    let seen = provider.seen.lock().unwrap();
    assert_eq!(seen.len(), 2, "expected two model steps");
    // Step 1 was unpinned (agent prompt); the pin arrived during it and was
    // adopted at the step boundary, so step 2 uses the pinned "default" mode.
    assert!(
        seen[0].contains(spec.prompt),
        "step 1 must carry the agent prompt layer"
    );
    assert!(
        !seen[1].contains(spec.prompt),
        "step 2 is pinned to the default mode and must drop the agent layer"
    );
    drop(seen);
    // The delivered row was claimed exactly once.
    assert_eq!(store.pending_inbox_count(&session.id, "alice").unwrap(), 0);
    drop(agent);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}
