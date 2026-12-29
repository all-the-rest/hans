//! Integration tests for the per-step context (#117 follow-up): a failed
//! session read must not freeze a pinned run's offer, the real per-step tool
//! offer stays read-only for `plan`, and the prompt sections keep their
//! documented order.

use super::*;
use crate::run_pins::{RunPins, SystemPromptMode};
use std::sync::Arc;

/// Never starts a browser: the offer/gate logic only needs a manager whose
/// backend is available, not a live context.
struct TestProfileSource;

impl crate::browser::engine::ProfileSource for TestProfileSource {
    fn ensure_ready(
        &self,
        _username: &str,
        _session_id: &str,
        _args: &[String],
    ) -> Result<crate::browser::engine::ResolvedProfile, String> {
        Err("no browser context is started in these tests".to_string())
    }
    fn touch(&self, _username: &str, _session_id: &str) {}
    fn stop(&self, _username: &str) -> Result<bool, String> {
        Ok(false)
    }
    fn remove_user(&self, _username: &str) -> Result<(), String> {
        Ok(())
    }
    fn stop_all(&self) -> usize {
        0
    }
}

/// Minimal HTTP MCP server exposing one `add` tool. The thread lives for the
/// rest of the test process, like the other in-process fake servers.
fn spawn_mock_mcp() -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut buffer = [0u8; 4096];
            let mut data: Vec<u8> = Vec::new();
            let header_end = loop {
                let read = stream.read(&mut buffer).unwrap_or(0);
                if read == 0 {
                    break data.len();
                }
                data.extend_from_slice(&buffer[..read]);
                if let Some(at) = data.windows(4).position(|window| window == b"\r\n\r\n") {
                    break at + 4;
                }
            };
            let header = String::from_utf8_lossy(&data[..header_end]).to_string();
            let length = header
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.eq_ignore_ascii_case("content-length") {
                        value.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while data.len() < header_end + length {
                let read = stream.read(&mut buffer).unwrap_or(0);
                if read == 0 {
                    break;
                }
                data.extend_from_slice(&buffer[..read]);
            }
            let body_end = (header_end + length).min(data.len());
            let request: serde_json::Value = serde_json::from_slice(&data[header_end..body_end])
                .unwrap_or_else(|_| serde_json::json!({}));
            let method = request
                .get("method")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let result = match method {
                "initialize" => serde_json::json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "mock", "version": "1"}
                }),
                "tools/list" => serde_json::json!({
                    "tools": [{
                        "name": "add",
                        "description": "Add two numbers (mock MCP server)",
                        "inputSchema": {"type": "object",
                            "properties": {"a": {"type": "number"}, "b": {"type": "number"}},
                            "required": ["a", "b"]}
                    }]
                }),
                "tools/call" => serde_json::json!({
                    "content": [{"type": "text", "text": "42"}]
                }),
                _ => serde_json::json!({}),
            };
            let body = serde_json::json!({
                "jsonrpc": "2.0",
                "id": request.get("id").cloned().unwrap_or(serde_json::Value::Null),
                "result": result
            })
            .to_string();
            let session = if method == "initialize" {
                "mcp-session-id: mock-session\r\n"
            } else {
                ""
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n{session}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    url
}

/// Local-sandbox agent with one catalogue model `m1` (upstream
/// `gpt-6.3-astra`), the configured plugin registry, an available browser
/// backend and a working mock MCP tool (so capability merging is exercised,
/// not just the base catalogue).
fn test_agent(tag: &str, uid_base: u32) -> (std::path::PathBuf, Arc<crate::db::Store>, Agent) {
    let dir = std::env::temp_dir().join(format!(
        "hans-agent-context-{tag}-{}-{}",
        std::process::id(),
        crate::db::now_ms()
    ));
    let mock_url = spawn_mock_mcp();
    let input = serde_json::json!({
        "secret": "0123456789abcdef0123456789abcdef", "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": "scrypt$test", "role": "admin"}],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": uid_base, "commandTimeoutMs": 5000, "codeTimeoutMs": 5000, "codeMaxOutputBytes": 65536, "codeMaxHeapBytes": 33554432},
        "providers": {"main": {"type": "fake", "script": []}},
        "models": [{"id": "m1", "provider": "main", "model": "gpt-6.3-astra"}],
        "agent": {"maxSteps": 2, "historyMessages": 10},
        "limits": {"messagesPerMinute": 1000, "toolCallsPerMinute": 1000},
        // The external MCP browser backend needs no local browser binary;
        // the server is configured but never connected in this test.
        "browser": {"enabled": true, "engine": "mcp", "server": "browser-mcp"},
        "mcp": {"servers": [
                    {"name": "browser-mcp", "url": "http://127.0.0.1:1/mcp",
                     "permission": "browser", "principalSecret": "secret"},
                    {"name": "mock", "url": mock_url}],
                // Allowlisted for plan too: the plan filter must still drop it.
                "agents": {"general": ["mock"], "plan": ["mock"]}, "timeoutMs": 1000},
    });
    let config = crate::config::validate_config(&input, "agent-context-test").unwrap();
    let crypto = crate::crypto::Crypto::from_config(None, &config.secret, false).unwrap();
    let store = Arc::new(crate::db::Store::open_with_crypto(&config.db, crypto).unwrap());
    let sandbox = Arc::new(
        crate::sandbox::Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap(),
    );
    let browser = Arc::new(crate::browser::BrowserManager::with_test_source(
        Arc::new(config.clone()),
        Arc::new(crate::mcp::McpManager::new(&config.mcp)),
        Arc::new(TestProfileSource),
        std::time::Duration::from_millis(10),
        Arc::new(|| 0),
    ));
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
    agent.set_models(Some(Arc::new(
        crate::models::ModelRegistry::from_config(&config).unwrap(),
    )));
    agent.set_plugins(Arc::new(
        crate::plugins::Plugins::from_config(&config.plugins).unwrap(),
    ));
    agent.browser = Some(browser);
    (dir, store, agent)
}

#[test]
fn a_failed_session_read_does_not_freeze_a_pinned_offer() {
    let (dir, store, agent) = test_agent("pinned", 33000);
    let session = store.create_session("alice", "pinned").unwrap();
    let mut pins = RunPins::new(vec!["fake".to_string()], SystemPromptMode::Default);
    // Hide the table to force a read error (not a missing row).
    store
        .lock()
        .execute("ALTER TABLE sessions RENAME TO sessions_hidden", [])
        .unwrap();
    let context = agent.context_for_step_with_pins(&session, "alice", 0, None, &mut pins);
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
    let context = agent.context_for_step_with_pins(&session, "alice", 0, None, &mut pins);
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
    let context = agent.context_for_step_with_pins(&session, "alice", 0, None, &mut pins);
    assert!(
        pins.tools.is_none(),
        "a vanished row must not freeze the offer"
    );
    assert_eq!(context.mcp_servers, Some(Vec::new()));
    drop(agent);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_plan_step_offers_only_read_tools() {
    let (dir, store, agent) = test_agent("plan-tools", 33001);
    let tool_names = |agent_id: &str| -> Vec<String> {
        let session = store
            .create_agent_session("alice", "step", agent_id, None)
            .unwrap();
        agent
            .context_for_step(&session, "alice", 0, None)
            .tools
            .iter()
            .map(|definition| {
                definition["function"]["name"]
                    .as_str()
                    .expect("tool definition without a name")
                    .to_string()
            })
            .collect()
    };
    // The fixture makes the browser capability and a mock MCP tool available
    // to `general`; a merge-restriction regression for `plan` would therefore
    // be visible.
    let general = tool_names("general");
    assert!(
        general.iter().any(|name| name.starts_with("browser_")),
        "general must get the browser surface: {general:?}"
    );
    assert!(
        general.iter().any(|name| name == "mcp__mock__add"),
        "general must get the mock MCP tool: {general:?}"
    );
    let names = tool_names("plan");
    assert!(!names.is_empty());
    for name in &names {
        assert!(
            crate::agents::READ_TOOLS.contains(&name.as_str()),
            "plan must not get {name}"
        );
    }
    for agent_id in ["general", "build", "plan"] {
        let session = store
            .create_agent_session("alice", "prompt", agent_id, None)
            .unwrap();
        for mode in [SystemPromptMode::Default, SystemPromptMode::Agent] {
            let mut pins = RunPins::new(vec!["mock".to_string()], mode);
            let step = agent.context_for_step_with_pins(&session, "alice", 2, None, &mut pins);
            let prompt = step.system_message["content"].as_str().unwrap();
            let offers_code = step
                .tools
                .iter()
                .any(|tool| tool["function"]["name"] == "code");
            assert_eq!(
                prompt.contains("Tool guidance: use the `code` tool"),
                offers_code
            );
            assert_eq!(offers_code, agent_id != "plan");
            assert!(prompt.contains("You cannot delegate to further subagents."));
            assert!(prompt.contains("does not provide kernel filesystem or network isolation"));
            assert!(prompt.contains("not permission grants"));
            assert!(prompt.contains("GitHub-flavored Markdown"));
        }
    }
    // The real per-step offer path must never carry a write or browser tool.
    assert!(!names
        .iter()
        .any(|name| crate::agents::WRITE_TOOLS.contains(&name.as_str())));
    assert!(!names.iter().any(|name| name.starts_with("browser_")));
    assert!(
        !names.iter().any(|name| name == "mcp__mock__add"),
        "plan must not get the mock MCP tool"
    );
    drop(agent);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn model_layer_precedes_owner_session_and_goal_sections() {
    let (dir, store, agent) = test_agent("order", 33002);
    crate::policy_store::put_instructions(&store, "alice", "general", "Owner custom marker.")
        .unwrap();
    let session = store.create_session("alice", "order").unwrap();
    store
        .set_session_system_prompt(&session.id, "alice", Some("Session prompt marker."))
        .unwrap();
    crate::plugin_state::save(
        &store,
        "goal",
        &session.id,
        "alice",
        &serde_json::json!({
            "text": "Goal marker.", "status": "active", "verify": null,
            "lastCheck": null, "rounds": 0, "maxRounds": 50
        }),
    )
    .unwrap();
    let context = agent.context_for_step(&session, "alice", 0, Some("m1"));
    let text = context.system_message["content"].as_str().unwrap();
    let positions = [
        (
            "agent addendum",
            text.find(crate::agents::find("general").unwrap().prompt)
                .unwrap(),
        ),
        (
            "model layer",
            text.find("Model guidance (GPT family):").unwrap(),
        ),
        ("sandbox facts", text.find("Sandbox user: alice").unwrap()),
        ("owner custom", text.find("Owner custom marker.").unwrap()),
        (
            "session prompt",
            text.find("Session prompt marker.").unwrap(),
        ),
        ("goal", text.find("Goal marker.").unwrap()),
    ];
    for pair in positions.windows(2) {
        assert!(
            pair[0].1 < pair[1].1,
            "{} must precede {}",
            pair[0].0,
            pair[1].0
        );
    }
    drop(agent);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}
