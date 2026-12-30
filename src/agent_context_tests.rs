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
    spawn_mock_mcp_tool("add", Arc::new(std::sync::atomic::AtomicUsize::new(0)))
}

fn spawn_mock_mcp_tool(
    tool_name: &'static str,
    calls: Arc<std::sync::atomic::AtomicUsize>,
) -> String {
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
                "tools/list" => {
                    let schema = if tool_name == "browser_tabs" {
                        serde_json::json!({"type":"object","properties":{},"additionalProperties":false})
                    } else {
                        serde_json::json!({"type":"object","properties":{"a":{"type":"number"},"b":{"type":"number"}},"required":["a","b"]})
                    };
                    serde_json::json!({"tools":[{"name":tool_name,"description":"Mock MCP tool","inputSchema":schema}]})
                }
                "tools/call" => {
                    calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    serde_json::json!({"content":[{"type":"text","text":"42"}]})
                }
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
    assert!(crypto.enabled());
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

#[test]
fn runtime_capability_opt_in_offer_tracks_selection_pins_and_same_step_revocation() {
    use crate::runtime_capability::{CapabilityId, Exposure, SessionSelection};
    use crate::runtime_capability_catalog::authorized_catalog;
    use crate::session_store::{PatchOutcome, SessionPatch};
    let (dir, store, agent) = test_agent("runtime-offer", 33005);
    let skill = store
        .save_runtime_skill(
            "alice",
            None,
            "---\nname: release\ndescription: Release guidance\n---\nVisible release body.\n",
            Exposure::Active,
        )
        .unwrap()
        .unwrap();
    let permissions = agent
        .config_store
        .current()
        .config
        .permissions_for_user("alice");
    let catalog =
        authorized_catalog(&store, &agent.mcp, "general", "alice", &permissions, None).unwrap();
    let mcp = CapabilityId::parse("mcp:operator:mock").unwrap();
    assert!(catalog.iter().any(|item| item.id == mcp));
    let mut selection = SessionSelection::from_catalog(&catalog, ".").unwrap();
    selection.overrides.insert(mcp.clone(), true);
    let session = store
        .create_agent_session_with_selection(
            "alice",
            "runtime",
            "general",
            None,
            Some("m1"),
            None,
            None,
            Some(&selection),
        )
        .unwrap();
    let initial = agent.context_for_step(&session, "alice", 0, Some("m1"));
    assert!(initial.runtime_mode.opted_in());
    let names = |context: &StepContext| {
        context
            .tools
            .iter()
            .filter_map(|def| def["function"]["name"].as_str().map(str::to_string))
            .collect::<Vec<_>>()
    };
    assert!(names(&initial).contains(&"mcp__mock__add".to_string()));
    assert!(names(&initial).contains(&"find_capabilities".to_string()));
    assert!(initial
        .system_message
        .to_string()
        .contains("Visible release body."));
    for n in 0..100 {
        let source = format!(
            "---\nname: hidden{n}\ndescription: Private hidden entry\n---\nHidden body {n}\n"
        );
        store
            .save_runtime_skill("alice", None, &source, Exposure::OnDemand)
            .unwrap()
            .unwrap();
    }
    let unchanged = agent.context_for_step(&session, "alice", 0, Some("m1"));
    assert_eq!(initial.system_message, unchanged.system_message);
    assert_eq!(initial.tools, unchanged.tools);
    let scope = agent
        .runtime_mcp_scope(
            &session,
            "alice",
            &initial,
            &RunPins::default(),
            "mcp__mock__add",
        )
        .unwrap()
        .unwrap();
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let spec = crate::agents::find("general").unwrap();
    assert_eq!(
        agent
            .runtime_mcp_call(
                &session,
                "alice",
                spec,
                &RunPins::default(),
                &scope,
                "mcp__mock__add",
                &serde_json::json!({"a":20,"b":22}),
                &cancel
            )
            .unwrap(),
        "42"
    );
    let patch = |active| {
        let mut state = store
            .session_capability_state(&session.id, "alice")
            .unwrap()
            .unwrap();
        state.selection.overrides.insert(mcp.clone(), active);
        assert_eq!(
            store
                .patch_session_with_selection(
                    &session.id,
                    "alice",
                    SessionPatch::default(),
                    Some((Some(state.revision), &state.selection))
                )
                .unwrap(),
            PatchOutcome::Updated
        );
    };
    patch(false);
    assert!(
        agent
            .runtime_mcp_call(
                &session,
                "alice",
                spec,
                &RunPins::default(),
                &scope,
                "mcp__mock__add",
                &serde_json::json!({"a":20,"b":22}),
                &cancel
            )
            .is_err(),
        "an already captured scope cannot bypass live deactivation"
    );
    assert!(
        agent
            .runtime_mcp_scope(
                &session,
                "alice",
                &initial,
                &RunPins::default(),
                "mcp__mock__add"
            )
            .is_err(),
        "revocation wins within same provider batch"
    );
    let suppressed = agent.context_for_step(&session, "alice", 0, Some("m1"));
    assert!(!names(&suppressed).contains(&"mcp__mock__add".to_string()));
    assert!(suppressed
        .system_message
        .to_string()
        .contains("Visible release body."));
    let mut pins = RunPins::new(vec!["mock".to_string()], SystemPromptMode::Agent);
    let first = agent.context_for_step_with_pins(&session, "alice", 0, Some("m1"), &mut pins);
    assert!(!names(&first).contains(&"set_capability_active".to_string()));
    assert!(!names(&first).contains(&"mcp__mock__add".to_string()));
    patch(true);
    let discovered = agent
        .runtime_command(
            &session,
            "alice",
            &first,
            &pins,
            "find_capabilities",
            &serde_json::json!({"query":"mock"}),
        )
        .unwrap();
    let discovered: serde_json::Value = serde_json::from_str(&discovered).unwrap();
    assert!(
        discovered["matches"].as_array().unwrap().is_empty(),
        "pinned discovery cannot introduce previously hidden metadata"
    );
    let frozen = agent.context_for_step_with_pins(&session, "alice", 0, Some("m1"), &mut pins);
    assert!(
        !names(&frozen).contains(&"mcp__mock__add".to_string()),
        "run pin cannot expand"
    );
    assert!(
        agent
            .runtime_mcp_scope(
                &session,
                "alice",
                &suppressed,
                &RunPins::default(),
                "mcp__mock__add"
            )
            .is_err(),
        "no prior actual offer"
    );
    let active = agent.context_for_step(&session, "alice", 0, Some("m1"));
    assert!(names(&active).contains(&"mcp__mock__add".to_string()));
    store
        .remove_runtime_skill("alice", &skill.id, skill.revision)
        .unwrap();
    let removed = agent.context_for_step(&session, "alice", 0, Some("m1"));
    assert!(!removed
        .system_message
        .to_string()
        .contains("Visible release body."));
    drop(agent);
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn runtime_capability_browser_facade_uses_underlying_gate_and_nested_revocation() {
    use crate::runtime_capability::{CapabilityId, SessionSelection};
    use crate::runtime_capability_catalog::authorized_catalog;
    use crate::session_store::{PatchOutcome, SessionPatch};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let dir = std::env::temp_dir().join(format!(
        "hans-runtime-browser-{}-{}",
        std::process::id(),
        crate::db::now_ms()
    ));
    let calls = Arc::new(AtomicUsize::new(0));
    let url = spawn_mock_mcp_tool("browser_tabs", calls.clone());
    let config=crate::config::validate_config(&serde_json::json!({
        "secret":"0123456789abcdef0123456789abcdef","db":dir.join("hans.db"),
        "users":[{"username":"alice","passwordHash":"scrypt$test","role":"admin"}],
        "sandbox":{"runtime":"local","dataDir":dir.join("sandboxes"),"uidBase":33007},
        "provider":{"type":"fake","script":[]},
        "limits":{"toolCallsPerMinute":1000},
        "browser":{"enabled":true,"engine":"mcp","server":"browser-mcp"},
        "mcp":{"servers":[{"name":"browser-mcp","url":url,"permission":"browser","principalSecret":"secret"}],"agents":{"general":["browser-mcp"]},"timeoutMs":1000}
    }),"runtime-browser-test").unwrap();
    let store = Arc::new(
        crate::db::Store::open_with_crypto(
            &config.db,
            crate::crypto::Crypto::from_config(None, &config.secret, false).unwrap(),
        )
        .unwrap(),
    );
    let sandbox = Arc::new(
        crate::sandbox::Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap(),
    );
    let manager = Arc::new(crate::mcp::McpManager::new(&config.mcp));
    manager.set_tool_policy(store.clone(), "alice".to_string());
    let browser = Arc::new(crate::browser::BrowserManager::with_test_source(
        Arc::new(config.clone()),
        manager.clone(),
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
        manager.clone(),
    );
    agent.browser = Some(browser);
    let permissions = config.permissions_for_user("alice");
    let catalog =
        authorized_catalog(&store, &manager, "general", "alice", &permissions, None).unwrap();
    let id = CapabilityId::parse("mcp:operator:browser-mcp").unwrap();
    let mut selection = SessionSelection::from_catalog(&catalog, ".").unwrap();
    selection.overrides.insert(id.clone(), true);
    let session = store
        .create_agent_session_with_selection(
            "alice",
            "browser runtime",
            "general",
            None,
            None,
            None,
            None,
            Some(&selection),
        )
        .unwrap();
    let context = agent.context_for_step(&session, "alice", 0, None);
    assert!(context
        .tools
        .iter()
        .any(|def| def["function"]["name"] == "browser_tabs"));
    assert!(
        !context
            .tools
            .iter()
            .any(|def| def["function"]["name"] == "browser_navigate"),
        "missing underlying tool must not be offered"
    );
    let cancel = Arc::new(AtomicBool::new(false));
    let pins = RunPins::default();
    let spec = crate::agents::find("general").unwrap();
    let scope = agent
        .runtime_authorization(&session, "alice", &context, &pins, "browser_tabs")
        .unwrap()
        .unwrap();
    let gated = agent.runtime_browser_call(
        &session,
        "alice",
        spec,
        &pins,
        &scope,
        "browser_tabs",
        &serde_json::json!({}),
        &cancel,
        &mut |name, args| {
            assert_eq!(name, "mcp__browser-mcp__browser_tabs");
            assert_eq!(*args, serde_json::json!({}));
            Err("approval declined".into())
        },
    );
    assert!(gated.is_err());
    assert_eq!(
        calls.load(Ordering::Relaxed),
        0,
        "underlying approval denial never reaches MCP server"
    );
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let hooks = agent.code_hooks(
        &session, "alice", spec, 0, &cancel, &events, &pins, &context,
    );
    let nested = hooks.browser.as_ref().unwrap();
    assert!(nested(
        "browser_navigate",
        &serde_json::json!({"tabID":"tab","url":"https://example.com"})
    )
    .is_err());
    nested("browser_tabs", &serde_json::json!({})).unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    let mut state = store
        .session_capability_state(&session.id, "alice")
        .unwrap()
        .unwrap();
    state.selection.overrides.insert(id.clone(), false);
    assert_eq!(
        store
            .patch_session_with_selection(
                &session.id,
                "alice",
                SessionPatch::default(),
                Some((Some(state.revision), &state.selection))
            )
            .unwrap(),
        PatchOutcome::Updated
    );
    assert!(
        nested("browser_tabs", &serde_json::json!({})).is_err(),
        "cached Code Mode hook cannot bypass deactivation"
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    drop(hooks);
    // Re-enable and capture an actual pinned browser facade offer.
    let mut state = store
        .session_capability_state(&session.id, "alice")
        .unwrap()
        .unwrap();
    state.selection.overrides.insert(id.clone(), true);
    assert_eq!(
        store
            .patch_session_with_selection(
                &session.id,
                "alice",
                SessionPatch::default(),
                Some((Some(state.revision), &state.selection))
            )
            .unwrap(),
        PatchOutcome::Updated
    );
    let mut pinned = RunPins::new(vec!["browser-mcp".to_string()], SystemPromptMode::Agent);
    let offered = agent.context_for_step_with_pins(&session, "alice", 0, None, &mut pinned);
    assert!(offered
        .tools
        .iter()
        .any(|def| def["function"]["name"] == "browser_tabs"));
    let cached = agent.code_hooks(
        &session, "alice", spec, 0, &cancel, &events, &pinned, &offered,
    );
    // Remove and re-add the identical configuration at the same endpoint.
    // Reconcile must create a new registered Arc while the reviewed schema,
    // config signature and policy mode are restored to exactly their old values.
    let original_policy = crate::mcp_policy_store::get_tool(&store, "browser-mcp", "browser_tabs")
        .unwrap()
        .unwrap();
    let mut removed = config.mcp.clone();
    removed.servers.clear();
    manager.reconcile(&removed);
    manager.reconcile(&config.mcp);
    let principal = crate::mcp::McpPrincipal {
        username: "alice".into(),
        session_id: Some(session.id.clone()),
    };
    manager
        .refresh_server_with_principal("browser-mcp", Some(&principal))
        .unwrap();
    let pending = agent.context_for_step(&session, "alice", 0, None);
    assert!(
        !pending
            .tools
            .iter()
            .any(|def| def["function"]["name"] == "browser_tabs"),
        "replacement pending review is not offered"
    );
    crate::mcp_policy_store::approve_tools(&store, "browser-mcp", &["browser_tabs".to_string()])
        .unwrap();
    crate::mcp_policy_store::patch_tool(
        &store,
        "browser-mcp",
        "browser_tabs",
        Some(true),
        Some(original_policy.mode),
    )
    .unwrap();
    let fresh = agent.context_for_step(&session, "alice", 0, None);
    assert!(fresh
        .tools
        .iter()
        .any(|def| def["function"]["name"] == "browser_tabs"));
    assert_eq!(
        offered.runtime_registry.get(&id),
        fresh.runtime_registry.get(&id),
        "same schema/review metadata"
    );
    let still_pinned = agent.context_for_step_with_pins(&session, "alice", 0, None, &mut pinned);
    assert!(
        !still_pinned
            .tools
            .iter()
            .any(|def| def["function"]["name"] == "browser_tabs"),
        "replacement registered Arc cannot expand pinned offer despite same facade/schema/review"
    );
    let hidden_hooks = agent.code_hooks(
        &session,
        "alice",
        spec,
        0,
        &cancel,
        &events,
        &pinned,
        &still_pinned,
    );
    assert!(
        hidden_hooks.browser.is_none(),
        "no browser globals without a prior actual alias offer"
    );
    assert!(cached.browser.as_ref().unwrap()("browser_tabs", &serde_json::json!({})).is_err());
    assert_eq!(
        calls.load(Ordering::Relaxed),
        1,
        "old cached hook never dispatches to replacement server"
    );
    let fresh_scope = agent
        .runtime_authorization(
            &session,
            "alice",
            &fresh,
            &RunPins::default(),
            "browser_tabs",
        )
        .unwrap()
        .unwrap();
    agent
        .runtime_browser_call(
            &session,
            "alice",
            spec,
            &RunPins::default(),
            &fresh_scope,
            "browser_tabs",
            &serde_json::json!({}),
            &cancel,
            &mut |_, _| Ok(()),
        )
        .unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    drop(hidden_hooks);
    drop(cached);
    drop(agent);
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}
