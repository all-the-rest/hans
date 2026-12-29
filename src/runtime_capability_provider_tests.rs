//! Actual native provider payload, not just catalog estimates.
use crate::agent::Agent;
use crate::config::{validate_config, Config};
use crate::crypto::Crypto;
use crate::db::{Session, Store, ToolCall};
use crate::provider::{ChatResponse, Provider};
use crate::runtime_capability::{Exposure, SessionSelection};
use crate::runtime_capability_catalog::authorized_catalog;
use crate::{mcp::McpManager, ratelimit::RateLimiter, sandbox::Sandbox};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Capture {
    requests: Mutex<Vec<Value>>,
    replies: Mutex<VecDeque<ChatResponse>>,
}
impl Provider for Capture {
    fn chat(
        &self,
        messages: &[Value],
        tools: &[Value],
        _cancel: &AtomicBool,
    ) -> Result<ChatResponse, String> {
        self.requests
            .lock()
            .unwrap()
            .push(json!({"messages":messages,"tools":tools}));
        Ok(self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(ChatResponse {
                content: "done".into(),
                tool_calls: Vec::new(),
                usage: json!({}),
            }))
    }
}
impl Capture {
    fn tool(&self, id: &str, name: &str, args: Value) {
        self.replies.lock().unwrap().push_back(ChatResponse {
            content: String::new(),
            usage: json!({}),
            tool_calls: vec![ToolCall {
                id: id.into(),
                name: name.into(),
                arguments: args,
            }],
        });
    }
}
fn make_agent(
    config: &Config,
    store: Arc<Store>,
    manager: Arc<McpManager>,
    provider: Arc<Capture>,
) -> Agent {
    let sandbox = Arc::new(Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap());
    Agent::new(
        store,
        sandbox,
        provider,
        config.agent.clone(),
        Arc::new(config.clone()),
        config.limits.clone(),
        Arc::new(RateLimiter::new()),
        manager,
    )
}
fn run(agent: &Agent, session: &Session, text: &str) {
    agent
        .run(
            session,
            "alice",
            text,
            &mut |_| true,
            &Arc::new(AtomicBool::new(false)),
            None,
        )
        .unwrap();
}
fn config(dir: &Path) -> Config {
    validate_config(&json!({
        "secret":"0123456789abcdef0123456789abcdef",
        "db":dir.join("state.db"),
        "users":[{"username":"alice","passwordHash":"scrypt$test","role":"admin"}],
        "sandbox":{"runtime":"local","dataDir":dir.join("sandboxes"),"uidBase":33013,"commandTimeoutMs":5000,"codeTimeoutMs":5000,"codeMaxOutputBytes":65536,"codeMaxHeapBytes":33554432},
        "provider":{"type":"fake","script":[]},
        "agent":{"maxSteps":4,"historyMessages":2},
        "limits":{"messagesPerMinute":1000,"toolCallsPerMinute":1000}
    }),"runtime-payload").unwrap()
}
fn open_store(config: &Config) -> Arc<Store> {
    Arc::new(Store::open_with_crypto(&config.db, Crypto::new([9; 32])).unwrap())
}
fn fresh_session(store: &Store, selection: &SessionSelection) -> Session {
    store
        .create_agent_session_with_selection(
            "alice",
            "runtime",
            "general",
            None,
            None,
            None,
            None,
            Some(selection),
        )
        .unwrap()
}

#[test]
fn runtime_capability_payload_is_constant_for_hidden_catalog_and_activation_survives_compact_restart(
) {
    let dir = std::env::temp_dir().join(format!(
        "hans-cap-payload-{}-{}",
        std::process::id(),
        crate::db::now_ms()
    ));
    std::fs::create_dir(&dir).unwrap();
    let config = config(&dir);
    let store = open_store(&config);
    let manager = Arc::new(McpManager::empty());
    let capture = Arc::new(Capture::default());
    let agent = make_agent(&config, store.clone(), manager.clone(), capture.clone());
    let catalog = authorized_catalog(&store, &manager, "general", "alice", &[], None).unwrap();
    let selection = SessionSelection::from_catalog(&catalog, ".").unwrap();
    let empty = fresh_session(&store, &selection);
    run(&agent, &empty, "identical first prompt");
    let empty_payload = capture.requests.lock().unwrap()[0].clone();
    let mut desired = None;
    for n in 0..100 {
        let doc = format!(
            "---\nname: hidden{n}\ndescription: hidden recipe {n}\n---\nPrivate hidden body {n}.\n"
        );
        let skill = store
            .save_runtime_skill("alice", None, &doc, Exposure::OnDemand)
            .unwrap()
            .unwrap();
        if n == 42 {
            desired = Some(skill);
        }
    }
    let desired = desired.unwrap();
    let catalog = authorized_catalog(&store, &manager, "general", "alice", &[], None).unwrap();
    let selection = SessionSelection::from_catalog(&catalog, ".").unwrap();
    let expanded = fresh_session(&store, &selection);
    run(&agent, &expanded, "identical first prompt");
    let expanded_payload = capture.requests.lock().unwrap()[1].clone();
    let bytes0 = serde_json::to_vec(&empty_payload).unwrap();
    let bytes100 = serde_json::to_vec(&expanded_payload).unwrap();
    println!(
        "Actual serialized provider payload bytes: empty={} hidden100={}",
        bytes0.len(),
        bytes100.len()
    );
    assert_eq!(bytes0, bytes100);
    assert!(!expanded_payload.to_string().contains(desired.id.as_str()));
    assert!(!expanded_payload.to_string().contains("Private hidden body"));
    capture.tool(
        "find",
        "find_capabilities",
        json!({"query":"hidden42","kind":"skill"}),
    );
    capture.tool(
        "set",
        "set_capability_active",
        json!({"id":desired.id,"active":true,"expectedRevision":1}),
    );
    run(&agent, &expanded, "find and activate release instructions");
    let requests = capture.requests.lock().unwrap();
    assert!(requests.last().unwrap()["messages"][0]["content"]
        .as_str()
        .unwrap()
        .contains("Private hidden body 42."));
    assert!(!requests.last().unwrap()["messages"][0]["content"]
        .as_str()
        .unwrap()
        .contains("Private hidden body 41."));
    drop(requests);
    assert!(store
        .session_capability_state(&expanded.id, "alice")
        .unwrap()
        .unwrap()
        .selection
        .active(&desired.id));
    agent
        .compact_session(&expanded, "alice", Some("runtime-before-restart"))
        .unwrap();
    let requests = capture.requests.lock().unwrap();
    let summary_input = requests.last().unwrap().to_string();
    assert!(
        !summary_input.contains(desired.id.as_str()),
        "private machine data is not summarized"
    );
    drop(requests);
    drop(agent);
    drop(store);
    let store = open_store(&config);
    let resumed = store.get_session(&expanded.id, "alice").unwrap().unwrap();
    let resumed_capture = Arc::new(Capture::default());
    let new_agent = make_agent(&config, store.clone(), manager, resumed_capture.clone());
    run(&new_agent, &resumed, "resumed after restart");
    let requests = resumed_capture.requests.lock().unwrap();
    let prompt = requests[0]["messages"][0]["content"].as_str().unwrap();
    assert!(prompt.contains("Private hidden body 42."));
    assert_eq!(prompt.matches("Private hidden body 42.").count(), 1);
    drop(requests);
    drop(new_agent);
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn runtime_capability_child_actual_payload_uses_child_defaults_and_plan_gates() {
    let dir = std::env::temp_dir().join(format!(
        "hans-cap-child-{}-{}",
        std::process::id(),
        crate::db::now_ms()
    ));
    std::fs::create_dir(&dir).unwrap();
    let config = config(&dir);
    let store = open_store(&config);
    let skill = store
        .save_runtime_skill(
            "alice",
            None,
            "---\nname: child\ndescription: Child default\n---\nIndependent child body.\n",
            Exposure::Active,
        )
        .unwrap()
        .unwrap();
    let manager = Arc::new(McpManager::empty());
    let capture = Arc::new(Capture::default());
    let agent = make_agent(&config, store.clone(), manager.clone(), capture.clone());
    let catalog = authorized_catalog(&store, &manager, "general", "alice", &[], None).unwrap();
    let mut selection = SessionSelection::from_catalog(&catalog, ".").unwrap();
    selection.overrides.insert(skill.id.clone(), false);
    let parent = store
        .create_agent_session_with_selection(
            "alice",
            "parent",
            "general",
            None,
            None,
            Some(&[]),
            None,
            Some(&selection),
        )
        .unwrap();
    capture.tool(
        "child-task",
        "task",
        json!({"description":"child","prompt":"review files","agent":"plan"}),
    );
    run(&agent, &parent, "delegate to plan");
    let requests = capture.requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    assert!(!requests[0]["messages"][0]["content"]
        .as_str()
        .unwrap()
        .contains("Independent child body."));
    assert!(requests[1]["messages"][0]["content"]
        .as_str()
        .unwrap()
        .contains("Independent child body."));
    assert!(!requests[2]["messages"][0]["content"]
        .as_str()
        .unwrap()
        .contains("Independent child body."));
    let child_tools = requests[1]["tools"].as_array().unwrap();
    assert!(child_tools
        .iter()
        .any(|tool| tool["function"]["name"] == "find_capabilities"));
    assert!(!child_tools
        .iter()
        .any(|tool| tool["function"]["name"] == "set_capability_active"));
    drop(requests);
    let children = store.list_sessions("alice").unwrap();
    let child = children
        .iter()
        .find(|session| session.parent_id.as_deref() == Some(parent.id.as_str()))
        .unwrap();
    assert_eq!(child.mcp_servers, Some(Vec::new()));
    assert!(store
        .session_capability_state(&child.id, "alice")
        .unwrap()
        .unwrap()
        .selection
        .active(&skill.id));
    assert!(!store
        .session_capability_state(&parent.id, "alice")
        .unwrap()
        .unwrap()
        .selection
        .active(&skill.id));
    drop(agent);
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

struct DelegatedCapture(std::sync::atomic::AtomicUsize);
impl Provider for DelegatedCapture {
    fn supports_runtime_capabilities(&self) -> bool {
        false
    }
    fn chat(
        &self,
        _messages: &[Value],
        _tools: &[Value],
        _cancel: &AtomicBool,
    ) -> Result<ChatResponse, String> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Err("provider should not be called".into())
    }
}
#[test]
fn runtime_capability_actual_delegated_provider_is_rejected_before_chat() {
    let dir = std::env::temp_dir().join(format!(
        "hans-cap-delegated-{}-{}",
        std::process::id(),
        crate::db::now_ms()
    ));
    std::fs::create_dir(&dir).unwrap();
    let config = config(&dir);
    let store = open_store(&config);
    let provider = Arc::new(DelegatedCapture(std::sync::atomic::AtomicUsize::new(0)));
    let sandbox = Arc::new(Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap());
    let agent = Agent::new(
        store.clone(),
        sandbox,
        provider.clone(),
        config.agent.clone(),
        Arc::new(config.clone()),
        config.limits.clone(),
        Arc::new(RateLimiter::new()),
        Arc::new(McpManager::empty()),
    );
    let selection = SessionSelection::from_catalog(&[], ".").unwrap();
    let session = fresh_session(&store, &selection);
    let error = agent
        .run(
            &session,
            "alice",
            "unsupported",
            &mut |_| true,
            &Arc::new(AtomicBool::new(false)),
            None,
        )
        .unwrap_err();
    assert!(error.contains("runtime capabilities are not supported"));
    assert_eq!(provider.0.load(std::sync::atomic::Ordering::Relaxed), 0);
    drop(agent);
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}
