//! Persisted functions at runtime: direct `call_named`, depth-0 isolation,
//! and the automation `code` action's `invoke_function` global. Local
//! fixtures only, mirroring `tests/automations_runtime.rs`.

use hans::agent::Agent;
use hans::automations::AutomationRuntime;
use hans::config::validate_config;
use hans::crypto::Crypto;
use hans::db::Store;
use hans::functions::{call_named, save_named, HostCall};
use hans::mcp::McpManager;
use hans::provider::{ChatResponse, Provider};
use hans::ratelimit::RateLimiter;
use hans::sandbox::Sandbox;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

struct CountingProvider {
    calls: Arc<AtomicUsize>,
}

impl Provider for CountingProvider {
    fn chat(
        &self,
        _messages: &[Value],
        _tools: &[Value],
        _cancel: &AtomicBool,
    ) -> Result<ChatResponse, String> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(ChatResponse {
            content: "done".into(),
            tool_calls: Vec::new(),
            usage: json!({}),
        })
    }
}

struct Fixture {
    dir: PathBuf,
    store: Arc<Store>,
    sandbox: Arc<Sandbox>,
    runtime: AutomationRuntime,
    calls: Arc<AtomicUsize>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[rustfmt::skip]
fn fixture(functions_enabled: bool) -> Fixture {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("hans-functions-runtime-{}-{functions_enabled}-{suffix}", std::process::id()));
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": "scrypt$test", "role": "admin"},
            {"username": "bob", "passwordHash": "scrypt$test", "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 31000, "commandTimeoutMs": 10000, "codeTimeoutMs": 5000, "codeMaxOutputBytes": 65536, "codeMaxHeapBytes": 33554432},
        "provider": {"type": "fake", "script": [{"content": "done"}]},
        "agent": {"maxSteps": 2, "historyMessages": 10, "maxSubagentDepth": 2},
        "limits": {"messagesPerMinute": 1000, "toolCallsPerMinute": 1000},
        "automations": {"enabled": true, "minIntervalSecs": 60, "codeMinIntervalSecs": 15, "tickSecs": 5, "codeTimeoutMs": 4000},
        "functions": {"enabled": functions_enabled, "maxPerUser": 20}
    });
    let config = validate_config(&input, "functions-runtime-test").unwrap();
    let crypto = Crypto::from_config(None, &config.secret, false).unwrap();
    let store = Arc::new(Store::open_with_crypto(&config.db, crypto).unwrap());
    let sandbox = Arc::new(Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(CountingProvider { calls: calls.clone() });
    let limiter = Arc::new(RateLimiter::new());
    let mcp = Arc::new(McpManager::new(&config.mcp));
    let agent = Arc::new(Agent::new(store.clone(), sandbox.clone(), provider, config.agent.clone(), Arc::new(config.clone()), config.limits.clone(), limiter.clone(), mcp.clone()));
    let runtime = AutomationRuntime { store: store.clone(), sandbox: sandbox.clone(), agent, config: Arc::new(config), limiter, doorbell: Arc::new(hans::automations::Doorbell::new()), mcp, listeners: hans::automation_events::ListenerRegistry::new(), models: None, events: Arc::new(hans::events::EventBus::new()), jobs: None };
    Fixture { dir, store, sandbox, runtime, calls }
}

fn cancel() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

fn sandbox_host_call(fixture: &Fixture, username: &str) -> HostCall {
    let sandbox = fixture.sandbox.clone();
    let username = username.to_string();
    Arc::new(move |tool, args, cancel| {
        hans::tools::execute_tool_value(&sandbox, &username, tool, args, cancel)
    })
}

#[test]
fn call_named_returns_a_structured_result_and_plumbs_args() {
    let fixture = fixture(true);
    save_named(
        &fixture.store,
        "alice",
        "",
        "calc",
        "return {sum: args.a + args.b, who: args.who}",
        20,
    )
    .unwrap();
    let host = sandbox_host_call(&fixture, "alice");
    let value = call_named(
        &fixture.store,
        &fixture.sandbox,
        "alice",
        "",
        "calc",
        &json!({"a": 2, "b": 3, "who": "bob"}),
        &cancel(),
        5_000,
        &host,
    )
    .unwrap();
    assert_eq!(value, json!({"sum": 5, "who": "bob"}));
    let stored = fixture
        .store
        .get_function_by_name("alice", "", "calc")
        .unwrap()
        .unwrap();
    assert_eq!(stored.call_count, 1);
    assert!(stored.last_called_at.is_some());

    // A foreign owner cannot reach alice's function by name.
    let host = sandbox_host_call(&fixture, "bob");
    let error = call_named(
        &fixture.store,
        &fixture.sandbox,
        "bob",
        "",
        "calc",
        &json!({}),
        &cancel(),
        5_000,
        &host,
    )
    .unwrap_err();
    assert!(error.contains("not found"), "{error}");
}

#[test]
fn call_named_reaches_the_sandbox_through_the_host_call() {
    let fixture = fixture(true);
    save_named(
        &fixture.store,
        "alice",
        "proj",
        "shellout",
        "const r = shell({command: \"printf hello\"}); return r.stdout.trim()",
        20,
    )
    .unwrap();
    let host = sandbox_host_call(&fixture, "alice");
    let value = call_named(
        &fixture.store,
        &fixture.sandbox,
        "alice",
        "proj",
        "shellout",
        &json!({}),
        &cancel(),
        5_000,
        &host,
    )
    .unwrap();
    assert_eq!(value, json!("hello"));
}

#[test]
fn stored_functions_run_at_depth_zero_without_function_globals() {
    let fixture = fixture(true);
    save_named(
        &fixture.store,
        "alice",
        "",
        "recurse",
        "return invoke_function({name: 'calc'})",
        20,
    )
    .unwrap();
    save_named(
        &fixture.store,
        "alice",
        "",
        "persist",
        "return save_function({name: 'x', source: 'return 1'})",
        20,
    )
    .unwrap();
    let host = sandbox_host_call(&fixture, "alice");
    for name in ["recurse", "persist"] {
        let error = call_named(
            &fixture.store,
            &fixture.sandbox,
            "alice",
            "",
            name,
            &json!({}),
            &cancel(),
            5_000,
            &host,
        )
        .unwrap_err();
        assert!(error.contains("failed"), "{name}: {error}");
        let stored = fixture
            .store
            .get_function_by_name("alice", "", name)
            .unwrap()
            .unwrap();
        assert_eq!(stored.call_count, 0, "failed calls are not counted: {name}");
    }
}

#[test]
fn missing_and_invalid_functions_error() {
    let fixture = fixture(true);
    let host = sandbox_host_call(&fixture, "alice");
    let error = call_named(
        &fixture.store,
        &fixture.sandbox,
        "alice",
        "",
        "nope",
        &json!({}),
        &cancel(),
        5_000,
        &host,
    )
    .unwrap_err();
    assert!(error.contains("not found"), "{error}");
    assert!(call_named(
        &fixture.store,
        &fixture.sandbox,
        "alice",
        "",
        "bad name",
        &json!({}),
        &cancel(),
        5_000,
        &host,
    )
    .is_err());
}

#[test]
fn automation_code_action_invokes_a_stored_function_until_done() {
    let fixture = fixture(true);
    save_named(
        &fixture.store,
        "alice",
        "",
        "inc",
        "return {n: (args.start || 0) + 1}",
        20,
    )
    .unwrap();
    let session = fixture
        .store
        .create_session("alice", "fn automation")
        .unwrap();
    let body = json!({
        "name": "counter",
        "trigger": {"type": "every", "seconds": 15},
        "action": {"type": "code", "source": "const r = invoke_function({name: \"inc\", args: {start: (state.n || 0)}}); return {state: {n: r.n}, done: r.n >= 2}"},
        "sessionId": session.id,
    });
    let created = fixture
        .runtime
        .create("alice", &session, &body, None)
        .unwrap();
    let first = fixture.runtime.run_now(&created.id, "alice", None).unwrap();
    assert_eq!(first.state["n"], 1);
    assert_eq!(first.status, "active");
    let second = fixture.runtime.run_now(&created.id, "alice", None).unwrap();
    assert_eq!(second.state["n"], 2);
    assert_eq!(second.status, "done");
    assert_eq!(fixture.calls.load(Ordering::Relaxed), 0, "no provider call");
    let stored = fixture
        .store
        .get_function_by_name("alice", "", "inc")
        .unwrap()
        .unwrap();
    assert_eq!(stored.call_count, 2);
}

#[test]
fn automation_invoke_fails_closed_when_functions_are_disabled() {
    let fixture = fixture(false);
    save_named(&fixture.store, "alice", "", "inc", "return {n: 1}", 20).unwrap();
    let session = fixture.store.create_session("alice", "fn off").unwrap();
    let body = json!({
        "name": "counter",
        "trigger": {"type": "every", "seconds": 15},
        "action": {"type": "code", "source": "const r = invoke_function({name: \"inc\"}); return {state: {n: r.n}}"},
        "sessionId": session.id,
    });
    let created = fixture
        .runtime
        .create("alice", &session, &body, None)
        .unwrap();
    let after = fixture.runtime.run_now(&created.id, "alice", None).unwrap();
    assert_eq!(after.last_outcome.as_deref(), Some("error"));
    assert!(after
        .last_output
        .as_deref()
        .unwrap_or("")
        .contains("functions are disabled"));
    assert_eq!(fixture.calls.load(Ordering::Relaxed), 0);
    let stored = fixture
        .store
        .get_function_by_name("alice", "", "inc")
        .unwrap()
        .unwrap();
    assert_eq!(stored.call_count, 0);
}
