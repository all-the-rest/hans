//! Captures actual provider-bound messages: root/nested discovery, direct
//! and Code Mode, mutations while streaming, failure, compaction and scope.
use crate::agent::Agent;
use crate::config::{validate_config, Config};
use crate::crypto::Crypto;
use crate::db::{Session, Store, ToolCall};
use crate::provider::{ChatResponse, Provider};
use crate::runtime_capability::{CapabilityId, Exposure, SessionSelection};
use crate::runtime_capability_catalog::authorized_catalog;
use crate::session_store::{PatchOutcome, SessionPatch};
use crate::{mcp::McpManager, ratelimit::RateLimiter, sandbox::Sandbox};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

type Mutation = Box<dyn FnOnce() + Send>;
struct Reply {
    result: Result<ChatResponse, String>,
    mutation: Option<Mutation>,
}
#[derive(Default)]
struct Capture {
    requests: Mutex<Vec<Value>>,
    replies: Mutex<VecDeque<Reply>>,
}
impl Provider for Capture {
    fn chat(
        &self,
        messages: &[Value],
        tools: &[Value],
        _: &AtomicBool,
    ) -> Result<ChatResponse, String> {
        self.requests
            .lock()
            .unwrap()
            .push(json!({"messages":messages,"tools":tools}));
        if let Some(reply) = self.replies.lock().unwrap().pop_front() {
            if let Some(mutation) = reply.mutation {
                mutation();
            }
            reply.result
        } else {
            Ok(final_reply())
        }
    }
}
fn final_reply() -> ChatResponse {
    ChatResponse {
        content: "fixture answer".into(),
        tool_calls: Vec::new(),
        usage: json!({}),
    }
}
impl Capture {
    fn tool(&self, id: &str, name: &str, args: Value, mutation: Option<Mutation>) {
        self.replies.lock().unwrap().push_back(Reply {
            result: Ok(ChatResponse {
                content: String::new(),
                usage: json!({}),
                tool_calls: vec![ToolCall {
                    id: id.into(),
                    name: name.into(),
                    arguments: args,
                }],
            }),
            mutation,
        });
    }
    fn finish(&self) {
        self.replies.lock().unwrap().push_back(Reply {
            result: Ok(final_reply()),
            mutation: None,
        });
    }
    fn fail(&self) {
        self.replies.lock().unwrap().push_back(Reply {
            result: Err("synthetic provider failure".into()),
            mutation: None,
        });
    }
}
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(crate::db::random_id("hans-instruction-provider-"));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(dir: &Path, mcp: Value) -> Config {
    validate_config(&json!({
        "secret":"0123456789abcdef0123456789abcdef",
        "db":dir.join("state.db"),
        "users":[{"username":"alice","passwordHash":"scrypt$test","role":"admin"},
                 {"username":"bob","passwordHash":"scrypt$test","role":"user"}],
        "sandbox":{"runtime":"local","dataDir":dir.join("sandboxes"),"uidBase":33013,"commandTimeoutMs":5000,"codeTimeoutMs":5000,"codeMaxOutputBytes":65536,"codeMaxHeapBytes":33554432},
        "provider":{"type":"fake","script":[]},
        "agent":{"maxSteps":8,"historyMessages":2,"maxSubagentDepth":2},
        "limits":{"messagesPerMinute":1000,"toolCallsPerMinute":1000},
        "mcp":mcp
    }), "instruction-payload").unwrap()
}
fn make_agent(
    config: &Config,
    store: Arc<Store>,
    manager: Arc<McpManager>,
    capture: Arc<Capture>,
    sandbox: Arc<Sandbox>,
) -> Agent {
    Agent::new(
        store,
        sandbox,
        capture,
        config.agent.clone(),
        Arc::new(config.clone()),
        config.limits.clone(),
        Arc::new(RateLimiter::new()),
        manager,
    )
}
fn run(agent: &Agent, session: &Session, text: &str) -> Result<crate::db::Message, String> {
    agent.run(
        session,
        "alice",
        text,
        &mut |_| true,
        &Arc::new(AtomicBool::new(false)),
        None,
    )
}
fn fresh(store: &Store, selection: &SessionSelection, agent: &str) -> Session {
    store
        .create_agent_session_with_selection(
            "alice",
            "fixture",
            agent,
            None,
            None,
            None,
            None,
            Some(selection),
        )
        .unwrap()
}
fn prompt(request: &Value) -> &str {
    request["messages"][0]["content"].as_str().unwrap()
}
fn frame(request: &Value, kind: &str) -> Option<Value> {
    prompt(request)
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|value| value["type"] == kind)
}
fn authority(request: &Value) -> Value {
    frame(request, "hans-instruction-authority-v1").expect("authoritative host frame")
}
fn delta(request: &Value) -> Option<Value> {
    frame(request, "hans-instruction-delta-v1")
}
fn file_id(request: &Value, body: &str) -> Value {
    authority(request)["scopedFiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|file| file["content"] == body)
        .expect("current file")["id"]
        .clone()
}
fn body(request: &Value, text: &str, present: bool) {
    assert_eq!(
        prompt(request).matches(text).count(),
        usize::from(present),
        "{text}"
    );
}
fn removed_only(request: &Value, id: &Value) {
    let notice = delta(request).expect("removal notice");
    let removal = notice["changes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|change| change["id"] == *id)
        .expect("source removed");
    assert_eq!(removal, &json!({"op":"remove","id":id}));
}
fn workspace(sandbox: &Sandbox, owner: &str, path: &str, text: &str) {
    sandbox.write_file(owner, path, text, None).unwrap();
}

#[test]
fn scoped_instructions_reach_real_provider_steps_and_survive_restart() {
    let dir = Temp::new();
    let config = config(&dir.0, json!({}));
    let crypto = Crypto::new([9; 32]);
    let store = Arc::new(Store::open_with_crypto(&config.db, crypto.clone()).unwrap());
    let manager = Arc::new(McpManager::empty());
    let sandbox = Arc::new(Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap());
    let capture = Arc::new(Capture::default());
    let agent = make_agent(
        &config,
        store.clone(),
        manager.clone(),
        capture.clone(),
        sandbox.clone(),
    );
    workspace(&sandbox, "alice", "AGENTS.md", "GLOBAL_OWNER_RULE");
    workspace(
        &sandbox,
        "alice",
        "project/AGENTS.md",
        "PROJECT_ORIGINAL_RULE",
    );
    workspace(
        &sandbox,
        "alice",
        "project/nested/AGENTS.md",
        "NESTED_FIRST_RULE",
    );
    workspace(&sandbox, "alice", "project/nested/data.txt", "nested data");
    workspace(
        &sandbox,
        "alice",
        "project/second/AGENTS.md",
        "SECOND_CODE_RULE",
    );
    workspace(&sandbox, "alice", "project/second/data.txt", "second data");
    workspace(
        &sandbox,
        "alice",
        "outside/AGENTS.md",
        "SIBLING_OUTSIDE_RULE",
    );
    workspace(&sandbox, "bob", "project/AGENTS.md", "FOREIGN_OWNER_RULE");
    let selection = SessionSelection::from_catalog(&[], "project").unwrap();
    let session = fresh(&store, &selection, "general");
    let dir_path = sandbox.paths("alice").workspace;
    capture.tool(
        "direct",
        "read_file",
        json!({"path":"project/nested/data.txt"}),
        None,
    );
    capture.tool(
        "code",
        "code",
        json!({"source":"return read_file({path:'project/second/data.txt'});"}),
        Some(Box::new(move || {
            std::fs::write(
                dir_path.join("project/AGENTS.md"),
                "PROJECT_REPLACEMENT_RULE",
            )
            .unwrap();
            std::fs::remove_file(dir_path.join("project/nested/AGENTS.md")).unwrap();
        })),
    );
    capture.tool(
        "repeat",
        "list_files",
        json!({"path":"project/second"}),
        None,
    );
    run(&agent, &session, "inspect actual nested source").unwrap();
    let requests = capture.requests.lock().unwrap();
    assert_eq!(requests.len(), 4);
    body(&requests[0], "GLOBAL_OWNER_RULE", true);
    body(&requests[0], "PROJECT_ORIGINAL_RULE", true);
    body(&requests[0], "NESTED_FIRST_RULE", false);
    body(&requests[1], "NESTED_FIRST_RULE", true);
    let nested_id = file_id(&requests[1], "NESTED_FIRST_RULE");
    body(&requests[2], "PROJECT_ORIGINAL_RULE", false);
    body(&requests[2], "PROJECT_REPLACEMENT_RULE", true);
    body(&requests[2], "SECOND_CODE_RULE", true);
    body(&requests[2], "NESTED_FIRST_RULE", false);
    removed_only(&requests[2], &nested_id);
    assert!(
        delta(&requests[3]).is_none(),
        "unchanged observations must not repeat notice"
    );
    for request in requests.iter() {
        body(request, "SIBLING_OUTSIDE_RULE", false);
        body(request, "FOREIGN_OWNER_RULE", false);
    }
    println!(
        "instruction prompt bytes initial={} unchanged={}",
        prompt(&requests[0]).len(),
        prompt(&requests[3]).len()
    );
    drop(requests);

    // Independent child starts from the same authorized root, not the
    // parent's discovered nested candidates.
    capture.tool(
        "child",
        "task",
        json!({"prompt":"child fixture","agent":"plan"}),
        None,
    );
    capture.finish();
    run(&agent, &session, "start child fixture").unwrap();
    let requests = capture.requests.lock().unwrap();
    let child_prompt = &requests[5];
    body(child_prompt, "PROJECT_REPLACEMENT_RULE", true);
    body(child_prompt, "SECOND_CODE_RULE", false);
    drop(requests);

    // A real failed provider step must not acknowledge newly observed rules.
    workspace(
        &sandbox,
        "alice",
        "project/AGENTS.md",
        "PROJECT_AFTER_FAILURE_RULE",
    );
    capture.fail();
    assert!(run(&agent, &session, "synthetic failure").is_err());
    let failed = capture.requests.lock().unwrap().last().unwrap().clone();
    assert!(delta(&failed).is_some());
    run(&agent, &session, "retry with fresh request").unwrap();
    let retried = capture.requests.lock().unwrap().last().unwrap().clone();
    assert_eq!(delta(&failed), delta(&retried));

    agent
        .compact_session(&session, "alice", Some("fixture-instructions-compact"))
        .unwrap();
    drop(agent);
    drop(store);
    let store = Arc::new(Store::open_with_crypto(&config.db, crypto).unwrap());
    let restarted = Arc::new(Capture::default());
    let agent = make_agent(
        &config,
        store.clone(),
        manager,
        restarted.clone(),
        sandbox.clone(),
    );
    let session = store.get_session(&session.id, "alice").unwrap().unwrap();
    run(&agent, &session, "resumed after compaction").unwrap();
    let resumed = restarted.requests.lock().unwrap()[0].clone();
    body(&resumed, "PROJECT_AFTER_FAILURE_RULE", true);
    body(&resumed, "SECOND_CODE_RULE", true);
    body(&resumed, "NESTED_FIRST_RULE", false);
    let reset = delta(&resumed).expect("compaction resets authority");
    assert_eq!(reset["reset"], true);

    // A logical project scope change is explicit. Old project sources
    // disappear and their removal includes only opaque ID, no old name.
    let old_id = file_id(&resumed, "SECOND_CODE_RULE");
    let state = store
        .session_capability_state(&session.id, "alice")
        .unwrap()
        .unwrap();
    let mut moved = state.selection;
    moved.workspace_root = "outside".into();
    assert_eq!(
        store
            .patch_session_with_selection(
                &session.id,
                "alice",
                SessionPatch::default(),
                Some((Some(state.revision), &moved))
            )
            .unwrap(),
        PatchOutcome::Updated
    );
    run(&agent, &session, "moved project").unwrap();
    let moved_request = restarted.requests.lock().unwrap().last().unwrap().clone();
    body(&moved_request, "SIBLING_OUTSIDE_RULE", true);
    body(&moved_request, "SECOND_CODE_RULE", false);
    removed_only(&moved_request, &old_id);
    assert_eq!(
        store
            .instruction_candidates(&session.id, "alice", "/workspace/outside")
            .unwrap(),
        vec!["."]
    );

    // Forks do not copy source observation/delivery state.
    let state = store
        .session_capability_state(&session.id, "alice")
        .unwrap()
        .unwrap();
    let boundary = store
        .list_messages(&session.id, "alice", 100)
        .unwrap()
        .last()
        .unwrap()
        .id;
    let fork = store
        .fork_session_with_selection(
            "alice",
            &session.id,
            boundary,
            Some((state.revision, &state.selection)),
        )
        .unwrap()
        .unwrap();
    assert!(store
        .known_instructions(&fork.id, "alice")
        .unwrap()
        .is_empty());
    assert!(store.known_instructions(&session.id, "bob").is_err());
}

#[test]
fn visible_skill_revisions_are_observed_without_hidden_metadata_or_duplicate_body() {
    let dir = Temp::new();
    let config = config(&dir.0, json!({}));
    let store = Arc::new(Store::open_with_crypto(&config.db, Crypto::new([9; 32])).unwrap());
    let manager = Arc::new(McpManager::empty());
    let sandbox = Arc::new(Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap());
    let capture = Arc::new(Capture::default());
    let agent = make_agent(
        &config,
        store.clone(),
        manager.clone(),
        capture.clone(),
        sandbox.clone(),
    );
    let saved = store
        .save_runtime_skill(
            "alice",
            None,
            "---\nname: visible\ndescription: visible recipe\n---\nVISIBLE_FIRST_BODY\n",
            Exposure::Active,
        )
        .unwrap()
        .unwrap();
    let hidden = store
        .save_runtime_skill(
            "alice",
            None,
            "---\nname: hidden\ndescription: HIDDEN_METADATA\n---\nHIDDEN_BODY\n",
            Exposure::OnDemand,
        )
        .unwrap()
        .unwrap();
    let catalog = authorized_catalog(&store, &manager, "general", "alice", &[], None).unwrap();
    let selection = SessionSelection::from_catalog(&catalog, ".").unwrap();
    let session = fresh(&store, &selection, "general");
    let store_for_change = store.clone();
    let skill_id = saved.id.clone();
    capture.tool(
        "list1",
        "list_files",
        json!({"path":"."}),
        Some(Box::new(move || {
            store_for_change
                .save_runtime_skill(
                    "alice",
                    Some((&skill_id, 1)),
                    "---\nname: visible\ndescription: visible recipe\n---\nVISIBLE_REVISED_BODY\n",
                    Exposure::Active,
                )
                .unwrap()
                .unwrap();
        })),
    );
    let store_for_removal = store.clone();
    let skill_id = saved.id.clone();
    capture.tool(
        "list2",
        "list_files",
        json!({"path":"."}),
        Some(Box::new(move || {
            assert!(store_for_removal
                .remove_runtime_skill("alice", &skill_id, 2)
                .unwrap());
        })),
    );
    run(&agent, &session, "capability lifecycle").unwrap();
    let requests = capture.requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    body(&requests[0], "VISIBLE_FIRST_BODY", true);
    body(&requests[1], "VISIBLE_REVISED_BODY", true);
    body(&requests[1], "VISIBLE_FIRST_BODY", false);
    body(&requests[2], "VISIBLE_REVISED_BODY", false);
    let id = authority(&requests[0])["current"]
        .as_array()
        .unwrap()
        .iter()
        .find(|source| source["kind"] == "skill")
        .unwrap()["id"]
        .clone();
    assert!(delta(&requests[1]).unwrap()["changes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|change| change["id"] == id && change["op"] == "replace"));
    removed_only(&requests[2], &id);
    for request in requests.iter() {
        assert!(!prompt(request).contains(hidden.id.as_str()));
        body(request, "HIDDEN_METADATA", false);
        body(request, "HIDDEN_BODY", false);
    }
}

#[test]
fn selection_patch_during_provider_response_cannot_ack_or_dispatch_old_instruction_step() {
    let dir = Temp::new();
    let config = config(&dir.0, json!({}));
    let store = Arc::new(Store::open_with_crypto(&config.db, Crypto::new([9; 32])).unwrap());
    let manager = Arc::new(McpManager::empty());
    let sandbox = Arc::new(Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap());
    let capture = Arc::new(Capture::default());
    let agent = make_agent(
        &config,
        store.clone(),
        manager,
        capture.clone(),
        sandbox.clone(),
    );
    workspace(&sandbox, "alice", "old/AGENTS.md", "OLD_SCOPE_AUTHORITY");
    workspace(&sandbox, "alice", "new/AGENTS.md", "NEW_SCOPE_AUTHORITY");
    let selection = SessionSelection::from_catalog(&[], "old").unwrap();
    let session = fresh(&store, &selection, "general");
    let owner_store = store.clone();
    let session_id = session.id.clone();
    capture.tool(
        "old-write",
        "write_file",
        json!({"path":"old/must-not-exist.txt","content":"wrong authority"}),
        Some(Box::new(move || {
            // Capture::chat has already received the exact old-authority request,
            // but the provider response has not yet been returned or persisted.
            // This is the deterministic external owner-PATCH interleaving.
            let current = owner_store
                .session_capability_state(&session_id, "alice")
                .unwrap()
                .unwrap();
            let mut selection = current.selection;
            selection.workspace_root = "new".into();
            assert_eq!(
                owner_store
                    .patch_session_with_selection(
                        &session_id,
                        "alice",
                        SessionPatch::default(),
                        Some((Some(current.revision), &selection))
                    )
                    .unwrap(),
                PatchOutcome::Updated
            );
        })),
    );
    assert!(run(&agent, &session, "old scope request").is_err());
    assert!(!sandbox
        .paths("alice")
        .workspace
        .join("old/must-not-exist.txt")
        .exists());
    let old = capture.requests.lock().unwrap()[0].clone();
    body(&old, "OLD_SCOPE_AUTHORITY", true);
    let old_id = file_id(&old, "OLD_SCOPE_AUTHORITY");
    let session = store.get_session(&session.id, "alice").unwrap().unwrap();
    run(&agent, &session, "fresh scope request").unwrap();
    let requests = capture.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    body(&requests[1], "OLD_SCOPE_AUTHORITY", false);
    body(&requests[1], "NEW_SCOPE_AUTHORITY", true);
    let notice = delta(&requests[1]).unwrap();
    assert_eq!(notice["reset"], true);
    assert!(
        !notice["changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|change| change["id"] == old_id),
        "obsolete response must not acknowledge the initial old source"
    );
    assert!(
        !sandbox
            .paths("alice")
            .workspace
            .join("old/must-not-exist.txt")
            .exists(),
        "interrupted tool must not be replayed automatically"
    );
}

#[test]
fn actual_provider_rejects_tampered_plaintext_instruction_state_without_rewrite() {
    let dir = Temp::new();
    let config = config(&dir.0, json!({}));
    let key = Crypto::new([9; 32]);
    let store = Arc::new(Store::open_with_crypto(&config.db, key.clone()).unwrap());
    let manager = Arc::new(McpManager::empty());
    let sandbox = Arc::new(Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap());
    let capture = Arc::new(Capture::default());
    let agent = make_agent(
        &config,
        store.clone(),
        manager,
        capture.clone(),
        sandbox.clone(),
    );
    workspace(&sandbox, "alice", "AGENTS.md", "PRIVATE_FIXTURE_SOURCE");
    let selection = SessionSelection::from_catalog(&[], ".").unwrap();
    let session = fresh(&store, &selection, "general");
    run(&agent, &session, "initial valid request").unwrap();
    assert_eq!(capture.requests.lock().unwrap().len(), 1);
    // Synthetic DB writer only; not a remote API or cross-tenant exploit.
    let db = rusqlite::Connection::open(&config.db).unwrap();
    let raw = || -> String {
        db.query_row(
            "SELECT sealed FROM instruction_observations WHERE session_id=?1",
            [&session.id],
            |row| row.get(0),
        )
        .unwrap()
    };
    let encrypted = raw();
    assert!(encrypted.starts_with(crate::crypto::PREFIX));
    let plain = key
        .decrypt_ns(
            "alice",
            &format!("instruction-observations-v1:{}", session.id),
            &encrypted,
        )
        .unwrap();
    db.execute(
        "UPDATE instruction_observations SET sealed=?1 WHERE session_id=?2",
        rusqlite::params![plain, session.id],
    )
    .unwrap();
    let tampered = raw();
    assert!(run(&agent, &session, "must fail before provider request").is_err());
    assert_eq!(
        capture.requests.lock().unwrap().len(),
        1,
        "no new provider request after plaintext tamper"
    );
    assert_eq!(
        raw(),
        tampered,
        "must not repair/promote untrusted plaintext"
    );
}

/// Synthetic loopback MCP catalogue with an explicitly changed tool schema.
/// No tools/call is made: this test is about the actually offered schema.
struct MockMcp {
    url: String,
    changed: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl MockMcp {
    fn new() -> Self {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/mcp", listener.local_addr().unwrap());
        let changed = Arc::new(AtomicBool::new(false));
        let stopped = Arc::new(AtomicBool::new(false));
        let (flag, stop) = (changed.clone(), stopped.clone());
        let worker = std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let (mut stream, _) = match listener.accept() {
                    Ok(value) => value,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                    .unwrap();
                let mut data = Vec::new();
                let mut buffer = [0; 4096];
                let end = loop {
                    let n = stream.read(&mut buffer).unwrap_or(0);
                    if n == 0 {
                        break data.len();
                    }
                    data.extend_from_slice(&buffer[..n]);
                    if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at + 4;
                    }
                };
                let head = String::from_utf8_lossy(&data[..end]);
                let len = head
                    .lines()
                    .find_map(|line| {
                        let (key, value) = line.split_once(':')?;
                        key.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                if len > 1024 * 1024 {
                    continue;
                }
                while data.len() < end + len {
                    let n = stream.read(&mut buffer).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&buffer[..n]);
                }
                let request: Value =
                    serde_json::from_slice(&data[end..(end + len).min(data.len())])
                        .unwrap_or(Value::Null);
                let result = match request["method"].as_str() {
                    Some("initialize") => {
                        json!({"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}})
                    }
                    Some("tools/list") => {
                        let schema = if flag.load(Ordering::Relaxed) {
                            "new_schema"
                        } else {
                            "old_schema"
                        };
                        json!({"tools":[{"name":"read","description":"Read synthetic fixture","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object","properties":{(schema):{"type":"string"}}}}]})
                    }
                    Some("tools/call") => panic!("test must not dispatch external calls"),
                    _ => json!({}),
                };
                let body = json!({"jsonrpc":"2.0","id":request["id"],"result":result}).to_string();
                let response = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",body.len());
                let _ = stream.write_all(response.as_bytes());
            }
        });
        Self {
            url,
            changed,
            stopped,
            worker: Some(worker),
        }
    }
}
impl Drop for MockMcp {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Relaxed);
        self.worker.take().unwrap().join().unwrap();
    }
}

#[test]
fn actual_offered_mcp_schema_changes_and_suppression_produce_typed_deltas() {
    let mock = MockMcp::new();
    let dir = Temp::new();
    let config = config(
        &dir.0,
        json!({
            "timeoutMs":1000,
            "servers":[{"name":"fixture","url":mock.url,"description":"Synthetic only"}],
            "agents":{"general":["fixture"]}
        }),
    );
    let store = Arc::new(Store::open_with_crypto(&config.db, Crypto::new([9; 32])).unwrap());
    let manager = Arc::new(McpManager::new(&config.mcp));
    let sandbox = Arc::new(Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap());
    let capture = Arc::new(Capture::default());
    let agent = make_agent(
        &config,
        store.clone(),
        manager.clone(),
        capture.clone(),
        sandbox,
    );
    let id = CapabilityId::parse("mcp:operator:fixture").unwrap();
    assert!(store
        .set_mcp_capability_default("alice", &id, None, Exposure::Active)
        .unwrap());
    let catalog = authorized_catalog(&store, &manager, "general", "alice", &[], None).unwrap();
    let selection = SessionSelection::from_catalog(&catalog, ".").unwrap();
    let session = fresh(&store, &selection, "general");
    let principal = crate::mcp::McpPrincipal {
        username: "alice".into(),
        session_id: Some(session.id.clone()),
    };
    let flag = mock.changed.clone();
    let manager_for_refresh = manager.clone();
    capture.tool(
        "list1",
        "list_files",
        json!({"path":"."}),
        Some(Box::new(move || {
            flag.store(true, Ordering::Relaxed);
            manager_for_refresh
                .refresh_server_with_principal("fixture", Some(&principal))
                .unwrap();
        })),
    );
    capture.tool(
        "suppress",
        "set_capability_active",
        json!({"id":id,"active":false,"expectedRevision":1}),
        None,
    );
    run(&agent, &session, "inspect visible MCP schema lifecycle").unwrap();
    let requests = capture.requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    assert!(requests[0]["tools"].to_string().contains("old_schema"));
    assert!(requests[1]["tools"].to_string().contains("new_schema"));
    assert!(!requests[1]["tools"].to_string().contains("old_schema"));
    assert!(!requests[2]["tools"]
        .to_string()
        .contains("mcp__fixture__read"));
    let id = authority(&requests[0])["current"]
        .as_array()
        .unwrap()
        .iter()
        .find(|source| source["kind"] == "mcp")
        .unwrap()["id"]
        .clone();
    assert!(delta(&requests[1]).unwrap()["changes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|change| change["id"] == id && change["op"] == "replace"));
    removed_only(&requests[2], &id);
}
