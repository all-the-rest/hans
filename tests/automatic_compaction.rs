//! Synthetic loopback native provider. No external API or credentials.
use hans::{auth, config::validate_config, db::NewMessage, http::App};
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

type SummaryHook = Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>;
struct Fixture {
    app: App,
    dir: std::path::PathBuf,
    captured: Arc<Mutex<Vec<Value>>>,
    stop: Arc<AtomicBool>,
    server: Option<std::thread::JoinHandle<()>>,
    hook: SummaryHook,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.server.take().unwrap().join().unwrap();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
impl Fixture {
    fn new(enabled: bool, limit: u64, reject_first: bool, fail_summary: bool) -> Self {
        Self::scripted(
            enabled,
            limit,
            usize::from(reject_first),
            if fail_summary { "reject" } else { "stop" },
            false,
        )
    }
    fn scripted(
        enabled: bool,
        limit: u64,
        reject_normal: usize,
        summary_stop: &'static str,
        tool_first: bool,
    ) -> Self {
        Self::scripted_kind(
            enabled,
            limit,
            reject_normal,
            summary_stop,
            tool_first,
            "openai",
            true,
            false,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn scripted_kind(
        enabled: bool,
        limit: u64,
        reject_normal: usize,
        summary_stop: &'static str,
        tool_first: bool,
        kind: &'static str,
        has_reserve: bool,
        automations_enabled: bool,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let hook: SummaryHook = Arc::new(Mutex::new(None));
        let h = hook.clone();
        let c = Arc::clone(&captured);
        let s = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            let mut normal = 0;
            while !s.load(Ordering::Relaxed) {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("fixture listener: {e}"),
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut data = Vec::new();
                let mut buf = [0; 4096];
                let end = loop {
                    let n = stream.read(&mut buf).unwrap();
                    assert_ne!(n, 0);
                    data.extend_from_slice(&buf[..n]);
                    if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at + 4;
                    }
                };
                let length = String::from_utf8_lossy(&data[..end])
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap();
                while data.len() < end + length {
                    let n = stream.read(&mut buf).unwrap();
                    assert_ne!(n, 0);
                    data.extend_from_slice(&buf[..n]);
                }
                let request: Value = serde_json::from_slice(&data[end..end + length]).unwrap();
                let summary = if kind == "anthropic" {
                    &request["system"]
                } else {
                    &request["messages"][0]["content"]
                }
                .as_str()
                .unwrap_or_default()
                .starts_with("Summarize this coding-agent conversation.");
                c.lock().unwrap().push(request);
                if summary {
                    if let Some(action) = h.lock().unwrap().take() {
                        action();
                    }
                }
                let rejected = if summary {
                    summary_stop == "reject"
                } else {
                    normal += 1;
                    reject_normal == normal
                };
                let (status, content_type, body) = if rejected {
                    (
                        400,
                        "application/json",
                        json!({"error":{"code":"context_length_exceeded"}}).to_string(),
                    )
                } else if kind == "anthropic" {
                    let stop = if summary && summary_stop == "length" {
                        "max_tokens"
                    } else {
                        "end_turn"
                    };
                    let frames = [
                        json!({"type":"message_start","message":{"usage":{"input_tokens":42}}}),
                        json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":if summary{"fixture summary"}else{"fixture final"}}}),
                        json!({"type":"message_delta","delta":{"stop_reason":stop},"usage":{"output_tokens":6}}),
                        json!({"type":"message_stop"}),
                    ];
                    (
                        200,
                        "text/event-stream",
                        frames
                            .iter()
                            .map(|frame| format!("data: {frame}\n\n"))
                            .collect::<String>(),
                    )
                } else if summary && summary_stop == "malformed" {
                    (
                        200,
                        "text/event-stream",
                        format!(
                            "data: {}\n\ndata: [DONE]\n\n",
                            json!({"choices":[{"delta":{"content":"partial", "tool_calls":[{"index":0,"function":{"arguments":"{}"}}]},"finish_reason":"stop"}]})
                        ),
                    )
                } else if !summary && tool_first && normal == 1 {
                    (
                        200,
                        "text/event-stream",
                        format!(
                            "data: {}\n\ndata: [DONE]\n\n",
                            json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"fixture-call","function":{"name":"write_file","arguments":"{\"path\":\"auto-test.txt\",\"content\":\"fixture side effect\"}"}}]},"finish_reason":"tool_calls"}]})
                        ),
                    )
                } else {
                    (
                        200,
                        "text/event-stream",
                        format!(
                            "data: {}\n\ndata: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":42,\"completion_tokens\":6}}}}\n\ndata: [DONE]\n\n",
                            json!({"choices":[{"delta":{"content":if summary{"fixture summary"}else{"fixture final"}},"finish_reason":if summary{summary_stop}else{"stop"}}]})
                        ),
                    )
                };
                let resp=format!("HTTP/1.1 {status} fixture\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
                stream.write_all(resp.as_bytes()).unwrap();
            }
        });
        let mut random = [0; 8];
        getrandom::fill(&mut random).unwrap();
        let dir = std::env::temp_dir().join(format!("hans-auto-{:x}", u64::from_ne_bytes(random)));
        let mut settings = json!({"secret":"0123456789abcdef0123456789abcdef","host":"127.0.0.1","db":dir.join("hans.db"),"users":[{"username":"alice","passwordHash":auth::hash_password("alice-password").unwrap(),"role":"admin"},{"username":"bob","passwordHash":auth::hash_password("bob-password").unwrap(),"role":"user"}],"sandbox":{"runtime":"local","dataDir":dir.join("sandboxes"),"uidBase":29500},"providers":{"main":{"type":kind,"baseUrl":url,"apiKey":"fixture-only","model":"fixture","maxTokens":512,"timeoutMs":3000}},"models":[{"id":"m1","provider":"main","contextLimit":limit,"default":true},{"id":"m2","provider":"main","contextLimit":256000}],"agent":{"historyMessages":2,"maxSteps":4,"autoCompaction":enabled},"limits":{"messagesPerMinute":10000},"automations":{"enabled":automations_enabled}});
        if !has_reserve {
            settings["providers"]["main"]
                .as_object_mut()
                .unwrap()
                .remove("maxTokens");
        }
        let config = validate_config(&settings, "auto-compaction-fixture").unwrap();
        let app = App::create(config, &mut |_| {}).unwrap();
        Self {
            app,
            dir,
            captured,
            stop,
            server: Some(server),
            hook,
        }
    }
    fn seed(&self, bytes: usize) -> hans::db::Session {
        let session = self.app.store.create_session("alice", "test").unwrap();
        for n in 0..4 {
            for (role, content) in [
                ("user", format!("old user {n} {}", "a".repeat(bytes))),
                ("assistant", format!("old assistant {n}")),
            ] {
                self.app
                    .store
                    .add_message(
                        &session.id,
                        "alice",
                        NewMessage {
                            role,
                            content: &content,
                            ..Default::default()
                        },
                    )
                    .unwrap();
            }
        }
        session
    }
    fn run(&self, session: &hans::db::Session) -> Result<hans::db::Message, String> {
        self.app.agent.run(
            session,
            "alice",
            "CURRENT_SENTINEL",
            &mut |_| true,
            &Arc::new(AtomicBool::new(false)),
            None,
        )
    }
    fn requests(&self) -> Vec<Value> {
        self.captured.lock().unwrap().clone()
    }
}
fn is_summary(value: &Value) -> bool {
    value
        .get("system")
        .unwrap_or(&value["messages"][0]["content"])
        .as_str()
        .unwrap_or_default()
        .starts_with("Summarize this coding-agent conversation.")
}
#[test]
fn verified_initial_rejection_retries_once_after_summary_on_owner_opt_in() {
    let f = Fixture::new(false, 128000, true, false);
    let session = f.seed(100);
    assert!(!f
        .app
        .store
        .set_auto_compaction_override(&session.id, "bob", Some(true))
        .unwrap());
    assert!(f
        .app
        .store
        .set_auto_compaction_override(&session.id, "alice", Some(true))
        .unwrap());
    assert_eq!(f.run(&session).unwrap().content, "fixture final");
    let requests = f.requests();
    assert_eq!(requests.len(), 3);
    assert!(!is_summary(&requests[0]));
    assert!(is_summary(&requests[1]));
    assert!(!is_summary(&requests[2]));
    assert!(requests[1].get("tools").is_none());
    assert_eq!(requests[2]["max_tokens"], 512);
    assert!(requests[2]["messages"]
        .to_string()
        .contains("CURRENT_SENTINEL"));
    assert!(!requests[1]["messages"]
        .to_string()
        .contains("CURRENT_SENTINEL"));
    let checkpoint = f
        .app
        .store
        .latest_compaction(&session.id, "alice")
        .unwrap()
        .unwrap();
    assert!(checkpoint.coverage_verified);
    let rows = f
        .app
        .store
        .provider_messages_after(&session.id, "alice", 0, 100)
        .unwrap();
    assert_eq!(
        rows.iter()
            .filter(|r| r.content == "CURRENT_SENTINEL")
            .count(),
        1
    );
    assert_eq!(rows.len(), 10);
    assert!(checkpoint.upto_message_id < rows[8].id);
}
#[test]
fn default_disabled_and_explicit_opt_out_never_retry() {
    for enabled in [false, true] {
        let f = Fixture::new(enabled, 128000, true, false);
        let session = f.seed(100);
        if enabled {
            f.app
                .store
                .set_auto_compaction_override(&session.id, "alice", Some(false))
                .unwrap();
        }
        assert!(f.run(&session).is_err());
        assert_eq!(f.requests().len(), 1);
        assert!(f
            .app
            .store
            .latest_compaction(&session.id, "alice")
            .unwrap()
            .is_none());
    }
}
#[test]
fn proactive_model_budget_summarizes_before_normal_request() {
    let f = Fixture::new(true, 64000, false, false);
    let session = f.seed(20000);
    assert_eq!(f.run(&session).unwrap().content, "fixture final");
    let requests = f.requests();
    assert!(is_summary(&requests[0]));
    assert!(!is_summary(requests.last().unwrap()));
    assert!(requests.iter().filter(|r| is_summary(r)).all(
        |r| r.get("tools").is_none() && !r["messages"].to_string().contains("CURRENT_SENTINEL")
    ));
    assert!(f
        .app
        .store
        .latest_compaction(&session.id, "alice")
        .unwrap()
        .is_some());
}
#[test]
fn failed_summary_does_not_checkpoint_or_retry() {
    let f = Fixture::new(true, 128000, true, true);
    let session = f.seed(100);
    assert!(f.run(&session).is_err());
    let requests = f.requests();
    assert_eq!(requests.len(), 2);
    assert!(is_summary(&requests[1]));
    assert!(f
        .app
        .store
        .latest_compaction(&session.id, "alice")
        .unwrap()
        .is_none());
    assert_eq!(
        f.app
            .store
            .provider_messages_after(&session.id, "alice", 0, 100)
            .unwrap()
            .len(),
        9
    );
}

#[test]
fn partial_summary_is_terminal_even_with_done_frame() {
    let f = Fixture::scripted(true, 128000, 1, "length", false);
    let session = f.seed(100);
    assert!(f.run(&session).is_err());
    assert_eq!(f.requests().len(), 2);
    assert!(f
        .app
        .store
        .latest_compaction(&session.id, "alice")
        .unwrap()
        .is_none());
}
#[test]
fn no_retry_after_dispatched_tool_even_when_context_rejected() {
    let f = Fixture::scripted(true, 128000, 2, "stop", true);
    let session = f.seed(100);
    assert!(f.run(&session).is_err());
    assert_eq!(f.requests().len(), 2);
    assert!(f
        .app
        .store
        .latest_compaction(&session.id, "alice")
        .unwrap()
        .is_none());
    let messages = f
        .app
        .store
        .provider_messages_after(&session.id, "alice", 0, 100)
        .unwrap();
    let results = messages
        .iter()
        .filter(|row| row.role == "tool" && row.tool_call_id.as_deref() == Some("fixture-call"))
        .collect::<Vec<_>>();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].tool_ok, Some(true));
    assert_eq!(
        f.app
            .sandbox
            .read_file("alice", "auto-test.txt", None)
            .unwrap(),
        "fixture side effect"
    );
}
#[test]
fn selected_model_limit_changes_preflight() {
    let f = Fixture::new(true, 64000, false, false);
    let session = f.seed(20000);
    assert_eq!(
        f.app
            .agent
            .run_with_model(
                &session,
                "alice",
                "LARGE_MODEL_CURRENT",
                &mut |_| true,
                &Arc::new(AtomicBool::new(false)),
                None,
                Some("m2".into())
            )
            .unwrap()
            .content,
        "fixture final"
    );
    assert_eq!(f.requests().len(), 1);
    assert!(!is_summary(&f.requests()[0]));
    assert!(f.requests()[0]["messages"]
        .to_string()
        .contains("old user 0"));
    assert!(f
        .app
        .store
        .latest_compaction(&session.id, "alice")
        .unwrap()
        .is_none());
}
#[test]
fn resumed_auto_compaction_uses_previous_summary_and_preserves_rows() {
    let f = Fixture::new(true, 64000, false, false);
    let session = f.seed(20000);
    f.run(&session).unwrap();
    let old = f
        .app
        .store
        .latest_compaction(&session.id, "alice")
        .unwrap()
        .unwrap();
    let baseline = f.requests().len();
    for i in 0..4 {
        for (role, content) in [
            ("user", format!("new user {i} {}", "z".repeat(20000))),
            ("assistant", format!("new assistant {i}")),
        ] {
            f.app
                .store
                .add_message(
                    &session.id,
                    "alice",
                    NewMessage {
                        role,
                        content: &content,
                        ..Default::default()
                    },
                )
                .unwrap();
        }
    }
    assert_eq!(
        f.app
            .agent
            .run(
                &session,
                "alice",
                "SECOND_CURRENT",
                &mut |_| true,
                &Arc::new(AtomicBool::new(false)),
                None
            )
            .unwrap()
            .content,
        "fixture final"
    );
    let requests = f.requests();
    assert!(is_summary(&requests[baseline]));
    assert!(requests[baseline]["messages"]
        .to_string()
        .contains("Previous summary"));
    assert!(!requests[baseline]["messages"]
        .to_string()
        .contains("old user 0"));
    let checkpoint = f
        .app
        .store
        .latest_compaction(&session.id, "alice")
        .unwrap()
        .unwrap();
    assert!(checkpoint.upto_message_id > old.upto_message_id);
    assert_eq!(
        f.app
            .store
            .provider_messages_after(&session.id, "alice", 0, 100)
            .unwrap()
            .len(),
        20
    );
}

#[test]
fn revocation_in_flight_leaves_checkpoint_unchanged() {
    let f = Fixture::new(true, 128000, true, false);
    let session = f.seed(100);
    let store = f.app.store.clone();
    let id = session.id.clone();
    *f.hook.lock().unwrap() = Some(Box::new(move || {
        store
            .set_auto_compaction_override(&id, "alice", Some(false))
            .unwrap();
    }));
    assert!(f.run(&session).is_err());
    assert_eq!(f.requests().len(), 2);
    assert!(f
        .app
        .store
        .latest_compaction(&session.id, "alice")
        .unwrap()
        .is_none());
}
#[test]
fn cancellation_in_flight_leaves_checkpoint_unchanged() {
    let f = Fixture::new(true, 128000, true, false);
    let session = f.seed(100);
    let cancel = Arc::new(AtomicBool::new(false));
    let hook = cancel.clone();
    *f.hook.lock().unwrap() = Some(Box::new(move || {
        hook.store(true, Ordering::Relaxed);
    }));
    assert!(f
        .app
        .agent
        .run(
            &session,
            "alice",
            "CANCEL_CURRENT",
            &mut |_| true,
            &cancel,
            None
        )
        .is_err());
    assert_eq!(f.requests().len(), 2);
    assert!(f
        .app
        .store
        .latest_compaction(&session.id, "alice")
        .unwrap()
        .is_none());
}
#[test]
fn current_only_near_hard_limit_needs_no_summary_headroom() {
    let f = Fixture::new(true, 64000, false, false);
    let session = f.app.store.create_session("alice", "near hard").unwrap();
    let ctx = f
        .app
        .agent
        .context_for_step(&session, "alice", 0, Some("m1"));
    let messages = vec![ctx.system_message, json!({"role":"user","content":""})];
    let overhead = serde_json::to_vec(&(&messages, &ctx.tools)).unwrap().len()
        + 256
        + "fixture".len()
        + 32 * (messages.len() + ctx.tools.len());
    let length = 64000 - 512 - overhead - 256;
    let text = "a".repeat(length);
    assert_eq!(
        f.app
            .agent
            .run(
                &session,
                "alice",
                &text,
                &mut |_| true,
                &Arc::new(AtomicBool::new(false)),
                None
            )
            .unwrap()
            .content,
        "fixture final"
    );
    assert_eq!(f.requests().len(), 1);
    assert!(!is_summary(&f.requests()[0]));
    assert!(f
        .app
        .store
        .latest_compaction(&session.id, "alice")
        .unwrap()
        .is_none());
}

#[test]
fn malformed_tool_fragment_summary_is_not_checkpointed() {
    let f = Fixture::scripted(true, 128000, 1, "malformed", false);
    let session = f.seed(100);
    assert!(f.run(&session).is_err());
    assert_eq!(f.requests().len(), 2);
    assert!(f
        .app
        .store
        .latest_compaction(&session.id, "alice")
        .unwrap()
        .is_none());
}
#[test]
fn anthropic_actual_default_reserve_and_reported_usage() {
    let f = Fixture::scripted_kind(true, 128000, 1, "stop", false, "anthropic", false, false);
    let session = f.seed(100);
    let mut events = Vec::new();
    assert_eq!(
        f.app
            .agent
            .run(
                &session,
                "alice",
                "ANTHROPIC_CURRENT",
                &mut |event| {
                    events.push(event.clone());
                    true
                },
                &Arc::new(AtomicBool::new(false)),
                None
            )
            .unwrap()
            .content,
        "fixture final"
    );
    let requests = f.requests();
    assert_eq!(requests.len(), 3);
    assert!(is_summary(&requests[1]));
    assert_eq!(requests[1]["max_tokens"], 4096);
    assert!(requests[1].get("tools").is_none());
    let event = events
        .iter()
        .find(|e| e["type"] == "compaction" && e["status"] == "completed")
        .unwrap();
    assert_eq!(event["reportedSummaryInputTokens"], 42);
    assert_eq!(event["summaryRequestsWithReportedInput"], 1);
    let estimate = events
        .iter()
        .find(|e| e["type"] == "context_estimate")
        .unwrap();
    assert_eq!(estimate["outputReserve"], 4096);
}
#[test]
fn unknown_openai_output_reserve_keeps_manual_behavior() {
    let f = Fixture::scripted_kind(true, 128000, 1, "stop", false, "openai", false, false);
    let session = f.seed(100);
    assert!(f.run(&session).is_err());
    assert_eq!(f.requests().len(), 1);
    assert!(f
        .app
        .store
        .latest_compaction(&session.id, "alice")
        .unwrap()
        .is_none());
}

fn scoped_session(f: &Fixture) -> hans::db::Session {
    let selection = hans::runtime_capability::SessionSelection {
        workspace_root: ".".into(),
        initial_active: Default::default(),
        initial_advertised: Default::default(),
        overrides: Default::default(),
    };
    let session = f
        .app
        .store
        .create_agent_session_with_selection(
            "alice",
            "scoped",
            "general",
            None,
            Some("m1"),
            None,
            None,
            Some(&selection),
        )
        .unwrap();
    f.app
        .sandbox
        .write_file("alice", "AGENTS.md", "SCOPED_FIXTURE_INSTRUCTION\n", None)
        .unwrap();
    for i in 0..4 {
        for (role, content) in [
            ("user", format!("scoped old user {i} {}", "a".repeat(400))),
            ("assistant", format!("scoped old assistant {i}")),
        ] {
            f.app
                .store
                .add_message(
                    &session.id,
                    "alice",
                    NewMessage {
                        role,
                        content: &content,
                        ..Default::default()
                    },
                )
                .unwrap();
        }
    }
    session
}
#[test]
fn retry_rebuilds_instruction_epoch_without_expanding_scope() {
    let f = Fixture::new(true, 128000, true, false);
    let session = scoped_session(&f);
    assert_eq!(f.run(&session).unwrap().content, "fixture final");
    let requests = f.requests();
    assert_eq!(requests.len(), 3);
    assert!(is_summary(&requests[1]));
    for ordinary in [&requests[0], &requests[2]] {
        let prompt = ordinary["messages"][0]["content"].as_str().unwrap();
        assert_eq!(prompt.matches("SCOPED_FIXTURE_INSTRUCTION").count(), 1);
        assert!(prompt.contains("hans-instruction-authority-v1"));
        assert!(prompt.contains("hans-instruction-delta-v1"));
    }
    assert!(!requests[1]["messages"]
        .to_string()
        .contains("SCOPED_FIXTURE_INSTRUCTION"));
    assert_eq!(requests[0]["tools"], requests[2]["tools"]);
}
#[test]
fn revision_change_during_summary_prevents_checkpoint_and_retry() {
    let f = Fixture::new(true, 128000, true, false);
    let session = scoped_session(&f);
    let store = f.app.store.clone();
    let id = session.id.clone();
    *f.hook.lock().unwrap() = Some(Box::new(move || {
        let state = store
            .session_capability_state(&id, "alice")
            .unwrap()
            .unwrap();
        let mut selection = state.selection;
        selection.workspace_root = "different-root".into();
        let result = store
            .patch_session_with_selection(
                &id,
                "alice",
                hans::session_store::SessionPatch::default(),
                Some((Some(state.revision), &selection)),
            )
            .unwrap();
        assert!(matches!(result, hans::session_store::PatchOutcome::Updated));
    }));
    assert!(f.run(&session).is_err());
    assert_eq!(f.requests().len(), 2);
    assert!(f
        .app
        .store
        .latest_compaction(&session.id, "alice")
        .unwrap()
        .is_none());
}

#[test]
fn atomic_automation_delivery_preserves_current_rows_and_frozen_run_pin_during_recovery() {
    use hans::run_pins::{RunPins, SystemPromptMode};
    let f = Fixture::scripted_kind(true, 128000, 1, "stop", false, "openai", true, true);
    let session = f.seed(100);
    let mut pin = RunPins::new(Vec::new(), SystemPromptMode::Default);
    let mut metadata = json!({"automation":{"id":"fixture-automation","run":1}});
    pin.attach(&mut metadata);
    assert!(f
        .app
        .store
        .enqueue_inbox(
            "fixture-inbox",
            "alice",
            &session.id,
            "fixture-automation",
            "AUTOMATION_CURRENT_SENTINEL",
            &metadata
        )
        .unwrap());
    let expected =
        f.app
            .agent
            .context_for_step_with_pins(&session, "alice", 0, Some("m1"), &mut pin);
    assert_eq!(f.run(&session).unwrap().content, "fixture final");
    let requests = f.requests();
    assert_eq!(requests.len(), 3);
    assert!(is_summary(&requests[1]));
    for ordinary in [&requests[0], &requests[2]] {
        assert_eq!(ordinary["messages"][0], expected.system_message);
        assert_eq!(ordinary["tools"], json!(expected.tools));
        let messages = ordinary["messages"].as_array().unwrap();
        for marker in ["CURRENT_SENTINEL", "AUTOMATION_CURRENT_SENTINEL"] {
            assert_eq!(
                messages
                    .iter()
                    .filter(|row| row["role"] == "user" && row["content"] == marker)
                    .count(),
                1
            );
        }
    }
    assert!(!requests[1]["messages"]
        .to_string()
        .contains("CURRENT_SENTINEL"));
    assert_eq!(
        f.app
            .store
            .pending_inbox_count(&session.id, "alice")
            .unwrap(),
        0
    );
    let history = f
        .app
        .store
        .provider_messages_after(&session.id, "alice", 0, 100)
        .unwrap();
    let delivered = history
        .iter()
        .filter(|row| row.content == "AUTOMATION_CURRENT_SENTINEL")
        .collect::<Vec<_>>();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].metadata.as_ref(), Some(&metadata));
    let checkpoint = f
        .app
        .store
        .latest_compaction(&session.id, "alice")
        .unwrap()
        .unwrap();
    assert!(checkpoint.upto_message_id < delivered[0].id);
}
