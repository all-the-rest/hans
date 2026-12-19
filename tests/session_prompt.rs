//! #108: per-session owner-provided system prompt.
//!
//! Covers HTTP create/PATCH validation and owner scoping, metadata-only events
//! and audits, sealing at rest, per-step injection order in every prompt mode,
//! `plan` staying read-only, no subagent inheritance and no event for an
//! unchanged value.

use base64::Engine;
use hans::auth::hash_password;
use hans::config::validate_config;
use hans::db::{NewMessage, Store};
use hans::goals::Goal;
use hans::http::{bind, serve_listener, App};
use hans::run_pins::{RunPins, SystemPromptMode};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

static NEXT: AtomicU64 = AtomicU64::new(0);

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
    app: App,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hans-session-prompt-{name}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config_value(dir: &Path) -> Value {
    json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 29000},
        "provider": {"type": "fake", "script": []},
        "agent": {"maxSteps": 2, "historyMessages": 10, "maxSubagentDepth": 2},
        "limits": {"messagesPerMinute": 1000, "loginPerMinute": 1000, "toolCallsPerMinute": 1000},
        "sharing": {"enabled": true, "allowPublic": false, "allowedUsers": ["bob"]}
    })
}

fn start(name: &str) -> TestServer {
    let dir = temp_dir(name);
    let config = validate_config(&config_value(&dir), "session-prompt-test").unwrap();
    let app = App::create(config, &mut |_| {}).unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let served = app.clone();
    std::thread::spawn(move || serve_listener(served, listener, flag));
    TestServer {
        port,
        shutdown,
        dir,
        app,
    }
}

fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

fn exchange(
    port: u16,
    method: &str,
    path: &str,
    auth: &str,
    body: Option<&str>,
) -> (u16, String, Value) {
    let payload = body.unwrap_or("");
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nAuthorization: {auth}\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(raw.as_bytes()).unwrap();
    let mut text = String::new();
    stream.read_to_string(&mut text).unwrap();
    let (head, payload) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (
        status,
        head.to_string(),
        serde_json::from_str(payload).unwrap_or(Value::Null),
    )
}

fn request(port: u16, method: &str, path: &str, auth: &str, body: Option<&str>) -> (u16, Value) {
    let (status, _, body) = exchange(port, method, path, auth, body);
    (status, body)
}

fn create(server: &TestServer, auth: &str, body: Value) -> (u16, Value) {
    request(
        server.port,
        "POST",
        "/api/sessions",
        auth,
        Some(&body.to_string()),
    )
}

fn patch(server: &TestServer, auth: &str, id: &str, body: Value) -> (u16, Value) {
    request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{id}"),
        auth,
        Some(&body.to_string()),
    )
}

fn tool_names(tools: &[Value]) -> Vec<&str> {
    tools
        .iter()
        .filter_map(|tool| tool["function"]["name"].as_str())
        .collect()
}

fn prompt_string(system_message: &Value) -> String {
    system_message["content"].as_str().unwrap().to_string()
}

#[test]
fn create_and_patch_validate_type_cap_and_null_rule() {
    let server = start("validate");
    let alice = basic("alice", "alice-password");
    let (status, body) = create(
        &server,
        &alice,
        json!({"title": "t", "systemPrompt": "be terse"}),
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["systemPrompt"], json!("be terse"));
    let id = body["id"].as_str().unwrap().to_string();

    // Create: null/absent/"" mean no prompt; wrong shapes and over-cap fail 400.
    let (status, body) = create(&server, &alice, json!({"title": "n", "systemPrompt": null}));
    assert_eq!(status, 201, "{body}");
    assert!(body.get("systemPrompt").is_none(), "{body}");
    let (status, body) = create(&server, &alice, json!({"title": "e", "systemPrompt": ""}));
    assert_eq!(status, 201, "{body}");
    assert!(body.get("systemPrompt").is_none(), "{body}");
    for bad in [json!(7), json!(true), json!(["x"]), json!({"x": 1})] {
        let (status, body) = create(&server, &alice, json!({"title": "b", "systemPrompt": bad}));
        assert_eq!(status, 400, "{bad} -> {body}");
        assert_eq!(
            body["message"],
            json!("systemPrompt must be a string"),
            "{body}"
        );
    }
    let too_long = "x".repeat(hans::session_prompt::MAX_BYTES + 1);
    let (status, body) = create(
        &server,
        &alice,
        json!({"title": "b", "systemPrompt": too_long}),
    );
    assert_eq!(status, 400, "{body}");
    assert!(
        body["message"].as_str().unwrap().contains("exceeds"),
        "{body}"
    );

    // PATCH: set, reject null and bad shapes, enforce the cap, empty clears.
    let (status, body) = patch(&server, &alice, &id, json!({"systemPrompt": "updated"}));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["systemPrompt"], json!("updated"));
    for bad in [json!(null), json!(7), json!(false), json!([1])] {
        let (status, body) = patch(&server, &alice, &id, json!({"systemPrompt": bad}));
        assert_eq!(status, 400, "{bad} -> {body}");
        assert_eq!(
            body["message"],
            json!("systemPrompt must be a string"),
            "{body}"
        );
    }
    let too_long = "x".repeat(hans::session_prompt::MAX_BYTES + 1);
    let (status, body) = patch(&server, &alice, &id, json!({"systemPrompt": too_long}));
    assert_eq!(status, 400, "{body}");
    let (status, body) = patch(&server, &alice, &id, json!({"systemPrompt": ""}));
    assert_eq!(status, 200, "{body}");
    assert!(body.get("systemPrompt").is_none(), "{body}");

    // Control characters: newline/CR/tab stay, NUL and the other C0/DEL
    // characters are a fixed 400 before anything is stored.
    let allowed = "line one\nline two\r\n\tindented";
    let (status, body) = create(
        &server,
        &alice,
        json!({"title": "c", "systemPrompt": allowed}),
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["systemPrompt"], json!(allowed));
    for bad in ["nul\0", "bell\u{7}", "del\u{7f}"] {
        let (status, body) = create(&server, &alice, json!({"title": "c", "systemPrompt": bad}));
        assert_eq!(status, 400, "{bad:?} -> {body}");
        assert_eq!(
            body["message"],
            json!("systemPrompt must not contain control characters"),
            "{body}"
        );
        let (status, body) = patch(&server, &alice, &id, json!({"systemPrompt": bad}));
        assert_eq!(status, 400, "{bad:?} -> {body}");
        assert_eq!(
            body["message"],
            json!("systemPrompt must not contain control characters"),
            "{body}"
        );
    }
}

#[test]
fn owner_scope_is_404_for_foreign_and_403_for_readable_non_owner() {
    let server = start("scope");
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let (_, body) = create(&server, &alice, json!({"title": "t"}));
    let id = body["id"].as_str().unwrap().to_string();
    // Foreign (invisible) sessions stay a uniform 404, before field checks.
    let (status, _) = patch(&server, &bob, &id, json!({"systemPrompt": "x"}));
    assert_eq!(status, 404);
    // A readable grantee may read but never write: 403, no prompt change.
    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/shares"),
        &alice,
        Some(&json!({"username": "bob"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let (status, _) = patch(&server, &bob, &id, json!({"systemPrompt": "x"}));
    assert_eq!(status, 403);
    let (status, body) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}"),
        &alice,
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.get("systemPrompt").is_none(), "{body}");
}

#[test]
fn events_and_audit_are_metadata_only_and_unchanged_values_are_silent() {
    let server = start("events");
    let alice = basic("alice", "alice-password");
    let sub = server.app.events.subscribe("alice", None);
    let (_, body) = create(&server, &alice, json!({"title": "t"}));
    let id = body["id"].as_str().unwrap().to_string();
    while sub.rx.try_recv().is_ok() {}

    let marker = "SESSION_PROMPT_MARKER_5c1d";
    let (status, _) = patch(&server, &alice, &id, json!({"systemPrompt": marker}));
    assert_eq!(status, 200);
    let event = sub.rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(event["type"], "session.updated");
    assert_eq!(event["data"]["fields"], json!(["systemPrompt"]));
    assert_eq!(event["data"]["sessionId"], json!(id));
    assert!(event["data"].get("systemPrompt").is_none(), "{event}");
    assert!(!event.to_string().contains(marker), "event leaked content");

    let audits = server.app.store.list_audit(100).unwrap();
    let update = audits
        .iter()
        .find(|entry| entry.action == "session.update" && entry.detail == id)
        .expect("session.update audit row");
    assert!(!update.detail.contains(marker));
    assert!(!serde_json::to_string(update).unwrap().contains(marker));

    // Repeating the stored value is a valid no-op: no event, no audit row.
    let update_count = |server: &TestServer| {
        server
            .app
            .store
            .list_audit(100)
            .unwrap()
            .iter()
            .filter(|entry| entry.action == "session.update")
            .count()
    };
    let audit_count = update_count(&server);
    let (status, _) = patch(&server, &alice, &id, json!({"systemPrompt": marker}));
    assert_eq!(status, 200);
    assert!(
        sub.rx.try_recv().is_err(),
        "unchanged prompt must not publish"
    );
    assert_eq!(update_count(&server), audit_count);

    // Clearing is a real change and publishes the field name only.
    let (status, _) = patch(&server, &alice, &id, json!({"systemPrompt": ""}));
    assert_eq!(status, 200);
    let event = sub.rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(event["data"]["fields"], json!(["systemPrompt"]));
    assert!(event["data"].get("systemPrompt").is_none(), "{event}");
}

#[test]
fn injection_order_modes_plan_subagents_and_next_step() {
    let server = start("inject");
    let app = &server.app;
    hans::policy_store::put_instructions(&app.store, "alice", "general", "OWNER_RULE_MARKER")
        .unwrap();
    let session = app
        .store
        .create_agent_session_full(
            "alice",
            "ctx",
            "general",
            None,
            None,
            None,
            Some("SESSION_PROMPT_MARKER"),
        )
        .unwrap();
    let goal = Goal::new("GOAL_MARKER".to_string());
    let context = app
        .agent
        .context_for_step(&session, "alice", 0, Some(&goal), None);
    let prompt = prompt_string(&context.system_message);
    let base = prompt.find("You are Hans, a coding agent.").unwrap();
    let sandbox = prompt.find("Sandbox user: alice").unwrap();
    let owner = prompt.find("OWNER_RULE_MARKER").unwrap();
    let session_at = prompt.find("SESSION_PROMPT_MARKER").unwrap();
    let goal_at = prompt.find("GOAL_MARKER").unwrap();
    assert!(
        base < sandbox && sandbox < owner && owner < session_at && session_at < goal_at,
        "{prompt}"
    );
    assert!(prompt.contains("Owner-provided session instructions"));

    // Automation `systemPrompt: "default"` keeps the session prompt (it is
    // the owner instruction layer), while omitting the agent-specific prompt.
    let mut pins = RunPins::new(Vec::new(), SystemPromptMode::Default);
    let context = app
        .agent
        .context_for_step_with_pins(&session, "alice", 0, None, None, &mut pins);
    let prompt = prompt_string(&context.system_message);
    assert!(prompt.contains("You are Hans, a coding agent."));
    assert!(prompt.contains("SESSION_PROMPT_MARKER"));
    assert!(!prompt.contains(hans::agents::find("general").unwrap().prompt));

    // A plan session may carry and see a prompt but never gains tools.
    let plan = app
        .store
        .create_agent_session_full(
            "alice",
            "plan",
            "plan",
            None,
            None,
            None,
            Some("PLAN_PROMPT_MARKER"),
        )
        .unwrap();
    let context = app.agent.context_for_step(&plan, "alice", 0, None, None);
    assert!(prompt_string(&context.system_message).contains("PLAN_PROMPT_MARKER"));
    let names = tool_names(&context.tools);
    for write_tool in ["shell", "write_file", "edit_file", "code", "task"] {
        assert!(
            !names.contains(&write_tool),
            "plan gained {write_tool}: {names:?}"
        );
    }

    // Subagents get their own row and never inherit the parent prompt.
    let child = app
        .store
        .create_agent_session("alice", "child", "general", Some(&session.id))
        .unwrap();
    let child_context = app.agent.context_for_step(&child, "alice", 1, None, None);
    assert!(!prompt_string(&child_context.system_message).contains("SESSION_PROMPT_MARKER"));

    // A PATCH is visible at the next step even from a stale session snapshot.
    assert!(app
        .store
        .set_session_system_prompt(&session.id, "alice", Some("NEXT_STEP_MARKER"))
        .unwrap());
    let next = app.agent.context_for_step(&session, "alice", 0, None, None);
    let prompt = prompt_string(&next.system_message);
    assert!(prompt.contains("NEXT_STEP_MARKER"), "{prompt}");
    assert!(!prompt.contains("SESSION_PROMPT_MARKER"), "{prompt}");
}

#[test]
fn prompt_is_sealed_at_rest_survives_rekey_and_is_copied_by_fork() {
    let dir = temp_dir("store");
    let db = dir.join("hans.db");
    let old = hans::crypto::Crypto::new([7u8; 32]);
    let marker = "SEALED_SESSION_PROMPT_MARKER";
    let (id, fork_id) = {
        let store = Store::open_with_crypto(&db, old.clone()).unwrap();
        let session = store
            .create_agent_session_full("alice", "t", "general", None, None, None, Some(marker))
            .unwrap();
        store
            .add_message(
                &session.id,
                "alice",
                NewMessage {
                    role: "user",
                    content: "hi",
                    ..Default::default()
                },
            )
            .unwrap();
        let forked = store
            .fork_session("alice", &session.id, 1)
            .unwrap()
            .expect("fork");
        assert_eq!(forked.system_prompt.as_deref(), Some(marker));
        (session.id, forked.id)
    };
    let raw = rusqlite::Connection::open(&db).unwrap();
    let stored: String = raw
        .query_row(
            "SELECT system_prompt FROM sessions WHERE id = ?1",
            rusqlite::params![id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(stored.starts_with(hans::crypto::PREFIX), "{stored}");
    assert!(!stored.contains(marker));
    let stored_fork: String = raw
        .query_row(
            "SELECT system_prompt FROM sessions WHERE id = ?1",
            rusqlite::params![fork_id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        stored_fork.starts_with(hans::crypto::PREFIX),
        "{stored_fork}"
    );
    assert!(!stored_fork.contains(marker));
    assert_ne!(
        stored_fork, stored,
        "a fork must re-seal the prompt for the owner, not byte-copy the ciphertext"
    );
    drop(raw);

    let new = hans::crypto::Crypto::new([9u8; 32]);
    {
        let store = Store::open_with_crypto(&db, old).unwrap();
        store
            .rekey(&hans::crypto::Crypto::new([7u8; 32]), &new)
            .unwrap();
    }
    let store = Store::open_with_crypto(&db, new).unwrap();
    assert_eq!(
        store
            .get_session(&id, "alice")
            .unwrap()
            .unwrap()
            .system_prompt
            .as_deref(),
        Some(marker)
    );
    assert_eq!(
        store
            .get_session(&fork_id, "alice")
            .unwrap()
            .unwrap()
            .system_prompt
            .as_deref(),
        Some(marker)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn null_title_is_400_even_beside_an_unchanged_field() {
    let server = start("null-title");
    let alice = basic("alice", "alice-password");
    let (_, body) = create(
        &server,
        &alice,
        json!({"title": "t", "systemPrompt": "stored"}),
    );
    let id = body["id"].as_str().unwrap().to_string();
    for payload in [
        json!({"title": null}),
        // #113: this used to answer 200 because only the unchanged prompt was
        // left; a null title is invalid regardless of its neighbours.
        json!({"title": null, "systemPrompt": "stored"}),
        json!({"title": null, "systemPrompt": ""}),
    ] {
        let (status, body) = patch(&server, &alice, &id, payload.clone());
        assert_eq!(status, 400, "{payload} -> {body}");
        assert_eq!(
            body["message"],
            json!("title is required"),
            "{payload} -> {body}"
        );
    }
    let (_, body) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}"),
        &alice,
        None,
    );
    assert_eq!(body["systemPrompt"], json!("stored"));
}

#[test]
fn pinned_run_keeps_captured_tools_but_re_reads_the_session_prompt() {
    let server = start("pinned-fresh");
    let app = &server.app;
    let session = app
        .store
        .create_agent_session_full(
            "alice",
            "pinned",
            "general",
            None,
            None,
            None,
            Some("PROMPT_ONE"),
        )
        .unwrap();
    let mut pins = RunPins::new(Vec::new(), SystemPromptMode::Default);
    let first = app
        .agent
        .context_for_step_with_pins(&session, "alice", 0, None, None, &mut pins);
    assert!(
        pins.tools.is_some(),
        "the first pinned step captures the tools"
    );
    let captured = first.tools.clone();
    assert!(prompt_string(&first.system_message).contains("PROMPT_ONE"));

    // The tool offer is frozen for the run, but the owner prompt layer is not:
    // a PATCH is visible at the next step even with captured tools.
    assert!(app
        .store
        .set_session_system_prompt(&session.id, "alice", Some("PROMPT_TWO"))
        .unwrap());
    let second = app
        .agent
        .context_for_step_with_pins(&session, "alice", 0, None, None, &mut pins);
    let prompt = prompt_string(&second.system_message);
    assert!(prompt.contains("PROMPT_TWO"), "{prompt}");
    assert!(!prompt.contains("PROMPT_ONE"), "{prompt}");
    assert_eq!(
        second.tools, captured,
        "captured tools stay fixed for the run"
    );
}

#[test]
fn store_rechecks_the_prompt_invariant_and_debug_redacts_it() {
    let dir = temp_dir("guard");
    let store = Store::open(&dir.join("hans.db")).unwrap();
    let marker = "STORE_GUARD_MARKER";
    let session = store
        .create_agent_session_full("alice", "t", "general", None, None, None, Some(marker))
        .unwrap();
    let debug = format!("{session:?}");
    assert!(!debug.contains(marker), "{debug}");
    assert!(debug.contains("<redacted>"), "{debug}");
    let reread = store.get_session(&session.id, "alice").unwrap().unwrap();
    assert!(!format!("{reread:?}").contains(marker));
    assert!(format!("{reread:?}").contains(session.id.as_str()));

    let too_long = "x".repeat(hans::session_prompt::MAX_BYTES + 1);
    assert!(store
        .create_agent_session_full("alice", "t", "general", None, None, None, Some(&too_long))
        .unwrap_err()
        .contains("exceeds"));
    assert!(store
        .set_session_system_prompt(&session.id, "alice", Some(&too_long))
        .unwrap_err()
        .contains("exceeds"));
    assert!(store
        .patch_session(
            &session.id,
            "alice",
            hans::session_store::SessionPatch {
                system_prompt: Some(Some(&too_long)),
                ..Default::default()
            },
        )
        .unwrap_err()
        .contains("exceeds"));
    // The control-character rule is part of the same shared invariant.
    assert!(store
        .set_session_system_prompt(&session.id, "alice", Some("bad\0"))
        .unwrap_err()
        .contains("control characters"));
    // Rejected writes changed nothing.
    assert_eq!(
        store
            .get_session(&session.id, "alice")
            .unwrap()
            .unwrap()
            .system_prompt
            .as_deref(),
        Some(marker)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cap_counts_utf8_bytes_not_chars_at_http_and_store() {
    let server = start("multibyte");
    let alice = basic("alice", "alice-password");
    let max = hans::session_prompt::MAX_BYTES;
    // Two-byte chars: the exact byte cap is well below the char cap, one more
    // char is only two bytes over.
    let exact = "ä".repeat(max / 2);
    let over = "ä".repeat(max / 2 + 1);
    assert_eq!(exact.len(), max);
    assert!(over.len() > max && over.chars().count() < max);

    let (status, body) = create(&server, &alice, json!({"title": "m", "systemPrompt": over}));
    assert_eq!(status, 400, "{body}");
    assert!(
        body["message"].as_str().unwrap().contains("exceeds"),
        "{body}"
    );

    let (status, body) = create(
        &server,
        &alice,
        json!({"title": "m", "systemPrompt": exact}),
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["systemPrompt"].as_str().unwrap().len(), max);
    let id = body["id"].as_str().unwrap().to_string();

    let (status, body) = patch(&server, &alice, &id, json!({"systemPrompt": over}));
    assert_eq!(status, 400, "{body}");
    assert!(
        body["message"].as_str().unwrap().contains("exceeds"),
        "{body}"
    );

    // The store re-checks the same byte cap: direct callers cannot bypass it.
    let store = &server.app.store;
    for error in [
        store
            .set_session_system_prompt(&id, "alice", Some(&over))
            .unwrap_err(),
        store
            .create_agent_session_full("alice", "m", "general", None, None, None, Some(&over))
            .unwrap_err(),
        store
            .patch_session(
                &id,
                "alice",
                hans::session_store::SessionPatch {
                    system_prompt: Some(Some(&over)),
                    ..Default::default()
                },
            )
            .unwrap_err(),
    ] {
        assert!(error.contains("exceeds"), "{error}");
    }
    assert!(store
        .set_session_system_prompt(&id, "alice", Some(&exact))
        .unwrap());
}

#[test]
fn lone_surrogates_are_rejected_by_the_json_parser() {
    let server = start("surrogate");
    let alice = basic("alice", "alice-password");
    let (_, body) = create(&server, &alice, json!({"title": "s"}));
    let id = body["id"].as_str().unwrap().to_string();
    // Raw JSON text: a lone UTF-16 surrogate escape is not a valid Rust
    // string, so serde_json rejects it with a generic 400 before
    // `session_prompt::validate` (which never sees a lone surrogate) runs.
    for (method, path, raw) in [
        (
            "POST",
            "/api/sessions".to_string(),
            r#"{"title":"s","systemPrompt":"\ud800"}"#,
        ),
        (
            "POST",
            "/api/sessions".to_string(),
            r#"{"title":"s","systemPrompt":"\udc00"}"#,
        ),
        (
            "PATCH",
            format!("/api/sessions/{id}"),
            r#"{"systemPrompt":"\ud800"}"#,
        ),
    ] {
        let (status, body) = request(server.port, method, &path, &alice, Some(raw));
        assert_eq!(status, 400, "{method} {raw} -> {body}");
        assert_eq!(body["_tag"], "BadRequest", "{method} {raw} -> {body}");
        assert_eq!(
            body["message"],
            json!("invalid JSON body"),
            "{method} {raw} -> {body}"
        );
    }
    let (_, body) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}"),
        &alice,
        None,
    );
    assert!(body.get("systemPrompt").is_none(), "{body}");
}

#[test]
fn session_writes_are_rate_limited_per_user_with_retry_after() {
    let server = start("session-limit");
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let (_, body) = create(&server, &alice, json!({"title": "limit"}));
    let id = body["id"].as_str().unwrap().to_string();
    let (status, body) = patch(&server, &alice, &id, json!({"title": "one"}));
    assert_eq!(status, 200, "{body}");

    // Drain at one fixed far-future timestamp: the route's own clock is
    // always behind it, so no token can refill no matter how long the test
    // takes (no sleep, no wall-clock window).
    const ANCHOR: u64 = u64::MAX / 2;
    let drain = |key: &str, limit: u32| {
        for _ in 0..limit {
            assert!(server.app.limiter.check(key, limit, 60_000, ANCHOR).is_ok());
        }
    };
    // The limiter's retry hint for an empty bucket, in whole seconds as the
    // `429` header reports it.
    let retry_seconds = |limit: u32| (60_000u64.div_ceil(u64::from(limit))).div_ceil(1000).max(1);
    let rate_limited_audits = |action: &str| {
        server
            .app
            .store
            .list_audit(100)
            .unwrap()
            .iter()
            .filter(|entry| entry.action == action && entry.detail == "rate-limited")
            .count()
    };

    for _ in 0..2 {
        // Re-drain before each request: the route resets last_ms to the real
        // clock on every check, so only a fresh anchor keeps the exact
        // Retry-After assertion independent of elapsed wall time.
        drain("session_patch:alice", hans::session_http::PATCH_PER_MINUTE);
        let (status, headers, body) = exchange(
            server.port,
            "PATCH",
            &format!("/api/sessions/{id}"),
            &alice,
            Some(&json!({"title": "over"}).to_string()),
        );
        assert_eq!(status, 429, "{body}");
        assert_eq!(body["_tag"], "RateLimited");
        assert!(
            headers.to_ascii_lowercase().contains(&format!(
                "retry-after: {}",
                retry_seconds(hans::session_http::PATCH_PER_MINUTE)
            )),
            "{headers}"
        );
    }
    // The audit write is bounded too: two rejected PATCHes share one row.
    assert_eq!(rate_limited_audits("session.update"), 1);

    for _ in 0..2 {
        drain(
            "session_create:alice",
            hans::session_http::CREATE_PER_MINUTE,
        );
        let (status, headers, body) =
            exchange(server.port, "POST", "/api/sessions", &alice, Some("{}"));
        assert_eq!(status, 429, "{body}");
        assert_eq!(body["_tag"], "RateLimited");
        assert!(
            headers.to_ascii_lowercase().contains(&format!(
                "retry-after: {}",
                retry_seconds(hans::session_http::CREATE_PER_MINUTE)
            )),
            "{headers}"
        );
    }
    assert_eq!(rate_limited_audits("session.create"), 1);

    // Per-user buckets: another user is unaffected.
    let (_, body) = create(&server, &bob, json!({"title": "bob"}));
    let bob_id = body["id"].as_str().unwrap().to_string();
    let (status, body) = patch(&server, &bob, &bob_id, json!({"title": "bob2"}));
    assert_eq!(status, 200, "{body}");
}
