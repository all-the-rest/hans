use super::*;

fn write_call(id: &str, path: &str) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: "write_file".into(),
        arguments: json!({"path": path, "content": "synthetic fixture"}),
    }
}

fn seed_interrupted(fixture: &DirectFixture, owner: &str, session: &hans::db::Session) -> i64 {
    fixture
        .store
        .add_message(
            &session.id,
            owner,
            NewMessage {
                role: "user",
                content: "original request",
                ..Default::default()
            },
        )
        .unwrap();
    let calls = [
        write_call("legacy-first", "legacy-first.txt"),
        write_call("legacy-second", "legacy-second.txt"),
    ];
    let assistant = fixture
        .store
        .add_message(
            &session.id,
            owner,
            NewMessage {
                role: "assistant",
                tool_calls: Some(&calls),
                ..Default::default()
            },
        )
        .unwrap();
    fixture
        .store
        .add_message(
            &session.id,
            owner,
            NewMessage {
                role: "tool",
                content: "REAL LEGACY RESULT",
                name: Some("write_file"),
                tool_call_id: Some("legacy-first"),
                tool_ok: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
    // Old releases could persist the next user message before noticing
    // the provider rejected the incomplete protocol sequence.
    fixture
        .store
        .add_message(
            &session.id,
            owner,
            NewMessage {
                role: "user",
                content: "legacy next user",
                ..Default::default()
            },
        )
        .unwrap();
    assistant.id
}

fn assert_batch(messages: &Value, first: &str, second: &str) {
    let messages = messages.as_array().unwrap();
    let index = messages
        .iter()
        .position(|m| m["tool_calls"][0]["id"] == first)
        .expect("assistant batch");
    assert_eq!(messages[index + 1]["role"], "tool");
    assert_eq!(messages[index + 1]["tool_call_id"], first);
    assert_eq!(messages[index + 2]["tool_call_id"], second);
    assert_eq!(messages[index + 2]["role"], "tool");
    assert!(messages[index + 2]["content"]
        .as_str()
        .unwrap()
        .contains("outcome is unknown"));
    assert_eq!(messages[index + 3]["role"], "user");
    assert_eq!(
        messages
            .iter()
            .filter(|message| message["role"] == "tool")
            .count(),
        2
    );
}

#[test]
fn interrupted_real_tool_batch_keeps_result_and_never_reexecutes() {
    let fixture = direct_fixture();
    let session = fixture.store.create_session("alice", "batch").unwrap();
    fixture.provider.push_calls(vec![
        write_call("first", "first.txt"),
        write_call("second", "second.txt"),
    ]);
    let cancel = Arc::new(AtomicBool::new(false));
    let err = fixture
        .agent
        .run(
            &session,
            "alice",
            "write two fixture files",
            &mut |event| event["type"] != "tool_result",
            &cancel,
            None,
        )
        .unwrap_err();
    assert!(err.contains("client disconnected"));
    assert!(fixture
        .sandbox
        .read_file("alice", "first.txt", None)
        .unwrap()
        .contains("synthetic fixture"));
    assert!(fixture
        .sandbox
        .read_file("alice", "second.txt", None)
        .is_err());
    let first = fixture
        .store
        .list_messages(&session.id, "alice", 100)
        .unwrap()
        .into_iter()
        .find(|m| m.tool_call_id.as_deref() == Some("first"))
        .unwrap();
    assert_eq!(first.tool_ok, Some(true));

    run_turn(&fixture, &session, "next question");
    let captured = fixture.provider.captured();
    let messages = &captured.last().unwrap()["messages"];
    assert_batch(messages, "first", "second");
    let real = messages
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["tool_call_id"] == "first")
        .unwrap();
    assert_eq!(real["content"], first.content);
    assert!(fixture
        .sandbox
        .read_file("alice", "second.txt", None)
        .is_err());

    run_turn(&fixture, &session, "another question");
    let rows = fixture
        .store
        .list_messages(&session.id, "alice", 100)
        .unwrap();
    let results: Vec<_> = rows.iter().filter(|m| m.role == "tool").collect();
    assert_eq!(results.len(), 2);
    let recovered = results
        .iter()
        .find(|m| m.tool_call_id.as_deref() == Some("second"))
        .unwrap();
    assert_eq!(recovered.tool_ok, Some(false));
    assert_eq!(
        recovered.metadata.as_ref().unwrap()["hansInterruptedToolResult"],
        true
    );
    assert!(fixture
        .sandbox
        .read_file("alice", "second.txt", None)
        .is_err());
}

#[test]
fn interrupted_before_any_tool_recovers_after_store_reopen() {
    let fixture = direct_fixture_with_history(40);
    let session = fixture
        .store
        .create_session("alice", "before execution")
        .unwrap();
    fixture.provider.push_calls(vec![
        write_call("first", "first.txt"),
        write_call("second", "second.txt"),
    ]);
    let cancel = Arc::new(AtomicBool::new(false));
    assert!(fixture
        .agent
        .run(
            &session,
            "alice",
            "no tool execution",
            &mut |event| {
                if event["type"] == "assistant" {
                    cancel.store(true, Ordering::Relaxed);
                }
                true
            },
            &cancel,
            None
        )
        .is_err());

    assert!(cancel.load(Ordering::Relaxed));
    let cancel = Arc::new(AtomicBool::new(false));

    // Construct a second Agent over the same encrypted SQLite DB to exercise
    // durable recovery rather than an in-memory pending-call list.
    let config = http_config(&fixture.dir, json!([]), 40);
    let crypto = Crypto::from_config(None, &config.secret, false).unwrap();
    let store = Arc::new(Store::open_with_crypto(&config.db, crypto).unwrap());
    let provider = ScriptedProvider::new();
    let agent = Agent::new(
        store.clone(),
        fixture.sandbox.clone(),
        provider.arc(),
        config.agent.clone(),
        Arc::new(config.clone()),
        config.limits.clone(),
        Arc::new(RateLimiter::new()),
        Arc::new(hans::mcp::McpManager::new(&config.mcp)),
    );
    agent
        .run(
            &session,
            "alice",
            "resume after process restart",
            &mut |_| true,
            &cancel,
            None,
        )
        .unwrap();
    let captured = provider.captured();
    let messages = &captured.last().unwrap()["messages"];
    assert_batch(messages, "first", "second");
    for id in ["first", "second"] {
        let result = messages
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["tool_call_id"] == id)
            .unwrap();
        assert!(result["content"]
            .as_str()
            .unwrap()
            .contains("outcome is unknown"));
    }
    assert!(fixture
        .sandbox
        .read_file("alice", "first.txt", None)
        .is_err());
    assert!(fixture
        .sandbox
        .read_file("alice", "second.txt", None)
        .is_err());
}

#[test]
fn legacy_late_results_link_by_batch_and_recovery_is_owner_scoped() {
    let fixture = direct_fixture_with_history(40);
    let alice = fixture.store.create_session("alice", "legacy").unwrap();
    let bob = fixture.store.create_session("bob", "legacy bob").unwrap();
    let alice_batch = seed_interrupted(&fixture, "alice", &alice);
    seed_interrupted(&fixture, "bob", &bob);
    run_turn(&fixture, &alice, "next question");
    let captured = fixture.provider.captured();
    let messages = &captured.last().unwrap()["messages"];
    assert_batch(messages, "legacy-first", "legacy-second");
    let real = messages
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["tool_call_id"] == "legacy-first")
        .unwrap();
    assert_eq!(real["content"], "REAL LEGACY RESULT");
    assert!(messages.to_string().contains("legacy next user"));
    let recovered = fixture
        .store
        .list_messages(&alice.id, "alice", 100)
        .unwrap()
        .into_iter()
        .find(|m| m.tool_call_id.as_deref() == Some("legacy-second"))
        .unwrap();
    assert_eq!(recovered.metadata.unwrap()["hansToolBatchId"], alice_batch);
    assert_eq!(
        fixture
            .store
            .list_messages(&bob.id, "bob", 100)
            .unwrap()
            .iter()
            .filter(|m| m.role == "tool")
            .count(),
        1
    );
}

#[test]
fn compaction_includes_late_recovery_and_next_provider_request_is_valid() {
    use hans::compaction_store::CompactOutcome;
    let fixture = direct_fixture();
    let session = fixture
        .store
        .create_session("alice", "compact recovery")
        .unwrap();
    let assistant_id = seed_interrupted(&fixture, "alice", &session);
    fixture
        .store
        .add_message(
            &session.id,
            "alice",
            NewMessage {
                role: "assistant",
                content: "legacy later reply",
                ..Default::default()
            },
        )
        .unwrap();
    fixture.provider.push_reply("summary of legacy outcomes");
    let CompactOutcome::Created(record) = fixture
        .agent
        .compact_session(&session, "alice", Some("compact-interrupted"))
        .unwrap()
    else {
        panic!("expected compaction of interrupted older batch");
    };
    assert!(record.upto_message_id >= assistant_id);
    assert!(record.coverage_verified);
    let captured = fixture.provider.captured();
    let transcript = captured[0]["messages"][1]["content"].as_str().unwrap();
    assert!(transcript.contains("REAL LEGACY RESULT"));
    assert!(transcript.contains("legacy-second"));
    assert!(transcript.contains("outcome is unknown"));
    let count = fixture.provider.call_count();
    assert!(matches!(
        fixture
            .agent
            .compact_session(&session, "alice", Some("compact-interrupted"))
            .unwrap(),
        CompactOutcome::Existing(_)
    ));
    assert_eq!(fixture.provider.call_count(), count);
    run_turn(&fixture, &session, "next request after recovery");
    let captured = fixture.provider.captured();
    let messages = captured.last().unwrap()["messages"].as_array().unwrap();
    assert!(messages.iter().all(|m| m["role"] != "tool"));
    assert!(messages.iter().any(|m| m["content"]
        .as_str()
        .is_some_and(|s| s.contains("summary of legacy outcomes"))));
    assert_eq!(
        fixture
            .store
            .list_messages(&session.id, "alice", 100)
            .unwrap()
            .iter()
            .filter(|m| m.role == "tool")
            .count(),
        2
    );
}

#[test]
fn real_late_legacy_result_is_not_replaced_by_unknown() {
    let fixture = direct_fixture_with_history(40);
    let session = fixture
        .store
        .create_session("alice", "late actual result")
        .unwrap();
    seed_interrupted(&fixture, "alice", &session);
    fixture
        .store
        .add_message(
            &session.id,
            "alice",
            NewMessage {
                role: "tool",
                content: "REAL LATE RESULT",
                tool_call_id: Some("legacy-second"),
                name: Some("write_file"),
                tool_ok: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
    run_turn(&fixture, &session, "resume");
    let captured = fixture.provider.captured();
    let messages = captured.last().unwrap()["messages"].as_array().unwrap();
    let i = messages
        .iter()
        .position(|m| m["tool_calls"][0]["id"] == "legacy-first")
        .unwrap();
    assert_eq!(messages[i + 1]["content"], "REAL LEGACY RESULT");
    assert_eq!(messages[i + 2]["content"], "REAL LATE RESULT");
    assert_eq!(messages[i + 3]["role"], "user");
    assert_eq!(
        fixture
            .store
            .list_messages(&session.id, "alice", 100)
            .unwrap()
            .iter()
            .filter(|m| m.role == "tool")
            .count(),
        2
    );
}

#[test]
fn fork_of_completed_batches_remaps_anchors_even_when_call_ids_repeat() {
    let fixture = direct_fixture_with_history(40);
    let source = fixture.store.create_session("alice", "source").unwrap();
    fixture
        .provider
        .push_calls(vec![write_call("reused", "first.txt")]);
    run_turn(&fixture, &source, "first turn");
    fixture
        .provider
        .push_calls(vec![write_call("reused", "second.txt")]);
    run_turn(&fixture, &source, "second turn");
    let original = fixture
        .store
        .list_messages(&source.id, "alice", 100)
        .unwrap();
    let expected: Vec<_> = original
        .iter()
        .filter(|m| m.role == "tool")
        .map(|m| m.content.clone())
        .collect();
    assert_eq!(expected.len(), 2);
    assert_ne!(expected[0], expected[1]);
    let boundary = fixture
        .store
        .add_message(
            &source.id,
            "alice",
            NewMessage {
                role: "user",
                content: "fork boundary",
                ..Default::default()
            },
        )
        .unwrap();
    let fork = fixture
        .store
        .fork_session("alice", &source.id, boundary.id)
        .unwrap()
        .unwrap();
    run_turn(&fixture, &fork, "continue fork");
    let captured = fixture.provider.captured();
    let messages = captured.last().unwrap()["messages"].as_array().unwrap();
    assert_eq!(
        messages
            .iter()
            .filter(|m| m["role"] == "tool")
            .map(|m| m["content"].as_str().unwrap())
            .collect::<Vec<_>>(),
        expected.iter().map(String::as_str).collect::<Vec<_>>()
    );
    let copied = fixture.store.list_messages(&fork.id, "alice", 100).unwrap();
    let batches: Vec<_> = copied
        .iter()
        .filter(|m| m.tool_calls.as_ref().is_some_and(|calls| !calls.is_empty()))
        .map(|m| m.id)
        .collect();
    let results: Vec<_> = copied.iter().filter(|m| m.role == "tool").collect();
    assert_eq!(results.len(), 2);
    for (result, batch) in results.iter().zip(batches) {
        assert_eq!(result.tool_ok, Some(true));
        assert_eq!(result.metadata.as_ref().unwrap()["hansToolBatchId"], batch);
    }
}

#[test]
fn fork_between_tool_results_preserves_copied_result_and_never_replays_source_result() {
    let fixture = direct_fixture_with_history(40);
    let source = fixture.store.create_session("alice", "source").unwrap();
    fixture.provider.push_calls(vec![
        write_call("first", "first.txt"),
        write_call("second", "second.txt"),
    ]);
    run_turn(&fixture, &source, "write both");
    let original = fixture
        .store
        .list_messages(&source.id, "alice", 100)
        .unwrap();
    let first = original
        .iter()
        .find(|m| m.tool_call_id.as_deref() == Some("first"))
        .unwrap();
    let boundary = original
        .iter()
        .find(|m| m.tool_call_id.as_deref() == Some("second"))
        .unwrap();
    fixture
        .sandbox
        .write_file("alice", "second.txt", "sentinel", None)
        .unwrap();
    let fork = fixture
        .store
        .fork_session("alice", &source.id, boundary.id)
        .unwrap()
        .unwrap();
    run_turn(&fixture, &fork, "continue at fork boundary");
    let captured = fixture.provider.captured();
    let messages = &captured.last().unwrap()["messages"];
    assert_batch(messages, "first", "second");
    assert_eq!(
        messages
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["tool_call_id"] == "first")
            .unwrap()["content"],
        first.content
    );
    assert_eq!(
        fixture
            .sandbox
            .read_file("alice", "second.txt", None)
            .unwrap(),
        "sentinel"
    );
    let original_after = fixture
        .store
        .list_messages(&source.id, "alice", 100)
        .unwrap();
    assert_eq!(original_after.len(), original.len());
    assert!(original_after
        .iter()
        .filter(|m| m.role == "tool")
        .all(|m| m.tool_ok == Some(true)));
}

#[test]
fn paginated_legacy_recovery_advances_only_durable_session_checkpoint() {
    use hans::compaction_store::CompactOutcome;
    let fixture = direct_fixture();
    let session = fixture
        .store
        .create_session("alice", "paged recovery")
        .unwrap();
    seed_interrupted(&fixture, "alice", &session);
    // Legacy transcript exceeds one metadata query page; recovered output
    // must still be summarized with its original declaring assistant.
    for _ in 0..520 {
        fixture
            .store
            .add_message(
                &session.id,
                "alice",
                NewMessage {
                    role: "user",
                    content: "previous ordinary turn",
                    ..Default::default()
                },
            )
            .unwrap();
    }
    let bob = fixture
        .store
        .create_session("bob", "not recovered")
        .unwrap();
    seed_interrupted(&fixture, "bob", &bob);
    fixture.provider.push_reply("paged recovery summary");
    assert!(matches!(
        fixture
            .agent
            .compact_session(&session, "alice", Some("paged"))
            .unwrap(),
        CompactOutcome::Created(_)
    ));
    let conn = rusqlite::Connection::open(fixture.dir.join("hans.db")).unwrap();
    let checkpoint = |id: &str| {
        conn.query_row(
            "SELECT upto_message_id FROM tool_recovery_checkpoints WHERE session_id=?1",
            [id],
            |r| r.get::<_, i64>(0),
        )
    };
    let durable = fixture
        .store
        .list_messages(&session.id, "alice", 1000)
        .unwrap()
        .into_iter()
        .find(|m| m.tool_call_id.as_deref() == Some("legacy-second"))
        .unwrap();
    assert_eq!(checkpoint(&session.id).unwrap(), durable.id);
    assert!(checkpoint(&bob.id).is_err());
    let captures = fixture.provider.captured();
    assert!(captures[0]["messages"][1]["content"]
        .as_str()
        .unwrap()
        .contains("outcome is unknown"));
    run_turn(&fixture, &session, "next");
    assert_eq!(checkpoint(&session.id).unwrap(), durable.id);
    run_turn(&fixture, &session, "next again");
    assert!(checkpoint(&session.id).unwrap() > durable.id);
    assert_eq!(
        fixture
            .store
            .list_messages(&session.id, "alice", 1000)
            .unwrap()
            .iter()
            .filter(|m| m.role == "tool")
            .count(),
        2
    );
}
