use super::*;

// ---------- round-1 regression tests ----------

fn record_direct(fixture: &Fixture, automation_id: &str, event_id: &str) -> Result<bool, String> {
    fixture.store.record_event(
        automation_id,
        "alice",
        "web",
        "ping",
        event_id,
        "2026-12-15T00:00:00Z",
        &json!({"message": "hi"}),
        Some("c1"),
        &json!({"topic": "news"}),
    )
}

fn claimable_ids(fixture: &Fixture) -> Vec<String> {
    fixture
        .store
        .claimable_event_ids(hans::db::now_ms(), 300)
        .unwrap()
}

#[test]
fn pause_resume_preserves_cursor_gap_resume_clears() {
    let fixture = fixture(true, None);
    let session = fixture.store.create_session("alice", "cursor").unwrap();
    let created = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(&session, code_action()),
            None,
        )
        .unwrap();
    fixture
        .store
        .set_event_subscription_cursor(&created.id, "cur1", "active")
        .unwrap();
    assert!(fixture
        .store
        .set_automation_status(&created.id, "alice", "paused")
        .unwrap());
    assert!(fixture
        .store
        .set_automation_status(&created.id, "alice", "active")
        .unwrap());
    let sub = fixture
        .store
        .event_subscription(&created.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        sub.cursor.as_deref(),
        Some("cur1"),
        "healthy resume keeps cursor"
    );

    fixture
        .store
        .set_event_subscription_status(&created.id, "gap", Some("missed"))
        .unwrap();
    assert!(fixture
        .store
        .set_automation_status(&created.id, "alice", "paused")
        .unwrap());
    assert!(fixture
        .store
        .set_automation_status(&created.id, "alice", "active")
        .unwrap());
    assert!(
        fixture
            .store
            .event_subscription(&created.id)
            .unwrap()
            .is_none(),
        "gap resume clears the subscription"
    );
}

#[test]
fn delete_cleans_rows_and_foreign_delete_is_isolated() {
    let fixture = fixture(true, None);
    let session = fixture.store.create_session("alice", "del").unwrap();
    let created = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(&session, code_action()),
            None,
        )
        .unwrap();
    assert!(record_direct(&fixture, &created.id, "x1").unwrap());
    let ids = claimable_ids(&fixture);
    assert_eq!(ids.len(), 1);
    assert!(!fixture.store.delete_automation(&created.id, "bob").unwrap());
    assert!(fixture
        .store
        .event_subscription(&created.id)
        .unwrap()
        .is_some());
    assert!(fixture.store.pending_event(&ids[0]).unwrap().is_some());
    assert!(fixture
        .store
        .delete_automation(&created.id, "alice")
        .unwrap());
    assert!(fixture
        .store
        .event_subscription(&created.id)
        .unwrap()
        .is_none());
    assert!(fixture.store.pending_event(&ids[0]).unwrap().is_none());
    assert!(claimable_ids(&fixture).is_empty());
}

#[test]
fn pending_cap_refuses_unbounded_rows() {
    let fixture = fixture(true, None);
    let session = fixture.store.create_session("alice", "cap").unwrap();
    let created = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(&session, code_action()),
            None,
        )
        .unwrap();
    for i in 0..256 {
        assert!(record_direct(&fixture, &created.id, &format!("e{i}")).unwrap());
    }
    let error = record_direct(&fixture, &created.id, "overflow").unwrap_err();
    assert!(error.contains("pending event limit"), "{error}");
}

#[test]
fn prune_removes_old_terminal_rows() {
    let fixture = fixture(true, None);
    let session = fixture.store.create_session("alice", "prune").unwrap();
    let created = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(&session, code_action()),
            None,
        )
        .unwrap();
    assert!(record_direct(&fixture, &created.id, "p1").unwrap());
    let id = claimable_ids(&fixture)[0].clone();
    let token = fixture
        .store
        .claim_event_inbox(&id, hans::db::now_ms(), 60_000)
        .unwrap()
        .unwrap();
    fixture
        .store
        .settle_event_inbox(&id, &token, true, None)
        .unwrap();
    assert!(fixture.store.pending_event(&id).unwrap().is_some());
    // Tick prune uses a 7-day retention cutoff; a far-future cutoff proves
    // the delete itself (age arithmetic is covered by the constant).
    let removed = fixture
        .store
        .prune_terminal_event_rows(i64::MAX, 1000)
        .unwrap();
    assert_eq!(removed, 1);
    assert!(fixture.store.pending_event(&id).unwrap().is_none());
}

#[test]
fn automations_disabled_forces_legacy_handshake_and_gates_create() {
    let fixture = fixture_enabled(true, None, false);
    assert!(
        !fake_get(&fixture.fake, |inner| inner.init_offered_events_ext),
        "disabled automations must not offer the events extension"
    );
    let info = fixture.runtime.mcp.server_info("web").unwrap();
    assert_eq!(info.protocol_version.as_deref(), Some("2024-11-05"));
    assert!(!info.events_capable);
    assert!(fixture.runtime.mcp.list_events("web", false).is_err());
    let session = fixture.store.create_session("alice", "disabled").unwrap();
    let error = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(&session, json!({"type": "prompt", "prompt": "hi"})),
            None,
        )
        .unwrap_err();
    assert!(error.contains("disabled"), "{error}");
}

#[test]
fn unsupported_schema_event_skipped_but_create_fails_clearly() {
    let fixture = fixture(true, None);
    fixture.fake.lock().unwrap().bad_event = true;
    let types = fixture.runtime.mcp.list_events("web", true).unwrap();
    assert_eq!(types.len(), 1, "bad event skipped, ping survives");
    assert_eq!(types[0].name, "ping");
    let session = fixture.store.create_session("alice", "bad").unwrap();
    let mut body = event_body(&session, json!({"type": "prompt", "prompt": "hi"}));
    body["trigger"]["event"] = json!("badping");
    body["trigger"]["args"] = json!({});
    let error = fixture
        .runtime
        .create("alice", &session, &body, None)
        .unwrap_err();
    assert!(error.contains("unsupported schema"), "{error}");
}

#[test]
fn events_list_app_error_does_not_invalidate_tools() {
    let fixture = fixture(true, None);
    fixture.fake.lock().unwrap().events_list_error = true;
    assert!(fixture.runtime.mcp.list_events("web", true).is_err());
    // No reconnect/backoff sleep: the tool call works immediately.
    let result = fixture.runtime.mcp.call(
        "general",
        "mcp__web__add",
        &json!({}),
        &Arc::new(AtomicBool::new(false)),
        &[],
        None,
        None,
    );
    assert_eq!(result.unwrap(), "42");
    fixture.fake.lock().unwrap().events_list_error = false;
    assert!(fixture.runtime.mcp.list_events("web", true).is_ok());
}

#[test]
fn revocation_stops_queued_dispatch() {
    let fixture = fixture(true, None);
    let session = fixture.store.create_session("alice", "revoke").unwrap();
    let created = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(&session, code_action()),
            None,
        )
        .unwrap();
    assert!(record_direct(&fixture, &created.id, "r1").unwrap());
    let id = claimable_ids(&fixture)[0].clone();
    // Revoke by removing the producing session: dispatch must not run.
    assert!(fixture.store.delete_session(&session.id, "alice").unwrap());
    tick_until(&fixture, "revoked settle attempts", |fx| {
        fx.store
            .pending_event(&id)
            .unwrap()
            .map(|event| event.attempts >= 1)
            .unwrap_or(false)
    });
    assert_eq!(automation(&fixture, &created.id).run_count, 0);
    let sub = fixture
        .store
        .event_subscription(&created.id)
        .unwrap()
        .unwrap();
    assert_eq!(sub.status, "error");
}

#[test]
fn delisted_event_at_listener_start_is_terminal() {
    let fixture = fixture(true, None);
    let session = fixture.store.create_session("alice", "delist").unwrap();
    let created = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(&session, code_action()),
            None,
        )
        .unwrap();
    fixture.fake.lock().unwrap().delist_ping = true;
    tick_until(&fixture, "delist error", |fx| {
        fx.store
            .event_subscription(&created.id)
            .unwrap()
            .map(|sub| sub.status == "error")
            .unwrap_or(false)
    });
    assert_eq!(automation(&fixture, &created.id).run_count, 0);
}

#[test]
fn payload_schema_mismatch_at_receipt_is_terminal() {
    let fixture = fixture(true, None);
    queue_script(
        &fixture.fake,
        Script {
            frames: vec![
                FrameSpec::Active {
                    cursor: Some("c0"),
                    truncated: false,
                },
                FrameSpec::Delay(900),
                FrameSpec::Event {
                    event_id: "e1",
                    data: json!({"message": "hello"}),
                    cursor: Some("c1"),
                },
            ],
            after: After::Hold,
        },
    );
    let session = fixture.store.create_session("alice", "mismatch").unwrap();
    let created = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(&session, code_action()),
            None,
        )
        .unwrap();
    fixture.runtime.tick().unwrap();
    // Tighten the schema while the event is still in flight.
    fixture.fake.lock().unwrap().payload_strict = true;
    tick_until(&fixture, "mismatch error", |fx| {
        fx.store
            .event_subscription(&created.id)
            .unwrap()
            .map(|sub| sub.status == "error")
            .unwrap_or(false)
    });
    assert_eq!(automation(&fixture, &created.id).run_count, 0);
}

#[test]
fn non_object_data_is_rejected_without_running() {
    let fixture = fixture(true, None);
    queue_script(
        &fixture.fake,
        Script {
            frames: vec![
                FrameSpec::Active {
                    cursor: Some("c0"),
                    truncated: false,
                },
                FrameSpec::Event {
                    event_id: "s1",
                    data: json!("plain string"),
                    cursor: Some("c1"),
                },
            ],
            after: After::Hold,
        },
    );
    let session = fixture.store.create_session("alice", "nonobject").unwrap();
    let created = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(&session, code_action()),
            None,
        )
        .unwrap();
    tick_until(&fixture, "non-object error", |fx| {
        fx.store
            .event_subscription(&created.id)
            .unwrap()
            .map(|sub| sub.status == "error")
            .unwrap_or(false)
    });
    assert_eq!(automation(&fixture, &created.id).run_count, 0);
}

#[test]
fn watchdog_timeout_reconnects() {
    let fixture = fixture(true, None);
    fixture.fake.lock().unwrap().heartbeat_ms = 200;
    queue_script(
        &fixture.fake,
        Script {
            frames: vec![FrameSpec::Active {
                cursor: Some("c0"),
                truncated: false,
            }],
            after: After::Silent,
        },
    );
    queue_script(
        &fixture.fake,
        Script {
            frames: vec![
                FrameSpec::Active {
                    cursor: Some("c0"),
                    truncated: false,
                },
                FrameSpec::Event {
                    event_id: "w1",
                    data: json!({"message": "after watchdog"}),
                    cursor: Some("c1"),
                },
            ],
            after: After::Hold,
        },
    );
    let session = fixture.store.create_session("alice", "watchdog").unwrap();
    let created = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(&session, code_action()),
            None,
        )
        .unwrap();
    tick_until(&fixture, "run after watchdog reconnect", |fx| {
        automation(fx, &created.id).run_count == 1
    });
    assert!(fake_get(&fixture.fake, |inner| inner.stream_params.len()) >= 2);
}

#[test]
fn dropped_cursor_without_truncated_is_gap() {
    let fixture = fixture(true, None);
    queue_script(
        &fixture.fake,
        Script {
            frames: vec![
                FrameSpec::Active {
                    cursor: Some("c0"),
                    truncated: false,
                },
                FrameSpec::Event {
                    event_id: "e1",
                    data: json!({"message": "first"}),
                    cursor: Some("c1"),
                },
            ],
            after: After::Close,
        },
    );
    queue_script(
        &fixture.fake,
        Script {
            frames: vec![FrameSpec::Active {
                cursor: None,
                truncated: false,
            }],
            after: After::Hold,
        },
    );
    let session = fixture.store.create_session("alice", "dropped").unwrap();
    let created = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(&session, code_action()),
            None,
        )
        .unwrap();
    tick_until(&fixture, "dropped cursor gap", |fx| {
        fx.store
            .event_subscription(&created.id)
            .unwrap()
            .map(|sub| sub.status == "gap")
            .unwrap_or(false)
    });
    let sub = fixture
        .store
        .event_subscription(&created.id)
        .unwrap()
        .unwrap();
    assert_eq!(sub.cursor.as_deref(), Some("c1"));
    assert_eq!(automation(&fixture, &created.id).run_count, 1);
}

#[test]
fn rejected_stream_is_terminal_error() {
    let fixture = fixture(true, None);
    fixture.fake.lock().unwrap().stream_reject = true;
    let session = fixture.store.create_session("alice", "reject").unwrap();
    let created = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(&session, code_action()),
            None,
        )
        .unwrap();
    tick_until(&fixture, "rejected error", |fx| {
        fx.store
            .event_subscription(&created.id)
            .unwrap()
            .map(|sub| sub.status == "error")
            .unwrap_or(false)
            && !fx.runtime.listeners.is_listening(&created.id)
    });
    assert_eq!(automation(&fixture, &created.id).run_count, 0);
}

#[test]
fn terminated_notification_reconnects_from_cursor() {
    let fixture = fixture(true, None);
    queue_script(
        &fixture.fake,
        Script {
            frames: vec![
                FrameSpec::Active {
                    cursor: Some("c0"),
                    truncated: false,
                },
                FrameSpec::Event {
                    event_id: "e1",
                    data: json!({"message": "first"}),
                    cursor: Some("c1"),
                },
                FrameSpec::Terminated,
            ],
            after: After::Close,
        },
    );
    queue_script(
        &fixture.fake,
        Script {
            frames: vec![
                FrameSpec::Active {
                    cursor: Some("c1"),
                    truncated: false,
                },
                FrameSpec::Event {
                    event_id: "e2",
                    data: json!({"message": "second"}),
                    cursor: Some("c2"),
                },
            ],
            after: After::Hold,
        },
    );
    let session = fixture.store.create_session("alice", "term").unwrap();
    let created = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(&session, code_action()),
            None,
        )
        .unwrap();
    tick_until(&fixture, "second run after terminated", |fx| {
        automation(fx, &created.id).run_count == 2
    });
    let params = fake_get(&fixture.fake, |inner| inner.stream_params.clone());
    assert_eq!(params[1]["cursor"], "c1");
}

#[test]
fn three_attempt_failure_is_terminal_failed() {
    let fixture = fixture(true, None);
    queue_script(
        &fixture.fake,
        Script {
            frames: vec![
                FrameSpec::Active {
                    cursor: Some("c0"),
                    truncated: false,
                },
                FrameSpec::Event {
                    event_id: "f1",
                    data: json!({"message": "boom"}),
                    cursor: Some("c1"),
                },
            ],
            after: After::Hold,
        },
    );
    let session = fixture.store.create_session("alice", "fail3").unwrap();
    let failing = json!({"type": "code", "source": "throw new Error(\"boom\");"});
    let created = fixture
        .runtime
        .create("alice", &session, &event_body(&session, failing), None)
        .unwrap();
    tick_until(&fixture, "three failed attempts", |fx| {
        let ids = claimable_ids(fx);
        // Terminal failed rows leave claimable; check via stored row count
        // of attempts through a fresh claim attempt is impossible, so use
        // subscription error + run_count as the terminal signals.
        let _ = ids;
        fx.store
            .event_subscription(&created.id)
            .unwrap()
            .map(|sub| sub.status == "error")
            .unwrap_or(false)
            && automation(fx, &created.id).run_count >= 3
    });
}

#[test]
fn expiry_stops_listener() {
    let fixture = fixture(true, None);
    queue_script(
        &fixture.fake,
        Script {
            frames: vec![
                FrameSpec::Active {
                    cursor: Some("c0"),
                    truncated: false,
                },
                FrameSpec::Event {
                    event_id: "e1",
                    data: json!({"message": "hello"}),
                    cursor: Some("c1"),
                },
            ],
            after: After::Hold,
        },
    );
    let session = fixture.store.create_session("alice", "expiry").unwrap();
    let mut body = event_body(&session, code_action());
    let expires = hans::db::now_ms() + 2_500;
    body["expires"] = json!(expires.to_string());
    let created = fixture
        .runtime
        .create("alice", &session, &body, None)
        .unwrap();
    tick_until(&fixture, "first run before expiry", |fx| {
        automation(fx, &created.id).run_count == 1 && fx.runtime.listeners.is_listening(&created.id)
    });
    tick_until(&fixture, "listener stopped after expiry", |fx| {
        hans::db::now_ms() > expires && !fx.runtime.listeners.is_listening(&created.id)
    });
    assert_eq!(automation(&fixture, &created.id).run_count, 1);
}

#[test]
fn listener_cap_marks_overflow_visible() {
    let fixture = fixture(true, None);
    let session = fixture
        .store
        .create_session("alice", "caplisteners")
        .unwrap();
    let trigger =
        json!({"type": "event", "server": "web", "event": "ping", "args": {"topic": "news"}});
    let action = json!({"type": "code", "source": "return {state: {}};"});
    let args = json!({});
    let mut overflow_id = String::new();
    for index in 0..66 {
        let id = format!("aut_cap_{index:02}");
        if index == 65 {
            overflow_id = id.clone();
        }
        fixture
            .store
            .insert_automation(hans::automation_store::NewAutomation {
                id,
                username: "alice",
                session_id: &session.id,
                name: "cap",
                trigger: &trigger,
                action: &action,
                tz: "UTC",
                next_due_at: i64::MAX,
                expires_at: None,
                args: &args,
            })
            .unwrap();
    }
    fixture.runtime.tick().unwrap();
    let sub = fixture
        .store
        .event_subscription(&overflow_id)
        .unwrap()
        .unwrap();
    assert_eq!(sub.status, "error", "{sub:?}");
    assert!(
        sub.error
            .as_deref()
            .unwrap_or("")
            .contains("listener limit"),
        "{sub:?}"
    );
    assert!(!fixture.runtime.listeners.is_listening(&overflow_id));
}

#[test]
fn stored_event_shell_row_rejects_manual_run() {
    // A7(a): the stored event trigger + shell action must reject even on
    // manual run_now (no streamed event parameter involved).
    let fixture = fixture(true, None);
    let session = fixture.store.create_session("alice", "shellguard").unwrap();
    let trigger =
        json!({"type": "event", "server": "web", "event": "ping", "args": {"topic": "news"}});
    let action = json!({"type": "shell", "command": "echo should-not-run"});
    let args = json!({});
    fixture
        .store
        .insert_automation(hans::automation_store::NewAutomation {
            id: "aut_shellguard".to_string(),
            username: "alice",
            session_id: &session.id,
            name: "guard",
            trigger: &trigger,
            action: &action,
            tz: "UTC",
            next_due_at: i64::MAX,
            expires_at: None,
            args: &args,
        })
        .unwrap();
    let ran = fixture
        .runtime
        .run_now("aut_shellguard", "alice", None)
        .unwrap();
    assert!(
        ran.last_output
            .as_deref()
            .unwrap_or("")
            .contains("shell actions cannot run from event triggers"),
        "{ran:?}"
    );
    assert_ne!(ran.last_outcome.as_deref(), Some("ok"));
}

#[test]
fn http_disabled_gate_and_foreign_delete_isolation() {
    // Disabled: discovery is fail-closed 403 like other automation routes.
    let disabled = http_fixture_enabled(true, false);
    let admin = basic("admin", "admin-password");
    let (status, _) = request(
        disabled.port,
        "GET",
        "/api/mcp/servers/web/events",
        Some(&admin),
        None,
    );
    assert_eq!(status, 403);
    drop(disabled);

    let server = http_fixture(true);
    let admin = basic("admin", "admin-password");
    let bob = basic("bob", "bob-password");
    let (_, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        Some(&admin),
        Some("{}"),
    );
    let session_id = serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let create = json!({
        "name": "on ping",
        "trigger": {"type": "event", "server": "web", "event": "ping", "args": {"topic": "news"}},
        "action": {"type": "prompt", "prompt": "hi"},
        "sessionId": session_id,
    })
    .to_string();
    let (status, body) = request(
        server.port,
        "POST",
        "/api/automations",
        Some(&admin),
        Some(&create),
    );
    assert_eq!(status, 201, "{body}");
    let automation_id = serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(server
        .store
        .record_event(
            &automation_id,
            "admin",
            "web",
            "ping",
            "http1",
            "2026-12-15T00:00:00Z",
            &json!({"message": "hi"}),
            Some("c1"),
            &json!({"topic": "news"}),
        )
        .unwrap());
    let inbox_ids = server
        .store
        .claimable_event_ids(hans::db::now_ms(), 10)
        .unwrap();
    assert_eq!(inbox_ids.len(), 1);

    // Foreign HTTP DELETE: 404, victim rows intact.
    let (status, _) = request(
        server.port,
        "DELETE",
        &format!("/api/automations/{automation_id}"),
        Some(&bob),
        None,
    );
    assert_eq!(status, 404);
    // Foreign slash delete: cannot see the automation.
    let (_, body) = request(server.port, "POST", "/api/sessions", Some(&bob), Some("{}"));
    let bob_session = serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let command = json!({"command": "automation", "arguments": format!("delete {automation_id}")})
        .to_string();
    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{bob_session}/command"),
        Some(&bob),
        Some(&command),
    );
    assert_eq!(status, 200, "{body}");
    assert!(server
        .store
        .get_automation(&automation_id, "admin")
        .unwrap()
        .is_some());
    assert!(server
        .store
        .event_subscription(&automation_id)
        .unwrap()
        .is_some());
    assert!(server.store.pending_event(&inbox_ids[0]).unwrap().is_some());

    // Owner DELETE removes automation, subscription and inbox rows.
    let (status, _) = request(
        server.port,
        "DELETE",
        &format!("/api/automations/{automation_id}"),
        Some(&admin),
        None,
    );
    assert_eq!(status, 200);
    assert!(server
        .store
        .event_subscription(&automation_id)
        .unwrap()
        .is_none());
    assert!(server.store.pending_event(&inbox_ids[0]).unwrap().is_none());
}

#[test]
fn cursor_writer_cannot_resurrect_a_terminal_subscription() {
    let fixture = fixture(true, None);
    fixture
        .store
        .ensure_event_subscription("aut_round1_cursor", "web", "ping")
        .unwrap();
    fixture
        .store
        .set_event_subscription_status("aut_round1_cursor", "error", Some("gap"))
        .unwrap();
    fixture
        .store
        .set_event_subscription_cursor("aut_round1_cursor", "late", "active")
        .unwrap();
    let subscription = fixture
        .store
        .event_subscription("aut_round1_cursor")
        .unwrap()
        .unwrap();
    assert_eq!(subscription.status, "error");
    assert_eq!(subscription.cursor, None);

    fixture
        .store
        .set_event_subscription_status("aut_round1_cursor", "active", None)
        .unwrap();
    fixture
        .store
        .set_event_subscription_cursor("aut_round1_cursor", "c1", "active")
        .unwrap();
    let subscription = fixture
        .store
        .event_subscription("aut_round1_cursor")
        .unwrap()
        .unwrap();
    assert_eq!(subscription.status, "active");
    assert_eq!(subscription.cursor.as_deref(), Some("c1"));
}

#[test]
fn http_discovery_hides_non_allowlisted_servers_behind_uniform_404() {
    let (url, _fake) = spawn_fake(true);
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!(
        "hans-mcp-events-allowlist-{}-{suffix}",
        std::process::id()
    ));
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "admin", "passwordHash": hans::auth::hash_password("admin-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hans::auth::hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {
            "runtime": "local",
            "dataDir": dir.join("sandboxes"),
            "uidBase": 30_000,
            "commandTimeoutMs": 10_000,
            "codeTimeoutMs": 5_000,
            "codeMaxOutputBytes": 65_536,
            "codeMaxHeapBytes": 33_554_432
        },
        "provider": {"type": "fake", "script": [{"content": "done"}]},
        "agent": {"maxSteps": 2, "historyMessages": 10},
        "limits": {"messagesPerMinute": 1000, "loginPerMinute": 1000, "toolCallsPerMinute": 1000},
        "automations": {"enabled": true},
        "mcp": {
            "timeoutMs": 2000,
            "servers": [
                {"name": "web", "url": url, "permission": "mcp:web"},
                {"name": "hidden", "url": "http://127.0.0.1:1/mcp", "permission": "mcp:web"}
            ],
            "agents": {"general": ["web"]}
        }
    });
    let cfg: Config = validate_config(&input, "mcp-events-allowlist-test").unwrap();
    let app = App::create(cfg, &mut |_| {}).unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || serve_listener(app, listener, flag));
    let admin = basic("admin", "admin-password");
    let bob = basic("bob", "bob-password");

    let (status, hidden) = request(
        port,
        "GET",
        "/api/mcp/servers/hidden/events",
        Some(&admin),
        None,
    );
    assert_eq!(status, 404, "{hidden}");
    let (status, unknown) = request(
        port,
        "GET",
        "/api/mcp/servers/nope/events",
        Some(&admin),
        None,
    );
    assert_eq!(status, 404, "{unknown}");
    assert_eq!(
        hidden, unknown,
        "unknown and hidden must be indistinguishable"
    );

    let (status, body) = request(port, "GET", "/api/mcp/servers/web/events", Some(&bob), None);
    assert_eq!(status, 200, "{body}");
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["status"], "permission");
    assert!(value["protocolVersion"].is_null());

    let (status, body) = request(
        port,
        "GET",
        "/api/mcp/servers/web/events",
        Some(&admin),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["status"], "ready");

    shutdown.store(true, Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&dir);
}
