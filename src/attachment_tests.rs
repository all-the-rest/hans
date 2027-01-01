use super::*;

fn setup(ttl: u64) -> (Arc<AttachmentRegistry>, Arc<EventBus>) {
    let bus = Arc::new(EventBus::new());
    (Arc::new(AttachmentRegistry::new(bus.clone(), ttl)), bus)
}

fn event_types(bus: &EventBus, owner: &str, since: u64) -> Vec<Value> {
    let sub = bus.subscribe(owner, Some(since));
    let mut out = Vec::new();
    while let Ok(event) = sub.rx.try_recv() {
        out.push(event.as_ref().clone());
    }
    out
}

fn next_control(sub: &crate::events::Subscription) -> Value {
    loop {
        let event = sub.rx.recv_timeout(Duration::from_secs(2)).unwrap();
        if event["type"] == "attachment.control" {
            return event.as_ref().clone();
        }
    }
}

#[test]
fn remove_owner_forgets_attachments_and_sequence() {
    let (registry, _) = setup(300);
    registry
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    registry
        .attach("bob", "ses_1", "browser", 4, json!({}))
        .unwrap();
    registry.remove_owner("alice");
    assert!(registry.list("alice", "ses_1").is_empty());
    assert_eq!(registry.list("bob", "ses_1").len(), 1);
    let again = registry
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    assert_eq!(again.seq, 1, "a re-created name starts a fresh sequence");
}

#[test]
fn attach_list_require_and_owner_isolation() {
    let (registry, _) = setup(300);
    let first = registry
        .attach(
            "alice",
            "ses_1",
            "browser",
            4,
            json!({"secret": "cap-marker"}),
        )
        .unwrap();
    assert!(first.attachment_id.starts_with("att_"));
    assert_eq!(first.seq, 1);
    let list = registry.list("alice", "ses_1");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, first.attachment_id);
    assert_eq!(list[0].surface, "browser");
    assert!(list[0].connected);
    // Foreign owner and foreign session see nothing and cannot use it.
    assert!(registry.list("bob", "ses_1").is_empty());
    assert!(registry.list("alice", "ses_2").is_empty());
    assert_eq!(
        registry
            .detach("bob", "ses_1", &first.attachment_id)
            .unwrap_err(),
        AttachmentError::NotFound
    );
    assert!(registry
        .submit_result("bob", "ses_1", &first.attachment_id, "atr_x", Ok(json!({})))
        .is_err());
    // Same session id string for another owner is a separate key.
    let bob = registry
        .attach("bob", "ses_1", "browser", 4, json!({}))
        .unwrap();
    assert_ne!(bob.attachment_id, first.attachment_id);
    assert!(registry
        .require_attachment("alice", "ses_1", "browser")
        .is_ok());
    assert!(registry
        .require_attachment("bob", "ses_1", "browser")
        .is_ok());
    assert!(registry
        .require_attachment("alice", "ses_2", "browser")
        .is_err());
    // Invalid inputs are hard errors.
    for (surface, version, caps) in [
        ("", 4, json!({})),
        ("bad space", 4, json!({})),
        ("x".repeat(65).as_str(), 4, json!({})),
        ("browser", 0, json!({})),
        ("browser", 101, json!({})),
        ("browser", 4, json!("not-object")),
        ("browser", 4, json!({"big": "x".repeat(5000)})),
    ] {
        assert!(registry
            .attach("alice", "ses_1", surface, version, caps)
            .is_err());
    }
}

#[test]
fn replace_invalidates_old_and_fails_pending() {
    let (registry, bus) = setup(300);
    let first = registry
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    let old_id = first.attachment_id.clone();
    // A live-only subscription must be in place before the worker can publish.
    let sub = bus.subscribe("alice", None);
    let runner = {
        let registry = registry.clone();
        std::thread::spawn(move || {
            registry.request(
                "alice",
                "ses_1",
                "browser",
                "browser_open",
                &json!({"url": "https://secret.invalid/args-marker"}),
                Duration::from_secs(5),
            )
        })
    };
    // Wait for the pending command to be queued (control event).
    let control = next_control(&sub);
    assert_eq!(control["type"], "attachment.control");
    let request_id = control["data"]["requestId"].as_str().unwrap().to_string();
    let second = registry
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    assert_eq!(second.replaced.as_deref(), Some(old_id.as_str()));
    let rejected = runner.join().unwrap();
    assert_eq!(rejected.unwrap_err(), ERR_ATTACHMENT_REPLACED);
    // Old token cannot command or result; new token works.
    assert_eq!(
        registry
            .poll_command("alice", "ses_1", &old_id, Duration::from_millis(10))
            .unwrap_err(),
        AttachmentError::NotFound
    );
    assert_eq!(
        registry
            .submit_result(
                "alice",
                "ses_1",
                &old_id,
                &request_id,
                Ok(json!({"leak": "result-marker"}))
            )
            .unwrap_err(),
        AttachmentError::NotFound
    );
    assert_eq!(
        registry
            .require_attachment("alice", "ses_1", "browser")
            .unwrap()
            .id,
        second.attachment_id
    );
    // Event mentions IDs/status only, never arguments/urls/capabilities.
    let events = event_types(&bus, "alice", 0);
    assert!(events.iter().any(|e| e["type"] == "attachment.replaced"));
    let text = serde_json::to_string(&events).unwrap();
    assert!(!text.contains("args-marker"));
    assert!(!text.contains("secret.invalid"));
    assert!(!text.contains("result-marker"));
    let replaced_event = events
        .iter()
        .find(|e| e["type"] == "attachment.replaced")
        .unwrap();
    assert_eq!(
        replaced_event["data"]["replacedAttachmentId"],
        old_id.as_str()
    );
    assert_eq!(
        replaced_event["data"]["attachmentId"],
        second.attachment_id.as_str()
    );
}

#[test]
fn command_result_roundtrip_at_most_once_and_caps() {
    let (registry, bus) = setup(300);
    let attach = registry
        .attach(
            "alice",
            "ses_1",
            "browser",
            4,
            json!({"token": "cap-secret"}),
        )
        .unwrap();
    let id = attach.attachment_id.clone();
    let args_marker = "args-secret-marker";
    let result_marker = "result-secret-marker";
    let runner = {
        let registry = registry.clone();
        std::thread::spawn(move || {
            registry.request(
                "alice",
                "ses_1",
                "browser",
                "browser_click",
                &json!({"url": format!("https://user:pass@example.invalid/{args_marker}")}),
                Duration::from_secs(5),
            )
        })
    };
    let command = loop {
        match registry
            .poll_command("alice", "ses_1", &id, Duration::from_millis(500))
            .unwrap()
        {
            Some(command) => break command,
            None => continue,
        }
    };
    assert!(command["requestID"].as_str().unwrap().starts_with("atr_"));
    assert_eq!(command["tool"], "browser_click");
    assert!(command["args"]
        .to_string()
        .contains("https://user:pass@example.invalid"));
    // Delivered at most once: another poll does not replay it.
    assert_eq!(
        registry
            .poll_command("alice", "ses_1", &id, Duration::from_millis(20))
            .unwrap(),
        None
    );
    // Wrong request id rejected.
    assert_eq!(
        registry
            .submit_result("alice", "ses_1", &id, "atr_wrong", Ok(json!({"x": 1})))
            .unwrap_err(),
        AttachmentError::NotFound
    );
    let request_id = command["requestID"].as_str().unwrap().to_string();
    // Oversized result rejected and stays pending.
    assert_eq!(
        registry
            .submit_result(
                "alice",
                "ses_1",
                &id,
                &request_id,
                Ok(json!({"big": "x".repeat(MAX_RESULT_BYTES + 1)}))
            )
            .unwrap_err(),
        AttachmentError::PayloadTooLarge
    );
    registry
        .submit_result(
            "alice",
            "ses_1",
            &id,
            &request_id,
            Ok(json!({"text": result_marker, "n": 7})),
        )
        .unwrap();
    let result = runner.join().unwrap().unwrap();
    assert_eq!(result["text"], result_marker);
    assert_eq!(result["n"], 7);
    // Retry after result is rejected (no replay).
    assert_eq!(
        registry
            .submit_result("alice", "ses_1", &id, &request_id, Ok(json!({})))
            .unwrap_err(),
        AttachmentError::NotFound
    );
    // Events never carry arguments, result, URL or credentials.
    let sub = bus.subscribe("alice", Some(0));
    let mut events = Vec::new();
    while let Ok(event) = sub.rx.try_recv() {
        events.push(event.as_ref().clone());
    }
    assert!(events.iter().any(|e| e["type"] == "attachment.control"));
    let text = serde_json::to_string(&events).unwrap();
    for marker in [
        args_marker,
        result_marker,
        "https://",
        "user:pass",
        "cap-secret",
        "browser_click",
    ] {
        assert!(!text.contains(marker), "event leaked {marker}: {text}");
    }
}

#[test]
fn timeout_detach_disconnect_and_old_token_fail_without_replay() {
    let (registry, bus) = setup(300);
    let attach = registry
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    let id = attach.attachment_id.clone();
    let sub = bus.subscribe("alice", None);
    // Timeout fails pending and removes the command queue entry.
    let timed_out = registry.request(
        "alice",
        "ses_1",
        "browser",
        "browser_open",
        &json!({}),
        Duration::from_millis(40),
    );
    assert_eq!(timed_out.unwrap_err(), "attachment command timed out");
    let control = next_control(&sub);
    let timed_out_id = control["data"]["requestId"].as_str().unwrap().to_string();
    assert_eq!(
        registry
            .poll_command("alice", "ses_1", &id, Duration::from_millis(20))
            .unwrap(),
        None
    );
    assert_eq!(
        registry
            .submit_result("alice", "ses_1", &id, &timed_out_id, Ok(json!({})))
            .unwrap_err(),
        AttachmentError::NotFound
    );

    // Detach fails a pending request and old token is dead.
    let runner = {
        let registry = registry.clone();
        std::thread::spawn(move || {
            registry.request(
                "alice",
                "ses_1",
                "browser",
                "browser_open",
                &json!({}),
                Duration::from_secs(5),
            )
        })
    };
    let control = next_control(&sub);
    let detach_request = control["data"]["requestId"].as_str().unwrap().to_string();
    registry.detach("alice", "ses_1", &id).unwrap();
    assert_eq!(runner.join().unwrap().unwrap_err(), ERR_ATTACHMENT_DETACHED);
    assert_eq!(
        registry
            .poll_command("alice", "ses_1", &id, Duration::from_millis(10))
            .unwrap_err(),
        AttachmentError::NotFound
    );
    assert_eq!(
        registry
            .submit_result("alice", "ses_1", &id, &detach_request, Ok(json!({})))
            .unwrap_err(),
        AttachmentError::NotFound
    );
    assert_eq!(
        registry.detach("alice", "ses_1", &id).unwrap_err(),
        AttachmentError::NotFound
    );
    assert!(registry.list("alice", "ses_1").is_empty());

    // Disconnect fails pending immediately; after grace sweep detaches.
    let second = registry
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    let id2 = second.attachment_id.clone();
    let runner = {
        let registry = registry.clone();
        std::thread::spawn(move || {
            registry.request(
                "alice",
                "ses_1",
                "browser",
                "browser_open",
                &json!({}),
                Duration::from_secs(5),
            )
        })
    };
    let control = next_control(&sub);
    let disconnect_request = control["data"]["requestId"].as_str().unwrap().to_string();
    registry.disconnect("alice", "ses_1", &id2).unwrap();
    assert_eq!(
        runner.join().unwrap().unwrap_err(),
        ERR_ATTACHMENT_DISCONNECTED
    );
    assert!(registry
        .require_attachment("alice", "ses_1", "browser")
        .is_err());
    assert_eq!(
        registry
            .poll_command("alice", "ses_1", &id2, Duration::from_millis(10))
            .unwrap_err(),
        AttachmentError::NotFound
    );
    assert_eq!(
        registry
            .submit_result("alice", "ses_1", &id2, &disconnect_request, Ok(json!({})))
            .unwrap_err(),
        AttachmentError::NotFound
    );
    assert!(!registry.list("alice", "ses_1")[0].connected);
    let now = registry.list("alice", "ses_1")[0].last_seen;
    assert_eq!(registry.reap_at(now + DISCONNECT_GRACE_MS - 1), 0);
    assert_eq!(registry.reap_at(now + DISCONNECT_GRACE_MS), 1);
    assert!(registry.list("alice", "ses_1").is_empty());
}

#[test]
fn idle_ttl_expires_lazily_and_attachment_lookup_fails_closed() {
    let (registry, bus) = setup(300);
    // Visible-surface routes require an active attachment of the same
    // owner/session; headless agent tools do not consult this registry.
    assert!(registry
        .require_attachment("alice", "ses_1", "browser")
        .is_err());
    let attach = registry
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    assert!(registry
        .require_attachment("alice", "ses_1", "browser")
        .is_ok());
    // Same owner but different session, or different owner, fail closed.
    assert!(registry
        .require_attachment("alice", "ses_other", "browser")
        .is_err());
    assert!(registry
        .require_attachment("bob", "ses_1", "browser")
        .is_err());
    // TTL expiry triggers on an operation and emits detached reason idle.
    let last_seen = registry.list("alice", "ses_1")[0].last_seen;
    assert_eq!(registry.reap_at(last_seen + 299_999), 0);
    assert_eq!(registry.reap_at(last_seen + 300_000), 1);
    assert!(registry
        .require_attachment("alice", "ses_1", "browser")
        .is_err());
    assert_eq!(
        registry
            .detach("alice", "ses_1", &attach.attachment_id)
            .unwrap_err(),
        AttachmentError::NotFound
    );
    let sub = bus.subscribe("alice", Some(0));
    let mut events = Vec::new();
    while let Ok(event) = sub.rx.try_recv() {
        events.push(event.as_ref().clone());
    }
    let detached = events
        .iter()
        .find(|e| e["type"] == "attachment.detached")
        .unwrap();
    assert_eq!(detached["data"]["reason"], "idle");
    assert_eq!(
        detached["data"]["attachmentId"],
        attach.attachment_id.as_str()
    );
}

#[test]
fn csprng_identifiers_and_full_queue_depth() {
    let (registry, _bus) = setup(300);
    let first = registry
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    let second = registry
        .attach("alice", "ses_2", "browser", 4, json!({}))
        .unwrap();
    for id in [&first.attachment_id, &second.attachment_id] {
        assert!(id.starts_with("att_"));
        assert_eq!(id.len(), 4 + 24, "att ids use 96-bit random hex: {id}");
        assert!(id[4..].chars().all(|c| c.is_ascii_hexdigit()));
    }
    assert_ne!(first.attachment_id, second.attachment_id);

    let (registry, bus) = setup(300);
    let attach = registry
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    let id = attach.attachment_id.clone();
    let sub = bus.subscribe("alice", None);
    let mut threads = Vec::new();
    for _ in 0..MAX_QUEUE_DEPTH {
        let registry = registry.clone();
        threads.push(std::thread::spawn(move || {
            registry.request(
                "alice",
                "ses_1",
                "browser",
                "browser_open",
                &json!({}),
                Duration::from_secs(5),
            )
        }));
    }
    let mut request_ids = std::collections::HashSet::new();
    for _ in 0..MAX_QUEUE_DEPTH {
        let control = next_control(&sub);
        let request_id = control["data"]["requestId"].as_str().unwrap().to_string();
        assert!(request_id.starts_with("atr_"));
        assert_eq!(request_id.len(), 4 + 24);
        assert!(request_id[4..].chars().all(|c| c.is_ascii_hexdigit()));
        request_ids.insert(request_id);
    }
    assert_eq!(request_ids.len(), MAX_QUEUE_DEPTH);
    assert_eq!(
        registry
            .request(
                "alice",
                "ses_1",
                "browser",
                "browser_open",
                &json!({}),
                Duration::from_millis(50),
            )
            .unwrap_err(),
        "attachment command queue is full"
    );
    registry.detach("alice", "ses_1", &id).unwrap();
    for thread in threads {
        assert_eq!(thread.join().unwrap().unwrap_err(), ERR_ATTACHMENT_DETACHED);
    }
}

#[test]
fn viewer_coexists_with_controller_and_never_replaces_it() {
    let (registry, bus) = setup(300);
    let controller = registry
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    let viewer = registry
        .attach_with_role(
            "alice",
            "ses_1",
            "browser",
            4,
            json!({}),
            AttachmentRole::Viewer,
        )
        .unwrap();
    assert_eq!(viewer.role, AttachmentRole::Viewer);
    assert!(viewer.replaced.is_none());
    assert_eq!(registry.list("alice", "ses_1").len(), 2);

    let active = registry
        .require_attachment("alice", "ses_1", "browser")
        .unwrap();
    assert_eq!(active.id, controller.attachment_id);
    assert_eq!(active.role, AttachmentRole::Controller);
    // The controller is the preferred single capture source.
    assert_eq!(
        registry.active_browser(),
        vec![(
            "alice".to_string(),
            "ses_1".to_string(),
            controller.attachment_id.clone()
        )]
    );

    let events = event_types(&bus, "alice", 0);
    assert!(events
        .iter()
        .all(|event| event["type"] != "attachment.replaced"));
    let attached: Vec<_> = events
        .iter()
        .filter(|event| event["type"] == "attachment.attached")
        .collect();
    assert_eq!(attached.len(), 2);
    assert!(attached
        .iter()
        .any(|event| event["data"]["role"] == "viewer"));
}

#[test]
fn detaching_the_controller_leaves_the_viewer_connected() {
    let (registry, _) = setup(300);
    let controller = registry
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    let viewer = registry
        .attach_with_role(
            "alice",
            "ses_1",
            "browser",
            4,
            json!({}),
            AttachmentRole::Viewer,
        )
        .unwrap();
    registry
        .detach("alice", "ses_1", &controller.attachment_id)
        .unwrap();
    assert!(registry
        .require_attachment("alice", "ses_1", "browser")
        .is_err());
    let view = registry
        .require_view_attachment("alice", "ses_1", "browser")
        .unwrap();
    assert_eq!(view.id, viewer.attachment_id);
    assert_eq!(view.role, AttachmentRole::Viewer);
    assert_eq!(
        registry.active_browser(),
        vec![(
            "alice".to_string(),
            "ses_1".to_string(),
            viewer.attachment_id.clone()
        )]
    );
}

#[test]
fn replacing_the_controller_keeps_viewers() {
    let (registry, _) = setup(300);
    let first = registry
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    let viewer = registry
        .attach_with_role(
            "alice",
            "ses_1",
            "browser",
            4,
            json!({}),
            AttachmentRole::Viewer,
        )
        .unwrap();
    let second = registry
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    assert_eq!(second.replaced, Some(first.attachment_id.clone()));
    assert_eq!(
        registry
            .require_attachment("alice", "ses_1", "browser")
            .unwrap()
            .id,
        second.attachment_id
    );
    let ids: Vec<String> = registry
        .list("alice", "ses_1")
        .into_iter()
        .map(|summary| summary.id)
        .collect();
    assert!(ids.contains(&viewer.attachment_id));
    assert!(!ids.contains(&first.attachment_id));
}

#[test]
fn viewer_and_owner_caps_are_enforced() {
    let (registry, _) = setup(300);
    registry
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    for _ in 0..MAX_VIEWERS_PER_KEY {
        registry
            .attach_with_role(
                "alice",
                "ses_1",
                "browser",
                4,
                json!({}),
                AttachmentRole::Viewer,
            )
            .unwrap();
    }
    assert_eq!(
        registry
            .attach_with_role(
                "alice",
                "ses_1",
                "browser",
                4,
                json!({}),
                AttachmentRole::Viewer,
            )
            .unwrap_err(),
        AttachmentError::LimitReached
    );
    // Per-owner cap covers controllers and viewers across sessions.
    let mut total = MAX_VIEWERS_PER_KEY + 1; // one controller plus its viewers
    for index in 2..=MAX_ATTACHMENTS_PER_OWNER {
        let session = format!("ses_{index}");
        let result = registry.attach_with_role(
            "alice",
            &session,
            "browser",
            4,
            json!({}),
            AttachmentRole::Viewer,
        );
        if total < MAX_ATTACHMENTS_PER_OWNER {
            result.unwrap();
            total += 1;
        } else {
            assert_eq!(result.unwrap_err(), AttachmentError::LimitReached);
        }
    }
}

#[test]
fn there_is_no_global_cap_between_owners() {
    let (registry, _) = setup(300);
    // Formerly a global cap of 64 stopped the 65th attachment across owners,
    // so two accounts could block everyone else (hans#156).
    for owner in 0..2 {
        for index in 0..33 {
            registry
                .attach(
                    &format!("user{owner}"),
                    &format!("ses_{index}"),
                    "browser",
                    4,
                    json!({}),
                )
                .unwrap();
        }
    }
    assert_eq!(registry.list("user1", "ses_32").len(), 1);
}

#[test]
fn owner_cap_is_128_attachments() {
    let (registry, _) = setup(300);
    // Pin the value, not just the constant: a regression to any value >= 33
    // would keep the other cap tests green.
    for index in 0..128 {
        registry
            .attach("user", &format!("ses_{index}"), "browser", 4, json!({}))
            .unwrap();
    }
    assert_eq!(
        registry.attach("user", "ses_128", "browser", 4, json!({})),
        Err(AttachmentError::LimitReached)
    );
}

#[test]
fn controller_reattach_at_the_owner_cap_replaces_instead_of_failing() {
    let (registry, _) = setup(300);
    // Fill the owner cap: one controller per fifth session, viewers elsewhere.
    for index in 0..MAX_ATTACHMENTS_PER_OWNER {
        let session = format!("ses_{index}");
        let role = if index % (MAX_VIEWERS_PER_KEY + 1) == 0 {
            AttachmentRole::Controller
        } else {
            AttachmentRole::Viewer
        };
        registry
            .attach_with_role("alice", &session, "browser", 4, json!({}), role)
            .unwrap();
    }
    assert_eq!(
        registry
            .attach_with_role(
                "alice",
                "ses_new",
                "browser",
                4,
                json!({}),
                AttachmentRole::Viewer,
            )
            .unwrap_err(),
        AttachmentError::LimitReached
    );
    // Re-attaching an existing controller is net zero and must succeed.
    let replaced = registry
        .attach("alice", "ses_0", "browser", 4, json!({}))
        .unwrap();
    assert!(replaced.replaced.is_some());
    assert_eq!(registry.list("alice", "ses_0").len(), 1);
}

#[test]
fn specific_attachment_lookup_keeps_every_viewer_reachable() {
    let (registry, _) = setup(300);
    let controller = registry
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    let viewer = registry
        .attach_with_role(
            "alice",
            "ses_1",
            "browser",
            4,
            json!({}),
            AttachmentRole::Viewer,
        )
        .unwrap();
    // The primary lookup prefers the controller, but a specific attachment
    // stays addressable with its own role (the live stream needs this).
    assert_eq!(
        registry
            .require_view_attachment("alice", "ses_1", "browser")
            .unwrap()
            .id,
        controller.attachment_id
    );
    let own = registry
        .require_owned_attachment("alice", "ses_1", "browser", &viewer.attachment_id)
        .unwrap();
    assert_eq!(own.role, AttachmentRole::Viewer);
    assert!(registry
        .require_owned_attachment("bob", "ses_1", "browser", &viewer.attachment_id)
        .is_err());
    assert!(registry
        .require_owned_attachment("alice", "ses_2", "browser", &viewer.attachment_id)
        .is_err());
    // Activity touches only the matching attachment.
    assert!(!registry.touch_attachment("bob", "ses_1", "browser", &viewer.attachment_id));
    assert!(registry.touch_attachment("alice", "ses_1", "browser", &viewer.attachment_id));
}
