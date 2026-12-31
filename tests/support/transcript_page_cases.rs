#[test]
fn transcript_page_empty_session_has_terminal_cursor() {
    let s = start("page-empty", on(false, false));
    let a = basic("alice");
    let id = create(s.port, &a, "empty");
    let url = format!("/api/sessions/{id}/messages");
    for query in ["", "?limit=1", "?limit=100"] {
        let (status, body) = req!(s, "GET", format!("{url}{query}"), a);
        assert_eq!(status, 200);
        assert_eq!(json_body(&body), json!({"messages": [], "nextBefore": null}));
    }
}

#[test]
fn transcript_page_seeks_turns_with_stable_opaque_cursors_and_share_policy() {
    let s = start("page", on(true, true));
    let alice = basic("alice");
    let bob = basic("bob");
    let carol = basic("carol");
    let id = create(s.port, &alice, "large");
    let other = create(s.port, &alice, "other");
    let add = |session: &str, role: &str, content: &str| {
        s.store
            .add_message(
                session,
                "alice",
                NewMessage {
                    role,
                    content,
                    ..Default::default()
                },
            )
            .unwrap()
            .id
    };
    let prefix = add(&id, "note", "prefix");
    let foreign = add(&other, "user", "other");
    let mut ids = vec![prefix];
    for _ in 0..511 {
        ids.push(add(&id, "user", "q"));
        ids.push(add(&id, "assistant", "a"));
    }
    let last = *ids.last().unwrap();
    let key = ids[ids.len() - 2];
    add(&id, "assistant_draft", "hidden");
    let url = format!("/api/sessions/{id}/messages");
    let read = |a: &str, q: &str| {
        let (status, b) = request(s.port, "GET", &format!("{url}{q}"), Some(a), None);
        (status, json_body(&b))
    };
    assert_eq!(
        json_body(&request(s.port, "GET", "/api/health", None, None).1)["transcriptPagination"],
        true
    );
    assert_eq!(
        json_body(&request(s.port, "GET", "/api/health", None, None).1)["sessionMetadata"],
        true
    );
    assert_eq!(request(s.port, "GET", &url, None, None).0, 401);
    assert_eq!(read(&bob, "?before=bad").0, 404);
    for invalid in [
        "limit=0",
        "limit=101",
        "limit=1&limit=2",
        "before=0",
        "before=-1",
        "before=001",
        "before=99a",
    ] {
        assert_eq!(read(&alice, &format!("?{invalid}")).0, 400);
        assert_eq!(read(&bob, &format!("?{invalid}")).0, 404);
    }
    for invalid in [foreign, last] {
        assert_eq!(read(&alice, &format!("?before={invalid}")).0, 400);
    }
    assert_eq!(
        read(&alice, "").1["messages"].as_array().unwrap().len(),
        100
    );
    assert_eq!(grant(s.port, &alice, &id, "bob").0, 200);
    assert_eq!(
        public_toggle(s.port, &alice, &id, r#"{"public":true}"#).0,
        200
    );
    assert_eq!(read(&bob, "?before=bad").0, 400);
    assert_eq!(read(&carol, "?before=bad").0, 400);
    let (status, page) = read(&bob, "?limit=1");
    assert_eq!(status, 200);
    assert_eq!(page["messages"][1]["id"], last);
    assert_eq!(page["nextBefore"], key.to_string());
    assert_eq!(read(&carol, "?limit=1").1, page);
    add(&id, "user", "new concurrent append");
    let mut seen = vec![key, last];
    let mut before = Some(key.to_string());
    while let Some(c) = before {
        let (status, p) = read(&bob, &format!("?before={c}&limit=100"));
        assert_eq!(status, 200);
        let mut olds: Vec<_> = p["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["id"].as_i64().unwrap())
            .collect();
        olds.append(&mut seen);
        seen = olds;
        before = p["nextBefore"].as_str().map(str::to_owned);
    }
    assert_eq!(seen, ids);
    assert_eq!(
        json_body(&req!(s, "GET", format!("/api/sessions/{id}"), alice).1)["messages"]
            .as_array()
            .unwrap()
            .len(),
        1000
    );
}
#[test]
fn transcript_page_caps_wire_bytes_without_splitting_or_silently_skipping_a_turn() {
    let s = start("page-budget", on(true, false));
    let a = basic("alice");
    let id = create(s.port, &a, "size");
    let add = |role: &str, content: &str| {
        s.store
            .add_message(
                &id,
                "alice",
                NewMessage {
                    role,
                    content,
                    ..Default::default()
                },
            )
            .unwrap()
            .id
    };
    add("user", &"x".repeat(2200000));
    let middle = add("user", &"b".repeat(600000));
    let newest = add("user", &"c".repeat(600000));
    let get = |q: &str| req!(s, "GET", format!("/api/sessions/{id}/messages{q}"), a);
    let (status, b) = get("");
    assert_eq!(status, 200);
    assert!(b.len() <= 2 * 1024 * 1024);
    assert_eq!(json_body(&b)["nextBefore"], newest.to_string());
    let (status, b) = get(&format!("?before={newest}"));
    assert_eq!(status, 200);
    assert_eq!(json_body(&b)["nextBefore"], middle.to_string());
    let (status, b) = get(&format!("?before={middle}"));
    assert_eq!(status, 413);
    assert_eq!(json_body(&b)["_tag"], "PayloadTooLarge");
}
#[test]
fn transcript_page_shared_redaction_and_inherited_grant_revocation() {
    let s = start("page-grant", on(true, false));
    let a = basic("alice");
    let b = basic("bob");
    let id = create(s.port, &a, "parent");
    let child = s
        .store
        .create_agent_session("alice", "sub", "build", Some(&id))
        .unwrap()
        .id;
    let add = |msg: NewMessage<'_>| s.store.add_message(&child, "alice", msg).unwrap();
    add(NewMessage {
        role: "user",
        content: "share this",
        metadata: Some(&json!({"runPins":{"debug":"private-run"}})),
        ..Default::default()
    });
    add(NewMessage {
        role: "assistant",
        tool_calls: Some(&[hans::db::ToolCall {
            id: "private-call".into(),
            name: "find_capabilities".into(),
            arguments: json!({"query":"private-query"}),
        }]),
        ..Default::default()
    });
    // An older unnamed result with an intervening user message should fail closed too.
    add(NewMessage {
        role: "user",
        content: "turn two",
        ..Default::default()
    });
    add(NewMessage {
        role: "tool",
        tool_call_id: Some("private-call"),
        content: "hidden tool content",
        ..Default::default()
    });
    let url = format!("/api/sessions/{child}/messages");
    assert_eq!(grant(s.port, &a, &id, "bob").0, 200);
    let (rc, full) = req!(s, "GET", url, b);
    assert_eq!(rc, 200);
    for secret in ["private-run", "private-query", "hidden tool content"] {
        assert!(!full.contains(secret));
        assert!(req!(s, "GET", url, a).1.contains(secret))
    }
    assert!(full.contains("share this"));
    s.store.revoke_share(&id, "alice", "bob").unwrap();
    assert_eq!(req!(s, "GET", url, b).0, 404);
}
#[test]
fn transcript_page_oversized_row_count_is_not_split() {
    let s = start("page-rows", on(false, false));
    let a = basic("alice");
    let id = create(s.port, &a, "giant turn");
    let add = |role| {
        s.store
            .add_message(
                &id,
                "alice",
                NewMessage {
                    role,
                    content: "",
                    ..Default::default()
                },
            )
            .unwrap()
    };
    add("user");
    for _ in 0..1024 {
        add("assistant");
    }
    let newest = add("user").id;
    let url = format!("/api/sessions/{id}/messages");
    let (status, b) = req!(s, "GET", url, a);
    assert_eq!(status, 200);
    assert_eq!(json_body(&b)["nextBefore"], newest.to_string());
    assert_eq!(req!(s, "GET", format!("{url}?before={newest}"), a).0, 413);
}

#[test]
fn session_metadata_matches_authorized_detail_without_reading_history() {
    let s = start_with("metadata", on(true, true), json!({"example": {"enabled": true}}));
    let alice = basic("alice");
    let bob = basic("bob");
    let carol = basic("carol");
    let id = create(s.port, &alice, "metadata title");
    assert_eq!(say(s.port, &alice, &id, "private history"), 200);
    assert_eq!(command(s.port, &alice, &id, "goal", "shared objective"), 200);
    assert_eq!(command(s.port, &alice, &id, "example", "hello"), 200);
    let path = format!("/api/sessions/{id}");
    let metadata_path = format!("{path}/metadata");
    assert_eq!(request(s.port, "GET", &metadata_path, None, None).0, 401);
    assert_eq!(req!(s, "GET", metadata_path, bob).0, 404);
    assert_eq!(grant(s.port, &alice, &id, "bob").0, 200);
    assert_eq!(public_toggle(s.port, &alice, &id, r#"{"public":true}"#).0, 200);
    for reader in [&alice, &bob, &carol] {
        let (status, body) = req!(s, "GET", metadata_path, reader);
        assert_eq!(status, 200);
        let mut detail = json_body(&req!(s, "GET", path, reader).1);
        assert!(detail.as_object_mut().unwrap().remove("messages").is_some());
        assert_eq!(json_body(&body), detail);
        assert!(!body.contains("private history"));
        assert_eq!(detail["goal"]["text"], "shared objective");
        assert_eq!(detail.get("example").is_some(), reader == &alice);
    }
    assert_eq!(public_toggle(s.port, &alice, &id, r#"{"public":false}"#).0, 200);
    s.store.revoke_share(&id, "alice", "bob").unwrap();
    assert_eq!(req!(s, "GET", metadata_path, bob).0, 404);
    assert_eq!(req!(s, "GET", metadata_path, carol).0, 404);
    s.store.add_message(&id, "alice", NewMessage {
        role: "user", content: &"x".repeat(2200000), ..Default::default()
    }).unwrap();
    assert_eq!(req!(s, "GET", format!("{path}/messages"), alice).0, 413);
    let (status, body) = req!(s, "GET", metadata_path, alice);
    assert_eq!(status, 200);
    assert!(json_body(&body).get("messages").is_none());
    assert!(body.len() < 10000);
}

#[test]
fn non_owner_transcript_projections_strip_asset_metadata() {
    let s = start("asset-privacy", on(true, true));
    let alice = basic("alice");
    let bob = basic("bob");
    let carol = basic("carol");
    let id = create(s.port, &alice, "asset privacy");
    let assets = json!([{"id": "0123456789abcdef0123456789abcdef", "label": "private-photo.png",
        "digest": "deadbeef", "byteLen": 4096, "mode": "vision"}]);
    let metadata = json!({"assets": assets, "status": "completed"});
    s.store.add_message(&id, "alice", NewMessage {
        role: "user", content: "shared question", metadata: Some(&metadata), ..Default::default()
    }).unwrap();
    s.store.add_message(&id, "alice", NewMessage {
        role: "assistant", content: "shared answer", ..Default::default()
    }).unwrap();
    let page_url = format!("/api/sessions/{id}/messages?limit=20");
    let detail_url = format!("/api/sessions/{id}");
    // Owner positive control on both the paged and detail transcript routes.
    for path in [&page_url, &detail_url] {
        let (status, body) = req!(s, "GET", path, alice);
        assert_eq!(status, 200);
        assert_eq!(json_body(&body)["messages"][0]["metadata"]["assets"], assets);
    }
    assert_eq!(grant(s.port, &alice, &id, "bob").0, 200);
    assert_eq!(public_toggle(s.port, &alice, &id, r#"{"public":true}"#).0, 200);
    for reader in [&bob, &carol] {
        for path in [&page_url, &detail_url] {
            let (status, body) = req!(s, "GET", path, reader);
            assert_eq!(status, 200);
            let rows = json_body(&body)["messages"].as_array().unwrap().clone();
            assert_eq!(rows[0]["content"], "shared question");
            assert_eq!(rows[1]["content"], "shared answer");
            assert!(rows[0]["metadata"].get("assets").is_none(), "{path}");
            assert_eq!(rows[0]["metadata"]["status"], "completed");
            assert!(!body.contains("private-photo.png"));
            assert!(!body.contains("deadbeef"));
        }
    }
}
