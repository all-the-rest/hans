//! Apply-path tests for #93 proposals: exactly-once, idempotent repeats and
//! the per-resource trail. Drift/error mapping lives in
//! `mcp_proposal_confirm_tests.rs`.

use super::test_support::*;
use super::*;
use serde_json::json;

#[test]
fn approve_applies_exactly_once_and_repeats_are_idempotent() {
    let (app, path) = fixture("approve");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "operator", "action": "create", "name": "search",
               "url": "https://mcp.example.com/mcp", "description": "docs"}),
    )
    .unwrap();
    let first = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(first.status, 200, "{:?}", first.body);
    assert_eq!(first.body["status"], "applied");
    let second = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(second.status, 200);
    assert_eq!(second.body["status"], "applied");
    let root: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(root["mcp"]["servers"].as_array().unwrap().len(), 1);
    assert_eq!(root["mcp"]["agents"]["general"], json!(["search"]));
    assert_eq!(
        app.mcp
            .server_names()
            .iter()
            .filter(|name| *name == "search")
            .count(),
        1
    );
    // The repeat never re-applied: one per-resource row, one approve row.
    assert_eq!(audit_count(&app, "mcp.server.create"), 1);
    assert_eq!(audit_count(&app, "mcp.config_proposal.approve"), 1);
}

#[test]
fn deny_is_a_no_op() {
    let (app, path) = fixture("deny");
    let before = std::fs::read_to_string(&path).unwrap();
    let (id, _) = propose(
        &app,
        "alice",
        json!({"target": "operator", "action": "create", "name": "search",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    let denied = route(
        &app,
        "POST",
        &format!("{BASE}/{id}/deny"),
        json!({}),
        "alice",
    );
    assert_eq!(denied.status, 200);
    assert_eq!(denied.body["status"], "denied");
    assert!(app.mcp.server_config("search").is_none());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    // A second deny finds nothing: the entry is gone.
    assert_eq!(
        route(
            &app,
            "POST",
            &format!("{BASE}/{id}/deny"),
            json!({}),
            "alice"
        )
        .status,
        404
    );
}

#[test]
fn applied_repeat_past_ttl_is_idempotent_but_wrong_hash_is_409() {
    let (app, _dir) = fixture("applied-repeat");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    let hash = hash_of(&view);
    assert_eq!(approve_route(&app, &id, &hash).status, 200);
    // Past the TTL the applied state still wins over expiry ...
    app.agent
        .mcp_proposals()
        .force_expire_at(&id, crate::db::now_ms() - 1_000);
    let wrong = approve_route(&app, &id, &"0".repeat(64));
    assert_eq!(wrong.status, 409, "{:?}", wrong.body);
    let repeat = approve_route(&app, &id, &hash);
    assert_eq!(repeat.status, 200, "{:?}", repeat.body);
    assert_eq!(repeat.body["status"], "applied");
    // ... and once TTL + grace are over the tombstone is reaped: 404.
    app.agent.mcp_proposals().force_expire_at(
        &id,
        crate::db::now_ms()
            - crate::mcp_proposals::PROPOSAL_TTL_MS
            - crate::mcp_proposals::PROPOSAL_GRACE_MS
            - 1_000,
    );
    assert_eq!(approve_route(&app, &id, &hash).status, 404);
}

#[test]
fn applied_proposals_write_the_per_resource_trail() {
    let (app, _dir) = fixture("trail");
    let sub = app.events.subscribe("alice", None);
    let mut ids: Vec<(String, String)> = Vec::new();
    let mut confirmed = |app: &App, args: Value| {
        let (id, view) = propose(app, "alice", args).unwrap();
        let reply = approve_route(app, &id, &hash_of(&view));
        assert_eq!(reply.status, 200, "{:?}", reply.body);
        ids.push((id, view["name"].as_str().unwrap().to_string()));
    };
    confirmed(
        &app,
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    );
    confirmed(
        &app,
        json!({"target": "user", "action": "update", "name": "mine", "enabled": false}),
    );
    confirmed(
        &app,
        json!({"target": "user", "action": "delete", "name": "mine"}),
    );
    confirmed(
        &app,
        json!({"target": "operator", "action": "create", "name": "shared",
               "url": "https://mcp.example.com/mcp"}),
    );
    confirmed(
        &app,
        json!({"target": "operator", "action": "delete", "name": "shared"}),
    );

    let audit = app.store.list_audit(1000).unwrap();
    let actions: Vec<&str> = audit.iter().map(|entry| entry.action.as_str()).collect();
    for expected in [
        "mcp.user_server.create",
        "mcp.user_server.update",
        "mcp.user_server.delete",
        "mcp.server.create",
        "mcp.server.delete",
    ] {
        assert!(
            actions.contains(&expected),
            "missing {expected}: {actions:?}"
        );
        assert_eq!(
            actions.iter().filter(|action| **action == expected).count(),
            1,
            "duplicate {expected}: {actions:?}"
        );
    }
    // Approve rows attribute the change to the server name, never a value.
    for (id, name) in &ids {
        assert!(
            audit
                .iter()
                .any(|entry| entry.action == "mcp.config_proposal.approve"
                    && entry.detail == format!("{id}:{name}:applied")),
            "missing named approve row for {id}: {:?}",
            audit.iter().map(|entry| &entry.detail).collect::<Vec<_>>()
        );
    }
    let text = audit_text(&app);
    assert!(!text.contains("mcp.example.com"), "{text}");

    let mut trail = Vec::new();
    while let Ok(event) = sub.rx.try_recv() {
        let event = event.as_ref();
        if event["type"] != "mcp.user_server" {
            continue;
        }
        let data = event["data"].as_object().unwrap();
        let mut keys: Vec<&str> = data.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["action", "name", "status"], "{event}");
        assert_eq!(data["name"], "mine");
        trail.push(data["action"].as_str().unwrap().to_string());
    }
    assert_eq!(trail, ["created", "updated", "deleted"]);
}
