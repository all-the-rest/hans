//! Confirmation edge cases for #93 proposals: event payloads, in-flight
//! contention, admin re-check, drift, transient store errors and partial
//! operator failures.

use super::test_support::*;
use super::*;
use crate::mcp_proposals::{content_hash, McpProposal, ProposalAction, ProposalTarget};
use crate::user_mcp_store::{NewUserServer, UserServerPatch};
use serde_json::json;

#[test]
fn approve_and_deny_publish_their_event_payload() {
    let (app, _) = fixture("event-payload");
    let sub = app.events.subscribe("alice", None);
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    assert_eq!(approve_route(&app, &id, &hash_of(&view)).status, 200);
    let (deny_id, _) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "other",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    assert_eq!(
        route(
            &app,
            "POST",
            &format!("{BASE}/{deny_id}/deny"),
            json!({}),
            "alice"
        )
        .status,
        200
    );
    let mut payloads = Vec::new();
    while let Ok(event) = sub.rx.try_recv() {
        if event["type"] == "mcp.config_proposal" {
            payloads.push(event["data"].clone());
        }
    }
    assert!(
        payloads.contains(&json!({"action": "approved", "id": id, "target": "user",
                                   "status": "applied"})),
        "{payloads:?}"
    );
    assert!(
        payloads.contains(&json!({"action": "denied", "id": deny_id, "target": "user",
                                   "status": "denied"})),
        "{payloads:?}"
    );
}

#[test]
fn in_flight_confirmation_is_409() {
    let (app, _) = fixture("in-flight");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    let hash = hash_of(&view);
    let now = crate::db::now_ms();
    assert!(matches!(
        app.agent.mcp_proposals().claim("alice", &id, &hash, now),
        Claim::Pending(_)
    ));
    let busy = approve_route(&app, &id, &hash);
    assert_eq!(busy.status, 409, "{:?}", busy.body);
    let deny = route(
        &app,
        "POST",
        &format!("{BASE}/{id}/deny"),
        json!({}),
        "alice",
    );
    assert_eq!(deny.status, 409, "{:?}", deny.body);
    app.agent.mcp_proposals().finish(&id, Finish::Retry);
}

#[test]
fn admin_required_at_approve() {
    let (app, path) = fixture("admin-approve");
    let before = std::fs::read_to_string(&path).unwrap();
    let now = crate::db::now_ms();
    let hash = content_hash(
        "bob",
        "ses_x",
        ProposalTarget::Operator,
        ProposalAction::Create,
        "shared",
        Some("https://mcp.example.com/mcp"),
        None,
        None,
    );
    app.agent
        .mcp_proposals()
        .propose(
            McpProposal::new(
                "prop_admin".to_string(),
                "bob".to_string(),
                "ses_x".to_string(),
                ProposalTarget::Operator,
                ProposalAction::Create,
                "shared".to_string(),
                Some("https://mcp.example.com/mcp".to_string()),
                None,
                None,
                vec![],
                None,
                hash.clone(),
                now,
            ),
            now,
        )
        .unwrap();
    let reply = route(
        &app,
        "POST",
        &format!("{BASE}/prop_admin/approve"),
        json!({"hash": hash}),
        "bob",
    );
    assert_eq!(reply.status, 403, "{:?}", reply.body);
    // Nothing was written and the proposal stays pending for an admin.
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    assert!(app
        .agent
        .mcp_proposals()
        .get("bob", "prop_admin", crate::db::now_ms())
        .is_some());
}

#[test]
fn operator_delete_applies() {
    let (app, _) = fixture("operator-delete");
    {
        let _guard = crate::admin_providers::config_write_guard();
        admin_create_locked(&app, "shared", "https://mcp.example.com/mcp", None);
    }
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "operator", "action": "delete", "name": "shared"}),
    )
    .unwrap();
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert!(app.mcp.server_config("shared").is_none());
    assert_eq!(audit_count(&app, "mcp.server.delete"), 1);
}

#[test]
fn operator_delete_of_a_recreated_server_is_409() {
    let (app, _) = fixture("operator-drift");
    {
        let _guard = crate::admin_providers::config_write_guard();
        admin_create_locked(&app, "shared", "https://mcp.example.com/mcp", None);
    }
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "operator", "action": "delete", "name": "shared"}),
    )
    .unwrap();
    {
        let _guard = crate::admin_providers::config_write_guard();
        crate::mcp_admin::delete_server_locked(&app, "shared").unwrap();
        admin_create_locked(&app, "shared", "https://other.example/mcp", None);
    }
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 409, "{:?}", reply.body);
    assert!(app.mcp.server_config("shared").is_some());
}

#[test]
fn operator_delete_with_a_missing_root_entry_is_a_clean_409() {
    let (app, path) = fixture("operator-root-missing");
    {
        let _guard = crate::admin_providers::config_write_guard();
        admin_create_locked(&app, "shared", "https://mcp.example.com/mcp", None);
    }
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "operator", "action": "delete", "name": "shared"}),
    )
    .unwrap();
    // Remove the entry from the file only: the runtime still knows the name,
    // the root does not. Must be a 409, never a 500 left pending.
    let mut root: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    root["mcp"]["servers"] = json!([]);
    std::fs::write(&path, serde_json::to_string(&root).unwrap()).unwrap();
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 409, "{:?}", reply.body);
    assert_eq!(reply.body["message"], "proposal no longer applies");
}

#[test]
fn operator_create_partial_failure_retry_converges() {
    let (app, _) = fixture("partial-create");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "operator", "action": "create", "name": "search",
               "url": "https://mcp.example.com/mcp", "description": "docs"}),
    )
    .unwrap();
    // Simulate the partial failure: config written and runtime registered,
    // then the runtime registration is lost while the proposal stays pending.
    {
        let _guard = crate::admin_providers::config_write_guard();
        admin_create_locked(&app, "search", "https://mcp.example.com/mcp", Some("docs"));
    }
    assert!(app.mcp.remove_server("search"));
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert!(app.mcp.server_config("search").is_some());
    assert_eq!(audit_count(&app, "mcp.server.create"), 1);
}

#[test]
fn operator_create_of_a_changed_same_named_server_is_409() {
    let (app, _) = fixture("create-drift");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "operator", "action": "create", "name": "search",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    {
        let _guard = crate::admin_providers::config_write_guard();
        admin_create_locked(&app, "search", "https://other.example/mcp", None);
    }
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 409, "{:?}", reply.body);
}

#[test]
fn user_update_drift_is_409() {
    let (app, _) = fixture("user-drift");
    let (create_id, create_view) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    assert_eq!(
        approve_route(&app, &create_id, &hash_of(&create_view)).status,
        200
    );
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "update", "name": "mine", "enabled": false}),
    )
    .unwrap();
    // A #103 write between propose and approve changes the row.
    crate::user_mcp_store::update(
        &app.store,
        "alice",
        "mine",
        &UserServerPatch {
            description: Some(Some("changed meanwhile")),
            ..Default::default()
        },
    )
    .unwrap();
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 409, "{:?}", reply.body);
    let row = crate::user_mcp_store::list(&app.store, "alice")
        .unwrap()
        .remove(0);
    assert!(row.enabled, "the drift was not overwritten");
    assert_eq!(row.description.as_deref(), Some("changed meanwhile"));
}

#[test]
fn quota_race_is_retryable_not_gone() {
    let (app, _) = fixture("quota-race");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    // Fill the quota after the proposal was prepared: the apply races it.
    for index in 0..crate::user_mcp_store::MAX_SERVERS_PER_USER {
        crate::user_mcp_store::insert(
            &app.store,
            "alice",
            &NewUserServer {
                name: &format!("fill{index}"),
                url: "https://mcp.example.com/mcp",
                description: None,
                enabled: true,
                auth: None,
            },
        )
        .unwrap();
    }
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 500, "{:?}", reply.body);
    // The proposal is still pending: a freed slot lets the retry succeed.
    assert!(app
        .agent
        .mcp_proposals()
        .get("alice", &id, crate::db::now_ms())
        .is_some());
    assert!(crate::user_mcp_store::delete(&app.store, "alice", "fill0").unwrap());
    let retry = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(retry.status, 200, "{:?}", retry.body);
    assert!(crate::user_mcp_store::exists(&app.store, "alice", "mine").unwrap());
}
