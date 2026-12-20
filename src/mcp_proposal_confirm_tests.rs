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
    let (app, _dir) = fixture("event-payload");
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
    let (app, _dir) = fixture("in-flight");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    let hash = hash_of(&view);
    let now = crate::db::now_ms();
    let claimed = match app.agent.mcp_proposals().claim("alice", &id, &hash, now) {
        Claim::Pending(proposal) => proposal,
        _ => panic!("first claim must win"),
    };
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
    app.agent.mcp_proposals().finish(&claimed, Finish::Retry);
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
    let (app, _dir) = fixture("operator-delete");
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
    let (app, _dir) = fixture("operator-drift");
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
fn operator_delete_with_a_missing_root_entry_converges() {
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
    // the root does not. This is the crash window after the config write
    // (runtime removal and audit row missing): converge on the deleted state
    // instead of discarding the proposal and losing its per-resource row.
    let mut root: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    root["mcp"]["servers"] = json!([]);
    std::fs::write(&path, serde_json::to_string(&root).unwrap()).unwrap();
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert!(app.mcp.server_config("shared").is_none());
    assert_eq!(audit_count(&app, "mcp.server.delete"), 1);
}

#[test]
fn operator_delete_crash_retry_keeps_one_audit_row() {
    let (app, _path) = fixture("operator-delete-retry");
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
    // The delete (and its audit row) happened, the outcome was never
    // recorded. A retry must not duplicate the row.
    {
        let _guard = crate::admin_providers::config_write_guard();
        crate::mcp_admin::delete_server_locked(&app, "shared").unwrap();
    }
    app.store.audit_best_effort(
        "alice",
        crate::mcp_admin::AUDIT_DELETE,
        "shared",
        Some("127.0.0.1"),
    );
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(audit_count(&app, "mcp.server.delete"), 1);
}

#[test]
fn user_delete_retry_with_a_present_row_is_409() {
    let (app, _dir) = fixture("user-delete-drift-retry");
    crate::user_mcp_store::insert(
        &app.store,
        "alice",
        &NewUserServer {
            name: "mine",
            url: "https://mcp.example.com/mcp",
            description: None,
            enabled: true,
            auth: None,
        },
    )
    .unwrap();
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "delete", "name": "mine"}),
    )
    .unwrap();
    // The row still exists under a different version: genuine drift, never
    // converged over by the crash-retry branch.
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
    assert!(crate::user_mcp_store::exists(&app.store, "alice", "mine").unwrap());
}

#[test]
fn user_create_crash_retry_with_an_existing_audit_row_keeps_one() {
    let (app, _dir) = fixture("user-create-retry-audited");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    // Both the row and its per-resource audit row were written before the
    // crash. The retry converges and must not duplicate the audit row.
    crate::user_mcp_store::insert(
        &app.store,
        "alice",
        &NewUserServer {
            name: "mine",
            url: "https://mcp.example.com/mcp",
            description: None,
            enabled: true,
            auth: None,
        },
    )
    .unwrap();
    app.store
        .audit_best_effort("alice", crate::user_mcp_http::AUDIT_CREATE, "mine", None);
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(audit_count(&app, "mcp.user_server.create"), 1);
}

#[test]
fn failed_audit_write_keeps_the_proposal_pending() {
    let (app, _dir) = fixture("audit-retry");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    // A store error while writing the per-resource row must not be recorded
    // as applied: the proposal stays pending for a retry.
    app.store
        .lock()
        .execute("ALTER TABLE audit_log RENAME TO audit_log_unavailable", [])
        .unwrap();
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 500, "{:?}", reply.body);
    assert!(app
        .agent
        .mcp_proposals()
        .get("alice", &id, crate::db::now_ms())
        .is_some());
    app.store
        .lock()
        .execute("ALTER TABLE audit_log_unavailable RENAME TO audit_log", [])
        .unwrap();
    // The row was already created: the retry converges and writes the row.
    let retry = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(retry.status, 200, "{:?}", retry.body);
    assert_eq!(audit_count(&app, "mcp.user_server.create"), 1);
}

#[test]
fn create_in_the_deletes_millisecond_is_not_suppressed() {
    let (app, _dir) = fixture("same-ms-anchor");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "operator", "action": "create", "name": "search",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    // The direct route created and deleted in the same millisecond: the
    // create row is not provably after the delete, so the genuine re-create
    // must not be suppressed.
    {
        let conn = app.store.lock();
        let at = crate::db::now_ms() + 10;
        for action in [
            crate::mcp_admin::AUDIT_CREATE,
            crate::mcp_admin::AUDIT_DELETE,
        ] {
            conn.execute(
                "INSERT INTO audit_log (username, action, detail, ip, created_at)
                 VALUES ('alice', ?1, 'search', '127.0.0.1', ?2)",
                (action, at),
            )
            .unwrap();
        }
    }
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(audit_count(&app, "mcp.server.create"), 2);
}

#[test]
fn backwards_clock_clamps_the_audit_row_to_the_anchor() {
    let (app, _dir) = fixture("backwards-clock");
    let now = crate::db::now_ms();
    // The proposal was stamped by a clock that was ahead; the confirmation
    // runs after it jumped back. The inserted row must still sit at or after
    // the anchor, or a retry could not recognize it as its own.
    let anchor = now + 5_000;
    let hash = content_hash(
        "alice",
        "ses_x",
        ProposalTarget::User,
        ProposalAction::Create,
        "mine",
        Some("https://mcp.example.com/mcp"),
        None,
        None,
    );
    app.agent
        .mcp_proposals()
        .propose(
            McpProposal::new(
                "prop_clock".to_string(),
                "alice".to_string(),
                "ses_x".to_string(),
                ProposalTarget::User,
                ProposalAction::Create,
                "mine".to_string(),
                Some("https://mcp.example.com/mcp".to_string()),
                None,
                None,
                vec![],
                None,
                hash.clone(),
                anchor,
            ),
            now,
        )
        .unwrap();
    let reply = approve_route(&app, "prop_clock", &hash);
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    let created: i64 = app
        .store
        .lock()
        .query_row(
            "SELECT MAX(created_at) FROM audit_log WHERE action = 'mcp.user_server.create'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        created >= anchor,
        "row at {created} must be clamped to the anchor {anchor}"
    );
}

#[test]
fn operator_create_partial_failure_retry_converges() {
    let (app, _dir) = fixture("partial-create");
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
    let (app, _dir) = fixture("create-drift");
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
    let (app, _dir) = fixture("user-drift");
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
fn user_create_crash_retry_converges_and_keeps_one_audit_row() {
    let (app, _dir) = fixture("user-create-retry");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    // Simulate the panic window: the row was inserted, the outcome never
    // recorded. A retry must converge instead of answering 409 and skipping
    // the per-resource audit row.
    crate::user_mcp_store::insert(
        &app.store,
        "alice",
        &NewUserServer {
            name: "mine",
            url: "https://mcp.example.com/mcp",
            description: None,
            enabled: true,
            auth: None,
        },
    )
    .unwrap();
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["status"], "applied");
    assert_eq!(audit_count(&app, "mcp.user_server.create"), 1);
}

#[test]
fn user_update_crash_retry_converges_and_keeps_one_audit_row() {
    let (app, _dir) = fixture("user-update-retry");
    crate::user_mcp_store::insert(
        &app.store,
        "alice",
        &NewUserServer {
            name: "mine",
            url: "https://mcp.example.com/mcp",
            description: None,
            enabled: true,
            auth: None,
        },
    )
    .unwrap();
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "update", "name": "mine", "enabled": false}),
    )
    .unwrap();
    // Simulate the panic window: the row was updated, the outcome never
    // recorded. A retry must converge instead of answering 409 and losing
    // the per-resource audit row.
    crate::user_mcp_store::update(
        &app.store,
        "alice",
        "mine",
        &UserServerPatch {
            enabled: Some(false),
            ..Default::default()
        },
    )
    .unwrap();
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["status"], "applied");
    assert_eq!(audit_count(&app, "mcp.user_server.update"), 1);
}

#[test]
fn user_delete_crash_retry_converges_and_keeps_one_audit_row() {
    let (app, _dir) = fixture("user-delete-retry");
    crate::user_mcp_store::insert(
        &app.store,
        "alice",
        &NewUserServer {
            name: "mine",
            url: "https://mcp.example.com/mcp",
            description: None,
            enabled: true,
            auth: None,
        },
    )
    .unwrap();
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "delete", "name": "mine"}),
    )
    .unwrap();
    // Same panic window for a delete: the row is gone, the outcome is not.
    assert!(crate::user_mcp_store::delete(&app.store, "alice", "mine").unwrap());
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["status"], "applied");
    assert_eq!(audit_count(&app, "mcp.user_server.delete"), 1);
}

#[test]
fn user_create_retry_with_a_different_row_is_409() {
    let (app, _dir) = fixture("user-create-drift");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    crate::user_mcp_store::insert(
        &app.store,
        "alice",
        &NewUserServer {
            name: "mine",
            url: "https://other.example/mcp",
            description: None,
            enabled: true,
            auth: None,
        },
    )
    .unwrap();
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 409, "{:?}", reply.body);
}

#[test]
fn missing_user_pre_state_fails_closed() {
    let (app, _dir) = fixture("missing-user-pre-state");
    crate::user_mcp_store::insert(
        &app.store,
        "alice",
        &NewUserServer {
            name: "mine",
            url: "https://mcp.example.com/mcp",
            description: None,
            enabled: true,
            auth: None,
        },
    )
    .unwrap();
    let now = crate::db::now_ms();
    let hash = content_hash(
        "alice",
        "ses_x",
        ProposalTarget::User,
        ProposalAction::Delete,
        "mine",
        None,
        None,
        None,
    );
    app.agent
        .mcp_proposals()
        .propose(
            McpProposal::new(
                "prop_no_state".to_string(),
                "alice".to_string(),
                "ses_x".to_string(),
                ProposalTarget::User,
                ProposalAction::Delete,
                "mine".to_string(),
                None,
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
    let reply = approve_route(&app, "prop_no_state", &hash);
    assert_eq!(reply.status, 409, "{:?}", reply.body);
    assert!(crate::user_mcp_store::exists(&app.store, "alice", "mine").unwrap());
}

#[test]
fn missing_operator_pre_state_fails_closed() {
    let (app, _dir) = fixture("missing-operator-pre-state");
    {
        let _guard = crate::admin_providers::config_write_guard();
        admin_create_locked(&app, "shared", "https://mcp.example.com/mcp", None);
    }
    let now = crate::db::now_ms();
    let hash = content_hash(
        "alice",
        "ses_x",
        ProposalTarget::Operator,
        ProposalAction::Delete,
        "shared",
        None,
        None,
        None,
    );
    app.agent
        .mcp_proposals()
        .propose(
            McpProposal::new(
                "prop_no_state".to_string(),
                "alice".to_string(),
                "ses_x".to_string(),
                ProposalTarget::Operator,
                ProposalAction::Delete,
                "shared".to_string(),
                None,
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
    let reply = approve_route(&app, "prop_no_state", &hash);
    assert_eq!(reply.status, 409, "{:?}", reply.body);
    assert!(app.mcp.server_config("shared").is_some());
}

#[test]
fn operator_create_identical_via_admin_route_keeps_one_audit_row() {
    let (app, _dir) = fixture("admin-identical");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "operator", "action": "create", "name": "search",
               "url": "https://mcp.example.com/mcp", "description": "docs"}),
    )
    .unwrap();
    {
        let _guard = crate::admin_providers::config_write_guard();
        admin_create_locked(&app, "search", "https://mcp.example.com/mcp", Some("docs"));
    }
    // The admin route's own audit row.
    app.store.audit_best_effort(
        "alice",
        crate::mcp_admin::AUDIT_CREATE,
        "search",
        Some("127.0.0.1"),
    );
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(audit_count(&app, "mcp.server.create"), 1);
}

#[test]
fn operator_create_after_admin_create_delete_is_not_suppressed() {
    let (app, _dir) = fixture("recreate-after-delete");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "operator", "action": "create", "name": "search",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    {
        let _guard = crate::admin_providers::config_write_guard();
        admin_create_locked(&app, "search", "https://mcp.example.com/mcp", None);
        crate::mcp_admin::delete_server_locked(&app, "search").unwrap();
    }
    // The direct route's create and delete rows, both after the proposal.
    // Explicit, strictly increasing timestamps: the dedupe anchor is a
    // timestamp, so rows landing in the same millisecond would treat the
    // pre-delete create as post-delete and suppress the genuine re-create.
    {
        let conn = app.store.lock();
        let base = crate::db::now_ms() + 10;
        for (action, at) in [
            (crate::mcp_admin::AUDIT_CREATE, base),
            (crate::mcp_admin::AUDIT_DELETE, base + 10),
        ] {
            conn.execute(
                "INSERT INTO audit_log (username, action, detail, ip, created_at)
                 VALUES ('alice', ?1, 'search', '127.0.0.1', ?2)",
                (action, at),
            )
            .unwrap();
        }
    }
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    // The re-create is a new change: its row must not be suppressed by the
    // pre-delete create row.
    assert_eq!(audit_count(&app, "mcp.server.create"), 2);
}

#[test]
fn operator_create_convergence_dedupes_across_admins() {
    let (app, _dir) = fixture("cross-admin-dedupe");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "operator", "action": "create", "name": "search",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    {
        let _guard = crate::admin_providers::config_write_guard();
        admin_create_locked(&app, "search", "https://mcp.example.com/mcp", None);
    }
    // The admin route's row was written by a different admin: a retry as
    // alice must still recognize it as the same resource change.
    app.store.audit_best_effort(
        "bob",
        crate::mcp_admin::AUDIT_CREATE,
        "search",
        Some("127.0.0.1"),
    );
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(audit_count(&app, "mcp.server.create"), 1);
}

#[test]
fn operator_create_convergence_seeds_policy() {
    let (app, _dir) = fixture("converge-policy");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "operator", "action": "create", "name": "search",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    {
        let _guard = crate::admin_providers::config_write_guard();
        admin_create_locked(&app, "search", "https://mcp.example.com/mcp", None);
    }
    crate::mcp_policy_store::delete_server(&app.store, "search").unwrap();
    assert!(!crate::mcp_policy_store::server_row_exists(
        &app.store, "search"
    ));
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    // Without the seed the first sync would bootstrap-approve its tools.
    assert!(crate::mcp_policy_store::server_row_exists(
        &app.store, "search"
    ));
}

#[test]
fn failed_operator_create_leaves_no_policy_row() {
    let (app, path) = fixture("failed-create-policy");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "operator", "action": "create", "name": "search",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    // The config write fails (unreadable root): the seeded policy row must
    // not stay behind for a server that was never created. The admin core is
    // entered directly, like the #62 route does - the proposal apply would
    // read the root first and fail before the seed, never exercising the
    // cleanup.
    let before = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, "{ not json").unwrap();
    let server = crate::mcp_admin::NewServer {
        name: "search".to_string(),
        description: None,
        url: "https://mcp.example.com/mcp".to_string(),
        auth: crate::config::McpAuthConfig {
            kind: "none".to_string(),
            name: None,
            value: None,
        },
    };
    assert!(crate::mcp_admin::create_server_locked(&app, &server).is_err());
    assert!(!crate::mcp_policy_store::server_row_exists(
        &app.store, "search"
    ));
    // The proposal stays pending and converges once the config is readable.
    std::fs::write(&path, &before).unwrap();
    let retry = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(retry.status, 200, "{:?}", retry.body);
    assert!(crate::mcp_policy_store::server_row_exists(
        &app.store, "search"
    ));
}

#[test]
fn operator_create_convergence_respects_the_user_reservation() {
    let (app, _dir) = fixture("converge-reservation");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "operator", "action": "create", "name": "search",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    {
        let _guard = crate::admin_providers::config_write_guard();
        admin_create_locked(&app, "search", "https://mcp.example.com/mcp", None);
    }
    // A user row holding the same name (possible only through a direct store
    // write) must never let the convergence path bypass the reservation.
    crate::user_mcp_store::insert(
        &app.store,
        "bob",
        &NewUserServer {
            name: "search",
            url: "https://mcp.example.com/mcp",
            description: None,
            enabled: true,
            auth: None,
        },
    )
    .unwrap();
    let reply = approve_route(&app, &id, &hash_of(&view));
    assert_eq!(reply.status, 409, "{:?}", reply.body);
}

#[test]
fn quota_race_is_retryable_not_gone() {
    let (app, _dir) = fixture("quota-race");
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
