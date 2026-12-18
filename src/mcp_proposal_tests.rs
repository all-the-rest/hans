//! Acceptance tests for agent-proposed MCP configuration changes (#93):
//! propose, view sanitization and the pure route checks.
//!
//! The handlers run in-process (no TCP) except in `mcp_proposal_tcp_tests.rs`:
//! the real dispatch, registry, config write, user store, reconcile and
//! audit/event paths are exercised.

use super::test_support::*;
use super::*;
use crate::mcp_proposals::{content_hash, McpProposal, ProposalAction, ProposalTarget};
use serde_json::json;

#[test]
fn propose_creates_no_write_and_stores_a_hash() {
    let (app, path) = fixture("no-write");
    let before = std::fs::read_to_string(&path).unwrap();
    let (_, view, text) = propose_full(
        &app,
        "alice",
        json!({"target": "operator", "action": "create", "name": "search",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    assert_eq!(view["status"], "pending");
    assert_eq!(view["target"], "operator");
    assert_eq!(view["hash"].as_str().unwrap().len(), 64);
    assert!(!view["fields"].as_array().unwrap().is_empty());
    // The owner's confirmation view shows the sanitized proposed value ...
    assert_eq!(view["values"]["url"], "https://mcp.example.com/mcp");
    // ... but the tool result (transcript) stays value-free.
    assert!(!text.contains("mcp.example.com"), "{text}");
    assert!(app.mcp.server_config("search").is_none());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
}

#[test]
fn foreign_proposals_are_indistinguishable_from_unknown() {
    let (app, _) = fixture("foreign");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    let bob_list = route(&app, "GET", BASE, json!({}), "bob");
    assert_eq!(bob_list.status, 200);
    assert!(bob_list.body["data"].as_array().unwrap().is_empty());
    assert_eq!(
        route(&app, "GET", &format!("{BASE}/{id}"), json!({}), "bob").status,
        404
    );
    assert_eq!(
        route(
            &app,
            "POST",
            &format!("{BASE}/{id}/approve"),
            json!({"hash": hash_of(&view)}),
            "bob"
        )
        .status,
        404
    );
    assert_eq!(
        route(&app, "POST", &format!("{BASE}/{id}/deny"), json!({}), "bob").status,
        404
    );
}

#[test]
fn hash_mismatch_is_409_and_expiry_is_410() {
    let (app, _) = fixture("hash-expiry");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    let mismatch = route(
        &app,
        "POST",
        &format!("{BASE}/{id}/approve"),
        json!({"hash": "0".repeat(64)}),
        "alice",
    );
    assert_eq!(mismatch.status, 409);
    // The proposal survived the mismatch and can still be confirmed.
    app.agent
        .mcp_proposals()
        .force_expire_at(&id, crate::db::now_ms() - 1_000);
    let expired = route(
        &app,
        "POST",
        &format!("{BASE}/{id}/approve"),
        json!({"hash": hash_of(&view)}),
        "alice",
    );
    assert_eq!(expired.status, 410);
}

#[test]
fn expiry_precedes_hash_on_the_route() {
    let (app, _) = fixture("expiry-first");
    let (id, _) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    app.agent
        .mcp_proposals()
        .force_expire_at(&id, crate::db::now_ms() - 1_000);
    // Expired + wrong hash is the promised 410, not a hash mismatch.
    let expired = route(
        &app,
        "POST",
        &format!("{BASE}/{id}/approve"),
        json!({"hash": "0".repeat(64)}),
        "alice",
    );
    assert_eq!(expired.status, 410, "{:?}", expired.body);
}

#[test]
fn deny_on_expired_tombstone_is_410_then_404_after_grace() {
    let (app, _) = fixture("deny-expiry");
    let (id, _) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    app.agent
        .mcp_proposals()
        .force_expire_at(&id, crate::db::now_ms() - 1_000);
    // No list/get in between: the deny itself must see the tombstone.
    let expired = route(
        &app,
        "POST",
        &format!("{BASE}/{id}/deny"),
        json!({}),
        "alice",
    );
    assert_eq!(expired.status, 410, "{:?}", expired.body);
    app.agent.mcp_proposals().force_expire_at(
        &id,
        crate::db::now_ms()
            - crate::mcp_proposals::PROPOSAL_TTL_MS
            - crate::mcp_proposals::PROPOSAL_GRACE_MS
            - 1_000,
    );
    let reaped = route(
        &app,
        "POST",
        &format!("{BASE}/{id}/deny"),
        json!({}),
        "alice",
    );
    assert_eq!(reaped.status, 404, "{:?}", reaped.body);
}

#[test]
fn malformed_hash_is_400() {
    let (app, _) = fixture("malformed-hash");
    let (id, _) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    let path = format!("{BASE}/{id}/approve");
    for body in [
        json!({}),
        json!({"hash": "xyz"}),
        json!({"hash": "0".repeat(63)}),
        json!({"hash": "0".repeat(64), "extra": true}),
    ] {
        let reply = route(&app, "POST", &path, body.clone(), "alice");
        assert_eq!(reply.status, 400, "{body}: {:?}", reply.body);
    }
}

#[test]
fn no_credential_or_config_value_reaches_proposal_event_audit_or_transcript() {
    let (app, _) = fixture("credential");
    let sub = app.events.subscribe("alice", None);
    let secret = "sentinel-credential-value";
    let error = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp",
               "auth": {"kind": "bearer", "value": secret}}),
    )
    .unwrap_err();
    assert!(!error.contains(secret), "{error}");
    // The tool result never exposes the url/description; the owner-only view
    // does (sanitized), never a credential.
    let (id, view, text) = propose_full(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp",
               "description": "private endpoint"}),
    )
    .unwrap();
    assert!(!text.contains("mcp.example.com"), "{text}");
    assert!(!text.contains("private endpoint"), "{text}");
    assert_eq!(view["values"]["url"], "https://mcp.example.com/mcp");
    let approved = route(
        &app,
        "POST",
        &format!("{BASE}/{id}/approve"),
        json!({"hash": hash_of(&view)}),
        "alice",
    );
    assert_eq!(approved.status, 200, "{:?}", approved.body);
    let audit = audit_text(&app);
    for forbidden in [secret, "mcp.example.com", "private endpoint"] {
        assert!(
            !audit.contains(forbidden),
            "audit leaked {forbidden}: {audit}"
        );
    }
    let mut events = Vec::new();
    while let Ok(event) = sub.rx.try_recv() {
        events.push(event.to_string());
    }
    let events = events.join("\n");
    assert!(!events.is_empty());
    for forbidden in [secret, "mcp.example.com", "private endpoint"] {
        assert!(
            !events.contains(forbidden),
            "event leaked {forbidden}: {events}"
        );
    }
}

#[test]
fn plan_cannot_call_the_tool() {
    let (app, _) = fixture("plan");
    let session = app.store.create_session("alice", "plan").unwrap();
    let plan = crate::agents::find("plan").unwrap();
    let error = app
        .agent
        .mcp_config_propose_tool(
            &session,
            "alice",
            plan,
            &json!({"target": "user", "action": "create", "name": "mine",
                    "url": "https://mcp.example.com/mcp"}),
        )
        .unwrap_err();
    assert!(error.contains("not available to the plan agent"), "{error}");
    let definitions = crate::tools::tool_definitions_for_agent(plan, false);
    assert!(!definitions
        .iter()
        .any(|definition| definition["function"]["name"] == "mcp_config_propose"));
}

#[test]
fn propose_rate_limit_applies() {
    let (app, _) = fixture("rate");
    app.limiter.reset("mcp_proposal_propose:alice");
    for _ in 0..10 {
        propose_without_reset(
            &app,
            "alice",
            json!({"target": "user", "action": "create", "name": "mine",
                   "url": "https://mcp.example.com/mcp"}),
        )
        .unwrap();
    }
    let error = propose_without_reset(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap_err();
    assert!(error.contains("rate limit"), "{error}");
}

#[test]
fn confirm_rate_limit_applies() {
    let (app, _) = fixture("confirm-rate");
    let (id, _) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    let path = format!("{BASE}/{id}/approve");
    for _ in 0..10 {
        let reply = handle(
            &app,
            &path,
            "POST",
            &json!({"hash": "0".repeat(64)}),
            "alice",
            None,
        );
        assert_eq!(reply.status, 409, "{:?}", reply.body);
    }
    let limited = handle(
        &app,
        &path,
        "POST",
        &json!({"hash": "0".repeat(64)}),
        "alice",
        None,
    );
    assert_eq!(limited.status, 429);
    assert!(limited.retry_after_ms.is_some());
}

#[test]
fn method_precheck_wins_over_body_parsing() {
    let (app, _) = fixture("methods");
    assert_eq!(
        precheck_method(BASE, "POST").map(|reply| reply.status),
        Some(405)
    );
    assert_eq!(
        precheck_method("/api/mcp/config-proposals/x/approve", "GET").map(|reply| reply.status),
        Some(405)
    );
    assert!(precheck_method(BASE, "GET").is_none());
    assert!(precheck_method("/api/mcp/config-proposals/x/unknown", "POST").is_none());
    let reply = route(&app, "DELETE", BASE, json!({}), "alice");
    assert_eq!(reply.status, 405);
    assert_eq!(
        route(
            &app,
            "GET",
            "/api/mcp/config-proposals/unknown/extra",
            json!({}),
            "alice"
        )
        .status,
        404
    );
}

#[test]
fn kill_switch_closes_list_and_get_like_the_103_routes() {
    let (app, _) = fixture_with("kill-switch", false);
    let now = crate::db::now_ms();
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
                "prop_x".to_string(),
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
                hash,
                now,
            ),
            now,
        )
        .unwrap();
    for reply in [
        route(&app, "GET", BASE, json!({}), "alice"),
        route(&app, "GET", &format!("{BASE}/prop_x"), json!({}), "alice"),
    ] {
        assert_eq!(reply.status, 403, "{:?}", reply.body);
        assert_eq!(reply.body["_tag"], "UserServersDisabled");
    }
}
