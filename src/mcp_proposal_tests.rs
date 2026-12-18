//! Acceptance tests for agent-proposed MCP configuration changes (#93).
//!
//! The handlers run in-process (no TCP): the real dispatch, registry, config
//! write, user store, reconcile and audit/event paths are exercised.

use super::*;
use crate::agents;
use crate::config::validate_config;
use serde_json::json;

const SECRET: &str = "0123456789abcdef0123456789abcdef";

fn fixture(name: &str) -> (App, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "hans-mcp-proposal-{name}-{}-{}",
        std::process::id(),
        crate::db::random_id("t")
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hans.json");
    let value = json!({
        "secret": SECRET,
        "host": "127.0.0.1",
        "port": 18790,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice",
             "passwordHash": crate::auth::hash_password("pw").unwrap(), "role": "admin"},
            {"username": "bob",
             "passwordHash": crate::auth::hash_password("pw").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 43000},
        "providers": {"remote": {"type": "openai", "baseUrl": "https://example.invalid/v1",
            "apiKey": "", "model": "stub-model"}},
        "models": [{"id": "m1", "provider": "remote", "default": true}],
        "mcp": {"servers": [], "agents": {}, "timeoutMs": 1000}
    });
    std::fs::write(&path, serde_json::to_string(&value).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut config = validate_config(&value, &path.display().to_string()).unwrap();
    config.config_path = Some(path.clone());
    config.raw_json = Some(value.clone());
    (App::create(config, &mut |_| {}).unwrap(), path)
}

/// Call the route without consuming the confirm bucket across tests.
fn route(app: &App, method: &str, path: &str, body: Value, user: &str) -> Reply {
    app.limiter.reset(&format!("mcp_proposal_confirm:{user}"));
    handle(app, path, method, &body, user, Some("127.0.0.1"))
}

/// Run the tool as `user` and return `(id, sanitized view)`.
fn propose(app: &App, user: &str, args: Value) -> Result<(String, Value), String> {
    app.limiter.reset(&format!("mcp_proposal_propose:{user}"));
    propose_without_reset(app, user, args)
}

fn propose_without_reset(app: &App, user: &str, args: Value) -> Result<(String, Value), String> {
    let session = app.store.create_session(user, "proposal").unwrap();
    let spec = agents::find("general").unwrap();
    let text = app
        .agent
        .mcp_config_propose_tool(&session, user, spec, &args)?;
    let id = text
        .split_whitespace()
        .find(|word| word.starts_with("prop_"))
        .expect("proposal id in the tool result")
        .trim_end_matches('.')
        .to_string();
    let view = app
        .agent
        .mcp_proposals()
        .get(user, &id, crate::db::now_ms())
        .expect("own proposal visible");
    Ok((id, view))
}

fn hash_of(view: &Value) -> String {
    view["hash"].as_str().unwrap().to_string()
}

fn audit_text(app: &App) -> String {
    app.store
        .list_audit(1000)
        .unwrap()
        .iter()
        .map(|entry| {
            format!(
                "{} {} {}",
                entry.action,
                entry.detail,
                entry.ip.clone().unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn propose_creates_no_write_and_stores_a_hash() {
    let (app, path) = fixture("no-write");
    let before = std::fs::read_to_string(&path).unwrap();
    let (_, view) = propose(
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
    let text = view.to_string();
    assert!(
        !text.contains("mcp.example.com"),
        "no url in the view: {text}"
    );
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
fn approve_applies_exactly_once_and_repeats_are_idempotent() {
    let (app, path) = fixture("approve");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "operator", "action": "create", "name": "search",
               "url": "https://mcp.example.com/mcp", "description": "docs"}),
    )
    .unwrap();
    let approve = |app: &App| {
        route(
            app,
            "POST",
            &format!("{BASE}/{id}/approve"),
            json!({"hash": hash_of(&view)}),
            "alice",
        )
    };
    let first = approve(&app);
    assert_eq!(first.status, 200, "{:?}", first.body);
    assert_eq!(first.body["status"], "applied");
    let second = approve(&app);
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
    // A real proposal never exposes its url/description either.
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp",
               "description": "private endpoint"}),
    )
    .unwrap();
    let text = view.to_string();
    assert!(!text.contains("mcp.example.com"), "{text}");
    assert!(!text.contains("private endpoint"), "{text}");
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
    let plan = agents::find("plan").unwrap();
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
fn operator_proposals_require_admin_and_user_ones_apply_owner_scoped() {
    let (app, _) = fixture("targets");
    let error = propose(
        &app,
        "bob",
        json!({"target": "operator", "action": "create", "name": "shared",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap_err();
    assert!(error.contains("admin role required"), "{error}");
    let (id, view) = propose(
        &app,
        "bob",
        json!({"target": "user", "action": "create", "name": "shared",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    let approved = route(
        &app,
        "POST",
        &format!("{BASE}/{id}/approve"),
        json!({"hash": hash_of(&view)}),
        "bob",
    );
    assert_eq!(approved.status, 200, "{:?}", approved.body);
    let rows = crate::user_mcp_store::list(&app.store, "bob").unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "shared");
    // Alice's own list stays empty: the row is owner-scoped.
    assert!(crate::user_mcp_store::list(&app.store, "alice")
        .unwrap()
        .is_empty());
    // Update and delete proposals go through the same owner store.
    let (update_id, update_view) = propose(
        &app,
        "bob",
        json!({"target": "user", "action": "update", "name": "shared",
               "enabled": false}),
    )
    .unwrap();
    let updated = route(
        &app,
        "POST",
        &format!("{BASE}/{update_id}/approve"),
        json!({"hash": hash_of(&update_view)}),
        "bob",
    );
    assert_eq!(updated.status, 200, "{:?}", updated.body);
    assert!(!crate::user_mcp_store::list(&app.store, "bob").unwrap()[0].enabled);
    let (delete_id, delete_view) = propose(
        &app,
        "bob",
        json!({"target": "user", "action": "delete", "name": "shared"}),
    )
    .unwrap();
    let deleted = route(
        &app,
        "POST",
        &format!("{BASE}/{delete_id}/approve"),
        json!({"hash": hash_of(&delete_view)}),
        "bob",
    );
    assert_eq!(deleted.status, 200, "{:?}", deleted.body);
    assert!(crate::user_mcp_store::list(&app.store, "bob")
        .unwrap()
        .is_empty());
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
fn expiry_is_410_within_grace_and_404_after_it() {
    let (app, _) = fixture("expiry-grace");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    let now = crate::db::now_ms();
    // Expired one second ago: a tombstone inside the grace window.
    app.agent.mcp_proposals().force_expire_at(&id, now - 1_000);
    // A list hides the tombstone but must NOT reap it (the 404 regression).
    let listed = route(&app, "GET", BASE, json!({}), "alice");
    assert_eq!(listed.status, 200);
    assert!(
        listed.body["data"].as_array().unwrap().is_empty(),
        "{:?}",
        listed.body
    );
    let expired = route(
        &app,
        "POST",
        &format!("{BASE}/{id}/approve"),
        json!({"hash": hash_of(&view)}),
        "alice",
    );
    assert_eq!(expired.status, 410, "{:?}", expired.body);
    // Past TTL + grace the next access reaps it: the same call is now 404.
    app.agent.mcp_proposals().force_expire_at(
        &id,
        crate::db::now_ms()
            - crate::mcp_proposals::PROPOSAL_TTL_MS
            - crate::mcp_proposals::PROPOSAL_GRACE_MS
            - 1_000,
    );
    assert_eq!(route(&app, "GET", BASE, json!({}), "alice").status, 200);
    let reaped = route(
        &app,
        "POST",
        &format!("{BASE}/{id}/approve"),
        json!({"hash": hash_of(&view)}),
        "alice",
    );
    assert_eq!(reaped.status, 404, "{:?}", reaped.body);
}

#[test]
fn applied_repeat_past_ttl_is_idempotent_but_wrong_hash_is_409() {
    let (app, _) = fixture("applied-repeat");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "user", "action": "create", "name": "mine",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    let hash = hash_of(&view);
    let path = format!("{BASE}/{id}/approve");
    assert_eq!(
        route(&app, "POST", &path, json!({"hash": hash}), "alice").status,
        200
    );
    // Past the TTL the applied state still wins over expiry.
    app.agent
        .mcp_proposals()
        .force_expire_at(&id, crate::db::now_ms() - 1_000);
    let wrong = route(
        &app,
        "POST",
        &path,
        json!({"hash": "0".repeat(64)}),
        "alice",
    );
    assert_eq!(wrong.status, 409, "{:?}", wrong.body);
    let repeat = route(&app, "POST", &path, json!({"hash": hash}), "alice");
    assert_eq!(repeat.status, 200, "{:?}", repeat.body);
    assert_eq!(repeat.body["status"], "applied");
}

#[test]
fn applied_proposals_write_the_per_resource_trail() {
    let (app, _) = fixture("trail");
    let sub = app.events.subscribe("alice", None);
    let mut ids: Vec<(String, String)> = Vec::new();
    let mut confirmed = |app: &App, args: Value| {
        let (id, view) = propose(app, "alice", args).unwrap();
        let reply = route(
            app,
            "POST",
            &format!("{BASE}/{id}/approve"),
            json!({"hash": hash_of(&view)}),
            "alice",
        );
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
