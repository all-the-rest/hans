//! HTTP-surface acceptance tests for per-user MCP servers (#103).
//!
//! The handlers are called in-process (no TCP), so every test exercises the
//! real dispatch, store, sealing, reconcile and audit/event paths.

use super::*;
use crate::config::{validate_config, McpServerConfig};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

const SECRET: &str = "0123456789abcdef0123456789abcdef";
const BASE: &str = "/api/mcp/user-servers";

fn fixture(name: &str) -> App {
    let dir = std::env::temp_dir().join(format!(
        "hans-user-mcp-http-{name}-{}-{}",
        std::process::id(),
        crate::db::random_id("t")
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hans.json");
    let value = json!({
        "secret": SECRET,
        "host": "127.0.0.1",
        "port": 18789,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice",
             "passwordHash": crate::auth::hash_password("pw").unwrap(), "role": "user"},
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
    let config = validate_config(&value, &path.display().to_string()).unwrap();
    App::create(config, &mut |_| {}).unwrap()
}

/// Call without consuming rate-limit tokens, so functional tests are not
/// coupled to the bucket capacity. The dedicated rate-limit test calls
/// [`handle`] directly.
fn route(app: &App, method: &str, path: &str, body: Value, user: &str) -> Reply {
    for scope in ["write", "credential", "probe"] {
        app.limiter.reset(&format!("user_mcp_{scope}:{user}"));
    }
    handle(app, path, method, &body, user, Some("127.0.0.1"))
}

fn create_with(app: &App, user: &str, name: &str, url: &str) -> Reply {
    route(app, "POST", BASE, json!({"name": name, "url": url}), user)
}

fn create(app: &App, user: &str, name: &str) -> Reply {
    create_with(app, user, name, "https://example.com/mcp")
}

fn principal(user: &str) -> McpPrincipal {
    McpPrincipal {
        username: user.to_string(),
        session_id: None,
    }
}

fn operator_config(name: &str) -> McpServerConfig {
    McpServerConfig {
        name: name.to_string(),
        command: None,
        args: Vec::new(),
        env: BTreeMap::new(),
        url: Some("http://127.0.0.1:1/mcp".to_string()),
        permission: None,
        description: None,
        managed_by: None,
        auth: None,
        principal_secret: None,
        idle_ttl_seconds: None,
        sandbox: false,
        sandbox_env: Vec::new(),
        sandbox_allow_network: false,
        hardened_egress: false,
    }
}

#[test]
fn owners_are_isolated_and_may_reuse_a_name() {
    let app = fixture("owners");
    let created = create(&app, "alice", "shared");
    assert_eq!(created.status, 201, "{:?}", created.body);
    assert!(
        created.body.get("url").is_none(),
        "url must never be echoed"
    );
    assert_eq!(created.body["name"], "shared");
    assert_eq!(created.body["enabled"], true);

    let bob_list = route(&app, "GET", BASE, json!({}), "bob");
    assert_eq!(bob_list.status, 200);
    assert_eq!(bob_list.body["data"].as_array().unwrap().len(), 0);
    // Bob's tool definitions contain nothing from Alice's server.
    assert!(crate::mcp::user_servers::definitions(
        &app.mcp,
        "general",
        &[],
        None,
        &principal("bob")
    )
    .is_empty());

    // Foreign names answer exactly like unknown ones on every name route
    // while Bob owns no server of that name.
    for (method, tail, body) in [
        ("PATCH", "", json!({"enabled": false})),
        ("DELETE", "", json!({})),
        ("PUT", "/credential", json!({"kind": "none"})),
        ("POST", "/test", json!({})),
        ("POST", "/reconnect", json!({})),
        ("POST", "/stop", json!({})),
    ] {
        let reply = route(&app, method, &format!("{BASE}/shared{tail}"), body, "bob");
        assert_eq!(reply.status, 404, "{method} {tail}");
        assert_eq!(reply.body["_tag"], "NotFoundError");
    }
    let unknown = route(&app, "DELETE", &format!("{BASE}/nope"), json!({}), "bob");
    assert_eq!(unknown.status, 404);
    // Bob's 404 never removed Alice's row.
    assert_eq!(
        route(&app, "GET", BASE, json!({}), "alice").body["data"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // The same name is a separate row for another owner.
    assert_eq!(create(&app, "bob", "shared").status, 201);
    let alice_list = route(&app, "GET", BASE, json!({}), "alice");
    assert_eq!(alice_list.body["data"].as_array().unwrap().len(), 1);
    assert_eq!(alice_list.body["data"][0]["name"], "shared");
    assert_eq!(
        route(&app, "DELETE", &format!("{BASE}/shared"), json!({}), "bob").status,
        200
    );
    assert_eq!(
        route(&app, "GET", BASE, json!({}), "alice").body["data"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn operator_collision_is_409_and_invalid_names_are_400() {
    let app = fixture("names");
    app.mcp.add_server(operator_config("op"), &[]).unwrap();
    let collision = create(&app, "alice", "op");
    assert_eq!(collision.status, 409);
    assert_eq!(collision.body["_tag"], "Conflict");
    // An operator name is invisible (uniform 404) on every per-name route.
    for (method, tail, body) in [
        ("PATCH", "", json!({"enabled": false})),
        ("DELETE", "", json!({})),
        ("PUT", "/credential", json!({"kind": "none"})),
        ("POST", "/test", json!({})),
        ("POST", "/reconnect", json!({})),
        ("POST", "/stop", json!({})),
    ] {
        let reply = route(&app, method, &format!("{BASE}/op{tail}"), body, "alice");
        assert_eq!(reply.status, 404, "{method} {tail}");
        assert_eq!(reply.body["_tag"], "NotFoundError");
    }

    for name in [
        "",
        "bad__name",
        "a.b",
        "with space",
        "x".repeat(65).as_str(),
    ] {
        let reply = create(&app, "alice", name);
        assert_eq!(reply.status, 400, "name {name:?}");
        assert_eq!(reply.body["message"], "invalid server name");
    }

    assert_eq!(create(&app, "alice", "mine").status, 201);
    let duplicate = create(&app, "alice", "mine");
    assert_eq!(duplicate.status, 409);
    assert_eq!(duplicate.body["message"], "user MCP server already exists");
}

#[test]
fn forbidden_body_fields_are_one_fixed_400_without_echo() {
    let app = fixture("fields");
    let marker = "MARKER-body-77";
    let base = json!({"name": "srv", "url": "https://example.com/mcp"});
    let variants = [
        json!({"command": marker}),
        json!({"args": [marker]}),
        json!({"env": {"SECRET": marker}}),
        json!({"transport": "stdio"}),
        json!({"stdio": true}),
        json!({"principalSecret": marker}),
        json!({"permission": marker}),
        json!({"sandbox": true}),
        json!({"sandboxEnv": [marker]}),
        json!({"sandboxAllowNetwork": true}),
        json!({"managedBy": "api"}),
        json!({"file": marker}),
        json!({"path": marker}),
        json!({"auth": {"kind": "bearer", "value": marker}}),
    ];
    for extra in variants {
        let mut body = base.clone();
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let reply = route(&app, "POST", BASE, body, "alice");
        assert_eq!(reply.status, 400, "{extra}");
        assert_eq!(reply.body["message"], "invalid MCP server");
        assert!(!reply.body.to_string().contains(marker), "echoed: {extra}");
    }
    // Non-object and missing required fields are the same fixed family.
    for body in [
        json!([]),
        json!({"url": "https://example.com/mcp"}),
        json!({"name": "srv"}),
    ] {
        let reply = route(&app, "POST", BASE, body, "alice");
        assert_eq!(reply.status, 400);
    }
}

#[test]
fn url_policy_rejects_at_write_time_without_echo() {
    let app = fixture("urls");
    let marker = "MARKER-url-1a2b";
    for url in [
        "http://example.com/mcp".to_string(),
        "https://127.0.0.1/mcp".to_string(),
        "https://[::1]/mcp".to_string(),
        "https://169.254.169.254/latest".to_string(),
        "https://10.0.0.1/mcp".to_string(),
        "https://172.16.0.1/mcp".to_string(),
        "https://192.168.1.1/mcp".to_string(),
        "https://[fd00::1]/mcp".to_string(),
        "https://example.com/mcp#frag".to_string(),
        format!("https://user:{marker}@example.com/mcp"),
    ] {
        let reply = create_with(&app, "alice", "srv", &url);
        assert_eq!(reply.status, 400, "{url}");
        assert_eq!(reply.body["message"], "invalid server url");
        assert!(!reply.body.to_string().contains(marker));
    }
    assert_eq!(create(&app, "alice", "public").status, 201);
}

#[test]
fn dns_private_hosts_and_redirects_fail_closed_at_connect_time() {
    let app = fixture("dns");
    // Structurally valid at write time (no DNS there); the resolved address
    // check at connect time refuses loopback.
    assert_eq!(
        create_with(&app, "alice", "local", "https://localhost/mcp").status,
        201
    );
    let reply = route(
        &app,
        "POST",
        &format!("{BASE}/local/test"),
        json!({}),
        "alice",
    );
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body["status"], "unavailable");
    assert_eq!(reply.body["error"], "unavailable");
    assert!(!reply.body.to_string().contains("localhost"));
    assert!(!reply.body.to_string().contains("https://"));
}

#[test]
fn credential_is_write_only_and_never_leaks() {
    let marker = "MARKER-cred-5f21";
    let app = fixture("credential");
    assert_eq!(create(&app, "alice", "secret").status, 201);
    let path = format!("{BASE}/secret/credential");
    let reply = route(
        &app,
        "PUT",
        &path,
        json!({"kind": "header", "name": "X-Token", "value": marker}),
        "alice",
    );
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["credential"], "set");
    assert!(!reply.body.to_string().contains(marker));

    let list = route(&app, "GET", BASE, json!({}), "alice");
    assert!(!list.body.to_string().contains(marker));
    let patch = route(
        &app,
        "PATCH",
        &format!("{BASE}/secret"),
        json!({"description": "note"}),
        "alice",
    );
    assert!(!patch.body.to_string().contains(marker));

    // Sealed at rest: the raw columns never contain the marker in plaintext.
    let (url, auth): (String, Option<String>) = {
        let conn = app.store.lock();
        conn.query_row(
            "SELECT url, auth FROM user_mcp_servers WHERE username = 'alice' AND name = 'secret'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
    };
    assert!(!url.contains(marker));
    assert!(!auth.unwrap_or_default().contains(marker));
    // The owner-key path still opens it for the runtime.
    let config = crate::user_mcp_store::config_for(&app.store, "alice", "secret")
        .unwrap()
        .unwrap();
    assert_eq!(
        config.auth.and_then(|auth| auth.value).as_deref(),
        Some(marker)
    );
    // ...and the runtime entry was reconciled from that write.
    assert_eq!(
        app.mcp
            .user_server_config("alice", "secret")
            .and_then(|config| config.auth)
            .and_then(|auth| auth.value)
            .as_deref(),
        Some(marker)
    );

    // Audit rows carry the server name only; events carry action/name/status.
    for entry in app.store.list_audit(100).unwrap() {
        assert!(!entry.detail.contains(marker), "audit leaked: {entry:?}");
        assert!(!entry.action.contains(marker));
    }
    let subscription = app.events.try_subscribe("alice", Some(0)).unwrap();
    while let Ok(event) = subscription.rx.try_recv() {
        assert!(!event.to_string().contains(marker), "event leaked: {event}");
    }

    // Header injection, control characters and shape errors are fixed 400s.
    for body in [
        json!({"kind": "header", "name": "X-Token\r\nInjected: 1", "value": marker}),
        json!({"kind": "header", "name": "Bad Header", "value": marker}),
        json!({"kind": "header", "name": "X-Token", "value": format!("{marker}\r\nInjected: 1")}),
        json!({"kind": "bearer", "value": ""}),
        json!({"kind": "bearer", "name": "X-Token", "value": marker}),
        json!({"kind": "bogus", "value": marker}),
        json!({"kind": "bearer", "value": marker, "extra": marker}),
        // `none` must be the complete shape: a stray value/name is a 400,
        // never a silent clear.
        json!({"kind": "none", "value": marker}),
        json!({"kind": "none", "name": "X-Token"}),
    ] {
        let reply = route(&app, "PUT", &path, body, "alice");
        assert_eq!(reply.status, 400, "{reply:?}");
        assert_eq!(reply.body["message"], "invalid auth");
        assert!(!reply.body.to_string().contains(marker));
    }

    let cleared = route(&app, "PUT", &path, json!({"kind": "none"}), "alice");
    assert_eq!(cleared.status, 200);
    assert_eq!(cleared.body["credential"], "cleared");
}

#[test]
fn credential_rate_limit_is_429_with_retry_after() {
    let app = fixture("ratelimit");
    assert_eq!(create(&app, "alice", "limited").status, 201);
    let path = format!("{BASE}/limited/credential");
    let mut limited = None;
    for index in 0..=CREDENTIAL_RATE_MAX {
        // Raw handler: this test is about the bucket, so no reset.
        let reply = handle(
            &app,
            &path,
            "PUT",
            &json!({"kind": "bearer", "value": format!("token-{index}")}),
            "alice",
            Some("127.0.0.1"),
        );
        if reply.status == 429 {
            limited = Some(reply);
            break;
        }
        assert_eq!(reply.status, 200, "{:?}", reply.body);
    }
    let limited = limited.expect("the request after the bucket capacity must be limited");
    assert_eq!(limited.body["_tag"], "RateLimited");
    assert!(limited.retry_after_ms.unwrap() > 0);
    // A different user has an independent bucket.
    assert_eq!(
        route(
            &app,
            "PUT",
            &format!("{BASE}/limited/credential"),
            json!({"kind": "none"}),
            "bob"
        )
        .status,
        404
    );
}

#[test]
fn kill_switch_answers_every_route_with_a_fixed_403() {
    let app = fixture("kill");
    assert_eq!(create(&app, "alice", "one").status, 201);
    app.mcp.set_user_servers_enabled(false);
    for (method, path, body) in [
        ("GET", BASE.to_string(), json!({})),
        (
            "POST",
            BASE.to_string(),
            json!({"name": "two", "url": "https://example.com/mcp"}),
        ),
        ("PATCH", format!("{BASE}/one"), json!({"enabled": false})),
        ("DELETE", format!("{BASE}/one"), json!({})),
        (
            "PUT",
            format!("{BASE}/one/credential"),
            json!({"kind": "none"}),
        ),
        ("POST", format!("{BASE}/one/test"), json!({})),
        ("POST", format!("{BASE}/one/reconnect"), json!({})),
        ("POST", format!("{BASE}/one/stop"), json!({})),
    ] {
        let reply = route(&app, method, &path, body, "alice");
        assert_eq!(reply.status, 403, "{method} {path}");
        assert_eq!(reply.body["_tag"], "UserServersDisabled");
        assert_eq!(reply.body["message"], "user MCP servers are disabled");
    }
    // The persisted row is untouched; re-enabling serves it again.
    app.mcp.set_user_servers_enabled(true);
    let list = route(&app, "GET", BASE, json!({}), "alice");
    assert_eq!(list.status, 200);
    assert_eq!(list.body["data"].as_array().unwrap().len(), 1);
}

#[test]
fn delete_stops_runtime_and_stale_session_selection_stays_fail_closed() {
    let app = fixture("delete");
    assert_eq!(create(&app, "alice", "one").status, 201);
    assert!(app.mcp.user_server_for("alice", "one").is_some());
    let selected = vec!["one".to_string()];
    // `plan` never sees a user server, even before deletion.
    assert!(crate::mcp::user_servers::definitions(
        &app.mcp,
        "plan",
        &[],
        Some(&selected),
        &principal("alice")
    )
    .is_empty());

    let reply = route(&app, "DELETE", &format!("{BASE}/one"), json!({}), "alice");
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body["deleted"], true);
    assert!(app.mcp.user_server_for("alice", "one").is_none());

    // A session that still stores the deleted name in `mcpServers` resolves
    // nothing: no definitions and a fixed unknown-server call error.
    assert!(crate::mcp::user_servers::definitions(
        &app.mcp,
        "general",
        &[],
        Some(&selected),
        &principal("alice")
    )
    .is_empty());
    let error = crate::mcp::user_servers::call(
        &app.mcp,
        "general",
        "alice",
        "one",
        "tool",
        &json!({}),
        &Arc::new(AtomicBool::new(false)),
        &[],
        Some(&principal("alice")),
        Some(&selected),
    )
    .unwrap_err();
    assert_eq!(error, "unknown MCP server: one");
    assert_eq!(
        route(&app, "DELETE", &format!("{BASE}/one"), json!({}), "alice").status,
        404
    );
}

#[test]
fn patch_updates_toggles_and_clears_without_echoing_the_url() {
    let app = fixture("patch");
    assert_eq!(create(&app, "alice", "one").status, 201);
    let path = format!("{BASE}/one");
    let described = route(
        &app,
        "PATCH",
        &path,
        json!({"description": "note"}),
        "alice",
    );
    assert_eq!(described.status, 200);
    assert_eq!(described.body["description"], "note");
    assert!(described.body.get("url").is_none());

    let cleared = route(&app, "PATCH", &path, json!({"description": null}), "alice");
    assert_eq!(cleared.body["description"], Value::Null);

    let disabled = route(&app, "PATCH", &path, json!({"enabled": false}), "alice");
    assert_eq!(disabled.status, 200);
    assert_eq!(disabled.body["enabled"], false);
    assert_eq!(disabled.body["status"], "disabled");
    // A disabled entry is filtered before any connect attempt.
    assert!(crate::mcp::user_servers::definitions(
        &app.mcp,
        "general",
        &[],
        None,
        &principal("alice")
    )
    .is_empty());

    for (body, message) in [
        (json!({"unknown": 1}), "invalid MCP server"),
        (
            json!({"url": "http://example.com/mcp"}),
            "invalid server url",
        ),
        (json!({"url": 7}), "invalid server url"),
        (json!({"enabled": "yes"}), "invalid enabled"),
        (json!({"description": "\u{1}"}), "invalid description"),
    ] {
        let reply = route(&app, "PATCH", &path, body, "alice");
        assert_eq!(reply.status, 400, "{reply:?}");
        assert_eq!(reply.body["message"], message);
    }

    let updated = route(
        &app,
        "PATCH",
        &path,
        json!({"enabled": true, "url": "https://example.org/mcp"}),
        "alice",
    );
    assert_eq!(updated.status, 200);
    assert_eq!(updated.body["enabled"], true);
    // The PATCH was reconciled into the runtime entry, not only the store.
    assert_eq!(
        app.mcp
            .user_server_config("alice", "one")
            .and_then(|config| config.url),
        Some("https://example.org/mcp".to_string())
    );
}

#[test]
fn test_reconnect_and_stop_are_owner_scoped_and_fail_closed() {
    let app = fixture("lifecycle");
    assert_eq!(
        create_with(&app, "alice", "probe", "https://example.invalid/mcp").status,
        201
    );
    let base = format!("{BASE}/probe");

    let probe = route(&app, "POST", &format!("{base}/test"), json!({}), "alice");
    assert_eq!(probe.status, 200);
    assert_eq!(probe.body["status"], "unavailable");
    assert_eq!(probe.body["error"], "unavailable");
    assert_eq!(probe.body["toolCount"], 0);
    assert!(!probe.body.to_string().contains("example.invalid"));

    let foreign = route(&app, "POST", &format!("{base}/test"), json!({}), "bob");
    assert_eq!(foreign.status, 404);

    let reconnect = route(
        &app,
        "POST",
        &format!("{base}/reconnect"),
        json!({}),
        "alice",
    );
    assert_eq!(reconnect.status, 200);
    assert_eq!(reconnect.body["status"], "unavailable");
    assert_eq!(reconnect.body["error"], "unavailable");

    let stop = route(&app, "POST", &format!("{base}/stop"), json!({}), "alice");
    assert_eq!(stop.status, 200);
    assert_eq!(stop.body["status"], "stopped");
    assert!(stop.body["stoppedAt"].is_i64());

    // Methods are checked after the owner-scoped route match.
    let wrong = route(&app, "GET", &format!("{base}/test"), json!({}), "alice");
    assert_eq!(wrong.status, 405);
    let unknown = route(
        &app,
        "POST",
        &format!("{BASE}/nope/test"),
        json!({}),
        "alice",
    );
    assert_eq!(unknown.status, 404);
}

#[test]
fn events_and_audit_carry_only_action_name_and_status() {
    let app = fixture("events-shape");
    let subscription = app.events.try_subscribe("alice", Some(0)).unwrap();
    assert_eq!(create(&app, "alice", "one").status, 201);
    let path = format!("{BASE}/one");
    assert_eq!(
        route(&app, "PATCH", &path, json!({"description": "d"}), "alice").status,
        200
    );
    assert_eq!(
        route(
            &app,
            "PUT",
            &format!("{path}/credential"),
            json!({"kind": "none"}),
            "alice"
        )
        .status,
        200
    );
    assert_eq!(
        route(&app, "POST", &format!("{path}/stop"), json!({}), "alice").status,
        200
    );
    assert_eq!(route(&app, "DELETE", &path, json!({}), "alice").status, 200);

    let mut actions = Vec::new();
    while let Ok(event) = subscription.rx.try_recv() {
        let event = event.as_ref();
        assert_eq!(event["type"], "mcp.user_server", "{event}");
        let data = event["data"].as_object().unwrap();
        let mut keys: Vec<&str> = data.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["action", "name", "status"], "event shape: {event}");
        assert_eq!(data["name"], "one");
        assert!(!data["status"].as_str().unwrap().is_empty());
        actions.push(data["action"].as_str().unwrap().to_string());
    }
    assert_eq!(
        actions,
        ["created", "updated", "credential", "stopped", "deleted"]
    );

    let audit: Vec<String> = app
        .store
        .list_audit(100)
        .unwrap()
        .into_iter()
        .map(|entry| entry.action)
        .collect();
    for expected in [
        "mcp.user_server.create",
        "mcp.user_server.update",
        "mcp.user_server.credential",
        "mcp.user_server.stop",
        "mcp.user_server.delete",
    ] {
        assert!(
            audit.iter().any(|action| action == expected),
            "missing {expected}: {audit:?}"
        );
    }
}

#[test]
fn reconnect_and_test_at_the_connection_cap_are_fixed_409() {
    let app = fixture("cap-409");
    assert_eq!(create(&app, "alice", "one").status, 201);
    // Occupy every slot of alice exactly as live connections would.
    let held: Vec<_> = (0..crate::user_mcp_store::MAX_CONCURRENT_PER_USER)
        .map(|_| app.mcp.user_connection_slot("alice").expect("slot"))
        .collect();
    for tail in ["reconnect", "test"] {
        let reply = route(
            &app,
            "POST",
            &format!("{BASE}/one/{tail}"),
            json!({}),
            "alice",
        );
        assert_eq!(reply.status, 409, "{tail}: {:?}", reply.body);
        assert_eq!(
            reply.body["message"],
            crate::mcp::user_servers::CONNECTION_LIMIT_ERROR,
            "{tail} must preserve the cap class, not classify it as unavailable"
        );
    }
    drop(held);
}

#[test]
fn plan_is_excluded_on_the_call_path() {
    let app = fixture("plan-call");
    assert_eq!(create(&app, "alice", "one").status, 201);
    let err = crate::mcp::user_servers::call(
        &app.mcp,
        "plan",
        "alice",
        "one",
        "tool",
        &json!({}),
        &Arc::new(AtomicBool::new(false)),
        &[],
        Some(&principal("alice")),
        None,
    )
    .unwrap_err();
    assert_eq!(err, "unknown MCP server: one");
}

#[test]
fn stored_url_never_appears_in_list_audit_or_events() {
    let app = fixture("url-marker");
    let marker = "MARKER-stored-url-3e9a";
    let subscription = app.events.try_subscribe("alice", Some(0)).unwrap();
    let created = create_with(
        &app,
        "alice",
        "quiet",
        &format!("https://example.com/mcp?token={marker}"),
    );
    assert_eq!(created.status, 201, "{:?}", created.body);
    assert!(!created.body.to_string().contains(marker));
    let list = route(&app, "GET", BASE, json!({}), "alice");
    assert!(!list.body.to_string().contains(marker));
    let patch = route(
        &app,
        "PATCH",
        &format!("{BASE}/quiet"),
        json!({"description": "d"}),
        "alice",
    );
    assert!(!patch.body.to_string().contains(marker));
    for entry in app.store.list_audit(100).unwrap() {
        assert!(!entry.detail.contains(marker), "audit leaked: {entry:?}");
    }
    while let Ok(event) = subscription.rx.try_recv() {
        assert!(!event.to_string().contains(marker), "event leaked: {event}");
    }
}
