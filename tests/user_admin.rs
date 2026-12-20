//! HTTP-level tests for the explicit user provisioning API (issue #131):
//! idempotent create, rename, disable (live credential revocation), cascade
//! delete, admin scoping and the default-off implicit SSO creation.

mod support;

use serde_json::{json, Value};
use support::*;

/// Two-user server (alice admin, bob user) with the given `sso` block.
fn start(name: &str, sso: Value) -> TestServer {
    support::start(
        name,
        json!([
            user("alice", "alice-password", "admin"),
            user("bob", "bob-password", "user")
        ]),
        json!({"sso": sso}),
    )
}

fn admin_request(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> (u16, String, Vec<(String, String)>) {
    request(
        port,
        method,
        path,
        Some(&basic("alice", "alice-password")),
        body,
    )
}

#[test]
fn provisioning_sync_lifecycle_is_idempotent_and_revokes_live_credentials() {
    let server = start("lifecycle", json!({}));
    // Create with an external id.
    let (status, body, _) = admin_request(
        server.port,
        "POST",
        "/api/admin/users",
        Some(
            &json!({"username": "carol", "externalId": "bff-9", "password": "carol-pw"})
                .to_string(),
        ),
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(json_body(&body)["user"]["username"], "carol");
    assert_eq!(json_body(&body)["created"], true);
    assert!(json_body(&body)["user"].get("passwordHash").is_none());

    // Retry with the same external id (even a different username) is a no-op,
    // but the response names the requested fields that did not match.
    let (status, body, _) = admin_request(
        server.port,
        "POST",
        "/api/admin/users",
        Some(&json!({"username": "carol-retry", "externalId": "bff-9"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["user"]["username"], "carol");
    assert_eq!(json_body(&body)["created"], false);
    assert_eq!(json_body(&body)["mismatch"], json!(["username"]));
    let (status, body, _) = admin_request(server.port, "GET", "/api/admin/users", None);
    assert_eq!(status, 200, "{body}");
    let carols = json_body(&body)["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|user| user["externalId"] == "bff-9")
        .count();
    assert_eq!(carols, 1, "a retried create must not duplicate the user");

    // A duplicate username under another external id is a conflict.
    let (status, _, _) = admin_request(
        server.port,
        "POST",
        "/api/admin/users",
        Some(&json!({"username": "carol", "externalId": "bff-10"}).to_string()),
    );
    assert_eq!(status, 409);

    // Log in as carol, keep the cookie, then rename the account.
    let (status, _, headers) = request(
        server.port,
        "GET",
        "/api/me",
        Some(&basic("carol", "carol-pw")),
        None,
    );
    assert_eq!(status, 200);
    let old_cookie = cookie_from(&headers);
    let (status, body, _) = admin_request(
        server.port,
        "PATCH",
        "/api/admin/users/carol",
        Some(&json!({"username": "carol2"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["user"]["username"], "carol2");
    let (status, _, _) = header_request(
        server.port,
        "GET",
        "/api/me",
        &[("Cookie".to_string(), old_cookie)],
        None,
    );
    assert_eq!(
        status, 401,
        "a renamed principal's old cookie must not resolve"
    );

    // A fresh login, then disable: both Basic and the live cookie fail.
    let (status, _, headers) = request(
        server.port,
        "GET",
        "/api/me",
        Some(&basic("carol2", "carol-pw")),
        None,
    );
    assert_eq!(status, 200);
    let live_cookie = cookie_from(&headers);
    let (status, body, _) = admin_request(
        server.port,
        "POST",
        "/api/admin/users/carol2/disable",
        Some("{}"),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["user"]["disabled"], true);
    let (status, _, _) = request(
        server.port,
        "GET",
        "/api/me",
        Some(&basic("carol2", "carol-pw")),
        None,
    );
    assert_eq!(status, 401, "disabled users must not authenticate");
    let (status, _, _) = header_request(
        server.port,
        "GET",
        "/api/me",
        &[("Cookie".to_string(), live_cookie)],
        None,
    );
    assert_eq!(status, 401, "disable must revoke an already issued cookie");
    // An omitted `disabled` is not a request: the idempotent retry must not
    // report a mismatch just because the existing account is disabled.
    let (status, body, _) = admin_request(
        server.port,
        "POST",
        "/api/admin/users",
        Some(&json!({"username": "carol2", "externalId": "bff-9"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["mismatch"], json!([]), "{body}");

    // Enable again, create data, then delete: the account and its rows go.
    let (status, _, _) = admin_request(
        server.port,
        "POST",
        "/api/admin/users/carol2/enable",
        Some("{}"),
    );
    assert_eq!(status, 200);
    let (status, body, _) = request(
        server.port,
        "POST",
        "/api/sessions",
        Some(&basic("carol2", "carol-pw")),
        Some("{}"),
    );
    assert_eq!(status, 201, "{body}");
    let (status, body, _) = admin_request(server.port, "DELETE", "/api/admin/users/carol2", None);
    assert_eq!(status, 200, "{body}");
    let (status, _, _) = admin_request(server.port, "GET", "/api/admin/users/carol2", None);
    assert_eq!(status, 404);
    let raw = db(&server.dir);
    let sessions: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM sessions WHERE username = 'carol2'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(sessions, 0, "delete must wipe the user's sessions");
    // The mutation audit row is written immediately; a successful cleanup
    // adds no second row.
    let delete_rows: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'user.delete' AND detail = 'carol2'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let cleanup_rows: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'user.delete.cleanup'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(delete_rows, 1);
    assert_eq!(cleanup_rows, 0, "successful delete must not audit cleanup");

    // Unknown targets are hidden, non-admins never reach the surface, and the
    // last enabled admin cannot delete themselves.
    let (status, _, _) = admin_request(server.port, "DELETE", "/api/admin/users/ghost", None);
    assert_eq!(status, 404);
    let (status, _, _) = request(
        server.port,
        "GET",
        "/api/admin/users",
        Some(&basic("bob", "bob-password")),
        None,
    );
    assert_eq!(status, 403);
    let (status, _, _) = admin_request(
        server.port,
        "POST",
        "/api/admin/users/alice/disable",
        Some("{}"),
    );
    assert_eq!(status, 409, "the last enabled admin cannot be disabled");
    let (status, _, _) = admin_request(server.port, "DELETE", "/api/admin/users/alice", None);
    assert_eq!(status, 409);
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn implicit_sso_creation_is_off_unless_configured() {
    let off = start(
        "sso-off",
        json!({"mode": "header", "trustedProxies": ["127.0.0.1/32"], "allowBasicAuth": true}),
    );
    let mallory = vec![("X-Forwarded-User".to_string(), "mallory".to_string())];
    let (status, _, _) = header_request(off.port, "GET", "/api/me", &mallory, None);
    assert_eq!(status, 401, "unknown principals are rejected by default");
    let (status, body, _) = request(
        off.port,
        "GET",
        "/api/admin/users",
        Some(&basic("alice", "alice-password")),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("mallory"));
    let _ = std::fs::remove_dir_all(&off.dir);

    let on = start(
        "sso-on",
        json!({"mode": "header", "trustedProxies": ["127.0.0.1/32"],
               "allowBasicAuth": true, "autoCreateUsers": true}),
    );
    let (status, body, _) = header_request(on.port, "GET", "/api/me", &mallory, None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["username"], "mallory");
    assert_eq!(json_body(&body)["auth"], "sso");
    let (status, body, _) = request(
        on.port,
        "GET",
        "/api/admin/users",
        Some(&basic("alice", "alice-password")),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let users = json_body(&body)["data"].as_array().unwrap().clone();
    assert!(users.iter().any(|user| user["username"] == "mallory"));
    // The second request reuses the provisioned account instead of failing.
    let (status, _, _) = header_request(on.port, "GET", "/api/me", &mallory, None);
    assert_eq!(status, 200);
    let _ = std::fs::remove_dir_all(&on.dir);
}
