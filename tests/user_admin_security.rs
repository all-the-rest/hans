//! Security regression tests for user provisioning (#131): delete ordering,
//! operator-global MCP handover, sharing references, disabled SSO
//! principals, concurrent idempotent create and the provisioning rate limit.

mod support;

use serde_json::{json, Value};
use support::*;

#[test]
fn delete_hands_operator_rows_over_and_updates_sharing() {
    let server = start(
        "delete",
        json!([
            user("alice", "alice-password", "admin"),
            user("bob", "bob-password", "admin"),
            user("carol", "carol-pw", "user")
        ]),
        json!({"sharing": {"enabled": true, "allowedUsers": ["carol"]}}),
    );
    let port = server.port;
    {
        let conn = db(&server.dir);
        conn.execute(
            "INSERT INTO mcp_tool_servers (server, owner, updated_at) VALUES ('files', 'alice', 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO mcp_tools (server, tool, owner, sealed_live, sealed_approved, updated_at)
             VALUES ('files', 'read', 'alice', '', '', 1)",
            [],
        )
        .unwrap();
    }
    let (status, body) = admin(port, "DELETE", "/api/admin/users/alice", None);
    assert_eq!(status, 200, "{body}");
    {
        let conn = db(&server.dir);
        let owner: String = conn
            .query_row(
                "SELECT owner FROM mcp_tool_servers WHERE server='files'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(owner, "bob", "operator-global policy follows the successor");
        let tools: i64 = conn
            .query_row("SELECT COUNT(*) FROM mcp_tools", [], |row| row.get(0))
            .unwrap();
        assert_eq!(tools, 1, "operator-global rows must not be wiped");
    }
    // The remaining admin deletes a user referenced by the sharing allowlist.
    let (status, body, _) = request(
        port,
        "DELETE",
        "/api/admin/users/carol",
        Some(&basic("bob", "bob-password")),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let written: Value =
        serde_json::from_str(&std::fs::read_to_string(server.dir.join("hans.json")).unwrap())
            .unwrap();
    assert_eq!(written["sharing"]["allowedUsers"], json!([]));
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn delete_refuses_to_widen_a_model_allowlist() {
    let server = start(
        "allowlist",
        json!([
            user("alice", "alice-password", "admin"),
            user("carol", "carol-pw", "user")
        ]),
        json!({
            "providers": {"fake": {"type": "fake", "allowedUsers": ["carol"]}},
            "models": [{"id": "m1", "provider": "fake", "default": true}]
        }),
    );
    let (status, _) = admin(server.port, "DELETE", "/api/admin/users/carol", None);
    assert_eq!(
        status, 409,
        "removing the last allowed user must not make the model unrestricted"
    );
    let written: Value =
        serde_json::from_str(&std::fs::read_to_string(server.dir.join("hans.json")).unwrap())
            .unwrap();
    assert_eq!(
        written["providers"]["fake"]["allowedUsers"],
        json!(["carol"])
    );
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn delete_refuses_to_widen_a_legacy_provider_allowlist() {
    let server = start(
        "allowlist-legacy",
        json!([
            user("alice", "alice-password", "admin"),
            user("carol", "carol-pw", "user")
        ]),
        json!({"provider": {"type": "fake", "allowedUsers": ["carol"]}}),
    );
    let (status, _) = admin(server.port, "DELETE", "/api/admin/users/carol", None);
    assert_eq!(
        status, 409,
        "the legacy root provider block is enforced like providers/models"
    );
    let written: Value =
        serde_json::from_str(&std::fs::read_to_string(server.dir.join("hans.json")).unwrap())
            .unwrap();
    assert_eq!(written["provider"]["allowedUsers"], json!(["carol"]));
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn disable_pauses_automations_and_keeps_conversations() {
    let server = start(
        "disable",
        json!([user("alice", "alice-password", "admin")]),
        json!({"automations": {"enabled": true}}),
    );
    let port = server.port;
    let (status, _) = admin(
        port,
        "POST",
        "/api/admin/users",
        Some(&json!({"username": "carol", "password": "carol-pw"}).to_string()),
    );
    assert_eq!(status, 201);
    let carol = basic("carol", "carol-pw");
    let (status, body, _) = request(port, "POST", "/api/sessions", Some(&carol), Some("{}"));
    assert_eq!(status, 201, "{body}");
    let session = json_body(&body)["id"].as_str().unwrap().to_string();
    let automation = json!({
        "name": "reminder",
        "trigger": {"type": "at", "at": "2099-01-01T00:00:00Z"},
        "action": {"type": "prompt", "prompt": "hello"},
        "sessionId": session,
    })
    .to_string();
    let (status, body, _) = request(
        port,
        "POST",
        "/api/automations",
        Some(&carol),
        Some(&automation),
    );
    assert_eq!(status, 201, "{body}");
    let (status, _) = admin(port, "POST", "/api/admin/users/carol/disable", Some("{}"));
    assert_eq!(status, 200);
    let conn = db(&server.dir);
    let conversations: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sessions WHERE username = 'carol'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(conversations, 1, "disable must keep conversations");
    let state: String = conn
        .query_row(
            "SELECT status FROM automations WHERE username = 'carol'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(state, "paused", "disable must pause background work");
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn disabled_principals_are_rejected_on_sso_even_with_auto_create() {
    let server = start(
        "sso",
        json!([
            user("alice", "alice-password", "admin"),
            {"username": "carol", "passwordHash": hans::auth::hash_password("carol-pw").unwrap(),
             "role": "user", "disabled": true}
        ]),
        json!({"sso": {"mode": "header", "trustedProxies": ["127.0.0.1/32"],
                       "allowBasicAuth": true, "autoCreateUsers": true}}),
    );
    assert_eq!(sso(server.port, "carol"), 401);
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn auto_create_is_charged_to_the_login_bucket() {
    let server = start(
        "sso-limit",
        json!([user("alice", "alice-password", "admin")]),
        json!({"limits": {"loginPerMinute": 1},
               "sso": {"mode": "header", "trustedProxies": ["127.0.0.1/32"],
                       "autoCreateUsers": true}}),
    );
    assert_eq!(sso(server.port, "mallory"), 200);
    // Provisioning costs scrypt plus a config write: the bucket is empty.
    assert_eq!(sso(server.port, "eve"), 429);
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn concurrent_create_with_one_external_id_yields_one_user() {
    let server = start(
        "concurrent",
        json!([user("alice", "alice-password", "admin")]),
        json!({}),
    );
    let port = server.port;
    let call = |name: &str| {
        let body = json!({"username": name, "externalId": "bff-1"}).to_string();
        admin(port, "POST", "/api/admin/users", Some(&body)).0
    };
    let (first, second) = std::thread::scope(|scope| {
        let a = scope.spawn(|| call("dave"));
        let b = scope.spawn(|| call("dave-retry"));
        (a.join().unwrap(), b.join().unwrap())
    });
    let mut statuses = [first, second];
    statuses.sort();
    assert_eq!(statuses, [200, 201], "retry must not duplicate");
    let (status, body) = admin(port, "GET", "/api/admin/users", None);
    assert_eq!(status, 200);
    let matching = json_body(&body)["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["externalId"] == "bff-1")
        .count();
    assert_eq!(matching, 1);
    let _ = std::fs::remove_dir_all(&server.dir);
}
