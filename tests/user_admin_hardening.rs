//! Security regression tests for user provisioning (#131): field updates,
//! cookie binding, last-admin protection, residual-name refusal and rename
//! semantics.

mod support;

use serde_json::{json, Value};
use support::*;

#[test]
fn patch_fields_bind_cookies_and_protect_the_last_admin() {
    let server = start(
        "patch",
        json!([
            user("alice", "alice-password", "admin"),
            user("carol", "carol-pw", "user")
        ]),
        json!({"sharing": {"enabled": true, "allowedUsers": ["carol"]}}),
    );
    let port = server.port;
    // externalId set, clear and idempotent retry.
    let (status, body) = admin(
        port,
        "PATCH",
        "/api/admin/users/carol",
        Some(&json!({"externalId": "ext-1"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["user"]["externalId"], "ext-1");
    let (status, body) = admin(
        port,
        "PATCH",
        "/api/admin/users/carol",
        Some(&json!({"externalId": null}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    assert!(json_body(&body)["user"]["externalId"].is_null());
    let (status, _) = admin(
        port,
        "PATCH",
        "/api/admin/users/carol",
        Some(&json!({"externalId": "ext-1"}).to_string()),
    );
    assert_eq!(status, 200);
    let (status, body) = admin(
        port,
        "POST",
        "/api/admin/users",
        Some(&json!({"username": "dave", "externalId": "ext-1"}).to_string()),
    );
    assert_eq!(status, 200, "an existing externalId is an idempotent retry");
    assert_eq!(json_body(&body)["user"]["username"], "carol");
    assert_eq!(json_body(&body)["created"], false);
    // Role changes are validated, and the last enabled admin stays protected.
    let (status, _) = admin(
        port,
        "PATCH",
        "/api/admin/users/carol",
        Some(&json!({"role": "nope"}).to_string()),
    );
    assert_eq!(status, 400);
    let (status, _) = admin(
        port,
        "PATCH",
        "/api/admin/users/alice",
        Some(&json!({"role": "user"}).to_string()),
    );
    assert_eq!(status, 409);
    // A password change revokes the cookie issued for the old hash.
    let (status, _, headers) = request(
        port,
        "GET",
        "/api/me",
        Some(&basic("carol", "carol-pw")),
        None,
    );
    assert_eq!(status, 200);
    let cookie = cookie_from(&headers);
    let (status, _) = admin(
        port,
        "PATCH",
        "/api/admin/users/carol",
        Some(&json!({"password": "carol-new"}).to_string()),
    );
    assert_eq!(status, 200);
    let (status, _, _) = request(
        port,
        "GET",
        "/api/me",
        Some(&format!("Cookie: {cookie}")),
        None,
    );
    assert_eq!(status, 401, "password change must revoke old cookies");
    let (status, _, _) = request(
        port,
        "GET",
        "/api/me",
        Some(&basic("carol", "carol-pw")),
        None,
    );
    assert_eq!(status, 401);
    let (status, _, _) = request(
        port,
        "GET",
        "/api/me",
        Some(&basic("carol", "carol-new")),
        None,
    );
    assert_eq!(status, 200);
    // A referenced name cannot be renamed: the live allowlists are
    // restart-only, so a rename would leave a stale grant behind.
    let (status, _) = admin(
        port,
        "PATCH",
        "/api/admin/users/carol",
        Some(&json!({"username": "carol4"}).to_string()),
    );
    assert_eq!(status, 409);
    let written: Value =
        serde_json::from_str(&std::fs::read_to_string(server.dir.join("hans.json")).unwrap())
            .unwrap();
    assert_eq!(written["sharing"]["allowedUsers"], json!(["carol"]));
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn rename_purges_runtime_state_of_both_names() {
    let server = start(
        "rename-purge",
        json!([
            user("alice", "alice-password", "admin"),
            user("carol", "carol-pw", "user")
        ]),
        json!({}),
    );
    let port = server.port;
    // Old identity: a replay ring entry, a job, an attachment and an
    // exhausted rate-limit bucket.
    server
        .app
        .events
        .publish("carol", "session.created", json!({"sessionId": "ses_old"}));
    server.app.jobs.begin("carol", "turn", None, "old job");
    server
        .app
        .attachments
        .attach("carol", "ses_old", "test", 1, json!({}))
        .unwrap();
    assert!(server
        .app
        .limiter
        .check("messages:carol", 1, 60_000, 0)
        .is_ok());
    // Subscribed last: no queued frame masks the disconnect.
    let live = server.app.events.subscribe("carol", None);
    // A stale in-memory identity under the rename target.
    server.app.events.publish(
        "carol2",
        "session.created",
        json!({"sessionId": "ses_ghost"}),
    );
    let (status, body) = admin(
        port,
        "PATCH",
        "/api/admin/users/carol",
        Some(&json!({"username": "carol2"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    // The old subscriber is disconnected...
    assert!(matches!(
        live.rx.recv_timeout(std::time::Duration::from_millis(200)),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
    ));
    // ...and neither name can replay the old ring (since=0).
    for name in ["carol", "carol2"] {
        let replay = server.app.events.subscribe(name, Some(0));
        assert!(
            replay
                .rx
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err(),
            "{name} must not replay old events after the rename"
        );
    }
    // The other owner-keyed registries are purged for both names too.
    assert!(server.app.jobs.list("carol", 10).is_empty());
    assert!(server.app.jobs.list("carol2", 10).is_empty());
    assert!(server.app.attachments.list("carol", "ses_old").is_empty());
    assert!(
        server
            .app
            .limiter
            .check("messages:carol", 1, 60_000, 0)
            .is_ok(),
        "the old rate-limit bucket must not survive the rename"
    );
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn rename_refuses_residual_state_and_recreate_gets_a_fresh_identity() {
    let server = start(
        "rename",
        json!([user("alice", "alice-password", "admin")]),
        json!({}),
    );
    let port = server.port;
    let (status, _) = admin(
        port,
        "POST",
        "/api/admin/users",
        Some(&json!({"username": "carol", "password": "carol-pw"}).to_string()),
    );
    assert_eq!(status, 201);
    // A cookie from before the delete must stay dead after a re-create.
    let (status, _, headers) = request(
        port,
        "GET",
        "/api/me",
        Some(&basic("carol", "carol-pw")),
        None,
    );
    assert_eq!(status, 200);
    let old_cookie = cookie_from(&headers);
    // Residual non-session state (e.g. a sandbox UID) blocks the rename.
    db(&server.dir)
        .execute(
            "INSERT INTO sandbox_uids (username, uid, created_at) VALUES ('carol', 4242, 1)",
            [],
        )
        .unwrap();
    let (status, _) = admin(
        port,
        "PATCH",
        "/api/admin/users/carol",
        Some(&json!({"username": "carol2"}).to_string()),
    );
    assert_eq!(status, 409, "rename must not strand owned data");
    // Delete releases the name (and wipes more than sessions). A user that no
    // allowlist names must not rebuild the model registry (provider runtime
    // state would be dropped).
    let provider_before = server.app.models.resolve(None).unwrap().1;
    let (status, _) = admin(port, "DELETE", "/api/admin/users/carol", None);
    assert_eq!(status, 200);
    let provider_after = server.app.models.resolve(None).unwrap().1;
    assert!(
        std::sync::Arc::ptr_eq(&provider_before, &provider_after),
        "an unrelated delete must keep provider runtime state"
    );
    let uids: i64 = db(&server.dir)
        .query_row(
            "SELECT COUNT(*) FROM sandbox_uids WHERE username = 'carol'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(uids, 0, "delete must wipe non-session rows too");
    // A re-create is a fresh identity.
    let (status, _) = admin(
        port,
        "POST",
        "/api/admin/users",
        Some(&json!({"username": "carol", "password": "carol-pw"}).to_string()),
    );
    assert_eq!(status, 201);
    let (status, _, _) = request(
        port,
        "GET",
        "/api/me",
        Some(&format!("Cookie: {old_cookie}")),
        None,
    );
    assert_eq!(
        status, 401,
        "a re-created name must not revive the old cookie"
    );
    // A clean identity can be renamed; its cookie dies with the rename.
    let (status, _, headers) = request(
        port,
        "GET",
        "/api/me",
        Some(&basic("carol", "carol-pw")),
        None,
    );
    assert_eq!(status, 200);
    let cookie = cookie_from(&headers);
    let (status, body) = admin(
        port,
        "PATCH",
        "/api/admin/users/carol",
        Some(&json!({"username": "carol3"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, _) = request(
        port,
        "GET",
        "/api/me",
        Some(&format!("Cookie: {cookie}")),
        None,
    );
    assert_eq!(status, 401);
    let _ = std::fs::remove_dir_all(&server.dir);
}
