//! Delete regression tests: operator-policy handover for a former operator
//! and the delete reservation that keeps a name from being re-provisioned
//! while its cleanup runs.

use super::*;
use crate::config::validate_config;
use crate::users_admin::{create_user, provision_sso_user, update_user, NewUser, UserPatch};
use serde_json::json;

#[test]
fn cleanup_outcomes_keep_unknown_distinct_from_residual() {
    assert_eq!(cleanup_detail("u", Ok(false), false), None);
    assert_eq!(
        cleanup_detail("u", Ok(false), true).as_deref(),
        Some("u:failed")
    );
    assert_eq!(
        cleanup_detail("u", Ok(true), false).as_deref(),
        Some("u:residual")
    );
    assert_eq!(
        cleanup_detail("u", Err("locked".to_string()), false).as_deref(),
        Some("u:unknown")
    );
    assert_eq!(
        cleanup_detail("u", Err("locked".to_string()), true).as_deref(),
        Some("u:unknown")
    );
}

struct Fixture {
    app: App,
    dir: std::path::PathBuf,
    path: std::path::PathBuf,
    value: serde_json::Value,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn write_private(path: &std::path::Path, value: &serde_json::Value) {
    std::fs::write(path, serde_json::to_string(value).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn fixture(name: &str) -> Fixture {
    let dir = std::env::temp_dir().join(format!(
        "hans-users-admin-{name}-{}-{}",
        std::process::id(),
        crate::db::random_id("t")
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hans.json");
    let value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "port": 18789,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice",
             "passwordHash": crate::auth::hash_password("pw").unwrap(), "role": "admin"},
            {"username": "bob",
             "passwordHash": crate::auth::hash_password("pw").unwrap(), "role": "admin"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 43000},
        "providers": {"remote": {"type": "openai", "baseUrl": "https://example.invalid/v1",
            "apiKey": "", "model": "stub-model"}},
        "models": [{"id": "m1", "provider": "remote", "default": true}],
        "mcp": {"servers": [], "agents": {}, "timeoutMs": 1000},
        "sso": {"mode": "header", "trustedProxies": ["127.0.0.1/32"],
                "autoCreateUsers": true}
    });
    write_private(&path, &value);
    let mut config = validate_config(&value, &path.display().to_string()).unwrap();
    config.config_path = Some(path.clone());
    config.raw_json = Some(value.clone());
    Fixture {
        app: App::create(config, &mut |_| {}).unwrap(),
        dir,
        path,
        value,
    }
}

/// Seed one operator-global server with a blocked (approved but disabled)
/// tool and a pending-review tool, both sealed to `owner`.
fn seed_policies(app: &App, owner: &str) {
    let crypto = app.store.crypto();
    let blocked_live = crypto.encrypt(owner, "{\"tool\":\"blocked\"}").unwrap();
    let blocked_approved = crypto.encrypt(owner, "{\"tool\":\"blocked\"}").unwrap();
    let pending_live = crypto.encrypt(owner, "{\"tool\":\"pending\"}").unwrap();
    let conn = app.store.lock();
    conn.execute(
        "INSERT INTO mcp_tool_servers (server, owner, updated_at) VALUES ('files', ?1, 1)",
        rusqlite::params![owner],
    )
    .unwrap();
    for (tool, enabled, pending, live, approved) in [
        ("blocked", 0, 0, blocked_live, blocked_approved),
        ("pending", 0, 1, pending_live, String::new()),
    ] {
        conn.execute(
            "INSERT INTO mcp_tools
             (server, tool, owner, enabled, mode, mode_explicit, pending, classification,
              sealed_live, sealed_approved, updated_at)
             VALUES ('files', ?1, ?2, ?3, 'ask', 0, ?4, 'write', ?5, ?6, 1)",
            rusqlite::params![tool, owner, enabled, pending, live, approved],
        )
        .unwrap();
    }
}

fn assert_policies_handed_over(app: &App, successor: &str) {
    let crypto = app.store.crypto();
    let conn = app.store.lock();
    let server_owner: String = conn
        .query_row(
            "SELECT owner FROM mcp_tool_servers WHERE server='files'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(server_owner, successor);
    for (tool, pending) in [("blocked", 0), ("pending", 1)] {
        let (owner, enabled, stored_pending, sealed_live): (String, i64, i64, String) = conn
            .query_row(
                "SELECT owner, enabled, pending, sealed_live FROM mcp_tools
                  WHERE server='files' AND tool=?1",
                rusqlite::params![tool],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(owner, successor, "{tool} must follow the successor");
        assert_eq!(enabled, 0, "{tool} must stay blocked");
        assert_eq!(stored_pending, pending, "{tool} pending flag changed");
        assert!(crypto.decrypt(successor, &sealed_live).is_ok());
        assert!(
            crypto.decrypt("alice", &sealed_live).is_err(),
            "{tool} must not stay sealed to the departing account"
        );
    }
    let ours: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM mcp_tools WHERE owner='alice'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(ours, 0);
}

#[test]
fn disable_then_delete_hands_over_blocked_and_pending_policies() {
    let fixture = fixture("disable-delete");
    seed_policies(&fixture.app, "alice");
    let patch = UserPatch {
        disabled: Some(true),
        ..UserPatch::default()
    };
    update_user(&fixture.app, "bob", "alice", patch, None).unwrap();
    assert_eq!(
        crate::mcp_policy_store::operator_owner(&fixture.app.config),
        "bob",
        "a disabled operator is no longer the owner"
    );
    delete_user(&fixture.app, "bob", "alice", None).unwrap();
    assert_policies_handed_over(&fixture.app, "bob");
}

#[test]
fn demote_then_delete_hands_over_blocked_and_pending_policies() {
    let fixture = fixture("demote-delete");
    seed_policies(&fixture.app, "alice");
    let patch = UserPatch {
        role: Some("user".to_string()),
        ..UserPatch::default()
    };
    update_user(&fixture.app, "bob", "alice", patch, None).unwrap();
    assert_eq!(
        crate::mcp_policy_store::operator_owner(&fixture.app.config),
        "bob",
        "a demoted operator is no longer the owner"
    );
    delete_user(&fixture.app, "bob", "alice", None).unwrap();
    assert_policies_handed_over(&fixture.app, "bob");
}

#[test]
fn a_name_being_deleted_cannot_be_recreated_renamed_sso_provisioned_or_reloaded() {
    let fixture = fixture("reservation");
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    let wait = std::time::Duration::from_secs(30);
    let mut hook = move || {
        let _ = entered_tx.send(());
        let _ = resume_rx.recv_timeout(wait);
    };
    // Panic-safe release: an assertion failure still resumes the worker, so
    // the scoped join can never hang on the post-commit seam.
    struct Release(std::sync::mpsc::Sender<()>);
    impl Drop for Release {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }
    std::thread::scope(|scope| {
        let handle =
            scope.spawn(|| delete_user_with(&fixture.app, "bob", "alice", None, &mut hook));
        let release = Release(resume_tx);
        // The account is durably removed and the config lock released, but
        // the destructive cleanup is paused: every provisioning path must
        // still refuse the name.
        entered_rx
            .recv_timeout(wait)
            .expect("delete did not reach the post-commit seam");
        assert!(fixture.app.config.user("alice").is_none());
        assert!(fixture.app.deleting.contains("alice"));

        let create = create_user(
            &fixture.app,
            "bob",
            NewUser {
                username: "alice".to_string(),
                ..NewUser::default()
            },
            None,
        );
        assert_eq!(
            create.unwrap_err(),
            UserAdminError::Conflict("user is being deleted")
        );
        assert_eq!(
            provision_sso_user(&fixture.app, "alice", None).unwrap_err(),
            UserAdminError::Conflict("user is being deleted")
        );
        let rename = UserPatch {
            username: Some("alice".to_string()),
            ..UserPatch::default()
        };
        assert_eq!(
            update_user(&fixture.app, "bob", "bob", rename, None).unwrap_err(),
            UserAdminError::Conflict("user is being deleted")
        );
        // A reload that re-adds the name from the file must be rejected too.
        let after_delete = std::fs::read(&fixture.path).unwrap();
        write_private(&fixture.path, &fixture.value);
        let outcome = fixture.app.reload_config();
        assert!(
            matches!(outcome, crate::config_store::ReloadOutcome::Invalid { .. }),
            "{outcome:?}"
        );
        // The rejected file stays on disk. An unrelated update must not load
        // it, commit it wholesale and publish the reserved name through the
        // directory sync.
        let unrelated = UserPatch {
            external_id: Some(Some("bob-2".to_string())),
            ..UserPatch::default()
        };
        assert_eq!(
            update_user(&fixture.app, "bob", "bob", unrelated, None).unwrap_err(),
            UserAdminError::Conflict("user is being deleted")
        );
        assert!(
            fixture.app.config.user("alice").is_none(),
            "the reserved name must not be resurrected"
        );
        assert!(fixture.app.config.user_by_external_id("bob-2").is_none());
        // An intervening non-user admin write records the whole on-disk
        // document (including the reserved name) as the reload baseline.
        let mut root: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&fixture.path).unwrap()).unwrap();
        root["mcp"]["timeoutMs"] = json!(2000);
        {
            let _guard = crate::admin_providers::config_write_guard();
            crate::mcp_admin::write_root_value(
                &fixture.app.config,
                &fixture.app.config_store,
                &root,
            )
            .unwrap();
        }
        // A hot-key-only reload now has no raw `users` diff, but it still
        // publishes the directory: the reservation guard must run anyway.
        root["mcp"]["timeoutMs"] = json!(3000);
        write_private(&fixture.path, &root);
        let outcome = fixture.app.reload_config();
        assert!(
            matches!(outcome, crate::config_store::ReloadOutcome::Invalid { .. }),
            "hot-key-only reload must not publish a reserved user: {outcome:?}"
        );
        assert!(
            fixture.app.config.user("alice").is_none(),
            "the reserved name must stay unpublished"
        );
        std::fs::write(&fixture.path, after_delete).unwrap();

        drop(release);
        handle.join().unwrap().unwrap();
    });
    assert!(!fixture.app.deleting.contains("alice"));
    // The reservation is released once the cleanup finished.
    let (user, created) = create_user(
        &fixture.app,
        "bob",
        NewUser {
            username: "alice".to_string(),
            ..NewUser::default()
        },
        None,
    )
    .unwrap();
    assert!(created);
    assert_eq!(user.username, "alice");
}
