//! Reload tests for `App::reload_config` (split from `app.rs` for the line
//! budget).

use super::*;
use crate::config::validate_config;
use crate::user_mcp_store::{self, NewUserServer};

fn write_private(path: &std::path::Path, value: &serde_json::Value) {
    std::fs::write(path, serde_json::to_string(value).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn fixture(name: &str) -> (App, std::path::PathBuf, serde_json::Value) {
    let dir = std::env::temp_dir().join(format!(
        "hans-app-reload-users-{name}-{}-{}",
        std::process::id(),
        crate::db::random_id("t")
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hans.json");
    let value = serde_json::json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "port": 18788,
        "db": dir.join("hans.db"),
        "users": [{"username": "alice",
            "passwordHash": crate::auth::hash_password("pw").unwrap(), "role": "admin"}],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 43000},
        "providers": {"remote": {"type": "openai", "baseUrl": "https://example.invalid/v1",
            "apiKey": "", "model": "stub-model"}},
        "models": [{"id": "m1", "provider": "remote", "default": true}],
        "mcp": {"servers": [], "agents": {}, "timeoutMs": 10_000}
    });
    write_private(&path, &value);
    let mut config = validate_config(&value, &path.display().to_string()).unwrap();
    config.config_path = Some(path.clone());
    config.raw_json = Some(value.clone());
    let app = App::create(config, &mut |_| {}).unwrap();
    (app, path, value)
}

#[test]
fn config_reload_reconciles_persisted_user_rows() {
    let (app, path, mut value) = fixture("reconcile");
    user_mcp_store::insert(
        &app.store,
        "alice",
        &NewUserServer {
            name: "shared",
            url: "https://example.invalid/mcp",
            description: None,
            enabled: true,
            auth: None,
        },
    )
    .unwrap();
    app.reconcile_user_servers().unwrap();
    assert!(app.mcp.user_server_config("alice", "shared").is_some());

    // A config-file reload that adds an operator server with the same
    // name must retire the colliding user row: the bidirectional name
    // reservation is re-established by the post-reconcile user reload.
    value["mcp"] = serde_json::json!({
        "servers": [{"name": "shared", "url": "http://127.0.0.1:19876/mcp"}],
        "agents": {},
        "timeoutMs": 10_000
    });
    write_private(&path, &value);
    let outcome = app.reload_config();
    assert!(
        matches!(outcome, ReloadOutcome::Applied { .. }),
        "{outcome:?}"
    );
    assert!(app.mcp.server_config("shared").is_some());
    assert!(app.mcp.user_server_config("alice", "shared").is_none());
}

#[test]
fn aborted_config_reload_leaves_operator_runtime_unchanged() {
    let (app, path, mut value) = fixture("abort");
    // An undecryptable row makes `user_mcp_store::configs()` fail. Insert
    // it directly so the failure is deterministic and independent of the
    // (deferred) user-server HTTP API.
    {
        let conn = app.store.lock();
        conn.execute(
            "INSERT INTO user_mcp_servers \
             (username, name, url, description, auth, enabled, created_at, updated_at) \
             VALUES ('alice', 'bad', 'hans1:malformed', NULL, NULL, 1, 0, 0)",
            [],
        )
        .unwrap();
    }
    // A hot config change that WOULD add an operator server if the reload
    // got as far as `mcp.reconcile`.
    value["mcp"] = serde_json::json!({
        "servers": [{"name": "newop", "url": "http://127.0.0.1:19877/mcp"}],
        "agents": {},
        "timeoutMs": 10_000
    });
    write_private(&path, &value);
    let generation = app.generation();

    let outcome = app.reload_config();
    assert!(
        matches!(outcome, ReloadOutcome::Invalid { .. }),
        "{outcome:?}"
    );
    assert_eq!(app.generation(), generation, "snapshot must not swap");
    assert!(
        app.config_snapshot().config.mcp.servers.is_empty(),
        "config snapshot must stay at the old mcp settings"
    );
    assert!(
        app.mcp.server_config("newop").is_none(),
        "no partial operator reconcile on an aborted reload"
    );
    assert!(app.mcp.user_server_config("alice", "bad").is_none());
}
