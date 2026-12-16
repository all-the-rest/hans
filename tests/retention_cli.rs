//! CLI acceptance for `hans prune` (#76): dry-run writes nothing, apply
//! honors the strict retention config, never deletes drafts offline, exports
//! audit rows with mode 0600 and restores append-only triggers.

use hans::auth::hash_password;
use hans::crypto::Crypto;
use hans::db::Store;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn temp_dir(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "hans-prune-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ))
}

fn write_config(dir: &Path) -> std::path::PathBuf {
    let value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": hash_password("pw").unwrap(), "role": "admin"}],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes")},
        "provider": {"type": "fake"},
        "retention": {
            "disposable": {"enabled": true, "days": 14},
            "sessions": {"enabled": true, "archivedDays": 30, "maxPerDay": 10},
            "auditLog": {"enabled": true, "days": 30}
        }
    });
    let path = dir.join("hans.json");
    std::fs::write(&path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

#[test]
fn prune_dry_run_and_apply_end_to_end() {
    let dir = temp_dir("e2e");
    std::fs::create_dir_all(&dir).unwrap();
    let config = write_config(&dir);
    let db = dir.join("hans.db");
    let crypto = Crypto::from_config(None, "0123456789abcdef0123456789abcdef", false).unwrap();
    let store = Store::open_with_crypto(&db, crypto).unwrap();
    let now = hans::db::now_ms();
    let old = now - 100 * 24 * 60 * 60 * 1000;
    let session = store.create_session("alice", "old archived").unwrap();
    let survivor = store.create_session("alice", "survivor").unwrap();
    store
        .set_session_flags(&session.id, "alice", None, Some(true))
        .unwrap();
    for (sid, content) in [(&session.id, "durable"), (&survivor.id, "durable")] {
        store
            .add_message(
                sid,
                "alice",
                hans::db::NewMessage {
                    role: "user",
                    content,
                    ..Default::default()
                },
            )
            .unwrap();
    }
    store
        .add_message(
            &survivor.id,
            "alice",
            hans::db::NewMessage {
                role: "assistant_draft",
                content: "stale draft",
                ..Default::default()
            },
        )
        .unwrap();
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("PRAGMA busy_timeout = 5000;").unwrap();
        conn.execute(
            "UPDATE sessions SET archived_at = ?1, updated_at = ?1 WHERE id = ?2",
            rusqlite::params![old, session.id],
        )
        .unwrap();
        conn.execute(
            "UPDATE messages SET created_at = ?1",
            rusqlite::params![old],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_queue (id, username, session_id, text, model, status, created_at, delivered_at)
             VALUES ('q_old', 'alice', ?1, 'sealed', NULL, 'delivered', ?2, ?2)",
            rusqlite::params![session.id, old],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO audit_log (username, action, detail, ip, created_at)
             VALUES ('alice', 'old.audit', 'old', NULL, ?1)",
            rusqlite::params![old],
        )
        .unwrap();
    }
    drop(store);

    let dry = Command::new(env!("CARGO_BIN_EXE_hans"))
        .args(["prune", "--dry-run"])
        .env("HANS_CONFIG", &config)
        .output()
        .unwrap();
    assert!(dry.status.success(), "{dry:?}");
    let report: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(report["mode"], "dry-run");
    assert_eq!(report["disposable"]["queue"], 1);
    assert_eq!(report["sessions"]["eligibleTrees"], 1);
    assert_eq!(report["auditLog"]["candidates"], 1);
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let sessions: i64 = conn
            .query_row("SELECT COUNT(*) FROM sessions", [], |row| row.get(0))
            .unwrap();
        assert_eq!(sessions, 2);
        let drafts: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM messages WHERE role = 'assistant_draft'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(drafts, 1);
    }

    let export = dir.join("audit.json");
    let apply = Command::new(env!("CARGO_BIN_EXE_hans"))
        .args([
            "prune",
            "--apply",
            "--audit-export",
            export.to_str().unwrap(),
        ])
        .env("HANS_CONFIG", &config)
        .output()
        .unwrap();
    assert!(apply.status.success(), "{apply:?}");
    let report: Value = serde_json::from_slice(&apply.stdout).unwrap();
    assert_eq!(report["mode"], "apply");
    assert_eq!(report["disposable"]["queue"], 1);
    assert_eq!(report["disposable"]["drafts"], 0);
    assert_eq!(report["sessions"]["deletedTrees"], 1);
    assert_eq!(report["auditLog"]["deleted"], 1);
    assert_eq!(
        std::fs::metadata(&export).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let conn = rusqlite::Connection::open(&db).unwrap();
    let sessions: i64 = conn
        .query_row("SELECT COUNT(*) FROM sessions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(sessions, 1);
    let queue: i64 = conn
        .query_row("SELECT COUNT(*) FROM session_queue", [], |row| row.get(0))
        .unwrap();
    assert_eq!(queue, 0);
    let drafts: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM messages WHERE role = 'assistant_draft'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        drafts, 1,
        "offline prune must never delete drafts in a surviving session"
    );
    let denied = conn
        .execute(
            "DELETE FROM audit_log WHERE action = 'retention.audit_tombstone'",
            [],
        )
        .unwrap_err();
    assert!(denied.to_string().contains("append-only"), "{denied}");
    let _ = std::fs::remove_dir_all(dir);
}
