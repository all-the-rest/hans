use super::*;
use crate::db::{now_ms, Store};
use crate::plugin_state::MAX_PLUGIN_STATE_BYTES;

fn temp_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "hans-goal-migration-{name}-{}-{}.sqlite",
        std::process::id(),
        now_ms()
    ))
}

fn legacy_table(store: &Store, session_id: &str, owner: &str, sealed: &str) {
    legacy_table_at(store, session_id, owner, sealed, 1234);
}

fn legacy_table_at(store: &Store, session_id: &str, owner: &str, sealed: &str, updated_at: i64) {
    let conn = store.connection();
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS session_goals (
               session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
               owner TEXT NOT NULL,
               goal TEXT NOT NULL,
               updated_at INTEGER NOT NULL
             );",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO session_goals (session_id, owner, goal, updated_at)
             VALUES (?1, ?2, ?3, ?4)",
        params![session_id, owner, sealed, updated_at],
    )
    .unwrap();
}

fn legacy_table_exists_raw(path: &std::path::Path) -> bool {
    let raw = rusqlite::Connection::open(path).unwrap();
    let exists: bool = raw
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master
                                WHERE type = 'table' AND name = 'session_goals')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    exists
}

#[test]
fn legacy_goal_rows_migrate_into_plugin_state_and_rekey() {
    let path = temp_path("rows");
    let old = Crypto::new([7u8; 32]);
    let store = Store::open_with_crypto(&path, old.clone()).unwrap();
    let session = store.create_session("alice", "goal migration").unwrap();
    let legacy = json!({
        "text": "ship it",
        "status": "active",
        "verify": "true",
        "lastCheck": null,
        "updatedAt": 1234
    });
    let sealed = old.encrypt("alice", &legacy.to_string()).unwrap();
    legacy_table(&store, &session.id, "alice", &sealed);
    drop(store);

    let reopened = Store::open_with_crypto(&path, old.clone()).unwrap();
    let state = crate::plugin_state::load(&reopened, "goal", &session.id)
        .unwrap()
        .unwrap();
    assert_eq!(state["text"], "ship it");
    assert_eq!(state["verify"], "true");
    assert_eq!(state["rounds"], 0);
    assert_eq!(state["maxRounds"], DEFAULT_MAX_ROUNDS);
    assert!(!legacy_table_exists_raw(&path));

    // The generic store's rekey and user wipe cover the migrated row.
    let new = Crypto::new([9u8; 32]);
    reopened.rekey(&old, &new).unwrap();
    drop(reopened);
    let with_new = Store::open_with_crypto(&path, new).unwrap();
    assert_eq!(
        crate::plugin_state::load(&with_new, "goal", &session.id)
            .unwrap()
            .unwrap()["text"],
        "ship it"
    );
    crate::user_wipe::wipe_store(&with_new, "alice").unwrap();
    assert_eq!(
        crate::plugin_state::load(&with_new, "goal", &session.id).unwrap(),
        None
    );
    let _ = std::fs::remove_file(path);
}

#[test]
fn corrupt_foreign_or_malformed_legacy_rows_abort_without_dropping_the_table() {
    let crypto = Crypto::new([7u8; 32]);
    let cases: Vec<(&str, String, String)> = vec![
        (
            "corrupt",
            "alice".to_string(),
            "not-a-sealed-goal".to_string(),
        ),
        (
            "foreign",
            "bob".to_string(),
            crypto
                .encrypt(
                    "bob",
                    &json!({"text":"x","status":"active","updatedAt":1}).to_string(),
                )
                .unwrap(),
        ),
        (
            "bad-check",
            "alice".to_string(),
            crypto
                .encrypt(
                    "alice",
                    &json!({
                        "text": "x", "status": "active",
                        "lastCheck": {"ok": true}, "updatedAt": 1
                    })
                    .to_string(),
                )
                .unwrap(),
        ),
        (
            "missing-updated-at",
            "alice".to_string(),
            crypto
                .encrypt("alice", &json!({"text":"x","status":"active"}).to_string())
                .unwrap(),
        ),
        (
            "oversized",
            "alice".to_string(),
            crypto
                .encrypt(
                    "alice",
                    &json!({
                        "text": "x".repeat(MAX_PLUGIN_STATE_BYTES),
                        "status": "active", "updatedAt": 1
                    })
                    .to_string(),
                )
                .unwrap(),
        ),
    ];
    for (name, owner, sealed) in cases {
        let path = temp_path(name);
        let store = Store::open_with_crypto(&path, crypto.clone()).unwrap();
        let session = store.create_session("alice", "goal migration").unwrap();
        legacy_table(&store, &session.id, &owner, &sealed);
        drop(store);

        let error = Store::open_with_crypto(&path, crypto.clone())
            .err()
            .unwrap();
        assert!(error.contains("cannot migrate goal"), "{name}: {error}");
        assert!(
            legacy_table_exists_raw(&path),
            "{name}: the legacy table survives a failed migration"
        );
        let _ = std::fs::remove_file(path);
    }
}

#[test]
fn a_conflicting_plugin_row_aborts_instead_of_being_overwritten_or_discarded() {
    let path = temp_path("conflict");
    let crypto = Crypto::new([7u8; 32]);
    let store = Store::open_with_crypto(&path, crypto.clone()).unwrap();
    let session = store.create_session("alice", "goal migration").unwrap();
    let existing = json!({"text": "newer", "status": "paused"});
    crate::plugin_state::save(&store, "goal", &session.id, "alice", &existing).unwrap();
    let sealed = crypto
        .encrypt(
            "alice",
            &json!({"text":"old","status":"active","updatedAt":1}).to_string(),
        )
        .unwrap();
    legacy_table(&store, &session.id, "alice", &sealed);
    drop(store);

    let error = Store::open_with_crypto(&path, crypto.clone())
        .err()
        .unwrap();
    assert!(error.contains("both a legacy goal"), "{error}");
    assert!(error.contains("resolve them manually"), "{error}");
    assert!(legacy_table_exists_raw(&path));

    // Nothing was overwritten: the existing plugin row is still there.
    let raw = rusqlite::Connection::open(&path).unwrap();
    let count: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM session_plugin_state WHERE session_id = ?1 AND plugin = 'goal'",
            params![session.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
    let _ = std::fs::remove_file(path);
}

#[test]
fn an_orphan_legacy_row_reports_the_missing_session() {
    let path = temp_path("orphan");
    let crypto = Crypto::new([7u8; 32]);
    let store = Store::open_with_crypto(&path, crypto.clone()).unwrap();
    let conn = store.connection();
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS session_goals (
               session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
               owner TEXT NOT NULL,
               goal TEXT NOT NULL,
               updated_at INTEGER NOT NULL
             );
             PRAGMA foreign_keys = OFF;",
    )
    .unwrap();
    let sealed = crypto
        .encrypt(
            "alice",
            &json!({"text":"x","status":"active","updatedAt":1}).to_string(),
        )
        .unwrap();
    conn.execute(
        "INSERT INTO session_goals (session_id, owner, goal, updated_at)
             VALUES ('missing-session', 'alice', ?1, 1)",
        params![sealed],
    )
    .unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    drop(conn);
    drop(store);

    let error = Store::open_with_crypto(&path, crypto).err().unwrap();
    assert!(error.contains("does not exist"), "{error}");
    assert!(
        error.contains("missing-session"),
        "the error names the orphan row: {error}"
    );
    let _ = std::fs::remove_file(path);
}

#[test]
fn a_crypto_disabled_open_leaves_the_legacy_table_untouched() {
    let path = temp_path("no-key");
    let store = Store::open(&path).unwrap();
    let session = store.create_session("alice", "goal migration").unwrap();
    legacy_table(
        &store,
        &session.id,
        "alice",
        &json!({"text":"x","status":"active","updatedAt":1}).to_string(),
    );
    drop(store);

    // `hans doctor` / `hans sandbox rebind` open without a key.
    let reopened = Store::open(&path).unwrap();
    assert!(
        legacy_table_exists_raw(&path),
        "no crypto means no migration and no drop"
    );
    drop(reopened);
    let _ = std::fs::remove_file(path);
}
