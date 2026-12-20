//! Compatibility shim for the retired core goal table (#144).
//!
//! The goal mechanism is now the shipped `goal` psychoscript plugin and its
//! state lives in `session_plugin_state` (owner-bound, encrypted). This module
//! keeps exactly one job: migrate a database that still has the old
//! `session_goals` table into the generic store, then drop the old table. It
//! runs once from [`crate::db::Store::open_with_crypto`]; after the migration
//! nothing here is used, and deleting the goal plugin leaves no goal code in
//! the core.

use crate::crypto::Crypto;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};

/// The plugin name that owns the migrated rows.
const PLUGIN: &str = "goal";
/// Default continuation cap stored with a migrated goal.
const DEFAULT_MAX_ROUNDS: u64 = 50;

/// The old core goal JSON. Kept private and read-only: it exists only to
/// decode rows written before the plugin port.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyGoal {
    text: String,
    status: String,
    #[serde(default)]
    verify: Option<String>,
    #[serde(default)]
    last_check: Option<Value>,
}

/// One-time migration of `session_goals` into `session_plugin_state`.
///
/// A row that cannot be decrypted or parsed aborts the whole migration with a
/// clear error (fail closed, never silently dropped). Existing plugin rows are
/// kept; their stamp is the floor for the migrated row's version.
pub fn migrate(conn: &Connection, crypto: &Crypto) -> Result<(), String> {
    let exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master
                            WHERE type = 'table' AND name = 'session_goals')",
            [],
            |row| row.get(0),
        )
        .map_err(|error| error.to_string())?;
    if !exists {
        return Ok(());
    }
    let rows: Vec<(String, String, String, i64)> = {
        let mut statement = conn
            .prepare("SELECT session_id, owner, goal, updated_at FROM session_goals")
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .map_err(|error| error.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?
    };
    // Decode everything before touching the database: a corrupt row leaves
    // the old table exactly as it was.
    let mut migrated = Vec::with_capacity(rows.len());
    for (session_id, owner, sealed, updated_at) in rows {
        let owner_now: String = conn
            .query_row(
                "SELECT username FROM sessions WHERE id = ?1",
                params![session_id],
                |row| row.get(0),
            )
            .map_err(|error| error.to_string())?;
        if owner_now != owner {
            return Err(format!(
                "cannot migrate goal for session {session_id}: row owner does not match the session owner"
            ));
        }
        let plain = crypto
            .decrypt(&owner, &sealed)
            .map_err(|error| format!("cannot migrate goal for session {session_id}: {error}"))?;
        let legacy: LegacyGoal = serde_json::from_str(&plain)
            .map_err(|error| format!("cannot migrate goal for session {session_id}: {error}"))?;
        if !matches!(legacy.status.as_str(), "active" | "paused" | "verified") {
            return Err(format!(
                "cannot migrate goal for session {session_id}: unknown status"
            ));
        }
        let state = json!({
            "text": legacy.text,
            "status": legacy.status,
            "verify": legacy.verify,
            "lastCheck": legacy.last_check,
            "rounds": 0,
            "maxRounds": DEFAULT_MAX_ROUNDS,
        });
        migrated.push((session_id, owner, state, updated_at));
    }

    conn.execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| error.to_string())?;
    let result = migrate_rows(conn, crypto, &migrated).and_then(|()| {
        conn.execute_batch("DROP TABLE session_goals")
            .map_err(|e| e.to_string())
    });
    match result {
        Ok(()) => conn
            .execute_batch("COMMIT")
            .map_err(|error| error.to_string()),
        Err(error) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(error)
        }
    }
}

fn migrate_rows(
    conn: &Connection,
    crypto: &Crypto,
    rows: &[(String, String, Value, i64)],
) -> Result<(), String> {
    for (session_id, owner, state, updated_at) in rows {
        let namespace = crate::plugin_state::namespace(session_id, PLUGIN);
        let plain = serde_json::to_string(state).map_err(|error| error.to_string())?;
        let sealed = crypto.encrypt_ns(owner, &namespace, &plain)?;
        conn.execute(
            "INSERT OR IGNORE INTO session_plugin_state
               (session_id, plugin, owner, state, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![session_id, PLUGIN, owner, sealed, updated_at],
        )
        .map_err(|error| error.to_string())?;
        let row_stamp: Option<i64> = conn
            .query_row(
                "SELECT updated_at FROM session_plugin_state
                  WHERE session_id = ?1 AND plugin = ?2",
                params![session_id, PLUGIN],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        let seq_stamp: Option<i64> = conn
            .query_row(
                "SELECT updated_at FROM session_plugin_state_seq
                  WHERE session_id = ?1 AND plugin = ?2",
                params![session_id, PLUGIN],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        let stamp = *updated_at;
        let stamp = stamp
            .max(row_stamp.unwrap_or(0))
            .max(seq_stamp.unwrap_or(0));
        conn.execute(
            "INSERT INTO session_plugin_state_seq (session_id, plugin, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(session_id, plugin) DO UPDATE SET updated_at = excluded.updated_at",
            params![session_id, PLUGIN, stamp],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{now_ms, Store};

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "hans-goal-migration-{name}-{}-{}.sqlite",
            std::process::id(),
            now_ms()
        ))
    }

    fn legacy_table(store: &Store, session_id: &str, owner: &str, sealed: &str) {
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
            params![session_id, owner, sealed, 1234],
        )
        .unwrap();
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
        let still_there: bool = reopened
            .connection()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master
                                WHERE type = 'table' AND name = 'session_goals')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!still_there, "the legacy table is dropped after migration");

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
    fn corrupt_or_foreign_legacy_rows_abort_without_dropping_the_table() {
        for (name, owner, sealed) in [
            ("corrupt", "alice", "not-a-sealed-goal".to_string()),
            (
                "foreign",
                "bob",
                Crypto::new([7u8; 32])
                    .encrypt("bob", &json!({"text":"x","status":"active"}).to_string())
                    .unwrap(),
            ),
        ] {
            let path = temp_path(name);
            let crypto = Crypto::new([7u8; 32]);
            let store = Store::open_with_crypto(&path, crypto.clone()).unwrap();
            let session = store.create_session("alice", "goal migration").unwrap();
            legacy_table(&store, &session.id, owner, &sealed);
            drop(store);

            let error = Store::open_with_crypto(&path, crypto).err().unwrap();
            assert!(error.contains("cannot migrate goal"), "{error}");
            let raw = rusqlite::Connection::open(&path).unwrap();
            let still_there: bool = raw
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master
                                    WHERE type = 'table' AND name = 'session_goals')",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(
                still_there,
                "{name}: the legacy table survives a failed migration"
            );
            drop(raw);
            let _ = std::fs::remove_file(path);
        }
    }
}
