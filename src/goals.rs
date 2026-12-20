//! Compatibility shim for the retired core goal table (#144).
//!
//! The goal mechanism is now the shipped `goal` psychoscript plugin and its
//! state lives in `session_plugin_state` (owner-bound, encrypted). This module
//! keeps exactly one job: migrate a database that still has the old
//! `session_goals` table into the generic store, then drop the old table. It
//! runs once from [`crate::db::Store::open_with_crypto`] when a key is
//! configured; after the migration nothing here is used, and deleting the goal
//! plugin leaves no goal code in the core.

use crate::crypto::Crypto;
use crate::plugin_state::{decrypt_state_row, encode, namespace};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// The plugin name that owns the migrated rows.
const PLUGIN: &str = "goal";
/// Default continuation cap stored with a migrated goal.
const DEFAULT_MAX_ROUNDS: u64 = 50;

/// The old core goal JSON. Kept private and read-only: it exists only to
/// decode rows written before the plugin port. The typed check record and the
/// required `updatedAt` are validated before anything is written.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyGoal {
    text: String,
    status: String,
    #[serde(default)]
    verify: Option<String>,
    #[serde(default)]
    last_check: Option<LegacyCheck>,
    #[allow(dead_code)]
    updated_at: i64,
}

/// The old `Check` record (`ok`, `code`, `output`, `at`): every field was
/// required, so a malformed check aborts the migration instead of becoming
/// unreadable client state later.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct LegacyCheck {
    ok: bool,
    code: i32,
    output: String,
    at: i64,
}

fn legacy_table_exists(conn: &Connection) -> Result<bool, String> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master
                        WHERE type = 'table' AND name = 'session_goals')",
        [],
        |row| row.get(0),
    )
    .map_err(|error| error.to_string())
}

/// One-time migration of `session_goals` into `session_plugin_state`.
///
/// The transaction is held before the source rows are read, so no concurrent
/// writer can change the legacy table between the snapshot and the drop.
/// A row that cannot be decrypted or parsed aborts the whole migration with a
/// clear error (fail closed, never silently dropped); a conflicting plugin
/// row also aborts instead of being overwritten or discarded.
pub fn migrate(conn: &Connection, crypto: &Crypto) -> Result<(), String> {
    // `Crypto::disabled` opens (`hans doctor`, `hans sandbox rebind`) must not
    // convert or drop the old table: they cannot tell an encrypted row from a
    // plaintext one.
    if !crypto.enabled() || !legacy_table_exists(conn)? {
        return Ok(());
    }
    conn.execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| error.to_string())?;
    match migrate_locked(conn, crypto) {
        Ok(()) => conn
            .execute_batch("COMMIT")
            .map_err(|error| error.to_string()),
        Err(error) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(error)
        }
    }
}

fn migrate_locked(conn: &Connection, crypto: &Crypto) -> Result<(), String> {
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
    for (session_id, owner, sealed, updated_at) in rows {
        let owner_now: Option<String> = conn
            .query_row(
                "SELECT username FROM sessions WHERE id = ?1",
                params![session_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        let Some(owner_now) = owner_now else {
            return Err(format!(
                "cannot migrate goal for session {session_id}: the session does not exist (orphan legacy goal row)"
            ));
        };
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
        // The same bound every plugin write enforces: a legacy row must not
        // become state the plugin could never have written itself.
        let state_plain = encode(&state)
            .map_err(|error| format!("cannot migrate goal for session {session_id}: {error}"))?;
        let namespace = namespace(&session_id, PLUGIN);

        let existing: Option<(String, String, i64)> = conn
            .query_row(
                "SELECT owner, state, updated_at FROM session_plugin_state
                  WHERE session_id = ?1 AND plugin = ?2",
                params![session_id, PLUGIN],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        if let Some((row_owner, row_state, row_updated_at)) = existing {
            // Validate the destination before reporting the conflict: it must
            // be readable state of this owner, never a silent winner.
            if row_owner != owner {
                return Err(format!(
                    "cannot migrate goal for session {session_id}: an existing goal plugin row belongs to another owner"
                ));
            }
            let row_plain = decrypt_state_row(crypto, &row_owner, &namespace, &row_state)
                .map_err(|error| format!(
                    "cannot migrate goal for session {session_id}: existing goal plugin row is unreadable: {error}"
                ))?;
            serde_json::from_str::<Value>(&row_plain).map_err(|error| {
                format!(
                    "cannot migrate goal for session {session_id}: existing goal plugin row is corrupt: {error}"
                )
            })?;
            return Err(format!(
                "cannot migrate goal for session {session_id}: both a legacy goal (updated_at {updated_at}) and a goal plugin row (updated_at {row_updated_at}) exist; resolve them manually"
            ));
        }
        let seq_stamp: Option<i64> = conn
            .query_row(
                "SELECT updated_at FROM session_plugin_state_seq
                  WHERE session_id = ?1 AND plugin = ?2",
                params![session_id, PLUGIN],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        // A tombstone from a cleared plugin row is the stamp floor.
        let stamp = updated_at.max(seq_stamp.unwrap_or(0));
        let sealed = crypto.encrypt_ns(&owner, &namespace, &state_plain)?;
        conn.execute(
            "INSERT INTO session_plugin_state
               (session_id, plugin, owner, state, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![session_id, PLUGIN, owner, sealed, stamp],
        )
        .map_err(|error| error.to_string())?;
        conn.execute(
            "INSERT INTO session_plugin_state_seq (session_id, plugin, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(session_id, plugin) DO UPDATE SET updated_at = excluded.updated_at",
            params![session_id, PLUGIN, stamp],
        )
        .map_err(|error| error.to_string())?;
    }
    conn.execute_batch("DROP TABLE IF EXISTS session_goals")
        .map_err(|error| error.to_string())
}

#[cfg(test)]
#[path = "goals_tests.rs"]
mod tests;
