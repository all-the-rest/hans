//! Generic per-session plugin state (issue #142).
//!
//! One row per `(session, plugin)`, sealed with the session owner's key and
//! bound to that owner as AEAD associated data, exactly like `session_goals`.
//! A plugin only ever sees its own row: the plugin name is part of the key.
//!
//! A corrupt or undecryptable row is a hard error, never "absent": silently
//! starting from a blank state would let a plugin overwrite evidence of the
//! damage. Every write gets a strictly increasing `updated_at`, so an
//! optimistic [`save_if_current`] can never undo a newer owner write.

use crate::crypto::Crypto;
use crate::db::{now_ms, Store};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde_json::Value;

/// A plugin state value is bounded so one plugin cannot blow up the database.
pub const MAX_PLUGIN_STATE_BYTES: usize = 64 * 1024;

/// Called from `Store::open_with_crypto` so old databases gain the table.
pub fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS session_plugin_state (
           session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
           plugin TEXT NOT NULL,
           owner TEXT NOT NULL,
           state TEXT NOT NULL,
           updated_at INTEGER NOT NULL,
           PRIMARY KEY(session_id, plugin)
         );",
    )
    .map_err(|e| format!("cannot initialise session_plugin_state: {e}"))
}

/// Re-encrypt every plugin row with a new key, inside the caller's transaction.
pub fn rekey(conn: &Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), String> {
    let rows: Vec<(String, String, String, String)> = {
        let mut statement = conn
            .prepare("SELECT session_id, plugin, owner, state FROM session_plugin_state")
            .map_err(|e| e.to_string())?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        rows
    };
    for (session_id, plugin, owner, sealed) in &rows {
        let plaintext = old.decrypt(owner, sealed)?;
        let resealed = new.encrypt(owner, &plaintext)?;
        conn.execute(
            "UPDATE session_plugin_state SET state = ?1
              WHERE session_id = ?2 AND plugin = ?3",
            params![resealed, session_id, plugin],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Serialize and enforce the size bound before anything is encrypted.
fn encode(value: &Value) -> Result<String, String> {
    let plain = serde_json::to_string(value).map_err(|e| e.to_string())?;
    if plain.len() > MAX_PLUGIN_STATE_BYTES {
        return Err(format!(
            "plugin state exceeds {MAX_PLUGIN_STATE_BYTES} bytes"
        ));
    }
    Ok(plain)
}

/// Corrupt or undecryptable rows are a hard error, never an absent value.
pub fn load(store: &Store, plugin: &str, session_id: &str) -> Result<Option<Value>, String> {
    Ok(load_stamped(store, plugin, session_id)?.map(|(value, _)| value))
}

/// [`load`] plus the row's version stamp, for an optimistic
/// [`save_if_current`] after a slow check.
pub fn load_stamped(
    store: &Store,
    plugin: &str,
    session_id: &str,
) -> Result<Option<(Value, i64)>, String> {
    let row: Option<(String, i64, String)> = store
        .connection()
        .query_row(
            "SELECT owner, updated_at, state FROM session_plugin_state
              WHERE session_id = ?1 AND plugin = ?2",
            params![session_id, plugin],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let Some((owner, updated_at, sealed)) = row else {
        return Ok(None);
    };
    let plain = store.crypto().decrypt(&owner, &sealed)?;
    let value = serde_json::from_str(&plain)
        .map_err(|e| format!("corrupt plugin state for '{plugin}' in session {session_id}: {e}"))?;
    Ok(Some((value, updated_at)))
}

/// Every state change gets a stamp strictly later than the one it replaces,
/// so a check cannot race a pause/clear that happened in the same millisecond.
fn next_stamp(previous: i64) -> i64 {
    now_ms().max(previous.saturating_add(1))
}

fn previous_stamp(conn: &Connection, plugin: &str, session_id: &str) -> Result<i64, String> {
    conn.query_row(
        "SELECT updated_at FROM session_plugin_state
          WHERE session_id = ?1 AND plugin = ?2",
        params![session_id, plugin],
        |row| row.get(0),
    )
    .optional()
    .map_err(|e| e.to_string())
    .map(|value| value.unwrap_or(0))
}

/// Write the row and return its new version stamp.
pub fn save(
    store: &Store,
    plugin: &str,
    session_id: &str,
    owner: &str,
    value: &Value,
) -> Result<i64, String> {
    let plain = encode(value)?;
    let sealed = store.crypto().encrypt(owner, &plain)?;
    let conn = store.connection();
    let stamp = next_stamp(previous_stamp(&conn, plugin, session_id)?);
    conn.execute(
        "INSERT INTO session_plugin_state (session_id, plugin, owner, state, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(session_id, plugin) DO UPDATE SET
           owner = excluded.owner, state = excluded.state, updated_at = excluded.updated_at",
        params![session_id, plugin, owner, sealed, stamp],
    )
    .map_err(|e| e.to_string())?;
    Ok(stamp)
}

/// Save only if the row still has the version the check started from. An
/// owner's clear or newer write during a slow check must win, never be undone
/// by a result computed from the old state.
pub fn save_if_current(
    store: &Store,
    plugin: &str,
    session_id: &str,
    owner: &str,
    value: &Value,
    expected_updated_at: i64,
) -> Result<bool, String> {
    let plain = encode(value)?;
    let sealed = store.crypto().encrypt(owner, &plain)?;
    let stamp = next_stamp(expected_updated_at);
    let changed = store
        .connection()
        .execute(
            "UPDATE session_plugin_state SET owner = ?1, state = ?2, updated_at = ?3
              WHERE session_id = ?4 AND plugin = ?5 AND updated_at = ?6",
            params![
                owner,
                sealed,
                stamp,
                session_id,
                plugin,
                expected_updated_at
            ],
        )
        .map_err(|e| e.to_string())?;
    Ok(changed == 1)
}

pub fn clear(store: &Store, plugin: &str, session_id: &str) -> Result<(), String> {
    store
        .connection()
        .execute(
            "DELETE FROM session_plugin_state WHERE session_id = ?1 AND plugin = ?2",
            params![session_id, plugin],
        )
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
#[path = "plugin_state_tests.rs"]
mod tests;
