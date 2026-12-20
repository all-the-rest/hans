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
//!
//! The AEAD namespace (`plugin:<session>:<plugin>`) changed during the
//! unreleased stage-1 plugin work. There is no migration: no released build
//! ever wrote the old namespace, so any development row encrypted under it
//! must be cleared (it fails to decrypt and is reported as a hard error).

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
         );
         CREATE TABLE IF NOT EXISTS session_plugin_state_seq (
           session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
           plugin TEXT NOT NULL,
           updated_at INTEGER NOT NULL,
           PRIMARY KEY(session_id, plugin)
         );",
    )
    .map_err(|e| format!("cannot initialise session_plugin_state: {e}"))
}

/// AEAD namespace binding a sealed row to its owner, session and plugin:
/// a row copied to another owner, session or plugin name fails to decrypt.
pub(crate) fn namespace(session_id: &str, plugin: &str) -> String {
    format!("plugin:{session_id}:{plugin}")
}

/// Decrypt one stored plugin-state row. With encryption enabled the row must
/// carry the `hans1:` envelope: a plaintext row is a hard error, never state.
/// Otherwise a database writer (or a restored plaintext-mode database) could
/// forge plugin state, including a verification command the server later runs
/// in the owner's sandbox. Only the one-time legacy `session_goals` migration
/// reads plaintext rows, and it does not go through this helper.
pub fn decrypt_state_row(
    crypto: &Crypto,
    owner: &str,
    namespace: &str,
    sealed: &str,
) -> Result<String, String> {
    if crypto.enabled() && !sealed.starts_with(crate::crypto::PREFIX) {
        return Err("stored plugin state is not encrypted".to_string());
    }
    crypto.decrypt_ns(owner, namespace, sealed)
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
        let ns = namespace(session_id, plugin);
        let plaintext = decrypt_state_row(old, owner, &ns, sealed)?;
        let resealed = new.encrypt_ns(owner, &ns, &plaintext)?;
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
/// The legacy `session_goals` migration applies the same bound.
pub(crate) fn encode(value: &Value) -> Result<String, String> {
    let plain = serde_json::to_string(value).map_err(|e| e.to_string())?;
    if plain.len() > MAX_PLUGIN_STATE_BYTES {
        return Err(format!(
            "plugin state exceeds {MAX_PLUGIN_STATE_BYTES} bytes"
        ));
    }
    Ok(plain)
}

/// The session owner the caller must already be scoped to.
fn session_owner(conn: &Connection, session_id: &str) -> Result<String, String> {
    conn.query_row(
        "SELECT username FROM sessions WHERE id = ?1",
        params![session_id],
        |row| row.get(0),
    )
    .map_err(|e| e.to_string())
}

/// A write or clear must never act on a row whose owner is not the session
/// owner. The message stays generic: it must not leak another user's name.
fn require_owner(conn: &Connection, session_id: &str, owner: &str) -> Result<(), String> {
    if session_owner(conn, session_id)? == owner {
        Ok(())
    } else {
        Err(format!(
            "plugin state in session {session_id} belongs to another owner"
        ))
    }
}

/// A write must also never rewrite an existing row of another owner: the
/// UPSERT would otherwise silently take it over. Reads, writes and clears
/// share the same owner rule.
fn require_row_owner(
    conn: &Connection,
    plugin: &str,
    session_id: &str,
    owner: &str,
) -> Result<(), String> {
    require_owner(conn, session_id, owner)?;
    let row_owner: Option<String> = conn
        .query_row(
            "SELECT owner FROM session_plugin_state WHERE session_id = ?1 AND plugin = ?2",
            params![session_id, plugin],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    if let Some(row_owner) = row_owner {
        require_owner(conn, session_id, &row_owner)?;
    }
    Ok(())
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
    // The row's owner must be the session owner the caller already scoped to;
    // a copied row is an error, never silently read as the session's state.
    let session_owner = session_owner(&store.connection(), session_id)?;
    if owner != session_owner {
        return Err(format!(
            "plugin state for '{plugin}' in session {session_id} belongs to another owner"
        ));
    }
    let plain = decrypt_state_row(
        store.crypto(),
        &owner,
        &namespace(session_id, plugin),
        &sealed,
    )?;
    let value = serde_json::from_str(&plain)
        .map_err(|e| format!("corrupt plugin state for '{plugin}' in session {session_id}: {e}"))?;
    Ok(Some((value, updated_at)))
}

/// Every state change gets a stamp strictly later than the one it replaces,
/// so a check cannot race a pause/clear that happened in the same millisecond.
fn next_stamp(previous: i64) -> i64 {
    now_ms().max(previous.saturating_add(1))
}

/// The last stamp ever handed out for the key, from the live row or its
/// tombstone: a `clear` must not let a later write reuse an old stamp.
fn previous_stamp(conn: &Connection, plugin: &str, session_id: &str) -> Result<i64, String> {
    conn.query_row(
        "SELECT MAX(stamp) FROM (
           SELECT updated_at AS stamp FROM session_plugin_state
            WHERE session_id = ?1 AND plugin = ?2
           UNION ALL
           SELECT updated_at FROM session_plugin_state_seq
            WHERE session_id = ?1 AND plugin = ?2)",
        params![session_id, plugin],
        |row| row.get::<_, Option<i64>>(0),
    )
    .map_err(|e| e.to_string())
    .map(|value| value.unwrap_or(0))
}

fn record_stamp(
    conn: &Connection,
    plugin: &str,
    session_id: &str,
    stamp: i64,
) -> Result<(), String> {
    conn.execute(
        "INSERT INTO session_plugin_state_seq (session_id, plugin, updated_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(session_id, plugin) DO UPDATE SET updated_at = excluded.updated_at",
        params![session_id, plugin, stamp],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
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
    let conn = store.connection();
    require_row_owner(&conn, plugin, session_id, owner)?;
    let sealed = store
        .crypto()
        .encrypt_ns(owner, &namespace(session_id, plugin), &plain)?;
    let stamp = next_stamp(previous_stamp(&conn, plugin, session_id)?);
    conn.execute(
        "INSERT INTO session_plugin_state (session_id, plugin, owner, state, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(session_id, plugin) DO UPDATE SET
           owner = excluded.owner, state = excluded.state, updated_at = excluded.updated_at",
        params![session_id, plugin, owner, sealed, stamp],
    )
    .map_err(|e| e.to_string())?;
    record_stamp(&conn, plugin, session_id, stamp)?;
    Ok(stamp)
}

/// Save only if the row still has the version the check started from. An
/// owner's clear or newer write during a slow check must win, never be undone
/// by a result computed from the old state. Returns the new stamp, or `None`
/// when the row changed (or was cleared) in the meantime.
pub fn save_if_current(
    store: &Store,
    plugin: &str,
    session_id: &str,
    owner: &str,
    value: &Value,
    expected_updated_at: i64,
) -> Result<Option<i64>, String> {
    let conn = store.connection();
    save_if_current_conn(
        &conn,
        store.crypto(),
        plugin,
        session_id,
        owner,
        value,
        expected_updated_at,
    )
}

/// [`save_if_current`] on the caller's connection/transaction, so the CAS and
/// another write (`hans.enqueueIfCurrent`) commit or roll back together.
pub(crate) fn save_if_current_conn(
    conn: &Connection,
    crypto: &Crypto,
    plugin: &str,
    session_id: &str,
    owner: &str,
    value: &Value,
    expected_updated_at: i64,
) -> Result<Option<i64>, String> {
    let plain = encode(value)?;
    require_row_owner(conn, plugin, session_id, owner)?;
    let sealed = crypto.encrypt_ns(owner, &namespace(session_id, plugin), &plain)?;
    // The tombstone is the floor: a stamp a clear already used is never
    // handed out again, even when the caller expected an older one.
    let floor = previous_stamp(conn, plugin, session_id)?;
    let stamp = next_stamp(expected_updated_at.max(floor));
    let changed = conn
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
    if changed == 1 {
        record_stamp(conn, plugin, session_id, stamp)?;
        Ok(Some(stamp))
    } else {
        Ok(None)
    }
}

pub fn clear(store: &Store, plugin: &str, session_id: &str) -> Result<(), String> {
    let conn = store.connection();
    let row_owner: Option<String> = conn
        .query_row(
            "SELECT owner FROM session_plugin_state WHERE session_id = ?1 AND plugin = ?2",
            params![session_id, plugin],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    if let Some(row_owner) = row_owner {
        require_owner(&conn, session_id, &row_owner)?;
    }
    let stamp = next_stamp(previous_stamp(&conn, plugin, session_id)?);
    conn.execute(
        "DELETE FROM session_plugin_state WHERE session_id = ?1 AND plugin = ?2",
        params![session_id, plugin],
    )
    .map_err(|e| e.to_string())?;
    record_stamp(&conn, plugin, session_id, stamp)?;
    Ok(())
}

#[cfg(test)]
#[path = "plugin_state_tests.rs"]
mod tests;
