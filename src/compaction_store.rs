//! Session compaction records. Schema only in Wave 0; the owning wave seals
//! `summary` by owner and fills in store methods.

use crate::crypto::Crypto;
use rusqlite::{Connection, Transaction};

pub fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS session_compactions (
           id TEXT PRIMARY KEY,
           session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
           username TEXT NOT NULL,
           summary TEXT NOT NULL,
           upto_message_id INTEGER NOT NULL,
           idempotency_key TEXT,
           created_at INTEGER NOT NULL,
           UNIQUE(session_id, username, idempotency_key)
         );",
    )
    .map_err(|error| format!("cannot initialise compaction schema: {error}"))
}

/// No rows exist in Wave 0; the owning wave MUST re-encrypt `summary` here
/// before its first writer lands (`hans keys rotate` runs this).
pub fn rekey(_conn: &Transaction<'_>, _old: &Crypto, _new: &Crypto) -> Result<(), String> {
    Ok(())
}
