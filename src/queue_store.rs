//! Per-session pending-prompt queue. Schema only in Wave 0.

use crate::crypto::Crypto;
use rusqlite::{Connection, Transaction};

pub fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS session_queue (
           id TEXT PRIMARY KEY,
           username TEXT NOT NULL,
           session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
           text TEXT NOT NULL,
           model TEXT,
           status TEXT NOT NULL DEFAULT 'pending',
           created_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS session_queue_idx
           ON session_queue(username, session_id, status, created_at);",
    )
    .map_err(|error| format!("cannot initialise queue schema: {error}"))
}

/// No rows exist in Wave 0; the owning wave MUST re-encrypt `text` here
/// before its first writer lands (`hans keys rotate` runs this).
pub fn rekey(_conn: &Transaction<'_>, _old: &Crypto, _new: &Crypto) -> Result<(), String> {
    Ok(())
}
