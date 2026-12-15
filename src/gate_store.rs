//! Permission requests and question forms for turn gates. Schema only in
//! Wave 0.

use crate::crypto::Crypto;
use rusqlite::{Connection, Transaction};

pub fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS permission_requests (
           id TEXT PRIMARY KEY,
           username TEXT NOT NULL,
           session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
           tool TEXT NOT NULL,
           detail TEXT NOT NULL,
           status TEXT NOT NULL DEFAULT 'pending',
           expires_at INTEGER,
           created_at INTEGER NOT NULL,
           answered_at INTEGER
         );
         CREATE INDEX IF NOT EXISTS permission_requests_idx
           ON permission_requests(username, session_id, status, created_at);
         CREATE TABLE IF NOT EXISTS question_forms (
           id TEXT PRIMARY KEY,
           username TEXT NOT NULL,
           session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
           tool_call_id TEXT,
           fields TEXT NOT NULL,
           status TEXT NOT NULL DEFAULT 'pending',
           answers TEXT,
           expires_at INTEGER,
           created_at INTEGER NOT NULL,
           answered_at INTEGER
         );
         CREATE INDEX IF NOT EXISTS question_forms_idx
           ON question_forms(username, session_id, status, created_at);",
    )
    .map_err(|error| format!("cannot initialise gate schema: {error}"))
}

/// No rows exist in Wave 0; the owning wave MUST re-encrypt `detail`,
/// `fields` and `answers` here before its first writer lands (`hans keys
/// rotate` runs this).
pub fn rekey(_conn: &Transaction<'_>, _old: &Crypto, _new: &Crypto) -> Result<(), String> {
    Ok(())
}
