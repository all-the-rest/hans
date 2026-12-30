//! Session compaction records (#54): durable, sealed summaries. A compaction
//! never rewrites original message rows; `upto_message_id` marks the last
//! message the summary covers and later turns see only newer rows plus the
//! summary. The summary text is sealed with the session owner's key.

use crate::crypto::Crypto;
use crate::db::{now_ms, random_id, Store};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde_json::Value;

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
           coverage_verified INTEGER NOT NULL DEFAULT 0,
           UNIQUE(session_id, username, idempotency_key)
         );
         CREATE TABLE IF NOT EXISTS session_auto_compaction (
           session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
           username TEXT NOT NULL, enabled INTEGER NOT NULL
         );",
    )
    .map_err(|error| format!("cannot initialise compaction schema: {error}"))?;
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('session_compactions') WHERE name = 'coverage_verified')",
        [], |row| row.get(0),
    ).map_err(|error| format!("cannot inspect compaction schema: {error}"))?;
    if !exists {
        conn.execute(
            "ALTER TABLE session_compactions ADD COLUMN coverage_verified INTEGER NOT NULL DEFAULT 0", [],
        ).map_err(|error| format!("cannot migrate compaction coverage: {error}"))?;
    }
    Ok(())
}

/// Re-encrypt every stored summary with the new key, inside the caller's
/// transaction so a failure never leaves half-migrated ciphertext.
pub fn rekey(conn: &Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), String> {
    let rows: Vec<(String, String, String)> = {
        let mut statement = conn
            .prepare("SELECT id, username, summary FROM session_compactions")
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        rows
    };
    for (id, owner, summary) in &rows {
        let sealed = new.encrypt(owner, &old.decrypt(owner, summary)?)?;
        conn.execute(
            "UPDATE session_compactions SET summary = ?1 WHERE id = ?2",
            params![sealed, id],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

/// One compaction record with its summary opened for `username` (the owner).
#[derive(Clone, Debug)]
pub struct Compaction {
    pub id: String,
    pub session_id: String,
    pub summary: String,
    pub upto_message_id: i64,
    pub idempotency_key: Option<String>,
    pub created_at: i64,
    pub coverage_verified: bool,
}

/// Outcome of [`Agent::compact_session`](crate::agent::Agent::compact_session)
/// mapped onto HTTP statuses by the compact handler.
#[derive(Clone, Debug)]
pub enum CompactOutcome {
    Created(Compaction),
    Existing(Compaction),
    NothingToCompact,
    Conflict,
}

type CompactionRow = (String, String, String, i64, Option<String>, i64, bool);

fn row_from(row: &rusqlite::Row<'_>) -> rusqlite::Result<CompactionRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
    ))
}

const COLUMNS: &str =
    "id, session_id, summary, upto_message_id, idempotency_key, created_at, coverage_verified";

impl Store {
    pub fn auto_compaction_override(
        &self,
        session_id: &str,
        owner: &str,
    ) -> Result<Option<bool>, String> {
        self.lock().query_row("SELECT c.enabled FROM session_auto_compaction c JOIN sessions s ON s.id=c.session_id AND s.username=c.username WHERE s.id=?1 AND s.username=?2", params![session_id,owner], |r| r.get(0)).optional().map_err(|e| e.to_string())
    }
    pub fn set_auto_compaction_override(
        &self,
        session_id: &str,
        owner: &str,
        enabled: Option<bool>,
    ) -> Result<bool, String> {
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND username=?2)",
                params![session_id, owner],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if !exists {
            return Ok(false);
        }
        match enabled {
            Some(value) => {
                tx.execute("INSERT INTO session_auto_compaction(session_id,username,enabled) VALUES(?1,?2,?3) ON CONFLICT(session_id) DO UPDATE SET enabled=excluded.enabled WHERE username=excluded.username",params![session_id,owner,value]).map_err(|e|e.to_string())?;
            }
            None => {
                tx.execute(
                    "DELETE FROM session_auto_compaction WHERE session_id=?1 AND username=?2",
                    params![session_id, owner],
                )
                .map_err(|e| e.to_string())?;
            }
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(true)
    }
    pub(crate) fn auto_compaction_source_fits(
        &self,
        session_id: &str,
        owner: &str,
        after: i64,
    ) -> Result<bool, String> {
        let (count,bytes):(i64,i64)=self.lock().query_row("SELECT COUNT(*),COALESCE(SUM(LENGTH(CAST(m.content AS BLOB))+LENGTH(CAST(COALESCE(m.tool_calls,'') AS BLOB))+LENGTH(CAST(COALESCE(m.metadata,'') AS BLOB))+LENGTH(CAST(COALESCE(m.tool_call_id,'') AS BLOB))+LENGTH(CAST(COALESCE(m.name,'') AS BLOB))+LENGTH(CAST(COALESCE(m.model,'') AS BLOB))+LENGTH(CAST(COALESCE(m.usage,'') AS BLOB))),0) FROM messages m JOIN sessions s ON s.id=m.session_id WHERE s.id=?1 AND s.username=?2 AND m.id>?3 AND m.role NOT IN ('command','note','assistant_draft')",params![session_id,owner,after],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|e|e.to_string())?;
        Ok(count <= 1024 && bytes <= 16 * 1024 * 1024)
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert_auto_compaction(
        &self,
        owner: &str,
        session: &str,
        summary: &str,
        upto: i64,
        operator_default: bool,
        revision: Option<i64>,
    ) -> Result<Compaction, String> {
        let sealed = self.crypto().encrypt(owner, summary)?;
        let id = random_id("cmp_");
        let now = now_ms();
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let (override_value, current_revision):(Option<bool>,Option<i64>)=tx.query_row("SELECT c.enabled,r.revision FROM sessions s LEFT JOIN session_auto_compaction c ON c.session_id=s.id AND c.username=s.username LEFT JOIN session_capabilities r ON r.session_id=s.id AND r.username=s.username WHERE s.id=?1 AND s.username=?2",params![session,owner],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|e|e.to_string())?;
        if !override_value.unwrap_or(operator_default) || current_revision != revision {
            return Err("automatic compaction scope changed; original history retained".into());
        }
        tx.execute("INSERT INTO session_compactions(id,session_id,username,summary,upto_message_id,created_at,coverage_verified) VALUES(?1,?2,?3,?4,?5,?6,1)",params![id,session,owner,sealed,upto,now]).map_err(|e|e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Compaction {
            id,
            session_id: session.into(),
            summary: summary.into(),
            upto_message_id: upto,
            idempotency_key: None,
            created_at: now,
            coverage_verified: true,
        })
    }

    fn decode(&self, row: CompactionRow, owner: &str) -> Result<Compaction, String> {
        let (id, session_id, sealed, upto, key, created_at, coverage_verified) = row;
        Ok(Compaction {
            id,
            session_id,
            summary: self.crypto().decrypt(owner, &sealed)?,
            upto_message_id: upto,
            idempotency_key: key,
            created_at,
            coverage_verified,
        })
    }

    /// Insert a sealed summary. When `idempotency_key` collides with an
    /// existing record for this session/owner, that record is returned
    /// unchanged instead of inserting a duplicate.
    pub fn insert_compaction(
        &self,
        username: &str,
        session_id: &str,
        summary: &str,
        upto_message_id: i64,
        idempotency_key: Option<&str>,
    ) -> Result<Compaction, String> {
        self.insert_compaction_with_coverage(
            username,
            session_id,
            summary,
            upto_message_id,
            idempotency_key,
            false,
        )
    }

    /// The agent calls this only after every requested fragment succeeded.
    pub(crate) fn insert_verified_compaction(
        &self,
        username: &str,
        session_id: &str,
        summary: &str,
        upto_message_id: i64,
        idempotency_key: Option<&str>,
    ) -> Result<Compaction, String> {
        self.insert_compaction_with_coverage(
            username,
            session_id,
            summary,
            upto_message_id,
            idempotency_key,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_compaction_with_coverage(
        &self,
        username: &str,
        session_id: &str,
        summary: &str,
        upto_message_id: i64,
        idempotency_key: Option<&str>,
        coverage_verified: bool,
    ) -> Result<Compaction, String> {
        let sealed = self.crypto().encrypt(username, summary)?;
        let id = random_id("cmp_");
        let now = now_ms();
        let mut conn = self.lock();
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let inserted = transaction
            .execute(
                "INSERT OR IGNORE INTO session_compactions
                 (id, session_id, username, summary, upto_message_id, idempotency_key, created_at, coverage_verified)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    id,
                    session_id,
                    username,
                    sealed,
                    upto_message_id,
                    idempotency_key,
                    now,
                    coverage_verified
                ],
            )
            .map_err(|error| error.to_string())?;
        transaction.commit().map_err(|error| error.to_string())?;
        drop(conn);
        if inserted == 1 {
            return Ok(Compaction {
                id,
                session_id: session_id.to_string(),
                summary: summary.to_string(),
                upto_message_id,
                idempotency_key: idempotency_key.map(str::to_string),
                created_at: now,
                coverage_verified,
            });
        }
        match idempotency_key {
            Some(key) => self
                .compaction_by_key(session_id, username, key)?
                .ok_or_else(|| "compaction insert conflicted without a record".to_string()),
            None => Err("compaction insert conflicted".to_string()),
        }
    }

    /// The record stored under an idempotency key, if any.
    pub fn compaction_by_key(
        &self,
        session_id: &str,
        username: &str,
        key: &str,
    ) -> Result<Option<Compaction>, String> {
        let row: Option<CompactionRow> = self
            .lock()
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM session_compactions
                      WHERE session_id = ?1 AND username = ?2 AND idempotency_key = ?3"
                ),
                params![session_id, username, key],
                row_from,
            )
            .optional()
            .map_err(|error| error.to_string())?;
        row.map(|row| self.decode(row, username)).transpose()
    }

    /// Newest compaction for a session, summary opened with the owner's key.
    pub fn latest_compaction(
        &self,
        session_id: &str,
        username: &str,
    ) -> Result<Option<Compaction>, String> {
        let row: Option<CompactionRow> = self
            .lock()
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM session_compactions
                      WHERE session_id = ?1 AND username = ?2
                      ORDER BY created_at DESC, upto_message_id DESC, rowid DESC LIMIT 1"
                ),
                params![session_id, username],
                row_from,
            )
            .optional()
            .map_err(|error| error.to_string())?;
        row.map(|row| self.decode(row, username)).transpose()
    }

    /// Latest persisted usage of the newest assistant row that reported any,
    /// decrypted for the session owner. `None` stays `None`: usage is never
    /// synthesised as zeroes. This is the single read behind
    /// `GET /api/sessions/:id/context`.
    pub fn latest_assistant_usage(
        &self,
        session_id: &str,
        owner: &str,
    ) -> Result<Option<Value>, String> {
        let raw: Option<String> = self
            .lock()
            .query_row(
                "SELECT m.usage FROM messages m JOIN sessions s ON s.id = m.session_id
                  WHERE m.session_id = ?1 AND s.username = ?2 AND m.role = 'assistant'
                    AND m.usage IS NOT NULL
                  ORDER BY m.id DESC LIMIT 1",
                params![session_id, owner],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        match raw {
            Some(text) => Ok(Some(
                serde_json::from_str(&self.crypto().decrypt(owner, &text)?)
                    .map_err(|error| error.to_string())?,
            )),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn migrates_old_checkpoint_coverage_as_unverified_idempotently() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE session_compactions (
            id TEXT PRIMARY KEY, session_id TEXT NOT NULL, username TEXT NOT NULL,
            summary TEXT NOT NULL, upto_message_id INTEGER NOT NULL,
            idempotency_key TEXT, created_at INTEGER NOT NULL
        ); INSERT INTO session_compactions VALUES ('legacy','s','alice','sealed',1,NULL,0);",
        )
        .unwrap();
        ensure_schema(&conn).unwrap();
        ensure_schema(&conn).unwrap();
        let coverage: bool = conn
            .query_row(
                "SELECT coverage_verified FROM session_compactions WHERE id='legacy'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!coverage);
    }
}
