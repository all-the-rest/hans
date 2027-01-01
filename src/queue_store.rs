//! Per-session pending-prompt queue (#57). User prompts submitted while a
//! run is active are sealed with the owner's key and delivered as user
//! messages when the active run finishes (see `Agent::drain_automation_inbox`).
//! Depth is bounded by `queue.maxDepthPerSession`; ordering is `created_at`
//! ascending, with `created_at` kept strictly increasing per session so
//! same-millisecond enqueues still dequeue oldest-first.

use crate::crypto::Crypto;
use crate::db::{now_ms, random_id, Message, Store};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};

pub const MAX_TEXT_BYTES: usize = 128 * 1024;

pub fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS session_queue (
           id TEXT PRIMARY KEY,
           username TEXT NOT NULL,
           session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
           text TEXT NOT NULL,
           model TEXT,
           status TEXT NOT NULL DEFAULT 'pending',
           created_at INTEGER NOT NULL,
           delivered_at INTEGER
         );
         CREATE INDEX IF NOT EXISTS session_queue_idx
           ON session_queue(username, session_id, status, created_at);",
    )
    .map_err(|error| format!("cannot initialise queue schema: {error}"))?;
    // #76: terminal timestamp for retention eligibility. Existing rows stay
    // NULL and retention falls back to `created_at`.
    let delivered_at_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('session_queue') WHERE name = 'delivered_at')",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("cannot inspect session_queue schema: {error}"))?;
    if !delivered_at_exists {
        conn.execute(
            "ALTER TABLE session_queue ADD COLUMN delivered_at INTEGER",
            [],
        )
        .map_err(|error| format!("cannot migrate session_queue.delivered_at: {error}"))?;
    }
    crate::queue_receipt_store::ensure_schema(conn)?;
    crate::queue_run_store::ensure_schema(conn)?;
    Ok(())
}

/// Re-encrypt every queued text with the new key, inside the caller's
/// transaction so a failure never leaves half-migrated ciphertext.
pub fn rekey(conn: &Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), String> {
    let rows: Vec<(String, String, String)> = {
        let mut statement = conn
            .prepare("SELECT id, username, text FROM session_queue")
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        rows
    };
    for (id, owner, text) in &rows {
        let sealed = new.encrypt(owner, &old.decrypt(owner, text)?)?;
        conn.execute(
            "UPDATE session_queue SET text = ?1 WHERE id = ?2",
            params![sealed, id],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

/// One pending queue entry, text opened for the owner.
#[derive(Clone, Debug)]
pub struct QueueEntry {
    pub id: String,
    pub text: String,
    pub model: Option<String>,
    pub created_at: i64,
}

/// Typed enqueue failures so HTTP can answer deterministically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueueError {
    /// Pending depth reached `queue.maxDepthPerSession`.
    Full,
    /// Empty or oversized text.
    InvalidText,
    /// The session does not belong to this user.
    NotFound,
    /// Internal storage failure (HTTP 500).
    Store(String),
}

impl std::fmt::Display for QueueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QueueError::Full => write!(f, "queue is full"),
            QueueError::InvalidText => write!(f, "invalid queue text"),
            QueueError::NotFound => write!(f, "session not found"),
            QueueError::Store(error) => write!(f, "{error}"),
        }
    }
}

fn store_error(error: impl std::fmt::Display) -> QueueError {
    QueueError::Store(error.to_string())
}

type QueueRow = (String, String, Option<String>, i64);

/// Enqueue inside the caller's transaction. The owner check, the depth cap
/// and the insert are one unit, so a caller can pair them atomically with
/// another write on the same connection (`hans.enqueueIfCurrent`).
pub(crate) fn enqueue_in(
    conn: &Connection,
    crypto: &Crypto,
    username: &str,
    session_id: &str,
    text: &str,
    model: Option<&str>,
    max_depth: u32,
) -> Result<(QueueEntry, usize), QueueError> {
    let text = text.trim();
    if text.is_empty() || text.len() > MAX_TEXT_BYTES {
        return Err(QueueError::InvalidText);
    }
    let sealed = crypto
        .encrypt(username, text)
        .map_err(|_| QueueError::InvalidText)?;
    let id = random_id("que_");
    let owned: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE id = ?1 AND username = ?2)",
            params![session_id, username],
            |row| row.get(0),
        )
        .map_err(store_error)?;
    if !owned {
        return Err(QueueError::NotFound);
    }
    let pending: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM session_queue
              WHERE username = ?1 AND session_id = ?2 AND status = 'pending'",
            params![username, session_id],
            |row| row.get(0),
        )
        .map_err(store_error)?;
    if pending >= i64::from(max_depth) {
        return Err(QueueError::Full);
    }
    let last: Option<i64> = conn
        .query_row(
            "SELECT MAX(created_at) FROM session_queue
              WHERE username = ?1 AND session_id = ?2 AND status = 'pending'",
            params![username, session_id],
            |row| row.get(0),
        )
        .map_err(store_error)?;
    let created_at = now_ms().max(last.map(|value| value + 1).unwrap_or(0));
    conn.execute(
        "INSERT INTO session_queue (id, username, session_id, text, model, status, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6)",
        params![id, username, session_id, sealed, model, created_at],
    )
    .map_err(store_error)?;
    let entry = QueueEntry {
        id,
        text: text.to_string(),
        model: model.map(str::to_string),
        created_at,
    };
    Ok((entry, (pending as usize) + 1))
}

impl Store {
    /// Enqueue atomically: in one immediate transaction the owned session is
    /// re-checked, the pending count is compared with `max_depth`, and the
    /// sealed row is inserted with a strictly increasing `created_at`.
    /// Returns the entry and its 1-based pending position.
    pub fn enqueue_queue(
        &self,
        username: &str,
        session_id: &str,
        text: &str,
        model: Option<&str>,
        max_depth: u32,
    ) -> Result<(QueueEntry, usize), QueueError> {
        let mut conn = self.lock();
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(store_error)?;
        let result = enqueue_in(
            &transaction,
            self.crypto(),
            username,
            session_id,
            text,
            model,
            max_depth,
        );
        match result {
            Ok(done) => {
                transaction.commit().map_err(store_error)?;
                Ok(done)
            }
            Err(error) => Err(error),
        }
    }

    /// Pending entries oldest-first, opened for the owner. A foreign
    /// session simply yields no rows (callers still scope-check first).
    pub fn list_pending_queue(
        &self,
        username: &str,
        session_id: &str,
    ) -> Result<Vec<QueueEntry>, String> {
        let rows: Vec<QueueRow> = {
            let conn = self.lock();
            let mut statement = conn
                .prepare(
                    "SELECT id, text, model, created_at FROM session_queue
                      WHERE username = ?1 AND session_id = ?2 AND status = 'pending'
                      ORDER BY created_at ASC, id ASC",
                )
                .map_err(|error| error.to_string())?;
            let collected = statement
                .query_map(params![username, session_id], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })
                .map_err(|error| error.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())?;
            collected
        };
        let mut out = Vec::with_capacity(rows.len());
        for (id, sealed, model, created_at) in rows {
            out.push(QueueEntry {
                id,
                text: self.crypto().decrypt(username, &sealed)?,
                model,
                created_at,
            });
        }
        Ok(out)
    }

    /// Cancel one pending entry (owner/session scoped). Returns `false`
    /// when the entry is unknown, belongs to another session, or is no
    /// longer pending.
    pub fn cancel_queue_entry(
        &self,
        username: &str,
        session_id: &str,
        entry_id: &str,
    ) -> Result<bool, String> {
        let changes = self
            .lock()
            .execute(
                "UPDATE session_queue SET status = 'cancelled', delivered_at = ?4
                  WHERE id = ?1 AND username = ?2 AND session_id = ?3 AND status = 'pending'",
                params![entry_id, username, session_id, now_ms()],
            )
            .map_err(|error| error.to_string())?;
        Ok(changes == 1)
    }

    /// Deliver one pending entry exactly once: in a single immediate
    /// transaction the entry is re-read, the user message is inserted, and
    /// the entry is marked `delivered`. If the insert fails the entry stays
    /// pending. Returns the persisted message, or `None` when the entry was
    /// not pending (already delivered/cancelled by a racing drain).
    pub fn deliver_queue_entry(
        &self,
        username: &str,
        session_id: &str,
        entry_id: &str,
    ) -> Result<Option<Message>, String> {
        let delivered_id: Option<i64> = {
            let mut conn = self.lock();
            let transaction = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|error| error.to_string())?;
            // Gate the claim itself on the pause state, read under the
            // same lock/transaction hold: a pause landing between the
            // drain's per-item recheck and this claim must not deliver.
            let paused: bool = transaction
                .query_row(
                    "SELECT paused_at IS NOT NULL FROM sessions WHERE id = ?1 AND username = ?2",
                    params![session_id, username],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|error| error.to_string())?
                .unwrap_or(false);
            if paused {
                return Ok(None);
            }
            let row: Option<(String, Option<String>)> = transaction
                .query_row(
                    "SELECT text, model FROM session_queue
                      WHERE id = ?1 AND username = ?2 AND session_id = ?3 AND status = 'pending'",
                    params![entry_id, username, session_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(|error| error.to_string())?;
            let Some((sealed, model)) = row else {
                return Ok(None);
            };
            let text = self.crypto().decrypt(username, &sealed)?;
            let sealed_message = self.crypto().encrypt(username, &text)?;
            let now = now_ms();
            transaction
                .execute(
                    "INSERT INTO messages (session_id, role, content, created_at, model)
                     VALUES (?1, 'user', ?2, ?3, ?4)",
                    params![session_id, sealed_message, now, model],
                )
                .map_err(|error| error.to_string())?;
            let message_id = transaction.last_insert_rowid();
            let changes = transaction
                .execute(
                    "UPDATE session_queue SET status = 'delivered', delivered_at = ?4
                      WHERE id = ?1 AND username = ?2 AND session_id = ?3 AND status = 'pending'",
                    params![entry_id, username, session_id, now],
                )
                .map_err(|error| error.to_string())?;
            if changes != 1 {
                return Ok(None);
            }
            transaction
                .execute(
                    "UPDATE sessions SET updated_at = ?1 WHERE id = ?2 AND username = ?3",
                    params![now, session_id, username],
                )
                .map_err(|error| error.to_string())?;
            transaction.commit().map_err(|error| error.to_string())?;
            Some(message_id)
        };
        match delivered_id {
            // Reload for the fully decoded view (derived blocks included).
            Some(id) => self.owned_message(id, username),
            None => Ok(None),
        }
    }
}
