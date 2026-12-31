//! Idle-only durable text-turn receipts (#223). Never leaves a pending
//! operation for the legacy queue drain. No HTTP, background or replay API.

use crate::db::{now_ms, Message, Store};
use crate::queue_store::{enqueue_in, QueueError, MAX_TEXT_BYTES};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

// Enabled disposable retention is at least one day. Limit retry to twelve
// hours after the timestamp bound into the operation ID (plus a small future
// clock allowance), so even minimum terminal-row retention outlasts it.
// Once this window closes, refuse the ID even if its receipt was pruned.
pub const RUN_RECEIPT_WINDOW_MS: i64 = 12 * 60 * 60 * 1000;
const MAX_FUTURE_SKEW_MS: i64 = 5 * 60 * 1000;

pub(crate) fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS queue_run_receipts (
           entry_id TEXT PRIMARY KEY REFERENCES session_queue(id) ON DELETE CASCADE,
           message_id INTEGER NOT NULL,
           state TEXT NOT NULL CHECK(state IN ('started','completed','interrupted','failed'))
         )",
    )
    .map_err(|error| error.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunReceipt {
    pub entry_id: String,
    pub message_id: i64,
    pub status: RunReceiptStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunReceiptStatus {
    /// A durable start exists. It may still be running or its outcome may be
    /// unknown after a crash. Neither case permits automatic execution again.
    StartedOrUnknown,
    Completed,
    Interrupted,
    Failed,
}

impl RunReceiptStatus {
    fn parse(value: &str) -> Result<Self, RunReceiptError> {
        match value {
            "started" => Ok(Self::StartedOrUnknown),
            "completed" => Ok(Self::Completed),
            "interrupted" => Ok(Self::Interrupted),
            "failed" => Ok(Self::Failed),
            _ => Err(store_error("unknown run receipt status")),
        }
    }
    fn terminal(self) -> Result<&'static str, RunReceiptError> {
        match self {
            Self::Completed => Ok("completed"),
            Self::Interrupted => Ok("interrupted"),
            Self::Failed => Ok("failed"),
            Self::StartedOrUnknown => Err(store_error("run receipt is not terminal")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunReceiptError {
    Queue(QueueError),
    InvalidOperation,
    Expired,
    Conflict,
    Busy,
    Paused,
    UnavailableModel,
}

impl From<QueueError> for RunReceiptError {
    fn from(error: QueueError) -> Self {
        Self::Queue(error)
    }
}
fn store_error(error: impl std::fmt::Display) -> RunReceiptError {
    QueueError::Store(error.to_string()).into()
}

fn validate(operation_id: &str, text: &str) -> Result<(), RunReceiptError> {
    let (time, nonce) = operation_id
        .strip_prefix("run-")
        .and_then(|id| id.split_once('-'))
        .ok_or(RunReceiptError::InvalidOperation)?;
    let timestamp = time
        .parse::<i64>()
        .map_err(|_| RunReceiptError::InvalidOperation)?;
    if timestamp < 0
        || time != timestamp.to_string()
        || nonce.is_empty()
        || operation_id.len() > 128
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(RunReceiptError::InvalidOperation);
    }
    let now = now_ms();
    if timestamp < now.saturating_sub(RUN_RECEIPT_WINDOW_MS) {
        return Err(RunReceiptError::Expired);
    }
    if timestamp > now.saturating_add(MAX_FUTURE_SKEW_MS) {
        return Err(RunReceiptError::InvalidOperation);
    }
    let text = text.trim();
    if text.is_empty() || text.len() > MAX_TEXT_BYTES {
        return Err(QueueError::InvalidText.into());
    }
    Ok(())
}

// Only the atomic claim below can construct this token; an arbitrary
// Message cannot be substituted through the new turn entry.
pub(crate) struct AcceptedUserMessage(Box<Message>);

impl AcceptedUserMessage {
    pub(crate) fn into_message(self) -> Message {
        *self.0
    }
}

pub(crate) enum RunClaim {
    Existing(RunReceipt),
    Started(RunReceipt, AcceptedUserMessage),
}

type ReceiptRow = (String, String, Option<String>, Option<i64>, Option<String>);

impl Store {
    fn find_run_receipt(
        &self,
        conn: &Connection,
        username: &str,
        session_id: &str,
        operation_id: &str,
        text: &str,
        model: Option<&str>,
    ) -> Result<Option<RunReceipt>, RunReceiptError> {
        let row: Option<ReceiptRow> = conn
            .query_row(
                "SELECT q.id, q.text, q.model, r.message_id, r.state
             FROM session_queue q LEFT JOIN queue_run_receipts r ON q.id=r.entry_id
             WHERE q.username=?1 AND q.session_id=?2 AND q.operation_id=?3",
                params![username, session_id, operation_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(store_error)?;
        let Some((id, sealed, stored_model, message_id, state)) = row else {
            return Ok(None);
        };
        // A queue-only receipt cannot initiate a second turn.
        let (Some(message_id), Some(state)) = (message_id, state) else {
            return Err(RunReceiptError::Conflict);
        };
        if self
            .crypto()
            .decrypt(username, &sealed)
            .map_err(store_error)?
            != text.trim()
            || stored_model.as_deref() != model
        {
            return Err(RunReceiptError::Conflict);
        }
        Ok(Some(RunReceipt {
            entry_id: id,
            message_id,
            status: RunReceiptStatus::parse(&state)?,
        }))
    }

    pub(crate) fn run_receipt(
        &self,
        username: &str,
        session_id: &str,
        operation_id: &str,
        text: &str,
        model: Option<&str>,
    ) -> Result<Option<RunReceipt>, RunReceiptError> {
        validate(operation_id, text)?;
        let conn = self.lock();
        self.find_run_receipt(&conn, username, session_id, operation_id, text, model)
    }

    /// Existing session reservation held. Accept, insert one user row and
    /// mark start in one transaction. Committed rows are terminal for the
    /// legacy queue lifecycle, so that drain never delivers them again.
    pub(crate) fn claim_run_receipt(
        &self,
        username: &str,
        session_id: &str,
        operation_id: &str,
        text: &str,
        model: Option<&str>,
        max_depth: u32,
    ) -> Result<RunClaim, RunReceiptError> {
        validate(operation_id, text)?;
        let text = text.trim();
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(store_error)?;
        let paused: Option<bool> = tx
            .query_row(
                "SELECT paused_at IS NOT NULL FROM sessions WHERE id=?1 AND username=?2",
                params![session_id, username],
                |row| row.get(0),
            )
            .optional()
            .map_err(store_error)?;
        let Some(paused) = paused else {
            return Err(QueueError::NotFound.into());
        };
        if let Some(receipt) =
            self.find_run_receipt(&tx, username, session_id, operation_id, text, model)?
        {
            return Ok(RunClaim::Existing(receipt));
        }
        if paused {
            return Err(RunReceiptError::Paused);
        }
        let (entry, _) = enqueue_in(
            &tx,
            self.crypto(),
            username,
            session_id,
            text,
            model,
            max_depth,
        )?;
        let now = now_ms();
        let sealed = self.crypto().encrypt(username, text).map_err(store_error)?;
        tx.execute("INSERT INTO messages (session_id, role, content, created_at) VALUES (?1, 'user', ?2, ?3)",
            params![session_id, sealed, now]).map_err(store_error)?;
        let message_id = tx.last_insert_rowid();
        let changed = tx
            .execute(
                "UPDATE session_queue SET operation_id=?1, status='delivered', delivered_at=?2
             WHERE id=?3 AND username=?4 AND session_id=?5 AND status='pending'",
                params![operation_id, now, entry.id, username, session_id],
            )
            .map_err(store_error)?;
        if changed != 1 {
            return Err(store_error("run receipt was not persisted"));
        }
        tx.execute("INSERT INTO queue_run_receipts (entry_id, message_id, state) VALUES (?1, ?2, 'started')",
            params![entry.id, message_id]).map_err(store_error)?;
        tx.execute(
            "UPDATE sessions SET updated_at=?1 WHERE id=?2 AND username=?3",
            params![now, session_id, username],
        )
        .map_err(store_error)?;
        tx.commit().map_err(store_error)?;
        drop(conn);
        let message = self
            .owned_message(message_id, username)
            .map_err(store_error)?
            .ok_or_else(|| store_error("accepted user message is missing"))?;
        Ok(RunClaim::Started(
            RunReceipt {
                entry_id: entry.id,
                message_id,
                status: RunReceiptStatus::StartedOrUnknown,
            },
            AcceptedUserMessage(Box::new(message)),
        ))
    }

    pub(crate) fn finish_run_receipt(
        &self,
        username: &str,
        session_id: &str,
        mut receipt: RunReceipt,
        status: RunReceiptStatus,
    ) -> Result<RunReceipt, RunReceiptError> {
        let changed = self.lock().execute(
            "UPDATE queue_run_receipts SET state=?1 WHERE entry_id=?2 AND message_id=?3 AND state='started'
             AND EXISTS (SELECT 1 FROM session_queue WHERE id=?2 AND username=?4 AND session_id=?5)",
            params![status.terminal()?, receipt.entry_id, receipt.message_id, username, session_id],
        ).map_err(store_error)?;
        if changed != 1 {
            return Err(store_error("run receipt terminal state was not persisted"));
        }
        receipt.status = status;
        Ok(receipt)
    }
}
