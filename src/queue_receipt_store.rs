//! Stable operation receipts for the existing queued-text lifecycle (#223).
//!
//! This is an internal foundation, not an offline submission endpoint.
//! Receipts exist while their queue row is retained; callers must not offer
//! automatic retry beyond the eventual documented retry horizon.

use crate::db::Store;
use crate::queue_store::{enqueue_in, QueueError, MAX_TEXT_BYTES};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

pub(crate) fn ensure_schema(conn: &Connection) -> Result<(), String> {
    let exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('session_queue') WHERE name = 'operation_id')",
            [],
            |row| row.get(0),
        )
        .map_err(|error| error.to_string())?;
    if !exists {
        conn.execute("ALTER TABLE session_queue ADD COLUMN operation_id TEXT", [])
            .map_err(|error| error.to_string())?;
    }
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS session_queue_operation_idx
          ON session_queue(username, session_id, operation_id)
          WHERE operation_id IS NOT NULL",
        [],
    )
    .map_err(|error| error.to_string())?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueReceipt {
    pub entry_id: String,
    pub status: QueueReceiptStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueReceiptStatus {
    Pending,
    Delivered,
    Cancelled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueueReceiptError {
    Queue(QueueError),
    InvalidOperation,
    Conflict,
}

impl From<QueueError> for QueueReceiptError {
    fn from(error: QueueError) -> Self {
        Self::Queue(error)
    }
}

fn store_error(error: impl std::fmt::Display) -> QueueReceiptError {
    QueueError::Store(error.to_string()).into()
}

type ReceiptRow = (String, String, Option<String>, String);

impl Store {
    /// Accept text atomically into the existing queue, or return the
    /// authoritative receipt for the same retained logical operation.
    /// No delivery, cancellation, or ordinary enqueue semantics change.
    pub fn enqueue_queue_with_receipt(
        &self,
        username: &str,
        session_id: &str,
        operation_id: &str,
        text: &str,
        model: Option<&str>,
        max_depth: u32,
    ) -> Result<QueueReceipt, QueueReceiptError> {
        if operation_id.is_empty()
            || operation_id.len() > 128
            || !operation_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(QueueReceiptError::InvalidOperation);
        }
        let text = text.trim();
        if text.is_empty() || text.len() > MAX_TEXT_BYTES {
            return Err(QueueError::InvalidText.into());
        }

        let mut conn = self.lock();
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(store_error)?;
        let owned: bool = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sessions WHERE id = ?1 AND username = ?2)",
                params![session_id, username],
                |row| row.get(0),
            )
            .map_err(store_error)?;
        if !owned {
            return Err(QueueError::NotFound.into());
        }
        let previous: Option<ReceiptRow> = transaction
            .query_row(
                "SELECT id, text, model, status FROM session_queue
                 WHERE username = ?1 AND session_id = ?2 AND operation_id = ?3",
                params![username, session_id, operation_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(store_error)?;
        let receipt = if let Some((entry_id, sealed, stored_model, status)) = previous {
            let stored_text = self
                .crypto()
                .decrypt(username, &sealed)
                .map_err(store_error)?;
            if stored_text != text || stored_model.as_deref() != model {
                return Err(QueueReceiptError::Conflict);
            }
            let status = match status.as_str() {
                "pending" => QueueReceiptStatus::Pending,
                "delivered" => QueueReceiptStatus::Delivered,
                "cancelled" => QueueReceiptStatus::Cancelled,
                _ => return Err(store_error("unknown queue receipt status")),
            };
            QueueReceipt { entry_id, status }
        } else {
            let (entry, _) = enqueue_in(
                &transaction,
                self.crypto(),
                username,
                session_id,
                text,
                model,
                max_depth,
            )?;
            let changed = transaction
                .execute(
                    "UPDATE session_queue SET operation_id = ?1
                     WHERE id = ?2 AND username = ?3 AND session_id = ?4",
                    params![operation_id, entry.id, username, session_id],
                )
                .map_err(store_error)?;
            if changed != 1 {
                return Err(store_error("queue receipt was not persisted"));
            }
            QueueReceipt {
                entry_id: entry.id,
                status: QueueReceiptStatus::Pending,
            }
        };
        transaction.commit().map_err(store_error)?;
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Crypto;
    use crate::db::random_id;

    #[test]
    fn receipt_schema_migrates_existing_queue_without_changing_rows() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE session_queue (
                id TEXT PRIMARY KEY, username TEXT NOT NULL, session_id TEXT NOT NULL,
                text TEXT NOT NULL, model TEXT, status TEXT NOT NULL, created_at INTEGER NOT NULL,
                delivered_at INTEGER
             );
             INSERT INTO session_queue (id, username, session_id, text, status, created_at)
               VALUES ('legacy', 'alice', 'session', 'fixture', 'pending', 1);",
        )
        .unwrap();
        ensure_schema(&conn).unwrap();
        ensure_schema(&conn).unwrap();
        let row: (String, String, Option<String>) = conn
            .query_row(
                "SELECT text, status, operation_id FROM session_queue WHERE id='legacy'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            row,
            (String::from("fixture"), String::from("pending"), None)
        );
    }

    #[test]
    fn retained_operation_receipt_reopens_and_tracks_queue_lifecycle() {
        let dir = std::env::temp_dir().join(random_id("hans-queue-receipt-"));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("state.db");
        let store = Store::open_with_crypto(&path, Crypto::new([7; 32])).unwrap();
        let session = store.create_session("alice", "receipt").unwrap();
        let accept = |store: &Store, text: &str, model: Option<&str>| {
            store.enqueue_queue_with_receipt("alice", &session.id, "operation-one", text, model, 1)
        };
        let second_store = Store::open_with_crypto(&path, Crypto::new([7; 32])).unwrap();
        let (original, simultaneous_retry) = std::thread::scope(|scope| {
            let first = scope.spawn(|| accept(&store, " a normal message ", Some("m1")));
            let second = scope.spawn(|| accept(&second_store, "a normal message", Some("m1")));
            (
                first.join().unwrap().unwrap(),
                second.join().unwrap().unwrap(),
            )
        });
        assert_eq!(original, simultaneous_retry);
        assert_eq!(original.status, QueueReceiptStatus::Pending);
        drop(second_store);
        assert_eq!(
            accept(&store, "a normal message", Some("m1")).unwrap(),
            original
        );
        assert_eq!(
            accept(&store, "different text", Some("m1")),
            Err(QueueReceiptError::Conflict)
        );
        assert_eq!(
            accept(&store, "a normal message", Some("m2")),
            Err(QueueReceiptError::Conflict)
        );
        assert_eq!(
            store
                .list_pending_queue("alice", &session.id)
                .unwrap()
                .len(),
            1
        );
        drop(store);

        let store = Store::open_with_crypto(&path, Crypto::new([7; 32])).unwrap();
        assert_eq!(
            accept(&store, "a normal message", Some("m1")).unwrap(),
            original
        );
        let delivered = store
            .deliver_queue_entry("alice", &session.id, &original.entry_id)
            .unwrap()
            .unwrap();
        assert_eq!(delivered.content, "a normal message");
        let receipt = accept(&store, "a normal message", Some("m1")).unwrap();
        assert_eq!(receipt.entry_id, original.entry_id);
        assert_eq!(receipt.status, QueueReceiptStatus::Delivered);
        assert!(store
            .deliver_queue_entry("alice", &session.id, &original.entry_id)
            .unwrap()
            .is_none());
        assert_eq!(
            store.list_messages(&session.id, "alice", 50).unwrap().len(),
            1
        );

        let second = store
            .enqueue_queue_with_receipt("alice", &session.id, "operation-two", "cancel me", None, 1)
            .unwrap();
        assert!(store
            .cancel_queue_entry("alice", &session.id, &second.entry_id)
            .unwrap());
        drop(store);
        let store = Store::open_with_crypto(&path, Crypto::new([7; 32])).unwrap();
        assert_eq!(
            accept(&store, "a normal message", Some("m1")).unwrap(),
            receipt
        );
        let cancelled = store
            .enqueue_queue_with_receipt("alice", &session.id, "operation-two", "cancel me", None, 1)
            .unwrap();
        assert_eq!(cancelled.entry_id, second.entry_id);
        assert_eq!(cancelled.status, QueueReceiptStatus::Cancelled);
        assert!(store
            .list_pending_queue("alice", &session.id)
            .unwrap()
            .is_empty());
        assert_eq!(
            store.list_messages(&session.id, "alice", 50).unwrap().len(),
            1
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
