//! Sandbox UID allocation, split out of `db.rs` for the line budget.
//!
//! UIDs are monotonic and never reused: `user_wipe` copies a deleted user's
//! allocation into `sandbox_uid_tombstones` before removing it, so a process
//! that survived the old tenant can never share a kernel UID with a new one.
//! Only the maximum tombstone is retained (a high-water mark: allocation takes
//! `max(live UIDs, tombstones) + 1`). The guarantee begins with this scheme:
//! a user deleted by a build without tombstones has no history row, so their
//! UID can be handed out again.

use crate::db::{now_ms, Store};
use rusqlite::{params, OptionalExtension, TransactionBehavior};

impl Store {
    /// Stable per-user UID for the sandbox, persisted so restarts never change
    /// ownership. The unique constraint prevents two users sharing a UID.
    pub fn allocate_uid(&self, username: &str, base: u32) -> Result<u32, String> {
        let mut conn = self.lock();
        let existing: Option<i64> = conn
            .query_row(
                "SELECT uid FROM sandbox_uids WHERE username = ?1",
                params![username],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some(uid) = existing {
            return Ok(uid as u32);
        }
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        // Tombstones keep retired UIDs out of circulation: a surviving process
        // of a deleted tenant must never share a kernel UID with a new one.
        let max: Option<i64> = transaction
            .query_row(
                "SELECT MAX(uid) FROM (
                   SELECT uid FROM sandbox_uids
                   UNION ALL SELECT uid FROM sandbox_uid_tombstones)",
                [],
                |row| row.get(0),
            )
            .map_err(|e| e.to_string())?;
        let uid = std::cmp::max(
            base as i64,
            max.map(|value| value + 1).unwrap_or(base as i64),
        );
        transaction
            .execute(
                "INSERT INTO sandbox_uids (username, uid, created_at) VALUES (?1, ?2, ?3)",
                params![username, uid, now_ms()],
            )
            .map_err(|e| e.to_string())?;
        transaction.commit().map_err(|e| e.to_string())?;
        Ok(uid as u32)
    }
}
