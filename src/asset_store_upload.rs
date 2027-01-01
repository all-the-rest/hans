//! Bounded internal receipt lifecycle; no HTTP or caller-provided identity.
use super::*;

#[path = "asset_store_admission.rs"]
mod admission;

// Generated publications share the exact same catalog capacity accounting.
pub(super) fn check_generated_capacity(
    conn: &Connection,
    owner: &str,
    session: &str,
    size: i64,
) -> Result<(), String> {
    admission::check_capacity(conn, owner, session, size)
}

const PENDING_IDLE_MS: i64 = 15 * 60 * 1000;
const PENDING_ABSOLUTE_MS: i64 = 60 * 60 * 1000;
const COMPLETED_TTL_MS: i64 = 24 * 60 * 60 * 1000;
const INITIAL_CLOCK_SKEW_MS: i64 = 5 * 60 * 1000;
const MAX_PENDING_OWNER: i64 = 2;
const MAX_RECEIPTS_SESSION: i64 = 64;
const MAX_RECEIPTS_OWNER: i64 = 256;
const MAX_RECEIPTS_GLOBAL: i64 = 1024;

// Completed receipts whose original was deleted still prevent replay, but
// do not occupy a live session slot. All physical rows still count toward
// the owner/global receipt limits, irrespective of state or expiry.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ReceiptCounts {
    pub(super) session: i64,
    pub(super) owner: i64,
    pub(super) pending: i64,
    pub(super) global: i64,
}

impl ReceiptCounts {
    pub(super) fn has_capacity(&self) -> bool {
        self.session < MAX_RECEIPTS_SESSION
            && self.owner < MAX_RECEIPTS_OWNER
            && self.global < MAX_RECEIPTS_GLOBAL
            && self.pending < MAX_PENDING_OWNER
    }
}

pub(super) fn receipt_counts(
    conn: &Connection,
    owner: &str,
    session: &str,
    now: i64,
) -> Result<ReceiptCounts, String> {
    let session: i64 = db(conn.query_row(
        "SELECT COUNT(*) FROM session_asset_receipts
         WHERE username=?1 AND session_id=?2
           AND NOT (state='completed' AND asset_id IS NULL)",
        params![owner, session],
        |r| r.get(0),
    ))?;
    let (owner, pending): (i64, i64) = db(conn.query_row(
        "SELECT COUNT(*), COUNT(*) FILTER(WHERE state='pending' AND expires_at>?2)
         FROM session_asset_receipts WHERE username=?1",
        params![owner, now],
        |r| Ok((r.get(0)?, r.get(1)?)),
    ))?;
    let global: i64 = db(
        conn.query_row("SELECT COUNT(*) FROM session_asset_receipts", [], |r| {
            r.get(0)
        }),
    )?;
    Ok(ReceiptCounts {
        session,
        owner,
        pending,
        global,
    })
}

pub(super) struct UploadClock {
    issued_at: i64,
    fixed_now: Option<i64>,
}

impl UploadClock {
    #[cfg(test)]
    pub(super) fn new(issued_at: i64, now: i64) -> Self {
        Self {
            issued_at,
            fixed_now: Some(now),
        }
    }
}

pub(crate) struct UploadReceipt {
    pub(crate) id: String,
    pub(crate) expires_at: i64,
}

pub(crate) struct PendingUpload {
    pub(crate) receipt: UploadReceipt,
    pub(crate) client_reference: String,
    pub(crate) label: DisplayLabel,
    pub(crate) declared_len: usize,
}

#[derive(Serialize, Deserialize)]
struct Intent {
    label: String,
    declared_len: usize,
}

/// The client reference is retry metadata, not an access token. A bounded
/// creation-time component distinguishes an old unknown retry from a new
/// deliberate operation after a retained receipt has been cleaned up.
fn client_reference(nonce: &str, issued_at: i64) -> Result<String, String> {
    if issued_at < 0
        || nonce.len() != 32
        || !nonce
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err("invalid asset operation reference".into());
    }
    Ok(format!("{issued_at}:{nonce}"))
}

fn fresh_reference(now: i64, issued_at: i64) -> bool {
    issued_at >= now.saturating_sub(PENDING_IDLE_MS)
        && issued_at <= now.saturating_add(INITIAL_CLOCK_SKEW_MS)
}

fn intent(
    crypto: &Crypto,
    owner: &str,
    session: &str,
    receipt: &str,
    sealed: &str,
) -> Result<(DisplayLabel, usize), String> {
    let plaintext = unseal(crypto, owner, session, receipt, "receipt", sealed)?;
    let data: Intent = serde_json::from_str(&plaintext).map_err(|error| error.to_string())?;
    let label = DisplayLabel::parse(&data.label)?;
    if label.0 != data.label || data.declared_len > MAX_ASSET {
        return Err("invalid asset receipt intent".into());
    }
    Ok((label, data.declared_len))
}

impl Store {
    pub(crate) fn begin_asset_upload(
        &self,
        owner: &str,
        session: &str,
        nonce: &str,
        issued_at: i64,
        label: &str,
        declared_len: usize,
    ) -> Result<UploadReceipt, String> {
        self.begin_asset_upload_at(
            owner,
            session,
            nonce,
            label,
            declared_len,
            UploadClock {
                issued_at,
                fixed_now: None,
            },
        )
    }

    pub(super) fn begin_asset_upload_at(
        &self,
        owner: &str,
        session: &str,
        nonce: &str,
        label: &str,
        declared_len: usize,
        clock: UploadClock,
    ) -> Result<UploadReceipt, String> {
        let UploadClock {
            issued_at,
            fixed_now,
        } = clock;
        encrypted(self.crypto())?;
        let reference = client_reference(nonce, issued_at)?;
        let label = DisplayLabel::parse(label)?;
        if declared_len > MAX_ASSET {
            return Err("asset capacity exceeded".into());
        }
        let mut connection = self.connection();
        let tx = db(connection.transaction_with_behavior(TransactionBehavior::Immediate))?;
        // Sample one server timestamp inside the transaction for all receipt decisions.
        let now = fixed_now.unwrap_or_else(crate::db::now_ms);
        if !owned_session(&tx, owner, session)? {
            return Err("session not found".into());
        }
        // Briefly retain cancelled or inactive pending state until its absolute
        // deadline, so losing a response does not silently create another operation.
        db(tx.execute(
            "DELETE FROM session_asset_receipts WHERE purge_at<=?1",
            [now],
        ))?;
        // A deleted completed original has no content left to reconcile.
        // Keep its receipt while its original client reference can be fresh;
        // afterwards the ordinary freshness guard rejects the old operation.
        // Keep the existing hard owner/global bounds on all receipt rows.
        db(tx.execute(
            "DELETE FROM session_asset_receipts
             WHERE state='completed' AND asset_id IS NULL
               AND instr(client_reference, ':') > 1
               AND substr(client_reference, 1, instr(client_reference, ':') - 1)
                   = CAST(CAST(substr(client_reference, 1, instr(client_reference, ':') - 1) AS INTEGER) AS TEXT)
               AND CAST(substr(client_reference, 1, instr(client_reference, ':') - 1) AS INTEGER) < ?1",
            [now.saturating_sub(PENDING_IDLE_MS)],
        ))?;
        let existing: Option<(String, i64, i64, String, String, Option<String>)> = db(tx.query_row(
            "SELECT id,expires_at,purge_at,state,sealed_intent,asset_id FROM session_asset_receipts
             WHERE username=?1 AND session_id=?2 AND client_reference=?3",
            params![owner, session, reference],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        ).optional())?;
        if let Some((id, expiry, absolute, state, sealed, asset)) = existing {
            if now >= expiry || state == "cancelled" || (state == "completed" && asset.is_none()) {
                return Err("asset retry required".into());
            }
            let (prior_label, prior_len) = intent(self.crypto(), owner, session, &id, &sealed)?;
            if prior_label != label || prior_len != declared_len {
                return Err("asset conflicting begin retry".into());
            }
            let expires_at = if state == "pending" {
                let refreshed = now.saturating_add(PENDING_IDLE_MS).min(absolute);
                db(tx.execute(
                    "UPDATE session_asset_receipts SET expires_at=?1 WHERE id=?2",
                    params![refreshed, id],
                ))?;
                refreshed
            } else {
                expiry
            };
            db(tx.commit())?;
            return Ok(UploadReceipt { id, expires_at });
        }
        // Freshness governs new ordinary intents only. All actual receipt
        // deadlines are issued from the server clock, not the client timestamp.
        if !fresh_reference(now, issued_at) {
            return Err("asset retry required".into());
        }
        if !receipt_counts(&tx, owner, session, now)?.has_capacity() {
            return Err("asset receipt capacity exceeded".into());
        }
        let id = asset_id()?;
        let expires_at = now.saturating_add(PENDING_IDLE_MS);
        let purge_at = now.saturating_add(PENDING_ABSOLUTE_MS);
        let encoded = serde_json::to_string(&Intent {
            label: label.0,
            declared_len,
        })
        .map_err(|error| error.to_string())?;
        let sealed = seal(self.crypto(), owner, session, &id, "receipt", &encoded)?;
        db(tx.execute(
            "INSERT INTO session_asset_receipts(id,username,session_id,client_reference,expires_at,purge_at,state,sealed_intent,asset_id)
             VALUES(?1,?2,?3,?4,?5,?6,'pending',?7,NULL)",
            params![id, owner, session, reference, expires_at, purge_at, sealed],
        ))?;
        db(tx.commit())?;
        Ok(UploadReceipt { id, expires_at })
    }

    pub(crate) fn pending_asset_uploads(
        &self,
        owner: &str,
        session: &str,
    ) -> Result<Vec<PendingUpload>, String> {
        self.pending_asset_uploads_at(owner, session, crate::db::now_ms())
    }

    pub(super) fn pending_asset_uploads_at(
        &self,
        owner: &str,
        session: &str,
        now: i64,
    ) -> Result<Vec<PendingUpload>, String> {
        encrypted(self.crypto())?;
        let connection = self.connection();
        if !owned_session(&connection, owner, session)? {
            return Err("session not found".into());
        }
        let mut statement = db(connection.prepare(
            "SELECT id,client_reference,expires_at,sealed_intent FROM session_asset_receipts
             WHERE username=?1 AND session_id=?2 AND state='pending' AND expires_at>?3
             ORDER BY expires_at,id LIMIT ?4",
        ))?;
        let rows = db(statement.query_map(
            params![owner, session, now, MAX_RECEIPTS_SESSION],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                ))
            },
        ))?;
        rows.map(|row| {
            let (id, client_reference, expires_at, sealed) = db(row)?;
            let (label, declared_len) = intent(self.crypto(), owner, session, &id, &sealed)?;
            Ok(PendingUpload {
                receipt: UploadReceipt { id, expires_at },
                client_reference,
                label,
                declared_len,
            })
        })
        .collect()
    }

    pub(crate) fn commit_asset_upload(
        &self,
        owner: &str,
        session: &str,
        receipt: &str,
        label: &str,
        bytes: &[u8],
    ) -> Result<String, String> {
        self.commit_asset_upload_at(owner, session, receipt, label, bytes, crate::db::now_ms())
    }

    pub(super) fn commit_asset_upload_at(
        &self,
        owner: &str,
        session: &str,
        receipt: &str,
        label: &str,
        bytes: &[u8],
        now: i64,
    ) -> Result<String, String> {
        encrypted(self.crypto())?;
        if bytes.len() > MAX_ASSET {
            return Err("asset capacity exceeded".into());
        }
        let label = DisplayLabel::parse(label)?;
        let hash = digest(bytes);
        let size = bytes.len() as i64;
        let mut connection = self.connection();
        let tx = db(connection.transaction_with_behavior(TransactionBehavior::Immediate))?;
        if !owned_session(&tx, owner, session)? {
            return Err("session not found".into());
        }
        let row: Option<(i64, String, String, Option<String>)> = db(tx
            .query_row(
                "SELECT expires_at,state,sealed_intent,asset_id FROM session_asset_receipts
             WHERE id=?1 AND username=?2 AND session_id=?3",
                params![receipt, owner, session],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional())?;
        let Some((expires, state, sealed, prior)) = row else {
            return Err("asset retry required".into());
        };
        if now >= expires || state == "cancelled" || (state == "completed" && prior.is_none()) {
            return Err("asset retry required".into());
        }
        let (prior_label, declared_len) = intent(self.crypto(), owner, session, receipt, &sealed)?;
        if prior_label != label || declared_len != bytes.len() {
            return Err("asset conflicting upload intent".into());
        }
        if let Some(id) = prior {
            let (prior_size, sealed): (i64, String) = db(tx.query_row(
                "SELECT byte_len,sealed_metadata FROM session_assets
                 WHERE id=?1 AND username=?2 AND session_id=?3",
                params![id, owner, session],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ))?;
            let meta = summary(
                self.crypto(),
                owner,
                session,
                id.clone(),
                prior_size,
                &sealed,
            )?;
            if meta.digest != hash || meta.byte_len != bytes.len() || meta.label != label {
                return Err("asset conflicting retry".into());
            }
            return Ok(id);
        }
        admission::check_capacity(&tx, owner, session, size)?;
        let id = asset_id()?;
        let metadata = serde_json::to_string(&Metadata {
            label: label.0,
            digest: hash,
            generated: false,
        })
        .map_err(|error| error.to_string())?;
        // JSON string preserves an explicitly empty payload as a nonempty
        // encrypted representation; no plaintext or empty-ciphertext fallback.
        let original =
            serde_json::to_string(&STANDARD.encode(bytes)).map_err(|error| error.to_string())?;
        let sealed_meta = seal(self.crypto(), owner, session, &id, "metadata", &metadata)?;
        let sealed_original = seal(self.crypto(), owner, session, &id, "original", &original)?;
        db(tx.execute(
            "INSERT INTO session_assets(id,username,session_id,created_at,byte_len,sealed_metadata,sealed_original)
             VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![id, owner, session, now, size, sealed_meta, sealed_original],
        ))?;
        let completed_expiry = now.saturating_add(COMPLETED_TTL_MS);
        db(tx.execute(
            "UPDATE session_asset_receipts SET asset_id=?1,expires_at=?2,purge_at=?2,state='completed'
             WHERE id=?3 AND username=?4 AND session_id=?5",
            params![id, completed_expiry, receipt, owner, session],
        ))?;
        db(tx.commit())?;
        Ok(id)
    }

    pub(crate) fn cancel_asset_upload(
        &self,
        owner: &str,
        session: &str,
        receipt: &str,
    ) -> Result<bool, String> {
        let mut connection = self.connection();
        let tx = db(connection.transaction_with_behavior(TransactionBehavior::Immediate))?;
        if !owned_session(&tx, owner, session)? {
            return Ok(false);
        }
        let cancelled = db(tx.execute(
            "UPDATE session_asset_receipts SET state='cancelled'
             WHERE id=?1 AND username=?2 AND session_id=?3 AND state='pending'",
            params![receipt, owner, session],
        ))?;
        db(tx.commit())?;
        Ok(cancelled != 0)
    }
}
