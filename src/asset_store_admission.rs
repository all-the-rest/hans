//! Internal receipt preflight for the bounded dedicated transport. The same
//! capacity check runs again in the existing transactional commit.
use super::*;

pub(crate) struct AssetUploadAdmission {
    pub(crate) label: DisplayLabel,
    pub(crate) declared_len: usize,
}

pub(super) fn check_capacity(
    conn: &Connection,
    owner: &str,
    session: &str,
    size: i64,
) -> Result<(), String> {
    let (session_count, session_bytes): (i64, i64) = db(conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(byte_len),0) FROM session_assets
         WHERE username=?1 AND session_id=?2",
        params![owner, session],
        |r| Ok((r.get(0)?, r.get(1)?)),
    ))?;
    let (owner_count, owner_bytes): (i64, i64) = db(conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(byte_len),0) FROM session_assets WHERE username=?1",
        [owner],
        |r| Ok((r.get(0)?, r.get(1)?)),
    ))?;
    let (global_count, global_bytes): (i64, i64) = db(conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(byte_len),0) FROM session_assets",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    ))?;
    if session_count >= MAX_SESSION_COUNT
        || owner_count >= MAX_OWNER_COUNT
        || global_count >= MAX_GLOBAL_COUNT
        || session_bytes + size > MAX_SESSION_BYTES
        || owner_bytes + size > MAX_OWNER_BYTES
        || global_bytes + size > MAX_GLOBAL_BYTES
    {
        return Err("asset capacity exceeded".into());
    }
    Ok(())
}

impl Store {
    /// Existing authoritative owned-session routes call this before accepting
    /// a complete original body. No bytes are loaded here. The actual commit
    /// rechecks receipt, session and quota in its write transaction.
    pub(crate) fn admit_asset_upload(
        &self,
        owner: &str,
        session: &str,
        receipt: &str,
        size: usize,
    ) -> Result<AssetUploadAdmission, String> {
        encrypted(self.crypto())?;
        if size > MAX_ASSET {
            return Err("asset capacity exceeded".into());
        }
        let conn = self.connection();
        if !owned_session(&conn, owner, session)? {
            return Err("session not found".into());
        }
        let row: Option<(i64, String, String, Option<String>)> = db(conn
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
        if crate::db::now_ms() >= expires
            || state == "cancelled"
            || (state == "completed" && prior.is_none())
        {
            return Err("asset retry required".into());
        }
        let (label, declared_len) = intent(self.crypto(), owner, session, receipt, &sealed)?;
        if declared_len != size {
            return Err("asset conflicting upload intent".into());
        }
        if prior.is_none() {
            check_capacity(&conn, owner, session, size as i64)?;
        }
        Ok(AssetUploadAdmission {
            label,
            declared_len,
        })
    }
}
