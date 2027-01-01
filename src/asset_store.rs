//! Private internal asset catalog foundation; no HTTP, workspace or provider interface.
//! Caller must supply the already established trusted owned-session context.
use crate::crypto::{Crypto, PREFIX};
use crate::db::Store;
use base64::{engine::general_purpose::STANDARD, Engine};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[path = "generated_asset_store.rs"]
mod generated;
#[path = "asset_store_upload.rs"]
mod upload;
pub(crate) use generated::GeneratedFile;

pub(crate) const MAX_ASSET: usize = 16 * 1024 * 1024;
const MAX_LABEL: usize = 200;
const MAX_SESSION_BYTES: i64 = 64 * 1024 * 1024;
const MAX_OWNER_BYTES: i64 = 128 * 1024 * 1024;
const MAX_GLOBAL_BYTES: i64 = 512 * 1024 * 1024;
const MAX_SESSION_COUNT: i64 = 32;
const MAX_OWNER_COUNT: i64 = 128;
const MAX_GLOBAL_COUNT: i64 = 512;
const MAX_SEALED: usize = 32 * 1024 * 1024;
const MAX_SEALED_METADATA: usize = 2048;

fn db<T>(result: rusqlite::Result<T>) -> Result<T, String> {
    result.map_err(|error| error.to_string())
}

pub(crate) fn ensure_schema(conn: &Connection) -> Result<(), String> {
    db(conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS session_assets (
            id TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
            created_at INTEGER NOT NULL,
            byte_len INTEGER NOT NULL CHECK(byte_len >= 0),
            sealed_metadata TEXT NOT NULL,
            sealed_original TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS session_assets_scope
            ON session_assets(username, session_id);
        CREATE TABLE IF NOT EXISTS session_asset_receipts (
            id TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
            client_reference TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            purge_at INTEGER NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('pending','completed','cancelled')),
            sealed_intent TEXT NOT NULL,
            asset_id TEXT REFERENCES session_assets(id) ON DELETE SET NULL,
            UNIQUE(username, session_id, client_reference)
        );
        CREATE INDEX IF NOT EXISTS session_asset_receipts_scope
            ON session_asset_receipts(username, session_id);
        CREATE INDEX IF NOT EXISTS session_asset_receipts_expiry
            ON session_asset_receipts(purge_at);",
    ))
}

fn namespace(session: &str, id: &str, kind: &str) -> Result<String, String> {
    serde_json::to_string(&(session, id, kind))
        .map(|pair| format!("session-asset-v1:{pair}"))
        .map_err(|error| error.to_string())
}

fn encrypted(crypto: &Crypto) -> Result<(), String> {
    if crypto.enabled() {
        Ok(())
    } else {
        Err("asset encryption is required".into())
    }
}

fn seal(
    crypto: &Crypto,
    owner: &str,
    session: &str,
    id: &str,
    kind: &str,
    value: &str,
) -> Result<String, String> {
    encrypted(crypto)?;
    let sealed = crypto.encrypt_ns(owner, &namespace(session, id, kind)?, value)?;
    let limit = if kind == "original" {
        MAX_SEALED
    } else {
        MAX_SEALED_METADATA
    };
    if !sealed.starts_with(PREFIX) || sealed.len() > limit {
        return Err("invalid sealed asset".into());
    }
    Ok(sealed)
}

fn unseal(
    crypto: &Crypto,
    owner: &str,
    session: &str,
    id: &str,
    kind: &str,
    sealed: &str,
) -> Result<String, String> {
    encrypted(crypto)?;
    let limit = if kind == "original" {
        MAX_SEALED
    } else {
        MAX_SEALED_METADATA
    };
    if !sealed.starts_with(PREFIX) || sealed.len() > limit {
        return Err("invalid sealed asset".into());
    }
    crypto.decrypt_ns(owner, &namespace(session, id, kind)?, sealed)
}

/// Rotation uses the existing transaction, one bounded original at a time.
/// New records never use the legacy plaintext compatibility path.
pub(crate) fn rekey(tx: &Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), String> {
    let mut previous = String::new();
    loop {
        let row: Option<(String, String, String, String, String)> = db(tx.query_row(
            "SELECT id, username, session_id, sealed_metadata, sealed_original FROM session_assets
             WHERE id > ?1 ORDER BY id LIMIT 1",
            [&previous],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        ).optional())?;
        let Some((id, owner, session, metadata, original)) = row else {
            break;
        };
        let meta = unseal(old, &owner, &session, &id, "metadata", &metadata)?;
        let bytes = unseal(old, &owner, &session, &id, "original", &original)?;
        let rotated_meta = seal(new, &owner, &session, &id, "metadata", &meta)?;
        let rotated_original = seal(new, &owner, &session, &id, "original", &bytes)?;
        db(tx.execute(
            "UPDATE session_assets SET sealed_metadata=?1,sealed_original=?2 WHERE id=?3",
            params![rotated_meta, rotated_original, id],
        ))?;
        previous = id;
    }
    // Receipt intent metadata is sealed independently from originals. Rotate
    // active and retained terminal intent records in the same transaction.
    let mut previous = String::new();
    loop {
        let row: Option<(String, String, String, String)> = db(tx
            .query_row(
                "SELECT id,username,session_id,sealed_intent FROM session_asset_receipts
             WHERE id>?1 ORDER BY id LIMIT 1",
                [&previous],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional())?;
        let Some((id, owner, session, sealed)) = row else {
            break;
        };
        let intent = unseal(old, &owner, &session, &id, "receipt", &sealed)?;
        let rotated = seal(new, &owner, &session, &id, "receipt", &intent)?;
        db(tx.execute(
            "UPDATE session_asset_receipts SET sealed_intent=?1 WHERE id=?2",
            params![rotated, id],
        ))?;
        previous = id;
    }
    Ok(())
}

/// Existing wipe hook calls this, but future concurrent owner removal and
/// admitted external operations still need a separately reviewed lifecycle.
pub(crate) fn wipe_owner(store: &Store, owner: &str) -> Result<(), String> {
    let mut connection = store.connection();
    let tx = db(connection.transaction_with_behavior(TransactionBehavior::Immediate))?;
    db(tx.execute(
        "DELETE FROM session_asset_receipts WHERE username=?1",
        [owner],
    ))?;
    db(tx.execute("DELETE FROM session_assets WHERE username=?1", [owner]))?;
    db(tx.commit())
}

#[derive(Serialize, Deserialize)]
struct Metadata {
    label: String,
    digest: String,
    #[serde(default)]
    generated: bool,
}

/// Descriptive bounded Unicode text, not a path or a permission grant.
/// Media detection is a separate approved consumer contract; opaque bytes only.
#[derive(PartialEq, Eq)]
pub(crate) struct DisplayLabel(String);

impl DisplayLabel {
    fn parse(value: &str) -> Result<Self, String> {
        if value.len() > MAX_LABEL
            || value
                .chars()
                .any(|c| c.is_control() || matches!(c, '/' | '\\'))
        {
            return Err("invalid asset display label".into());
        }
        let value = value.trim();
        if value.is_empty() {
            return Err("invalid asset display label".into());
        }
        Ok(Self(value.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

// Deliberately no Debug: these types contain private user metadata or bytes.
#[derive(PartialEq, Eq)]
pub(crate) struct Original {
    pub(crate) label: DisplayLabel,
    pub(crate) digest: String,
    pub(crate) bytes: Vec<u8>,
}

#[derive(PartialEq, Eq)]
pub(crate) struct AssetSummary {
    pub(crate) id: String,
    pub(crate) label: DisplayLabel,
    pub(crate) digest: String,
    pub(crate) byte_len: usize,
    generated: bool,
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn asset_id() -> Result<String, String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|error| error.to_string())?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn owned_session(conn: &Connection, owner: &str, session: &str) -> Result<bool, String> {
    db(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND username=?2)",
        params![session, owner],
        |r| r.get(0),
    ))
}

fn summary(
    crypto: &Crypto,
    owner: &str,
    session: &str,
    id: String,
    size: i64,
    sealed: &str,
) -> Result<AssetSummary, String> {
    if size < 0 || size > MAX_ASSET as i64 {
        return Err("invalid original asset".into());
    }
    let plaintext = unseal(crypto, owner, session, &id, "metadata", sealed)?;
    let data: Metadata = serde_json::from_str(&plaintext).map_err(|error| error.to_string())?;
    let label = DisplayLabel::parse(&data.label)?;
    if label.0 != data.label
        || data.digest.len() != 64
        || !data
            .digest
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err("invalid original asset".into());
    }
    Ok(AssetSummary {
        id,
        label,
        digest: data.digest,
        byte_len: size as usize,
        generated: data.generated,
    })
}

/// Future actual trusted caller is the explicit retain/list/download/remove
/// service. No transport or new authority is exposed by this private foundation.
impl Store {
    /// Resolve exactly one immutable descriptive reference for an already
    /// authorized session turn. File-only preparation selects only sealed
    /// metadata; it never loads or decrypts an original byte payload.
    pub(crate) fn asset_summary(
        &self,
        owner: &str,
        session: &str,
        id: &str,
    ) -> Result<Option<AssetSummary>, String> {
        encrypted(self.crypto())?;
        let connection = self.connection();
        if !owned_session(&connection, owner, session)? {
            return Ok(None);
        }
        let row: Option<(i64, String)> = db(connection
            .query_row(
                "SELECT byte_len,sealed_metadata FROM session_assets
             WHERE id=?1 AND username=?2 AND session_id=?3",
                params![id, owner, session],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional())?;
        Ok(row
            .map(|(size, sealed)| {
                summary(self.crypto(), owner, session, id.to_owned(), size, &sealed)
            })
            .transpose()?
            .filter(|asset| !asset.generated))
    }

    pub(crate) fn original_asset(
        &self,
        owner: &str,
        session: &str,
        id: &str,
    ) -> Result<Option<Original>, String> {
        self.read_asset(owner, session, id, false, false)
    }

    /// Existing inert owner-only download route is the only byte consumer
    /// that also accepts generated publications.
    pub(crate) fn download_asset(
        &self,
        owner: &str,
        session: &str,
        id: &str,
    ) -> Result<Option<Original>, String> {
        self.read_asset(owner, session, id, true, false)
    }

    /// Only generated originals can supply an on-demand normalized preview.
    pub(crate) fn generated_preview_asset(
        &self,
        owner: &str,
        session: &str,
        id: &str,
    ) -> Result<Option<Original>, String> {
        self.read_asset(owner, session, id, true, true)
    }

    fn read_asset(
        &self,
        owner: &str,
        session: &str,
        id: &str,
        include_generated: bool,
        generated_only: bool,
    ) -> Result<Option<Original>, String> {
        encrypted(self.crypto())?;
        let connection = self.connection();
        if !owned_session(&connection, owner, session)? {
            return Ok(None);
        }
        let row: Option<(i64, String, String)> = db(connection
            .query_row(
                "SELECT byte_len,sealed_metadata,sealed_original FROM session_assets
             WHERE id=?1 AND username=?2 AND session_id=?3",
                params![id, owner, session],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional())?;
        let Some((size, metadata, sealed)) = row else {
            return Ok(None);
        };
        let meta = summary(
            self.crypto(),
            owner,
            session,
            id.to_owned(),
            size,
            &metadata,
        )?;
        if (meta.generated && !include_generated) || (generated_only && !meta.generated) {
            return Ok(None);
        }
        let plaintext = unseal(self.crypto(), owner, session, id, "original", &sealed)?;
        let encoded: String =
            serde_json::from_str(&plaintext).map_err(|error| error.to_string())?;
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|error| error.to_string())?;
        if bytes.len() != meta.byte_len || digest(&bytes) != meta.digest {
            return Err("invalid original asset".into());
        }
        Ok(Some(Original {
            label: meta.label,
            digest: meta.digest,
            bytes,
        }))
    }

    /// Explicit internal materialization of one already approved, retained
    /// original. The caller still owns authoritative session/admission lifecycle;
    /// the sandbox chooses the fixed relative reference, not the client label.
    pub(crate) fn materialize_original_asset(
        &self,
        sandbox: &crate::sandbox::Sandbox,
        owner: &str,
        session: &str,
        id: &str,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<String, String> {
        if cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
            return Err("materialization cancelled".into());
        }
        let original = self
            .original_asset(owner, session, id)?
            .ok_or("original asset not retained")?;
        sandbox.materialize_asset_bytes(owner, id, original.digest, original.bytes, cancel)
    }

    /// Listing only selects bounded sealed metadata, not original file bytes.
    pub(crate) fn list_original_assets(
        &self,
        owner: &str,
        session: &str,
    ) -> Result<Vec<AssetSummary>, String> {
        encrypted(self.crypto())?;
        let connection = self.connection();
        if !owned_session(&connection, owner, session)? {
            return Err("session not found".into());
        }
        let mut statement = db(connection.prepare(
            "SELECT id,byte_len,sealed_metadata FROM session_assets
             WHERE username=?1 AND session_id=?2 ORDER BY created_at,id LIMIT ?3",
        ))?;
        let rows = db(
            statement.query_map(params![owner, session, MAX_SESSION_COUNT], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                ))
            }),
        )?;
        let assets = rows
            .map(|row| {
                let (id, size, metadata) = db(row)?;
                summary(self.crypto(), owner, session, id, size, &metadata)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(assets
            .into_iter()
            .filter(|asset| !asset.generated)
            .collect())
    }

    pub(crate) fn remove_original_asset(
        &self,
        owner: &str,
        session: &str,
        id: &str,
    ) -> Result<bool, String> {
        let mut connection = self.connection();
        let tx = db(connection.transaction_with_behavior(TransactionBehavior::Immediate))?;
        if !owned_session(&tx, owner, session)? {
            return Ok(false);
        }
        let removed = db(tx.execute(
            "DELETE FROM session_assets WHERE id=?1 AND username=?2 AND session_id=?3",
            params![id, owner, session],
        ))?;
        db(tx.commit())?;
        Ok(removed != 0)
    }
}

#[cfg(test)]
#[path = "asset_store_tests.rs"]
mod tests;
