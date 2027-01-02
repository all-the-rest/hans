//! Owner-scoped storage for virtual-model definitions (#264).
//! The table participates in schema, rekey and owner-wipe lifecycle, but no HTTP,
//! model selection or routing is connected. Future callers must supply the
//! authenticated owner and pre-filtered eligible catalogue.
use crate::crypto::{Crypto, PREFIX};
use crate::virtual_model::{
    prepare_virtual_model_revision_pinned, verified_embedding_space, DefinitionError,
    EligibleModel, ModelNode, ModelPurpose, RevisionError, VirtualModel,
};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};

pub const MAX_DEFINITIONS_PER_OWNER: i64 = 100;
const MAX_SEALED_BYTES: usize = 32768;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VirtualModelStorageError {
    InvalidOwner,
    EncryptionRequired,
    InvalidDefinition(DefinitionError),
    InvalidRevision,
    Revision(RevisionError),
    AlreadyExists,
    NotFound,
    Limit,
    InvalidStoredData,
    Storage,
}
use VirtualModelStorageError as Error;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredDefinition {
    definition: VirtualModel,
    embedding_space: Option<String>,
}

/// Idempotent schema creation; definitions require encryption when written.
pub fn ensure_schema(conn: &Connection) -> Result<(), Error> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS virtual_model_definitions (
            owner TEXT NOT NULL,
            id TEXT NOT NULL,
            revision INTEGER NOT NULL CHECK(revision > 0),
            sealed TEXT NOT NULL CHECK(length(sealed) <= 32768),
            PRIMARY KEY(owner, id)
        )",
    )
    .map_err(|_| Error::Storage)
}

fn owner_check(owner: &str, crypto: &Crypto) -> Result<(), Error> {
    if owner.trim().is_empty() || owner.len() > 256 || owner.chars().any(char::is_control) {
        return Err(Error::InvalidOwner);
    }
    if !crypto.enabled() {
        return Err(Error::EncryptionRequired);
    }
    Ok(())
}
fn namespace(id: &str, revision: i64) -> String {
    format!("virtual-model-definition:{id}:{revision}")
}
fn revision_int(revision: u64) -> Result<i64, Error> {
    i64::try_from(revision)
        .ok()
        .filter(|n| *n > 0)
        .ok_or(Error::InvalidRevision)
}
fn seal(owner: &str, crypto: &Crypto, value: &StoredDefinition) -> Result<String, Error> {
    let revision = revision_int(value.definition.revision)?;
    let json = serde_json::to_string(value).map_err(|_| Error::InvalidStoredData)?;
    let sealed = crypto
        .encrypt_ns(owner, &namespace(&value.definition.id, revision), &json)
        .map_err(|_| Error::Storage)?;
    if !sealed.starts_with(PREFIX) || sealed.len() > MAX_SEALED_BYTES {
        return Err(Error::Limit);
    }
    Ok(sealed)
}
fn open(
    owner: &str,
    id: &str,
    revision: i64,
    crypto: &Crypto,
    sealed: &str,
) -> Result<StoredDefinition, Error> {
    if revision <= 0 || !sealed.starts_with(PREFIX) || sealed.len() > MAX_SEALED_BYTES {
        return Err(Error::InvalidStoredData);
    }
    let json = crypto
        .decrypt_ns(owner, &namespace(id, revision), sealed)
        .map_err(|_| Error::InvalidStoredData)?;
    let value: StoredDefinition =
        serde_json::from_str(&json).map_err(|_| Error::InvalidStoredData)?;
    if value.definition.id != id
        || revision_int(value.definition.revision)? != revision
        || (value.definition.purpose == ModelPurpose::Embeddings) != value.embedding_space.is_some()
    {
        return Err(Error::InvalidStoredData);
    }
    Ok(value)
}
fn read(
    conn: &Connection,
    owner: &str,
    id: &str,
    crypto: &Crypto,
) -> Result<StoredDefinition, Error> {
    let (revision, sealed): (i64, String) = conn
        .query_row(
            "SELECT revision, sealed FROM virtual_model_definitions WHERE owner=?1 AND id=?2",
            params![owner, id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| Error::Storage)?
        .ok_or(Error::NotFound)?;
    open(owner, id, revision, crypto, &sealed)
}

/// Creates a new definition at revision one only. The reference metadata is
/// obtained from the caller's eligible catalogue, never from editor input.
pub fn create(
    conn: &mut Connection,
    crypto: &Crypto,
    owner: &str,
    definition: VirtualModel,
    catalogue: &[EligibleModel],
) -> Result<VirtualModel, Error> {
    owner_check(owner, crypto)?;
    if definition.revision != 1 {
        return Err(Error::InvalidRevision);
    }
    let space = verified_embedding_space(&definition, catalogue)
        .map_err(Error::InvalidDefinition)?
        .map(str::to_owned);
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| Error::Storage)?;
    let exists: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM virtual_model_definitions WHERE owner=?1 AND id=?2)",
            params![owner, definition.id],
            |row| row.get(0),
        )
        .map_err(|_| Error::Storage)?;
    if exists {
        return Err(Error::AlreadyExists);
    }
    let count: i64 = tx
        .query_row(
            "SELECT count(*) FROM virtual_model_definitions WHERE owner=?1",
            [owner],
            |row| row.get(0),
        )
        .map_err(|_| Error::Storage)?;
    if count >= MAX_DEFINITIONS_PER_OWNER {
        return Err(Error::Limit);
    }
    let stored = StoredDefinition {
        definition,
        embedding_space: space,
    };
    let sealed = seal(owner, crypto, &stored)?;
    tx.execute(
        "INSERT INTO virtual_model_definitions(owner,id,revision,sealed) VALUES (?1,?2,1,?3)",
        params![owner, stored.definition.id, sealed],
    )
    .map_err(|_| Error::Storage)?;
    tx.commit().map_err(|_| Error::Storage)?;
    Ok(stored.definition)
}

/// Returns a stored definition, not an admission or funding decision.
pub fn get(
    conn: &Connection,
    crypto: &Crypto,
    owner: &str,
    id: &str,
) -> Result<VirtualModel, Error> {
    owner_check(owner, crypto)?;
    Ok(read(conn, owner, id, crypto)?.definition)
}

/// Bounded owner-local inventory. Corrupted rows fail the whole read rather
/// than silently presenting a truncated or partial catalogue.
pub fn list(conn: &Connection, crypto: &Crypto, owner: &str) -> Result<Vec<VirtualModel>, Error> {
    owner_check(owner, crypto)?;
    let mut statement = conn.prepare("SELECT id, revision, sealed FROM virtual_model_definitions WHERE owner=?1 ORDER BY id LIMIT 101").map_err(|_| Error::Storage)?;
    let rows = statement
        .query_map([owner], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .map_err(|_| Error::Storage)?;
    let mut definitions = Vec::new();
    for row in rows {
        if definitions.len() >= MAX_DEFINITIONS_PER_OWNER as usize {
            return Err(Error::Limit);
        }
        let (id, revision, sealed) = row.map_err(|_| Error::Storage)?;
        definitions.push(open(owner, &id, revision, crypto, &sealed)?.definition);
    }
    Ok(definitions)
}

/// Editable fields only; stable ID and purpose are inherited from storage.
pub struct RevisionEdit {
    pub expected_revision: u64,
    pub name: String,
    pub nodes: Vec<ModelNode>,
}

/// Store-local compare-and-swap; the caller must separately ensure that the
/// supplied catalogue/authority is still current in the eventual integration.
pub fn revise(
    conn: &mut Connection,
    crypto: &Crypto,
    owner: &str,
    id: &str,
    edit: RevisionEdit,
    catalogue: &[EligibleModel],
) -> Result<VirtualModel, Error> {
    owner_check(owner, crypto)?;
    let expected = revision_int(edit.expected_revision)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| Error::Storage)?;
    let stored = read(&tx, owner, id, crypto)?;
    let next = prepare_virtual_model_revision_pinned(
        &stored.definition,
        edit.expected_revision,
        edit.name,
        edit.nodes,
        catalogue,
        stored.embedding_space.as_deref(),
    )
    .map_err(Error::Revision)?;
    let revision = revision_int(next.revision)?;
    let updated = StoredDefinition {
        definition: next,
        embedding_space: stored.embedding_space,
    };
    let sealed = seal(owner, crypto, &updated)?;
    let changed = tx.execute("UPDATE virtual_model_definitions SET revision=?1,sealed=?2 WHERE owner=?3 AND id=?4 AND revision=?5", params![revision, sealed, owner, id, expected]).map_err(|_| Error::Storage)?;
    if changed != 1 {
        return Err(Error::Revision(RevisionError::StaleRevision));
    }
    tx.commit().map_err(|_| Error::Storage)?;
    Ok(updated.definition)
}

/// Removes only the identified owner's definitions in the caller's wipe
/// transaction. The caller must be the existing authorized owner-wipe path.
/// No decryption is required, so corrupted rows can still be removed.
pub fn wipe_owner(tx: &Transaction<'_>, owner: &str) -> Result<usize, Error> {
    if owner.trim().is_empty() || owner.len() > 256 || owner.chars().any(char::is_control) {
        return Err(Error::InvalidOwner);
    }
    tx.execute(
        "DELETE FROM virtual_model_definitions WHERE owner=?1",
        [owner],
    )
    .map_err(|_| Error::Storage)
}

/// Rewraps a bounded owner's definitions without changing stable identity,
/// revision or embedding compatibility. An inner savepoint ensures that even
/// if the caller handles an error, a partially rewrapped owner cannot commit.
/// The application must coordinate the wider key-rotation transaction.
pub fn rekey_owner(
    tx: &mut Transaction<'_>,
    owner: &str,
    old: &Crypto,
    new: &Crypto,
) -> Result<usize, Error> {
    owner_check(owner, old)?;
    owner_check(owner, new)?;
    let savepoint = tx.savepoint().map_err(|_| Error::Storage)?;
    let rows = {
        let mut stmt = savepoint.prepare("SELECT id, revision, sealed FROM virtual_model_definitions WHERE owner=?1 ORDER BY id LIMIT 101").map_err(|_| Error::Storage)?;
        let rows = stmt
            .query_map([owner], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(|_| Error::Storage)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|_| Error::Storage)?
    };
    if rows.len() > MAX_DEFINITIONS_PER_OWNER as usize {
        return Err(Error::Limit);
    }
    for (id, revision, sealed) in &rows {
        let value = open(owner, id, *revision, old, sealed)?;
        let replacement = seal(owner, new, &value)?;
        let changed = savepoint.execute("UPDATE virtual_model_definitions SET sealed=?1 WHERE owner=?2 AND id=?3 AND revision=?4", params![replacement, owner, id, revision]).map_err(|_| Error::Storage)?;
        if changed != 1 {
            return Err(Error::Storage);
        }
    }
    savepoint.commit().map_err(|_| Error::Storage)?;
    Ok(rows.len())
}

/// Whole-store key rotation inside the existing Store::rekey transaction.
/// Iterate owner keys instead of collecting every sealed definition in memory.
/// Empty tables need no key; a nonempty table requires old and new encryption.
pub(crate) fn rekey_all(tx: &mut Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), Error> {
    let mut previous: Option<String> = None;
    loop {
        let owner: Option<String> = match previous.as_deref() {
            None => tx.query_row(
                "SELECT MIN(owner) FROM virtual_model_definitions",
                [],
                |row| row.get(0),
            ),
            Some(after) => tx.query_row(
                "SELECT MIN(owner) FROM virtual_model_definitions WHERE owner > ?1",
                [after],
                |row| row.get(0),
            ),
        }
        .map_err(|_| Error::Storage)?;
        let Some(owner) = owner else {
            return Ok(());
        };
        rekey_owner(tx, &owner, old, new)?;
        previous = Some(owner);
    }
}

#[cfg(test)]
#[path = "virtual_model_store_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "virtual_model_store_integration_tests.rs"]
mod integration_tests;
