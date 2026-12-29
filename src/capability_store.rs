//! Owner-scoped, encrypted capability registry and session preferences.
//! Selection stores intent only: the native live resolver, not these rows,
//! determines permission to discover or use a capability.

use crate::crypto::Crypto;
use crate::db::{random_id, Store};
use crate::runtime_capability::{
    CapabilityId, CapabilityKind, CapabilityMetadata, Exposure, SessionCapabilityState,
    SessionSelection, SkillDocument, MAX_SKILLS, MAX_SKILL_BYTES,
};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};

pub fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS runtime_skills (
             username TEXT NOT NULL,
             id TEXT NOT NULL,
             revision INTEGER NOT NULL,
             metadata TEXT NOT NULL,
             instructions TEXT NOT NULL,
             PRIMARY KEY (username, id)
         );
         CREATE TABLE IF NOT EXISTS session_capabilities (
             session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
             username TEXT NOT NULL,
             revision INTEGER NOT NULL,
             selection TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS session_capabilities_owner_idx
             ON session_capabilities(username);",
    )
    .map_err(|error| error.to_string())
}

fn skill_namespace(id: &CapabilityId, field: &str) -> String {
    format!("runtime-skill:{}:{field}", id.as_str())
}

fn selection_namespace(id: &str) -> String {
    format!("session-capabilities:{id}")
}

fn sealed_json<T: serde::Serialize>(
    crypto: &Crypto,
    owner: &str,
    namespace: &str,
    value: &T,
) -> Result<String, String> {
    let serialized = serde_json::to_string(value).map_err(|error| error.to_string())?;
    crypto.encrypt_ns(owner, namespace, &serialized)
}

fn open_json<T: serde::de::DeserializeOwned>(
    crypto: &Crypto,
    owner: &str,
    namespace: &str,
    stored: &str,
) -> Result<T, String> {
    let decoded = crypto.decrypt_ns(owner, namespace, stored)?;
    serde_json::from_str(&decoded).map_err(|_| "invalid capability record".to_string())
}

pub(crate) fn read_selection_on(
    conn: &Connection,
    crypto: &Crypto,
    owner: &str,
    id: &str,
) -> Result<Option<SessionCapabilityState>, String> {
    let row: Option<(i64, String)> = conn
        .query_row(
            "SELECT c.revision,c.selection FROM session_capabilities c
             JOIN sessions s ON s.id=c.session_id AND s.username=c.username
             WHERE c.session_id=?1 AND c.username=?2",
            params![id, owner],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|error| error.to_string())?;
    row.map(|(revision, sealed)| {
        if revision <= 0 {
            return Err("invalid capability revision".to_string());
        }
        let selection: SessionSelection =
            open_json(crypto, owner, &selection_namespace(id), &sealed)?;
        selection.validate()?;
        Ok(SessionCapabilityState {
            revision,
            selection,
        })
    })
    .transpose()
}

/// Atomic revision guard used by the existing session creation/PATCH
/// transactions. None means initialize a legacy session, never overwrite
/// an already initialized one. A repeated identical choice is a no-op.
pub fn patch_selection_on(
    tx: &Transaction<'_>,
    crypto: &Crypto,
    owner: &str,
    id: &str,
    expected: Option<i64>,
    selection: &SessionSelection,
) -> Result<bool, String> {
    selection.validate()?;
    let belongs: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND username=?2)",
            params![id, owner],
            |row| row.get(0),
        )
        .map_err(|error| error.to_string())?;
    if !belongs {
        return Ok(false);
    }
    let previous = read_selection_on(tx, crypto, owner, id)?;
    if previous.as_ref().map(|state| state.revision) != expected {
        return Ok(false);
    }
    if previous
        .as_ref()
        .is_some_and(|state| &state.selection == selection)
    {
        return Ok(true);
    }
    let revision = expected
        .unwrap_or(0)
        .checked_add(1)
        .filter(|value| *value > 0)
        .ok_or_else(|| "capability revision exhausted".to_string())?;
    let sealed = sealed_json(crypto, owner, &selection_namespace(id), selection)?;
    tx.execute(
        "INSERT INTO session_capabilities(session_id,username,revision,selection)
         VALUES (?1,?2,?3,?4)
         ON CONFLICT(session_id) DO UPDATE SET revision=excluded.revision,selection=excluded.selection
         WHERE session_capabilities.username=excluded.username",
        params![id, owner, revision, sealed],
    )
    .map(|changed| changed == 1)
    .map_err(|error| error.to_string())
}

fn open_metadata(
    crypto: &Crypto,
    owner: &str,
    id: &CapabilityId,
    revision: i64,
    sealed: &str,
) -> Result<CapabilityMetadata, String> {
    let metadata: CapabilityMetadata =
        open_json(crypto, owner, &skill_namespace(id, "metadata"), sealed)?;
    if revision <= 0
        || metadata.id != *id
        || metadata.revision != revision
        || id.kind() != CapabilityKind::Skill
    {
        return Err("invalid skill metadata".to_string());
    }
    Ok(metadata)
}

impl Store {
    /// Never appears in generic session/readable-session projections.
    pub fn session_capability_state(
        &self,
        id: &str,
        username: &str,
    ) -> Result<Option<SessionCapabilityState>, String> {
        read_selection_on(&self.lock(), self.crypto(), username, id)
    }

    /// The caller must be the authenticated approving owner. A new approved
    /// SKILL.md gets an opaque id; removed ids are never reused. Updates
    /// require the observed revision and cannot overwrite a concurrent edit.
    /// No source is interpreted or dispatched here.
    pub fn save_runtime_skill(
        &self,
        owner: &str,
        existing: Option<(&CapabilityId, i64)>,
        source: &str,
        exposure: Exposure,
    ) -> Result<Option<CapabilityMetadata>, String> {
        let document = SkillDocument::parse(source)?;
        let id = match existing {
            Some((id, _)) if id.kind() == CapabilityKind::Skill => {
                CapabilityId::parse(id.as_str())?
            }
            Some(_) => return Ok(None),
            None => CapabilityId::parse(&format!("skill:{}", random_id("sk_")))?,
        };
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let current: Option<(i64, String, String)> = tx
            .query_row(
                "SELECT revision,metadata,instructions FROM runtime_skills
                 WHERE username=?1 AND id=?2",
                params![owner, id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        if current.as_ref().map(|row| row.0) != existing.map(|(_, revision)| revision) {
            return Ok(None);
        }
        let revision = if let Some((revision, sealed_metadata, sealed_instructions)) = current {
            let metadata = open_metadata(self.crypto(), owner, &id, revision, &sealed_metadata)?;
            let previous = self.crypto().decrypt_ns(
                owner,
                &skill_namespace(&id, "instructions"),
                &sealed_instructions,
            )?;
            if metadata.name == document.name
                && metadata.description == document.description
                && metadata.exposure == exposure
                && previous == document.instructions
            {
                return Ok(Some(metadata));
            }
            revision
                .checked_add(1)
                .ok_or_else(|| "skill revision exhausted".to_string())?
        } else {
            let count: i64 = tx
                .query_row(
                    "SELECT count(*) FROM runtime_skills WHERE username=?1",
                    params![owner],
                    |row| row.get(0),
                )
                .map_err(|error| error.to_string())?;
            if count >= MAX_SKILLS as i64 {
                return Err("too many runtime skills".to_string());
            }
            1
        };
        let metadata = CapabilityMetadata {
            id: id.clone(),
            name: document.name,
            description: document.description,
            exposure,
            revision,
        };
        let sealed_metadata = sealed_json(
            self.crypto(),
            owner,
            &skill_namespace(&id, "metadata"),
            &metadata,
        )?;
        let sealed_instructions = self.crypto().encrypt_ns(
            owner,
            &skill_namespace(&id, "instructions"),
            &document.instructions,
        )?;
        tx.execute(
            "INSERT INTO runtime_skills(username,id,revision,metadata,instructions)
             VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(username,id) DO UPDATE SET revision=excluded.revision,
                     metadata=excluded.metadata,instructions=excluded.instructions",
            params![
                owner,
                id.as_str(),
                revision,
                sealed_metadata,
                sealed_instructions
            ],
        )
        .map_err(|error| error.to_string())?;
        tx.commit().map_err(|error| error.to_string())?;
        Ok(Some(metadata))
    }

    pub fn runtime_skill_catalog(&self, owner: &str) -> Result<Vec<CapabilityMetadata>, String> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT id,revision,metadata FROM runtime_skills WHERE username=?1 ORDER BY id",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![owner], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(|error| error.to_string())?;
        rows.map(|row| {
            let (id, revision, sealed) = row.map_err(|error| error.to_string())?;
            open_metadata(
                self.crypto(),
                owner,
                &CapabilityId::parse(&id)?,
                revision,
                &sealed,
            )
        })
        .collect()
    }

    /// Read instructions for a specific observed revision, never a stale or
    /// foreign id. The runtime resolver also checks live activation.
    pub fn runtime_skill_body(
        &self,
        owner: &str,
        id: &CapabilityId,
        revision: i64,
    ) -> Result<Option<String>, String> {
        let conn = self.lock();
        let sealed: Option<String> = conn
            .query_row(
                "SELECT instructions FROM runtime_skills WHERE username=?1 AND id=?2 AND revision=?3",
                params![owner, id.as_str(), revision],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        sealed
            .map(|value| {
                let body = self.crypto().decrypt_ns(
                    owner,
                    &skill_namespace(id, "instructions"),
                    &value,
                )?;
                if body.len() > MAX_SKILL_BYTES {
                    return Err("invalid skill instructions".to_string());
                }
                Ok(body)
            })
            .transpose()
    }

    pub fn remove_runtime_skill(
        &self,
        owner: &str,
        id: &CapabilityId,
        revision: i64,
    ) -> Result<bool, String> {
        self.lock()
            .execute(
                "DELETE FROM runtime_skills WHERE username=?1 AND id=?2 AND revision=?3",
                params![owner, id.as_str(), revision],
            )
            .map(|count| count == 1)
            .map_err(|error| error.to_string())
    }
}

/// Same owner/record-bound encryption contract as regular persistence.
pub fn rekey(tx: &Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), String> {
    for (table, id_field, columns) in [
        ("runtime_skills", "id", &["metadata", "instructions"][..]),
        ("session_capabilities", "session_id", &["selection"][..]),
    ] {
        for column in columns {
            let sql = format!("SELECT username,{id_field},{column} FROM {table}");
            let rows = {
                let mut statement = tx.prepare(&sql).map_err(|error| error.to_string())?;
                let rows = statement
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    })
                    .map_err(|error| error.to_string())?;
                rows.collect::<Result<Vec<_>, _>>()
                    .map_err(|error| error.to_string())?
            };
            for (owner, id, sealed) in rows {
                let namespace = if table == "runtime_skills" {
                    skill_namespace(&CapabilityId::parse(&id)?, column)
                } else {
                    selection_namespace(&id)
                };
                let plaintext = old.decrypt_ns(&owner, &namespace, &sealed)?;
                let replacement = new.encrypt_ns(&owner, &namespace, &plaintext)?;
                tx.execute(
                    &format!("UPDATE {table} SET {column}=?1 WHERE username=?2 AND {id_field}=?3"),
                    params![replacement, owner, id],
                )
                .map_err(|error| error.to_string())?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "capability_store_tests.rs"]
mod tests;
