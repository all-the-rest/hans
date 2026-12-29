//! Durable owner/session instruction observation and delivery bookkeeping.
//! Host-only #179 state; provider formatting and sandbox dispatch remain separate.

use crate::capability_store::{
    read_selection_on, require_capability_crypto, require_encrypted_record,
};
use crate::crypto::Crypto;
use crate::db::Store;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const MAX_SOURCES: usize = 161;
const MAX_BODY_BYTES: usize = 32 * 1024;
const MAX_TOTAL_BODY_BYTES: usize = 128 * 1024;
const MAX_STATE_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SourceId(String);

impl SourceId {
    /// Opaque namespace-separated logical identifier; paths and names are
    /// never carried in removal events. Stable across same-content rewrites.
    pub fn from_logical(owner: &str, namespace: &str, logical: &str) -> Self {
        let mut digest = Sha256::new();
        for part in ["hans-instruction-source-v1", owner, namespace, logical] {
            digest.update((part.len() as u64).to_be_bytes());
            digest.update(part.as_bytes());
        }
        Self(format!("{:x}", digest.finalize()))
    }

    fn valid(&self) -> bool {
        self.0.len() == 64 && self.0.bytes().all(|b| b.is_ascii_hexdigit())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstructionSource {
    pub kind: String,
    /// Only a currently authorized model-visible label.
    pub name: String,
    /// Upstream capability revision or other opaque source version.
    pub revision: String,
    pub metadata: String,
    pub body: Option<String>,
}

impl InstructionSource {
    fn valid(&self) -> bool {
        !self.kind.is_empty()
            && self.kind.len() <= 64
            && self.name.len() <= 2048
            && self.revision.len() <= 256
            && self.metadata.len() <= 2048
            && self
                .body
                .as_ref()
                .is_none_or(|body| body.len() <= MAX_BODY_BYTES)
    }

    fn fingerprint(&self) -> Result<String, String> {
        let bytes =
            serde_json::to_vec(self).map_err(|_| "invalid instruction source".to_string())?;
        Ok(format!("{:x}", Sha256::digest(bytes)))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Observation {
    Present(InstructionSource),
    Absent,
    Denied,
    Transient,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedInstruction {
    pub id: SourceId,
    /// Private, owner-scoped rediscovery locator. Persisted in the encrypted
    /// state, never sent to the model. Absent authorized candidates remain
    /// discoverable; denied ones must not retain this label.
    pub locator: Option<String>,
    pub observation: Observation,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ObservationStatus {
    Present,
    Absent,
    Denied,
    Transient,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KnownInstruction {
    pub id: SourceId,
    pub locator: Option<String>,
    pub status: ObservationStatus,
    /// Only an authorized current source or a last-good source retained after
    /// a positively classified transient read error in the same scope.
    pub source: Option<InstructionSource>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "change", rename_all = "snake_case")]
pub enum InstructionChange {
    Added {
        id: SourceId,
        source: InstructionSource,
    },
    Replaced {
        id: SourceId,
        source: InstructionSource,
    },
    Removed {
        id: SourceId,
    },
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
struct StoredState {
    observed_revision: u64,
    applied_sequence: u64,
    applied_message: i64,
    observed_epoch: String,
    applied_epoch: String,
    discovery_root: String,
    discovery_dirs: BTreeSet<String>,
    discovery_overflow: bool,
    observed: BTreeMap<SourceId, KnownInstruction>,
    applied: BTreeMap<SourceId, String>,
}

#[derive(Debug)]
pub struct PreparedInstructions {
    // These are host-only commit tokens; not serializable from a request or
    // text inside an AGENTS.md. Do not expose them to the model.
    session: String,
    owner: String,
    observed_revision: u64,
    expected_applied_sequence: u64,
    selection_revision: Option<i64>,
    after_message: i64,
    epoch: String,
    current: Vec<(SourceId, InstructionSource)>,
    /// True for initial/resumed context or after compaction has discarded
    /// previously delivered notices. Every currently effective source is
    /// emitted once regardless of unchanged fingerprint.
    reset: bool,
    changes: Vec<InstructionChange>,
}

impl PreparedInstructions {
    pub fn reset(&self) -> bool {
        self.reset
    }
    pub fn changes(&self) -> &[InstructionChange] {
        &self.changes
    }
    pub fn current(&self) -> &[(SourceId, InstructionSource)] {
        &self.current
    }
}

pub(crate) fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS instruction_observations (
            session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
            sealed TEXT NOT NULL
         );",
    )
    .map_err(|error| error.to_string())
}

fn namespace(session: &str) -> String {
    format!("instruction-observations-v1:{session}")
}

fn decode(
    crypto: &Crypto,
    owner: &str,
    session: &str,
    sealed: &str,
) -> Result<StoredState, String> {
    require_encrypted_record(crypto, sealed)?;
    let plain = crypto.decrypt_ns(owner, &namespace(session), sealed)?;
    if plain.len() > MAX_STATE_BYTES {
        return Err("instruction state exceeds bound".into());
    }
    serde_json::from_str(&plain).map_err(|_| "invalid instruction state".into())
}

fn read_state(
    conn: &Connection,
    crypto: &Crypto,
    owner: &str,
    session: &str,
) -> Result<StoredState, String> {
    require_capability_crypto(crypto)?;
    let row: Option<Option<String>> = conn
        .query_row(
            "SELECT i.sealed FROM sessions s LEFT JOIN instruction_observations i
             ON i.session_id=s.id WHERE s.id=?1 AND s.username=?2",
            params![session, owner],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| error.to_string())?;
    match row {
        None => Err("session not found".into()),
        Some(None) => Ok(StoredState::default()),
        Some(Some(sealed)) => decode(crypto, owner, session, &sealed),
    }
}

fn save_state(
    conn: &Connection,
    crypto: &Crypto,
    owner: &str,
    session: &str,
    state: &StoredState,
) -> Result<(), String> {
    require_capability_crypto(crypto)?;
    let plain =
        serde_json::to_string(state).map_err(|_| "invalid instruction state".to_string())?;
    if plain.len() > MAX_STATE_BYTES {
        return Err("instruction state exceeds bound".into());
    }
    let sealed = crypto.encrypt_ns(owner, &namespace(session), &plain)?;
    require_encrypted_record(crypto, &sealed)?;
    let count = conn
        .execute(
            "INSERT INTO instruction_observations (session_id,sealed)
             SELECT ?1,?3 WHERE EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND username=?2)
             ON CONFLICT(session_id) DO UPDATE SET sealed=excluded.sealed",
            params![session, owner, sealed],
        )
        .map_err(|error| error.to_string())?;
    if count != 1 {
        return Err("session not found".into());
    }
    Ok(())
}

fn reconcile(
    previous: &BTreeMap<SourceId, KnownInstruction>,
    observed: Vec<ObservedInstruction>,
) -> Result<BTreeMap<SourceId, KnownInstruction>, String> {
    if observed.len() > MAX_SOURCES {
        return Err("too many instruction sources".into());
    }
    let mut next = BTreeMap::new();
    let mut body_bytes = 0usize;
    for entry in observed {
        if !entry.id.valid()
            || next.contains_key(&entry.id)
            || entry
                .locator
                .as_ref()
                .is_some_and(|locator| locator.len() > 2048)
        {
            return Err("invalid or duplicate instruction source".into());
        }
        let (status, source, locator) = match entry.observation {
            Observation::Present(source) if source.valid() => {
                (ObservationStatus::Present, Some(source), entry.locator)
            }
            Observation::Present(_) | Observation::Denied => {
                (ObservationStatus::Denied, None, None)
            }
            Observation::Absent => (ObservationStatus::Absent, None, entry.locator),
            Observation::Transient => {
                // Source-specific authorization was rechecked by the
                // observer; changing scope cannot retain previous content.
                let source = previous
                    .get(&entry.id)
                    .filter(|old| old.locator == entry.locator)
                    .and_then(|old| old.source.clone());
                (ObservationStatus::Transient, source, entry.locator)
            }
        };
        body_bytes += source
            .as_ref()
            .and_then(|source| source.body.as_ref())
            .map_or(0, String::len);
        if body_bytes > MAX_TOTAL_BODY_BYTES {
            return Err("instruction bodies exceed aggregate bound".into());
        }
        next.insert(
            entry.id.clone(),
            KnownInstruction {
                id: entry.id,
                locator,
                status,
                source,
            },
        );
    }
    Ok(next)
}

fn fingerprints(state: &StoredState) -> Result<BTreeMap<SourceId, String>, String> {
    state
        .observed
        .iter()
        .filter_map(|(id, entry)| entry.source.as_ref().map(|source| (id, source)))
        .map(|(id, source)| Ok((id.clone(), source.fingerprint()?)))
        .collect()
}

fn changes(state: &StoredState, reset: bool) -> Result<Vec<InstructionChange>, String> {
    let current = fingerprints(state)?;
    let mut result = Vec::new();
    // Removals first, especially after revocation or a scope change. Their
    // previous names, paths, metadata and content are not serialized.
    for id in state.applied.keys() {
        if !current.contains_key(id) {
            result.push(InstructionChange::Removed { id: id.clone() });
        }
    }
    for (id, fingerprint) in current {
        let source = state.observed[&id]
            .source
            .clone()
            .expect("effective source");
        match state.applied.get(&id) {
            None => result.push(InstructionChange::Added { id, source }),
            Some(old) if reset || old != &fingerprint => {
                result.push(InstructionChange::Replaced { id, source });
            }
            Some(_) => {}
        }
    }
    Ok(result)
}

impl Store {
    /// Persist the complete authorized observation set for this request. The
    /// caller must recompute it before every provider request; a missing
    /// prior source is revoked/out-of-scope, never a transient read failure.
    /// Returned contents are not a delivery acknowledgment.
    pub fn prepare_instructions(
        &self,
        session: &str,
        owner: &str,
        observed: Vec<ObservedInstruction>,
        reset: bool,
    ) -> Result<PreparedInstructions, String> {
        self.prepare_instructions_at_epoch(session, owner, observed, "", reset, None)
    }

    pub fn prepare_instructions_at_epoch(
        &self,
        session: &str,
        owner: &str,
        observed: Vec<ObservedInstruction>,
        epoch: &str,
        force_reset: bool,
        expected_selection_revision: Option<i64>,
    ) -> Result<PreparedInstructions, String> {
        if epoch.len() > 2048 {
            return Err("invalid instruction epoch".into());
        }
        let mut conn = self.lock();
        let transaction = conn.transaction().map_err(|error| error.to_string())?;
        let selection_revision = read_selection_on(&transaction, self.crypto(), owner, session)?
            .map(|state| state.revision);
        if selection_revision != expected_selection_revision {
            return Err("runtime instruction scope changed; retry with a fresh step".into());
        }
        let mut state = read_state(&transaction, self.crypto(), owner, session)?;
        let next = reconcile(&state.observed, observed)?;
        if state.observed != next || state.observed_epoch != epoch {
            state.observed = next;
            state.observed_epoch = epoch.to_string();
            state.observed_revision = state
                .observed_revision
                .checked_add(1)
                .ok_or("instruction revision exhausted")?;
            save_state(&transaction, self.crypto(), owner, session, &state)?;
        }
        let after_message: i64 = transaction
            .query_row(
                "SELECT COALESCE(MAX(m.id),0) FROM messages m JOIN sessions s ON s.id=m.session_id
             WHERE s.id=?1 AND s.username=?2",
                params![session, owner],
                |row| row.get(0),
            )
            .map_err(|error| error.to_string())?;
        let reset = force_reset || state.applied_epoch != epoch;
        let current = state
            .observed
            .iter()
            .filter_map(|(id, entry)| entry.source.clone().map(|source| (id.clone(), source)))
            .collect();
        let prepared = PreparedInstructions {
            session: session.into(),
            owner: owner.into(),
            observed_revision: state.observed_revision,
            expected_applied_sequence: state.applied_sequence,
            selection_revision,
            after_message,
            epoch: epoch.to_string(),
            current,
            reset,
            changes: changes(&state, reset)?,
        };
        transaction.commit().map_err(|error| error.to_string())?;
        Ok(prepared)
    }

    /// Commit only after the actual provider step's assistant row was
    /// successfully persisted. A stale token or failed/cancelled request
    /// cannot advance delivery state; observations remain replayable.
    pub fn commit_instructions(
        &self,
        prepared: PreparedInstructions,
        assistant_message_id: i64,
    ) -> Result<bool, String> {
        let mut conn = self.lock();
        let transaction = conn.transaction().map_err(|error| error.to_string())?;
        let selection_revision = read_selection_on(
            &transaction,
            self.crypto(),
            &prepared.owner,
            &prepared.session,
        )?
        .map(|state| state.revision);
        if selection_revision != prepared.selection_revision {
            return Ok(false);
        }
        let mut state = read_state(
            &transaction,
            self.crypto(),
            &prepared.owner,
            &prepared.session,
        )?;
        if state.observed_revision != prepared.observed_revision
            || state.applied_sequence != prepared.expected_applied_sequence
            || assistant_message_id <= prepared.after_message
            || assistant_message_id <= state.applied_message
        {
            return Ok(false);
        }
        let persisted: bool = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM messages m JOIN sessions s ON s.id=m.session_id
             WHERE m.id=?1 AND s.id=?2 AND s.username=?3 AND m.role='assistant')",
                params![assistant_message_id, prepared.session, prepared.owner],
                |row| row.get(0),
            )
            .map_err(|error| error.to_string())?;
        if !persisted {
            return Ok(false);
        }
        state.applied = fingerprints(&state)?;
        state.applied_sequence = state
            .applied_sequence
            .checked_add(1)
            .ok_or("instruction delivery sequence exhausted")?;
        state.applied_message = assistant_message_id;
        state.applied_epoch = prepared.epoch;
        save_state(
            &transaction,
            self.crypto(),
            &prepared.owner,
            &prepared.session,
            &state,
        )?;
        transaction.commit().map_err(|error| error.to_string())?;
        Ok(true)
    }

    /// Return the bounded durable discovery set for the selected logical
    /// project root. Changing root retires old candidates; their previously
    /// applied source IDs remain until the next complete observation.
    pub fn instruction_candidates(
        &self,
        session: &str,
        owner: &str,
        root: &str,
    ) -> Result<Vec<String>, String> {
        let mut conn = self.lock();
        let transaction = conn.transaction().map_err(|error| error.to_string())?;
        let mut state = read_state(&transaction, self.crypto(), owner, session)?;
        if state.discovery_root != root {
            state.discovery_root = root.into();
            state.discovery_dirs = BTreeSet::from([".".into()]);
            state.discovery_overflow = false;
            state.observed_revision = state
                .observed_revision
                .checked_add(1)
                .ok_or("instruction revision exhausted")?;
            save_state(&transaction, self.crypto(), owner, session, &state)?;
        }
        if state.discovery_overflow {
            return Err(
                "instruction discovery bound exceeded; select a narrower project root".into(),
            );
        }
        let dirs = state.discovery_dirs.into_iter().collect();
        transaction.commit().map_err(|error| error.to_string())?;
        Ok(dirs)
    }

    /// Recorded only after a real authorized file-tool host call succeeded.
    /// No filesystem scan, no parsing shell commands or arbitrary text.
    pub fn note_instruction_directories(
        &self,
        session: &str,
        owner: &str,
        root: &str,
        dirs: &[String],
    ) -> Result<(), String> {
        let mut conn = self.lock();
        let transaction = conn.transaction().map_err(|error| error.to_string())?;
        let mut state = read_state(&transaction, self.crypto(), owner, session)?;
        let scope_changed = state.discovery_root != root;
        if scope_changed {
            state.discovery_root = root.to_string();
            state.discovery_dirs = BTreeSet::from([".".into()]);
            state.discovery_overflow = false;
        }
        let before = state.discovery_dirs.len();
        for dir in dirs {
            if dir.len() > 1024 {
                state.discovery_overflow = true;
                break;
            }
            if !state.discovery_dirs.contains(dir)
                && state.discovery_dirs.len() >= crate::sandbox::MAX_INSTRUCTION_FILES
            {
                state.discovery_overflow = true;
                break;
            }
            state.discovery_dirs.insert(dir.clone());
        }
        // Persist overflow, so restart cannot silently continue without
        // instructions for explored paths. Narrowing the explicit root is
        // the deterministic recovery, not evicting older required rules.
        if scope_changed || state.discovery_dirs.len() != before || state.discovery_overflow {
            state.observed_revision = state
                .observed_revision
                .checked_add(1)
                .ok_or("instruction revision exhausted")?;
        }
        save_state(&transaction, self.crypto(), owner, session, &state)?;
        let overflow = state.discovery_overflow;
        transaction.commit().map_err(|error| error.to_string())?;
        if overflow {
            Err("instruction discovery bound exceeded; select a narrower project root".into())
        } else {
            Ok(())
        }
    }

    /// Internal owner-only discovery state. In particular, absent authorized
    /// candidates are available to refresh without scanning the filesystem.
    pub fn known_instructions(
        &self,
        session: &str,
        owner: &str,
    ) -> Result<Vec<KnownInstruction>, String> {
        let conn = self.lock();
        Ok(read_state(&conn, self.crypto(), owner, session)?
            .observed
            .into_values()
            .collect())
    }
}

/// Participate in the same offline key-rotation transaction as other
/// encrypted session state. Session ID is bound to the encryption namespace.
pub(crate) fn rekey(conn: &Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), String> {
    let rows = {
        let mut statement = conn
            .prepare(
                "SELECT i.session_id,s.username,i.sealed FROM instruction_observations i
             JOIN sessions s ON s.id=i.session_id",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        rows
    };
    for (session, owner, sealed) in rows {
        require_encrypted_record(old, &sealed)?;
        require_capability_crypto(new)?;
        let state = decode(old, &owner, &session, &sealed)?;
        save_state(conn, new, &owner, &session, &state)?;
    }
    Ok(())
}
