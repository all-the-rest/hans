//! In-memory registry for agent-proposed MCP configuration changes (#93).
//!
//! A proposal is created by the `mcp_config_propose` tool, never by a file
//! write: it carries a typed, credential-free description of one MCP change,
//! a server-generated id, a SHA-256 content hash and a short expiry. The owner
//! (or an admin for the operator configuration) confirms it explicitly over
//! the HTTP API; only then is the change applied through the existing
//! validated write paths (`mcp_admin` / `user_mcp_http` primitives).
//!
//! Entries live in memory only (issue #93 decision: no DB schema). The values
//! stay inside this struct: [`McpProposal::view`] is the ONLY serialization and
//! it emits ids, field names and status metadata - never a URL, description
//! or credential. There is no credential field at all; credentials go through
//! the separate write-only form (#103).
//!
//! The registry is keyed by the unguessable proposal id and every lookup also
//! checks the owner: a foreign id is indistinguishable from an unknown one.

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Mutex;

/// Short-lived by decision: ten minutes from creation.
pub(crate) const PROPOSAL_TTL_MS: i64 = 10 * 60 * 1000;
/// Expired entries stay as tombstones for this long after the TTL, so a
/// confirmation still observes the promised `410`; only beyond it are they
/// reaped (and answer `404`).
pub(crate) const PROPOSAL_GRACE_MS: i64 = 10 * 60 * 1000;
/// Bounded per owner so a proposal loop cannot grow memory without limit.
pub(crate) const MAX_ENTRIES_PER_OWNER: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProposalTarget {
    Operator,
    User,
}

impl ProposalTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::User => "user",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProposalAction {
    Create,
    Update,
    Delete,
}

impl ProposalAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum ProposalState {
    Pending,
    /// A confirmation is applying right now; a concurrent one is refused.
    Applying,
    Applied,
}

/// One proposal. Deliberately not `Serialize`/`Clone`-into-JSON: the typed
/// values (`url`, `description`, ...) are only read by the apply path.
#[derive(Clone, Debug)]
pub(crate) struct McpProposal {
    pub id: String,
    pub owner: String,
    pub session_id: String,
    pub target: ProposalTarget,
    pub action: ProposalAction,
    pub name: String,
    pub url: Option<String>,
    pub description: Option<String>,
    pub enabled: Option<bool>,
    /// Changed field paths/labels, computed against the current state.
    pub fields: Vec<String>,
    pub hash: String,
    pub created_at: i64,
    pub expires_at: i64,
    state: ProposalState,
}

impl McpProposal {
    /// Build a pending proposal. Values stay in memory; `expires_at` is the
    /// short TTL from `created_at`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        id: String,
        owner: String,
        session_id: String,
        target: ProposalTarget,
        action: ProposalAction,
        name: String,
        url: Option<String>,
        description: Option<String>,
        enabled: Option<bool>,
        fields: Vec<String>,
        hash: String,
        created_at: i64,
    ) -> Self {
        Self {
            id,
            owner,
            session_id,
            target,
            action,
            name,
            url,
            description,
            enabled,
            fields,
            hash,
            created_at,
            expires_at: created_at + PROPOSAL_TTL_MS,
            state: ProposalState::Pending,
        }
    }

    /// Sanitized public view: ids, field names and status only.
    pub fn view(&self) -> Value {
        let status = match self.state {
            ProposalState::Pending => "pending",
            ProposalState::Applying => "applying",
            ProposalState::Applied => "applied",
        };
        json!({
            "id": self.id,
            "hash": self.hash,
            "target": self.target.as_str(),
            "action": self.action.as_str(),
            "name": self.name,
            "fields": self.fields,
            "status": status,
            "sessionId": self.session_id,
            "createdAt": self.created_at,
            "expiresAt": self.expires_at,
        })
    }
}

/// Canonical content hash. JSON serialization of a fixed-shape object is
/// deterministic (serde_json maps are sorted), and every input value is
/// already validated (no control characters), but escaping makes the input
/// unambiguous either way. The owner and session bind the hash to the turn.
#[allow(clippy::too_many_arguments)]
pub(crate) fn content_hash(
    owner: &str,
    session_id: &str,
    target: ProposalTarget,
    action: ProposalAction,
    name: &str,
    url: Option<&str>,
    description: Option<&str>,
    enabled: Option<bool>,
) -> String {
    use sha2::{Digest, Sha256};
    let canonical = json!({
        "version": 1,
        "owner": owner,
        "session": session_id,
        "target": target.as_str(),
        "action": action.as_str(),
        "name": name,
        "url": url,
        "description": description,
        "enabled": enabled,
    })
    .to_string();
    let digest = Sha256::digest(canonical.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Outcome of [`McpProposalRegistry::claim`].
pub(crate) enum Claim {
    /// The caller now owns the apply; it must call `finish`.
    Pending(Box<McpProposal>),
    /// Already applied (idempotent repeat); carries the sanitized view.
    Applied(Value),
    HashMismatch,
    /// Another confirmation is applying right now.
    Busy,
    /// Expired, but still retained as a tombstone; carries the server name
    /// for the audit detail.
    Expired(String),
    NotFound,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Deny {
    /// The proposal was dropped; carries its target and name for the
    /// metadata event and audit.
    Denied(ProposalTarget, String),
    /// Already applied: deny is a no-op, the application stays.
    Applied,
    Busy,
    /// Expired, but still retained as a tombstone; carries the server name.
    Expired(String),
    NotFound,
}

/// What `finish` records after an apply attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Finish {
    Applied,
    /// The apply did not happen; the proposal stays pending for a retry.
    Retry,
}

#[derive(Default)]
struct Inner {
    entries: BTreeMap<String, McpProposal>,
}

pub(crate) struct McpProposalRegistry {
    inner: Mutex<Inner>,
}

impl McpProposalRegistry {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Remove entries whose grace window is over. Called on each access, so
    /// expiry needs no background task; expired entries inside the grace
    /// window stay as tombstones so `410` remains observable.
    fn reap(inner: &mut Inner, now: i64) {
        inner
            .entries
            .retain(|_, entry| entry.expires_at + PROPOSAL_GRACE_MS > now);
    }

    fn active(entry: &McpProposal, now: i64) -> bool {
        entry.expires_at > now
    }

    /// Register a fresh proposal. The id is random; a duplicate is
    /// practically impossible but still fails closed.
    pub fn propose(&self, proposal: McpProposal, now: i64) -> Result<(), &'static str> {
        let mut inner = self.lock();
        Self::reap(&mut inner, now);
        let own = inner
            .entries
            .values()
            .filter(|entry| entry.owner == proposal.owner)
            .count();
        if own >= MAX_ENTRIES_PER_OWNER {
            return Err("too many pending MCP configuration proposals");
        }
        if inner.entries.contains_key(&proposal.id) {
            return Err("MCP configuration proposal could not be created");
        }
        inner.entries.insert(proposal.id.clone(), proposal);
        Ok(())
    }

    /// The owner's active proposals, newest first. Foreign entries never
    /// appear; expired tombstones are hidden but not reaped.
    pub fn list(&self, owner: &str, now: i64) -> Vec<Value> {
        let mut inner = self.lock();
        Self::reap(&mut inner, now);
        let mut views: Vec<(i64, Value)> = inner
            .entries
            .values()
            .filter(|entry| entry.owner == owner && Self::active(entry, now))
            .map(|entry| (entry.created_at, entry.view()))
            .collect();
        views.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1["id"].as_str().cmp(&a.1["id"].as_str()))
        });
        views.into_iter().map(|(_, view)| view).collect()
    }

    /// One own active proposal; a foreign, unknown or expired id is `None`.
    pub fn get(&self, owner: &str, id: &str, now: i64) -> Option<Value> {
        let mut inner = self.lock();
        Self::reap(&mut inner, now);
        inner
            .entries
            .get(id)
            .filter(|entry| entry.owner == owner && Self::active(entry, now))
            .map(McpProposal::view)
    }

    /// Atomically move a pending proposal into `Applying`. Exactly one caller
    /// can win, so an approved change applies at most once.
    ///
    /// Precedence: owner -> state -> expiry -> hash. An applied repeat stays
    /// idempotent even past the TTL (a differing hash is still a mismatch),
    /// an in-flight apply is never expired out from under itself, and only a
    /// pending entry can answer `Expired`.
    pub fn claim(&self, owner: &str, id: &str, hash: &str, now: i64) -> Claim {
        let mut inner = self.lock();
        // Owner first: a foreign id must look unknown even when it expired.
        let Some(entry) = inner.entries.get(id) else {
            return Claim::NotFound;
        };
        if entry.owner != owner {
            return Claim::NotFound;
        }
        match entry.state {
            ProposalState::Applied => {
                return if entry.hash == hash {
                    Claim::Applied(entry.view())
                } else {
                    Claim::HashMismatch
                };
            }
            ProposalState::Applying => return Claim::Busy,
            ProposalState::Pending => {}
        }
        let expires_at = entry.expires_at;
        if expires_at <= now {
            if expires_at + PROPOSAL_GRACE_MS <= now {
                inner.entries.remove(id);
                return Claim::NotFound;
            }
            return Claim::Expired(entry.name.clone());
        }
        if entry.hash != hash {
            return Claim::HashMismatch;
        }
        let entry = inner.entries.get_mut(id).expect("checked above");
        entry.state = ProposalState::Applying;
        Claim::Pending(Box::new(entry.clone()))
    }

    /// Record the outcome of a [`Claim::Pending`]. Unknown ids are ignored
    /// (expiry may have reaped the entry meanwhile).
    pub fn finish(&self, id: &str, outcome: Finish) {
        let mut inner = self.lock();
        if let Some(entry) = inner.entries.get_mut(id) {
            entry.state = match outcome {
                Finish::Applied => ProposalState::Applied,
                Finish::Retry => ProposalState::Pending,
            };
        }
    }

    /// Drop a proposal that can no longer apply (state drifted since it was
    /// created).
    pub fn discard(&self, id: &str) {
        self.lock().entries.remove(id);
    }

    /// Explicit no-op: the proposal is removed, no configuration changes.
    pub fn deny(&self, owner: &str, id: &str, now: i64) -> Deny {
        let mut inner = self.lock();
        // Owner first: a foreign id must look unknown even when it expired.
        let Some(entry) = inner.entries.get(id) else {
            return Deny::NotFound;
        };
        if entry.owner != owner {
            return Deny::NotFound;
        }
        match entry.state {
            ProposalState::Applied => return Deny::Applied,
            ProposalState::Applying => return Deny::Busy,
            ProposalState::Pending => {}
        }
        let expires_at = entry.expires_at;
        if expires_at <= now {
            if expires_at + PROPOSAL_GRACE_MS <= now {
                inner.entries.remove(id);
                return Deny::NotFound;
            }
            return Deny::Expired(entry.name.clone());
        }
        let target = entry.target;
        let name = entry.name.clone();
        inner.entries.remove(id);
        Deny::Denied(target, name)
    }

    #[cfg(test)]
    pub fn force_expire(&self, id: &str) {
        self.force_expire_at(id, 0);
    }

    #[cfg(test)]
    pub fn force_expire_at(&self, id: &str, expires_at: i64) {
        if let Some(entry) = self.lock().entries.get_mut(id) {
            entry.expires_at = expires_at;
        }
    }
}

impl Default for McpProposalRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Structural diff of two JSON values as dotted field paths with array
/// indexes (`mcp.servers[2].url`). Only object keys and indexes ever appear -
/// never a scalar value - so the result is safe for audit and display.
/// Changed scalars report their own path; an added or removed object key or
/// array index reports that subtree root once (its leaves are not listed
/// individually), and recursion stops at `limit`.
pub(crate) fn diff_paths(before: &Value, after: &Value, limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    diff_into("", before, after, &mut out, limit);
    out
}

fn join(prefix: &str, segment: &str) -> String {
    if prefix.is_empty() {
        segment.to_string()
    } else {
        format!("{prefix}.{segment}")
    }
}

fn diff_into(prefix: &str, before: &Value, after: &Value, out: &mut Vec<String>, limit: usize) {
    if out.len() >= limit {
        return;
    }
    match (before, after) {
        (Value::Object(before), Value::Object(after)) => {
            for key in before.keys() {
                if !after.contains_key(key) {
                    out.push(join(prefix, key));
                    if out.len() >= limit {
                        return;
                    }
                }
            }
            for (key, after_value) in after {
                let path = join(prefix, key);
                match before.get(key) {
                    None => {
                        out.push(path);
                    }
                    Some(before_value) => diff_into(&path, before_value, after_value, out, limit),
                }
                if out.len() >= limit {
                    return;
                }
            }
        }
        (Value::Array(before), Value::Array(after)) => {
            for index in 0..before.len().max(after.len()) {
                let path = format!("{prefix}[{index}]");
                match (before.get(index), after.get(index)) {
                    (None, Some(_)) | (Some(_), None) => out.push(path),
                    (Some(before_value), Some(after_value)) => {
                        diff_into(&path, before_value, after_value, out, limit)
                    }
                    (None, None) => {}
                }
                if out.len() >= limit {
                    return;
                }
            }
        }
        (before, after) if before != after => out.push(if prefix.is_empty() {
            "value".to_string()
        } else {
            prefix.to_string()
        }),
        _ => {}
    }
}

#[cfg(test)]
#[path = "mcp_proposals_tests.rs"]
mod tests;
