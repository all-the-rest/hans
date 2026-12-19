//! In-memory registry for agent-proposed MCP configuration changes (#93).
//!
//! A proposal is created by the `mcp_config_propose` tool, never by a file
//! write: it carries a typed, credential-free description of one MCP change,
//! a server-generated id, a SHA-256 content hash and a short expiry. The owner
//! (or an admin for the operator configuration) confirms it explicitly over
//! the HTTP API; only then is the change applied through the existing
//! validated write paths (`mcp_admin` / `user_mcp_http` primitives).
//!
//! Entries live in memory only (issue #93 decision: no DB schema). There is no
//! credential field at all; credentials go through the separate write-only
//! form (#103). [`McpProposal::view`] is the only serialization: ids, field
//! names, status metadata and a sanitized display of the proposed values
//! (URL/description/enabled - already validated, never a credential).
//!
//! The registry is keyed by the unguessable proposal id and every lookup also
//! checks the owner: a foreign id is indistinguishable from an unknown one.

use serde_json::{json, Value};
use std::fmt;

/// Short-lived by decision: ten minutes from creation.
pub(crate) const PROPOSAL_TTL_MS: i64 = 10 * 60 * 1000;
/// Expired entries stay as tombstones for this long after the TTL, so a
/// confirmation still observes the promised `410`; only beyond it are they
/// reaped (and answer `404`). An applied proposal is idempotent for the same
/// window and is then reaped like any other tombstone.
pub(crate) const PROPOSAL_GRACE_MS: i64 = 10 * 60 * 1000;
/// An apply that never recorded an outcome (panic) holds the entry in
/// `Applying` for at most this long; a later confirmation recovers it to
/// `Pending` instead of waiting for the TTL. Kept far below the TTL.
///
/// The window cannot distinguish a crashed apply from one that is merely slow:
/// a recovered claim can overlap an apply still running past this timeout. That
/// is safe because every apply path re-checks the live pre-state and converges
/// on an already-written state, and the recovered claim gets a fresh fence, so
/// the late finish is ignored.
pub(crate) const APPLY_STUCK_MS: i64 = 60 * 1000;
/// Bounded per owner so a proposal loop cannot grow memory without limit.
pub(crate) const MAX_ENTRIES_PER_OWNER: usize = 32;
/// Applied and expired entries stay as tombstones (idempotent repeat, `410`
/// promise) and do not count against [`MAX_ENTRIES_PER_OWNER`]. This separate
/// ceiling bounds that slate independently of the propose rate and TTL; past
/// it the oldest tombstones are dropped early and answer `404`.
pub(crate) const MAX_TOMBSTONES_PER_OWNER: usize = 256;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProposalState {
    Pending,
    /// A confirmation is applying right now; a concurrent one is refused.
    Applying,
    Applied,
}

/// One proposal. Not `Serialize`: the view is the only serialization.
#[derive(Clone)]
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
    /// Opaque fingerprint of the state the proposal was computed against
    /// (operator config entry or user row `updated_at`); the apply path
    /// answers `409` when it changed meanwhile.
    pub pre_state: Option<String>,
    pub hash: String,
    pub created_at: i64,
    pub expires_at: i64,
    /// Private state machine fields: `registry_impl` is a child module and
    /// drives them; nothing outside this module can.
    state: ProposalState,
    /// When the current `Applying` state was claimed, for stuck recovery.
    applying_at: Option<i64>,
    /// Fencing token of the current claim. Stuck recovery invalidates it, so
    /// a late `finish` from the recovered claim can never overwrite the
    /// recovered (or re-claimed) state.
    fence: u64,
}

/// Manual: the typed values (`url`, `description`, ...) must never reach a
/// log line through a derived `Debug`.
impl fmt::Debug for McpProposal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpProposal")
            .field("id", &self.id)
            .field("owner", &self.owner)
            .field("session_id", &self.session_id)
            .field("target", &self.target)
            .field("action", &self.action)
            .field("name", &self.name)
            .field("fields", &self.fields)
            .field("hash", &self.hash)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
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
        pre_state: Option<String>,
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
            pre_state,
            hash,
            created_at,
            expires_at: created_at + PROPOSAL_TTL_MS,
            state: ProposalState::Pending,
            applying_at: None,
            fence: 0,
        }
    }

    pub(crate) fn status(&self) -> &'static str {
        match self.state {
            ProposalState::Pending => "pending",
            ProposalState::Applying => "applying",
            ProposalState::Applied => "applied",
        }
    }

    /// Sanitized public view for the owner: ids, field names, status and a
    /// value display. The content hash stays visible because approval repeats
    /// it; it is a non-secret integrity fingerprint, not a credential. No
    /// auth ever exists in a proposal.
    pub fn view(&self) -> Value {
        let mut values = serde_json::Map::new();
        if let Some(url) = &self.url {
            values.insert("url".to_string(), json!(url));
        }
        if let Some(description) = &self.description {
            values.insert("description".to_string(), json!(description));
        }
        if let Some(enabled) = self.enabled {
            values.insert("enabled".to_string(), json!(enabled));
        }
        json!({
            "id": self.id,
            "hash": self.hash,
            "target": self.target.as_str(),
            "action": self.action.as_str(),
            "name": self.name,
            "fields": self.fields,
            "values": values,
            "status": self.status(),
            "sessionId": self.session_id,
            "createdAt": self.created_at,
            "expiresAt": self.expires_at,
        })
    }
}

/// Canonical content hash. JSON serialization of a fixed-shape object is
/// deterministic (serde_json maps are sorted), and every input value is
/// already validated (no control characters), but escaping makes the input
/// unambiguous either way. The owner binds the hash to its proposal; the
/// session id is part of the hashed content, so a proposal prepared in one
/// session is still confirmable from any session of the same owner.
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

/// Fingerprint of one entry of the operator config's `mcp.servers` array.
/// Compared by the apply path to detect a same-named server that changed or
/// was recreated between propose and approve. Hashed so the in-memory
/// proposal never keeps a copy of the entry's credential.
pub(crate) fn operator_fingerprint(entry: &Value) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(entry.to_string().as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Fingerprint of one user-server row: its `updated_at` covers every write
/// (content, enabled, credential) the store performs.
pub(crate) fn user_fingerprint(updated_at: i64) -> String {
    format!("updated_at:{updated_at}")
}

/// The documented `mcp_config_propose` argument keys. Anything else is
/// rejected by the tool and never echoed.
pub(crate) const PROPOSE_ARG_KEYS: &[&str] =
    &["target", "action", "name", "url", "description", "enabled"];

/// The description rule shared by the tool's parser and the echo filter.
pub(crate) fn valid_description_value(text: &str) -> bool {
    text.chars().count() <= 512 && !text.chars().any(char::is_control)
}

/// Whether one documented argument value is acceptable for the echo. Values
/// are checked with the same rules the tool applies before it accepts them:
/// a credential smuggled into a documented key (URL userinfo, a control
/// character in a description) is dropped here instead of being streamed or
/// persisted and only rejected later.
fn echo_value_is_safe(key: &str, value: &Value, target: Option<&str>) -> bool {
    match key {
        "target" => matches!(value.as_str(), Some("operator" | "user")),
        "action" => matches!(value.as_str(), Some("create" | "update" | "delete")),
        "name" => value.as_str().is_some_and(|name| {
            !name.is_empty() && name.len() <= 64 && crate::config::valid_mcp_server_name(name)
        }),
        // The URL rule depends on the target, exactly like the write paths:
        // operator creates use the admin URL rule, user servers the egress one.
        "url" => value.as_str().is_some_and(|url| match target {
            Some("operator") => crate::mcp_admin::valid_create_url(url),
            Some("user") => crate::mcp_egress::validate_url(url).is_ok(),
            _ => false,
        }),
        "description" => value.as_str().is_some_and(valid_description_value),
        "enabled" => value.is_boolean(),
        _ => false,
    }
}

/// Display/storage copy of a tool call's arguments. For `mcp_config_propose`
/// only the documented keys with acceptable values survive, so a credential
/// smuggled into an unknown field or an invalid documented value (which the
/// tool rejects) never reaches the streamed `tool_call` echo or the stored
/// transcript. Other tools are unchanged.
pub(crate) fn echo_arguments(name: &str, arguments: &Value) -> Value {
    if name != "mcp_config_propose" {
        return arguments.clone();
    }
    let Some(object) = arguments.as_object() else {
        return json!({"_redacted": true});
    };
    let target = object.get("target").and_then(Value::as_str);
    let mut clean = serde_json::Map::new();
    let mut dropped = false;
    for (key, value) in object {
        if PROPOSE_ARG_KEYS.contains(&key.as_str()) && echo_value_is_safe(key, value, target) {
            clean.insert(key.clone(), value.clone());
        } else {
            dropped = true;
        }
    }
    if dropped {
        clean.insert("_redacted".to_string(), json!(true));
    }
    Value::Object(clean)
}

#[path = "mcp_proposal_registry.rs"]
mod registry_impl;
pub(crate) use registry_impl::{Claim, Deny, Finish, McpProposalRegistry};

#[cfg(test)]
#[path = "mcp_proposals_tests.rs"]
mod tests;
