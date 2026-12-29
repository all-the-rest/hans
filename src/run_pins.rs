//! Per-run tool-set and prompt pins for automation-delivered turns (#106).
//!
//! An automation run resolves its MCP subset and prompt choice once and stores
//! that metadata on the delivered inbox message. The consuming agent turn
//! adopts the first pin it drains and then never refreshes it: config reloads
//! and session PATCHes during the run cannot widen or replace the offered
//! tools. A pin delivered mid-run applies from the next step; later deliveries
//! never replace an adopted pin, and the terminal drains adopt nothing because
//! no step follows. Their row is claimed when delivered, so such a pin is lost
//! for later runs too - it is not deferred to the next turn. Normal turns carry
//! no pin and keep the per-step refresh.
//!
//! Set semantics: the session's stored subset is a hard cap and the pin
//! narrows further ([`crate::mcp_subset::effective`]). Child and subagent
//! sessions store that intersection, so a child never widens its parent.

use crate::config::Config;
use crate::db::Session;
use crate::mcp::McpManager;
use serde_json::{json, Value};
use std::collections::HashSet;

/// Metadata key of the stored pin inside one inbox message.
pub const METADATA_KEY: &str = "runPins";

/// Which system prompt an automation-delivered turn uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemPromptMode {
    /// The standard Hans prompt only (never empty, never the agent prompt).
    Default,
    /// The standard Hans prompt plus the target agent's own prompt.
    Agent,
}

impl SystemPromptMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Agent => "agent",
        }
    }

    pub const fn includes_agent_prompt(self) -> bool {
        matches!(self, Self::Agent)
    }

    /// Strict parse: only the two documented strings are accepted.
    pub fn parse(value: &Value) -> Result<Self, String> {
        match value.as_str() {
            Some("default") => Ok(Self::Default),
            Some("agent") => Ok(Self::Agent),
            _ => Err("systemPrompt must be \"default\" or \"agent\"".to_string()),
        }
    }
}

/// One run's pin. An empty `mcp_servers` list is a real pin ("no MCP tools"),
/// distinct from `None` ("no pin, keep resolving per step").
#[derive(Clone, Debug, Default)]
pub struct RunPins {
    pub mcp_servers: Option<Vec<String>>,
    pub system_prompt: Option<SystemPromptMode>,
    /// Tool definitions captured on the first successful pinned step (a failed
    /// or vanished session read defers the capture) and reused for the rest of
    /// this run. Never serialized.
    pub tools: Option<Vec<Value>>,
    /// Visible opt-in capability registry revisions, never persisted or inherited.
    pub(crate) runtime_sources: Option<crate::runtime_capability_snapshot::CapabilityPin>,
    pub(crate) runtime_leases:
        Option<std::collections::BTreeMap<String, crate::mcp::RuntimeMcpLease>>,
}

impl RunPins {
    pub fn new(mcp_servers: Vec<String>, system_prompt: SystemPromptMode) -> Self {
        Self {
            mcp_servers: Some(mcp_servers),
            system_prompt: Some(system_prompt),
            tools: None,
            runtime_sources: None,
            runtime_leases: None,
        }
    }

    pub fn is_pinned(&self) -> bool {
        self.mcp_servers.is_some() || self.system_prompt.is_some()
    }

    /// Keep only the metadata part, for handing a pin to a child run without
    /// leaking the parent's already-resolved tool definitions.
    pub fn metadata_only(&self) -> Self {
        Self {
            mcp_servers: self.mcp_servers.clone(),
            system_prompt: self.system_prompt,
            tools: None,
            runtime_sources: None,
            runtime_leases: None,
        }
    }

    /// Pin for a child/subagent run: it inherits the parent's MCP subset (the
    /// subset is about reach, not about who speaks), but never the prompt
    /// mode. `systemPrompt` belongs to the delivered turn; a child keeps its
    /// own agent's prompt even when the parent ran with `"default"`.
    pub fn for_child(&self) -> Self {
        Self {
            mcp_servers: self.mcp_servers.clone(),
            system_prompt: None,
            tools: None,
            runtime_sources: None,
            runtime_leases: None,
        }
    }

    /// First pin wins: a later automation delivery in the same run can never
    /// widen or replace an established tool set.
    pub fn absorb(&mut self, other: Self) {
        if self.mcp_servers.is_none() {
            self.mcp_servers = other.mcp_servers;
        }
        if self.system_prompt.is_none() {
            self.system_prompt = other.system_prompt;
        }
    }

    /// Metadata written next to one delivered inbox message. Both fields are
    /// always present so an older reader can never fall back to "all MCPs".
    pub fn to_metadata(&self) -> Value {
        json!({
            "mcpServers": self.mcp_servers.clone().unwrap_or_default(),
            "systemPrompt": self.system_prompt.unwrap_or(SystemPromptMode::Default).as_str(),
        })
    }

    /// Attach this pin to an inbox metadata object.
    pub fn attach(&self, metadata: &mut Value) {
        metadata[METADATA_KEY] = self.to_metadata();
    }

    /// Read a stored pin. `None` for rows written before #106 (no key). Each
    /// field fails closed on its own: a malformed or missing `mcpServers`
    /// list becomes "no MCP servers" (never a partial list and never "all
    /// MCPs"), an invalid `systemPrompt` becomes `"default"`. A valid field
    /// is kept even when the other one is malformed.
    pub fn from_metadata(metadata: Option<&Value>) -> Option<Self> {
        let raw = metadata?.get(METADATA_KEY)?;
        let object = raw.as_object();
        let mut mcp_servers: Vec<String> = Vec::new();
        match object.and_then(|object| object.get("mcpServers")) {
            Some(Value::Array(items)) => {
                let mut seen = HashSet::with_capacity(items.len());
                let mut well_formed = true;
                for item in items {
                    match item.as_str() {
                        Some(name) if seen.insert(name) => mcp_servers.push(name.to_string()),
                        Some(_) => {}
                        None => {
                            well_formed = false;
                            break;
                        }
                    }
                }
                if !well_formed {
                    mcp_servers.clear();
                }
            }
            // Missing or not an array: no servers (fail closed).
            _ => mcp_servers.clear(),
        }
        mcp_servers.truncate(crate::mcp_subset::MAX_MCP_SERVERS);
        let system_prompt = object
            .and_then(|object| object.get("systemPrompt"))
            .and_then(|value| SystemPromptMode::parse(value).ok())
            .unwrap_or(SystemPromptMode::Default);
        Some(Self {
            mcp_servers: Some(mcp_servers),
            system_prompt: Some(system_prompt),
            tools: None,
            runtime_sources: None,
            runtime_leases: None,
        })
    }

    /// Strict parse and owner-scoped validation of the #106 options on one
    /// automation action at create/update time. Unlike [`from_action`] this
    /// rejects unknown or stale names instead of dropping them. Absent fields
    /// default to no MCP servers and the standard prompt; an explicit `null`
    /// is rejected exactly like the session PATCH.
    pub fn from_action_options(
        action: &Value,
        mcp: &McpManager,
        config: &Config,
        session: &Session,
    ) -> Result<Self, String> {
        let mcp_servers = match action.get("mcpServers") {
            None => Vec::new(),
            Some(value) => crate::mcp_subset::parse_required_names(value)?,
        };
        let permissions = config.permissions_for_user(&session.username);
        crate::mcp_subset::validate_selection(mcp, &permissions, &session.username, &mcp_servers)?;
        let system_prompt = match action.get("systemPrompt") {
            None => SystemPromptMode::Default,
            Some(value) => SystemPromptMode::parse(value)?,
        };
        Ok(Self::new(mcp_servers, system_prompt))
    }

    /// Write the effective options onto an action before it is persisted, so
    /// create/update responses show the complete values (like `notify`).
    /// Actions stored before #106 keep missing fields until their next
    /// update; readers default them.
    pub fn normalize_action(&self, action: &mut Value) {
        if let Some(object) = action.as_object_mut() {
            object.insert(
                "mcpServers".to_string(),
                json!(self.mcp_servers.clone().unwrap_or_default()),
            );
            object.insert(
                "systemPrompt".to_string(),
                json!(self
                    .system_prompt
                    .unwrap_or(SystemPromptMode::Default)
                    .as_str()),
            );
        }
    }
}

/// Remove the pin from one message metadata object. Used before a session
/// transcript is shown to a viewer who is not its owner (share grant or
/// public): the automation link stays, the run options stay private.
pub fn strip_metadata(metadata: &mut Value) {
    if let Some(object) = metadata.as_object_mut() {
        object.remove(METADATA_KEY);
    }
}

/// Resolve one automation run's pin from its stored action, once, against the
/// live registry and the owner's current permissions. Unknown or revoked
/// names drop out; the default action has no MCP servers and the standard
/// prompt.
pub fn from_action(action: &Value, mcp: &McpManager, config: &Config, username: &str) -> RunPins {
    let requested: Vec<String> = action
        .get("mcpServers")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let permissions = config.permissions_for_user(username);
    let mcp_servers = crate::mcp_subset::resolve_for_owner(mcp, &permissions, username, &requested);
    let system_prompt = action
        .get("systemPrompt")
        .and_then(|value| SystemPromptMode::parse(value).ok())
        .unwrap_or(SystemPromptMode::Default);
    RunPins::new(mcp_servers, system_prompt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_round_trips_and_legacy_rows_stay_unpinned() {
        let pins = RunPins::new(vec!["a".to_string()], SystemPromptMode::Agent);
        let mut metadata = json!({"automation": {"id": "x"}});
        pins.attach(&mut metadata);
        let parsed = RunPins::from_metadata(Some(&metadata)).unwrap();
        assert_eq!(parsed.mcp_servers, Some(vec!["a".to_string()]));
        assert_eq!(parsed.system_prompt, Some(SystemPromptMode::Agent));
        assert!(parsed.tools.is_none());
        // Pre-#106 rows carry no key and keep the legacy per-step behaviour.
        assert!(RunPins::from_metadata(Some(&json!({"automation": {}}))).is_none());
        assert!(RunPins::from_metadata(None).is_none());
    }

    #[test]
    fn malformed_metadata_fails_closed_and_never_widens() {
        for raw in [
            json!(null),
            json!("all"),
            json!({"mcpServers": "a", "systemPrompt": "other"}),
            json!({"mcpServers": [1, "a"], "systemPrompt": 7}),
            // A partially valid list is malformed as a whole: never keep "a".
            json!({"mcpServers": ["a", 1], "systemPrompt": 7}),
        ] {
            let mut metadata = json!({});
            metadata[METADATA_KEY] = raw.clone();
            let pins = RunPins::from_metadata(Some(&metadata)).unwrap();
            assert_eq!(pins.mcp_servers, Some(Vec::new()), "{raw}");
            assert_eq!(pins.system_prompt, Some(SystemPromptMode::Default), "{raw}");
        }
        // A valid prompt beside a malformed server list is kept: it cannot widen.
        let mut metadata = json!({});
        metadata[METADATA_KEY] = json!({"mcpServers": ["a", 1], "systemPrompt": "agent"});
        let pins = RunPins::from_metadata(Some(&metadata)).unwrap();
        assert_eq!(pins.mcp_servers, Some(Vec::new()));
        assert_eq!(pins.system_prompt, Some(SystemPromptMode::Agent));
    }

    #[test]
    fn action_options_reject_null_and_bad_shapes_with_defaults() {
        let config = crate::config::validate_config(
            &json!({
                "secret": "0123456789abcdef0123456789abcdef",
                "db": "/tmp/hans-run-pins-unit.sqlite",
                "users": [{"username": "alice", "passwordHash": "scrypt$test", "role": "admin"}],
                "provider": {"type": "none"},
            }),
            "unit",
        )
        .unwrap();
        let mcp = crate::mcp::McpManager::empty();
        let session = crate::db::Store::open(&std::env::temp_dir().join(format!(
            "hans-run-pins-{}-{}.sqlite",
            std::process::id(),
            crate::db::now_ms()
        )))
        .unwrap()
        .create_session("alice", "pins")
        .unwrap();
        // Absent options mean no MCP servers and the standard prompt.
        let pins =
            RunPins::from_action_options(&json!({"type": "prompt"}), &mcp, &config, &session)
                .unwrap();
        assert_eq!(pins.mcp_servers, Some(Vec::new()));
        assert_eq!(pins.system_prompt, Some(SystemPromptMode::Default));
        // Explicit null is not "absent": reject it like the session PATCH.
        for bad in [
            json!({"type": "prompt", "mcpServers": null}),
            json!({"type": "prompt", "systemPrompt": null}),
            json!({"type": "prompt", "mcpServers": "a"}),
            json!({"type": "prompt", "systemPrompt": "other"}),
        ] {
            assert!(
                RunPins::from_action_options(&bad, &mcp, &config, &session).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn first_pin_wins_and_children_never_get_resolved_tools() {
        let mut pins = RunPins::new(vec![], SystemPromptMode::Default);
        pins.tools = Some(vec![json!({"name": "captured"})]);
        pins.absorb(RunPins::new(vec!["b".to_string()], SystemPromptMode::Agent));
        assert_eq!(pins.mcp_servers, Some(Vec::new()));
        assert_eq!(pins.system_prompt, Some(SystemPromptMode::Default));
        let child = pins.for_child();
        assert!(child.tools.is_none());
        assert_eq!(child.mcp_servers, Some(Vec::new()));
        // The prompt mode belongs to the delivered turn: a child always uses
        // its own agent's prompt, even when the parent ran with "default".
        assert_eq!(child.system_prompt, None);
        // The full metadata (used at turn entry) keeps the prompt mode.
        assert_eq!(
            pins.metadata_only().system_prompt,
            Some(SystemPromptMode::Default)
        );
    }
}
