//! Per-run tool-set and prompt pins for automation-delivered turns (#106).
//!
//! An automation run resolves its MCP subset and prompt choice once and stores
//! that metadata on the delivered inbox message. The consuming agent turn
//! absorbs the first pin it sees and then never refreshes it: config reloads
//! and session PATCHes during the run cannot change the offered tools. Normal
//! turns carry no pin and keep the per-step refresh.

use crate::config::Config;
use crate::mcp::McpManager;
use serde_json::{json, Value};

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
    /// Tool definitions captured on the first pinned step and reused for the
    /// rest of this run. Never serialized.
    pub tools: Option<Vec<Value>>,
}

impl RunPins {
    pub fn new(mcp_servers: Vec<String>, system_prompt: SystemPromptMode) -> Self {
        Self {
            mcp_servers: Some(mcp_servers),
            system_prompt: Some(system_prompt),
            tools: None,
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

    /// Read a stored pin. `None` for rows written before #106 (no key). A
    /// present but malformed pin fails closed: no MCP servers, default prompt.
    pub fn from_metadata(metadata: Option<&Value>) -> Option<Self> {
        let raw = metadata?.get(METADATA_KEY)?;
        let object = raw.as_object();
        let mut mcp_servers: Vec<String> = Vec::new();
        if let Some(items) = object
            .and_then(|object| object.get("mcpServers"))
            .and_then(Value::as_array)
        {
            for item in items {
                let Some(name) = item.as_str() else { break };
                if !mcp_servers.iter().any(|existing| existing == name) {
                    mcp_servers.push(name.to_string());
                }
            }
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
        })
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
        ] {
            let mut metadata = json!({});
            metadata[METADATA_KEY] = raw.clone();
            let pins = RunPins::from_metadata(Some(&metadata)).unwrap();
            assert_eq!(pins.mcp_servers, Some(Vec::new()), "{raw}");
            assert_eq!(pins.system_prompt, Some(SystemPromptMode::Default), "{raw}");
        }
    }

    #[test]
    fn first_pin_wins_and_children_never_get_resolved_tools() {
        let mut pins = RunPins::new(vec![], SystemPromptMode::Default);
        pins.tools = Some(vec![json!({"name": "captured"})]);
        pins.absorb(RunPins::new(vec!["b".to_string()], SystemPromptMode::Agent));
        assert_eq!(pins.mcp_servers, Some(Vec::new()));
        assert_eq!(pins.system_prompt, Some(SystemPromptMode::Default));
        let child = pins.metadata_only();
        assert!(child.tools.is_none());
        assert_eq!(child.mcp_servers, Some(Vec::new()));
    }
}
