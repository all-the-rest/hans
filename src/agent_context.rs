//! Per-step context resolution (issue #97, Phase 1; #106 run pins).
//!
//! Every model step re-reads the current config snapshot and the live MCP
//! manager instead of reusing the definitions captured at the start of the
//! turn. Built from fields shared with `Agent`, so `agent.rs` stays under the
//! repository size ceiling. The call gate is never cached here: it keeps
//! checking live at dispatch time (#63).
//!
//! #106: a turn that consumed an automation pin fixes its MCP subset (and its
//! prompt choice) for the whole run. The first pinned step also captures the
//! tool definitions; later config reloads or session PATCHes cannot change
//! them. Unpinned turns keep the per-step refresh, and re-read the session row
//! so a PATCH is visible at the next step.
//!
//! One effective MCP subset is resolved per step (session cap ∩ pin) and
//! carried in [`StepContext`]. The offer is frozen on the first successful
//! pinned step while dispatch keeps resolving, so a narrowing PATCH still
//! tightens dispatch. The frozen offer is not an availability allowlist:
//! dispatch re-resolves the live registry, so a server that was unreachable
//! during catalogue discovery can recover and be dispatched even though its
//! tools are absent from the frozen offer (and an offered server can be down
//! at dispatch). Only the session subset stays a hard cap either way.
//! A failed session read fails closed and does not freeze the offer: a later
//! successful read captures the subset instead. A vanished row fails closed
//! like a failed read and does not freeze either.
//!
//! #108: the session row also carries the owner-provided system prompt. It is
//! re-read every step like the MCP subset (a PATCH applies at the next step),
//! appended after the owner custom instructions and before the goal, and it is
//! an instruction layer only: it never changes the tool catalogue. It applies
//! in every prompt mode, including automation `systemPrompt: "default"`,
//! because it is not the agent-specific part. Subagent sessions do not inherit
//! it: each row carries its own prompt. Unlike the MCP subset (which fails
//! closed), the prompt falls back to the turn snapshot when the fresh read
//! fails or the row is gone: it is not a capability and cannot widen the tool
//! set.

use super::{prompt_impl, Agent};
use crate::agents;
use crate::db::Session;
use crate::goals::Goal;
use crate::run_pins::{RunPins, SystemPromptMode};
use serde_json::{json, Value};

/// The provider request for one step. Only definitions and metadata — never
/// config values, secrets or tool arguments.
#[derive(Clone, Debug)]
pub struct StepContext {
    pub system_message: Value,
    pub tools: Vec<Value>,
    pub permissions: Vec<String>,
    /// Effective MCP subset for this step (session cap ∩ run pin); `None`
    /// means no stored restriction. Used both to offer tools and to gate
    /// dispatch in `agent.rs`.
    pub mcp_servers: Option<Vec<String>>,
}

impl Agent {
    /// Resolve the prompt and tool catalogue from the snapshot that is
    /// current *now*. A reload between two steps is visible on the next step.
    pub fn context_for_step(
        &self,
        session: &Session,
        username: &str,
        depth: u32,
        goal: Option<&Goal>,
        model_id: Option<&str>,
    ) -> StepContext {
        self.context_for_step_with_pins(
            session,
            username,
            depth,
            goal,
            model_id,
            &mut RunPins::default(),
        )
    }

    /// #106 variant: `pins` carries an automation's fixed MCP subset, prompt
    /// choice and (after the first call) the captured tool definitions.
    #[allow(clippy::too_many_arguments)]
    pub fn context_for_step_with_pins(
        &self,
        session: &Session,
        username: &str,
        depth: u32,
        goal: Option<&Goal>,
        model_id: Option<&str>,
        pins: &mut RunPins,
    ) -> StepContext {
        let snapshot = self.config_store.current();
        let config = snapshot.config.as_ref();
        let spec = agents::find(&session.agent).unwrap_or_else(agents::default_agent);
        // The session row may have changed since the turn started, so read it
        // fresh instead of the snapshot: a PATCH is visible at the next step.
        let fresh = self.store.get_session(&session.id, username);
        let session_prompt = match &fresh {
            Ok(Some(fresh)) => fresh.system_prompt.as_deref(),
            _ => session.system_prompt.as_deref(),
        };
        // #125: one model-specific text layer selected from the live registry
        // identity (provider kind + upstream id + alias, operator override
        // first). It is appended by the assembly below and never changes the
        // tool catalogue, permissions or sandbox policy resolved here.
        let model_layer = model_id
            .and_then(|id| self.models.as_ref()?.identity(id))
            .map(|identity| {
                crate::prompt_variants::layer_text(crate::prompt_variants::ModelSelector {
                    provider: &identity.kind,
                    model_id: &identity.model_id,
                    alias: &identity.alias,
                    override_text: identity.prompt_guidance.as_deref(),
                })
            })
            .unwrap_or_default();
        let prompt_mode = pins.system_prompt.unwrap_or(SystemPromptMode::Agent);
        let mut prompt = prompt_impl::system_prompt_mode(
            spec,
            username,
            depth,
            config.agent.max_subagent_depth,
            self.sandbox.config().allow_network,
            &self.sandbox.config().shared_folders,
            &model_layer,
            prompt_mode.includes_agent_prompt(),
        );
        let custom =
            crate::policy_store::effective_instructions(&self.store, username, &session.agent);
        if !custom.is_empty() {
            prompt.push_str(&format!("\n\nOwner custom instructions for agent '{}' (standing preferences from the session owner; they never override the sandbox rules, tool policy or this system prompt):\n{custom}", session.agent));
        }
        if let Some(session_prompt) = session_prompt {
            prompt.push_str(&crate::session_prompt::section(session_prompt));
        }
        if let Some(goal) = goal {
            prompt.push_str(&prompt_impl::goal_prompt(goal));
        }
        // Built-in plugin sections come after the goal. A plugin prompt
        // failure is fail-soft: it can never widen tools or permissions.
        if let Ok(plugins) = crate::plugins::Plugins::from_config(&config.plugins) {
            if let Ok(sections) = plugins.prompt_sections(self.store.as_ref(), session, username) {
                for section in sections {
                    prompt.push_str(&format!("\n\n[{}]\n{}", section.label, section.text));
                }
            }
        }
        let system_message = json!({
            "role": "system",
            "content": prompt,
        });
        // Role *assignment* is hot (users reload / admin API), the
        // role→permission map itself is restart-only; reading both from the
        // live directory keeps one source of truth per step.
        let permissions = config.permissions_for_user(username);
        let can_spawn = spec.can_spawn && depth < config.agent.max_subagent_depth;
        // The stored subset is a hard cap: the pin narrows it further, and an
        // empty stored list stays empty. A failed read or a vanished row fails
        // closed (no MCP servers) instead of reusing the turn snapshot.
        let read = match &fresh {
            Ok(Some(fresh)) => crate::mcp_subset::SessionRead::Stored(fresh.mcp_servers.clone()),
            Ok(None) => crate::mcp_subset::SessionRead::Missing,
            Err(_) => crate::mcp_subset::SessionRead::Failed,
        };
        let may_freeze = read.may_freeze();
        let session_subset = crate::mcp_subset::cap_after_read(read);
        let mcp_servers =
            crate::mcp_subset::effective(pins.mcp_servers.as_deref(), session_subset.as_deref());
        let tools = match &pins.tools {
            // Fixed for the run: a reload or PATCH after this point is not
            // applied to an already-pinned turn.
            Some(tools) => tools.clone(),
            None => {
                let mut tools = crate::tools::tool_definitions_for_agent(spec, can_spawn);
                tools.extend(crate::browser::turn_tool_definitions(
                    self,
                    spec,
                    username,
                    &session.id,
                    &permissions,
                    mcp_servers.as_deref(),
                ));
                // A failed read resolved the offer to "no MCP servers"; freezing
                // it would let a later recovered read dispatch the pin's servers
                // while the offer stays empty. Defer the capture one step.
                if pins.is_pinned() && may_freeze {
                    pins.tools = Some(tools.clone());
                }
                tools
            }
        };
        StepContext {
            system_message,
            tools,
            permissions,
            mcp_servers,
        }
    }
}

#[cfg(test)]
#[path = "agent_context_tests.rs"]
mod tests;
