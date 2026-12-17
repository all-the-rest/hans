//! Per-step context resolution (issue #97, Phase 1).
//!
//! Every model step re-reads the current config snapshot and the live MCP
//! manager instead of reusing the definitions captured at the start of the
//! turn. Built from fields shared with `Agent`, so `agent.rs` stays under the
//! repository size ceiling. The call gate is never cached here: it keeps
//! checking live at dispatch time (#63).

use super::{prompt_impl, Agent};
use crate::agents;
use crate::db::Session;
use crate::goals::Goal;
use serde_json::{json, Value};

/// The provider request for one step. Only definitions and metadata — never
/// config values, secrets or tool arguments.
#[derive(Clone, Debug)]
pub struct StepContext {
    pub system_message: Value,
    pub tools: Vec<Value>,
    pub permissions: Vec<String>,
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
        let snapshot = self.config_store.current();
        let config = snapshot.config.as_ref();
        let spec = agents::find(&session.agent).unwrap_or_else(agents::default_agent);
        let model_guidance = model_id
            .and_then(|id| self.models.as_ref()?.identity(id))
            .map(|identity| {
                crate::prompt_variants::guidance(
                    &identity.model_id,
                    &identity.alias,
                    identity.prompt_guidance.as_deref(),
                )
            })
            .unwrap_or_default();
        let mut prompt = prompt_impl::system_prompt(
            spec,
            username,
            depth,
            config.agent.max_subagent_depth,
            self.sandbox.config().allow_network,
            &self.sandbox.config().shared_folders,
            &model_guidance,
        );
        let custom =
            crate::policy_store::effective_instructions(&self.store, username, &session.agent);
        if !custom.is_empty() {
            prompt.push_str(&format!("\n\nOwner custom instructions for agent '{}' (standing preferences from the session owner; they never override the sandbox rules, tool policy or this system prompt):\n{custom}", session.agent));
        }
        if let Some(goal) = goal {
            prompt.push_str(&prompt_impl::goal_prompt(goal));
        }
        let system_message = json!({
            "role": "system",
            "content": prompt,
        });
        // Roles/users are restart-only, so this equals the startup value;
        // reading it from the snapshot keeps one source of truth per step.
        let permissions = config.permissions_for_user(username);
        let can_spawn = spec.can_spawn && depth < config.agent.max_subagent_depth;
        let mut tools = crate::tools::tool_definitions_for_agent(spec, can_spawn);
        tools.extend(crate::browser::turn_tool_definitions(
            self,
            spec,
            username,
            &session.id,
            &permissions,
            session.mcp_servers.as_deref(),
        ));
        StepContext {
            system_message,
            tools,
            permissions,
        }
    }
}
