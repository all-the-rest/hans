//! Subagent runners kept out of `agent.rs` (ratchet). This is a child module
//! of `agent`, so it reaches the agent's private fields exactly like the code
//! it replaced.

use super::{title_from, Agent};
use crate::agents;
use crate::db::Session;
use serde_json::{json, Value};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

impl Agent {
    /// Opt-in parents give children their own agent-scoped defaults, not
    /// the parent's mutable selection or dispatch leases. Keep the logical
    /// project root and inherited hard MCP cap (rechecked transactionally).
    pub(super) fn create_runtime_child(
        &self,
        parent: &Session,
        username: &str,
        spec: &'static agents::AgentSpec,
        title: &str,
        child_cap: Option<&[String]>,
    ) -> Result<Session, String> {
        let Some(state) = self.store.session_capability_state(&parent.id, username)? else {
            return self.store.create_agent_session_model_mcp(
                username,
                title,
                spec.id,
                Some(&parent.id),
                None,
                child_cap,
            );
        };
        let provider = self
            .models
            .as_ref()
            .and_then(|registry| {
                registry
                    .resolve_for_user(None, username)
                    .map(|(_, provider)| provider)
            })
            .unwrap_or_else(|| self.provider.clone());
        if !provider.supports_runtime_capabilities() {
            return Err("runtime capabilities are not supported by the child provider".to_string());
        }
        let snapshot = self.config_store.current();
        if snapshot.config.active_user(username).is_none() {
            return Err("runtime owner unavailable".to_string());
        }
        let permissions = snapshot.config.permissions_for_user(username);
        let catalog = crate::runtime_capability_catalog::authorized_catalog(
            &self.store,
            &self.mcp,
            spec.id,
            username,
            &permissions,
            child_cap,
        )?;
        let selection = crate::runtime_capability::SessionSelection::from_catalog(
            &catalog,
            &state.selection.workspace_root,
        )?;
        crate::runtime_capability_catalog::validate_workspace_root(
            &self.sandbox,
            username,
            &selection,
        )?;
        crate::runtime_capability_catalog::active_skills(
            &self.store,
            username,
            &catalog,
            &selection,
        )?;
        self.store.create_agent_session_with_selection(
            username,
            title,
            spec.id,
            Some(&parent.id),
            None,
            child_cap,
            None,
            Some(&selection),
        )
    }

    /// Silent subagent used by an automation's `send.to.subagent`: one child
    /// session per run, no parent-stream events, same owner and depth gates as
    /// the ordinary `task` path. #106: the child starts with the automation
    /// run's pinned MCP subset, not the parent's; the prompt choice stays with
    /// the delivered turn so the child keeps its own agent prompt.
    pub fn automation_subagent(
        &self,
        parent: &Session,
        username: &str,
        agent_id: &str,
        prompt: &str,
        pins: &crate::run_pins::RunPins,
    ) -> Result<String, String> {
        let spec = agents::find(agent_id).ok_or_else(|| format!("unknown agent: {agent_id}"))?;
        let parent_spec = agents::find(&parent.agent).unwrap_or_else(agents::default_agent);
        if !parent_spec.can_spawn || !spec.can_spawn {
            return Err("subagent send requires can_spawn".to_string());
        }
        if self.config.max_subagent_depth < 1 {
            return Err("subagent depth limit reached (agent.maxSubagentDepth = 0)".to_string());
        }
        let child_mcp = self.child_mcp_subset(parent, username, pins);
        let child = self.create_runtime_child(
            parent,
            username,
            spec,
            &title_from(prompt),
            child_mcp.as_deref(),
        )?;
        let Some(lock) = self.reserve(&child.id) else {
            return Err("subagent session is already running".to_string());
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let job_id = self.job_begin(&child, username, 1);
        let child_pins = pins.for_child();
        let result = self.run_unlocked(
            &child,
            username,
            prompt,
            &mut |_| true,
            &cancel,
            1,
            None,
            &child_pins,
        );
        self.job_finish(&job_id, &result);
        self.release(&child.id, lock);
        result
            .map(|message| message.content)
            .map_err(|error| format!("subagent failed: {error}"))
    }

    /// Run a child session to completion and return its final answer as the
    /// `task` tool result. The child shares the user's workspace and the
    /// parent's cancellation flag, but has its own history and agent policy.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_subagent(
        &self,
        parent: &Session,
        username: &str,
        args: &Value,
        emit: &mut dyn FnMut(&Value) -> bool,
        cancel: &Arc<AtomicBool>,
        depth: u32,
        pins: &crate::run_pins::RunPins,
    ) -> Result<String, String> {
        let description = args
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let prompt = args
            .get("prompt")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if prompt.is_empty() {
            return Err("task.prompt must not be empty".to_string());
        }
        if prompt.len() > 128 * 1024 {
            return Err("task.prompt exceeds 128 KiB".to_string());
        }
        let agent_id = args
            .get("agent")
            .and_then(Value::as_str)
            .unwrap_or("general");
        let spec = agents::find(agent_id).ok_or_else(|| format!("unknown agent: {agent_id}"))?;
        let title = if description.is_empty() {
            title_from(prompt)
        } else {
            description.chars().take(80).collect()
        };
        let child_mcp = self.child_mcp_subset(parent, username, pins);
        let child =
            self.create_runtime_child(parent, username, spec, &title, child_mcp.as_deref())?;
        if !emit(&json!({
            "type": "subagent",
            "action": "start",
            "sessionId": child.id,
            "agent": spec.id,
            "description": title,
        })) {
            return Err("client disconnected".to_string());
        }
        let Some(lock) = self.reserve(&child.id) else {
            let _ = emit(&json!({
                "type": "subagent",
                "action": "finish",
                "sessionId": child.id,
                "agent": spec.id,
                "ok": false,
            }));
            return Err("subagent session is already running".to_string());
        };

        let child_id = child.id.clone();
        // Forward only lightweight progress. The child's user/assistant
        // messages would otherwise leak into the parent's transcript twice.
        let mut forward = |event: &Value| match event.get("type").and_then(Value::as_str) {
            Some("step") => emit(&json!({
                "type": "subagent",
                "action": "step",
                "sessionId": child_id,
                "step": event.get("step"),
            })),
            Some("tool_call") => emit(&json!({
                "type": "subagent",
                "action": "tool",
                "sessionId": child_id,
                "name": event.get("name"),
            })),
            Some("tool_result") => emit(&json!({
                "type": "subagent",
                "action": "tool_result",
                "sessionId": child_id,
                "name": event.get("name"),
                "ok": event.get("ok"),
            })),
            _ => true,
        };
        // The child runs inside the parent's turn but stays interruptible on
        // its own session id from a second connected client.
        self.register_turn(&child.id, cancel);
        let job_id = self.job_begin(&child, username, depth + 1);
        let child_pins = pins.for_child();
        let result = self.run_unlocked(
            &child,
            username,
            prompt,
            &mut forward,
            cancel,
            depth + 1,
            None,
            &child_pins,
        );
        self.job_finish(&job_id, &result);
        self.end_turn(&child.id, cancel);
        self.release(&child.id, lock);

        match result {
            Ok(message) => {
                let _ = emit(&json!({
                    "type": "subagent",
                    "action": "finish",
                    "sessionId": child.id,
                    "agent": spec.id,
                    "ok": true,
                }));
                Ok(format!(
                    "Subagent '{}' ({}) finished in session {}.\n\n{}",
                    title, spec.id, child.id, message.content
                ))
            }
            Err(error) => {
                let _ = emit(&json!({
                    "type": "subagent",
                    "action": "finish",
                    "sessionId": child.id,
                    "agent": spec.id,
                    "ok": false,
                }));
                Err(format!("subagent failed: {error}"))
            }
        }
    }
}
