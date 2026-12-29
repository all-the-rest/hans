//! Current native runtime dispatch gates and the negotiated call lease.
use super::{
    context_impl::StepContext,
    runtime_impl::{name, RuntimeLive, RuntimeMode},
    Agent,
};
use crate::db::Session;
use crate::run_pins::RunPins;
use crate::runtime_capability::CapabilityId;
use crate::runtime_capability_catalog::active_mcp_names;
use serde_json::Value;
use std::sync::{atomic::AtomicBool, Arc};

// Dispatch independently re-resolves the current owner, selection, role,
// policy, hard cap and run pin. It never trusts a cached search hit or a
// provider's guessed name. The manager still enforces its own connection,
// review and transport gates.
pub(super) struct RuntimeCallScope {
    pub live: RuntimeLive,
    pub mcp_servers: Vec<String>,
    pub lease: Option<crate::mcp::RuntimeMcpLease>,
}

impl Agent {
    pub(super) fn runtime_authorization(
        &self,
        session: &Session,
        username: &str,
        context: &super::context_impl::StepContext,
        pins: &RunPins,
        tool: &str,
    ) -> Result<Option<RuntimeCallScope>, String> {
        let command = crate::runtime_capability_privacy::private_tool(tool);
        let browser = crate::browser::is_browser_call_name(tool);
        if !command && !browser && !tool.starts_with(crate::mcp::PREFIX) {
            return Ok(None);
        }
        let denied = || "runtime capability is not available in this step".to_string();
        let live = match self
            .runtime_live(session, username, pins)
            .map_err(|_| denied())?
        {
            None if matches!(context.runtime_mode, RuntimeMode::Legacy) && !command => {
                return Ok(None)
            }
            Some(live) => live,
            None => return Err(denied()),
        };
        let RuntimeMode::Active { revision, sources } = &context.runtime_mode else {
            // Legacy -> opt-in during a provider response has no opted-in
            // prior offer. Wait until the next normally resolved step.
            return Err(denied());
        };
        if *revision <= 0 {
            return Err(denied());
        }
        if !context.tools.iter().any(|def| name(def) == tool) {
            return Err(denied());
        }
        let catalog = live.eligible_catalog(pins.runtime_sources.as_ref());
        let capability = if tool.starts_with(crate::mcp::PREFIX) {
            Some(
                crate::mcp::McpManager::capability_id_for_tool(username, tool)
                    .ok_or_else(denied)?,
            )
        } else if browser {
            self.browser
                .as_ref()
                .and_then(|manager| manager.runtime_backend_name())
                .map(|name| CapabilityId::parse(&format!("mcp:operator:{name}")))
                .transpose()?
        } else {
            None
        };
        if let Some(id) = capability.as_ref() {
            if !catalog.iter().any(|item| {
                item.id == *id
                    && live.state.selection.active(id)
                    && context.runtime_registry.get(id) == Some(&item.revision)
            }) || !sources
                .iter()
                .any(|source| source.id == *id && source.active)
            {
                return Err(denied());
            }
        }
        let lease = context.runtime_leases.get(tool).cloned();
        if capability
            .as_ref()
            .is_some_and(|id| lease.as_ref().is_none_or(|lease| lease.id != *id))
        {
            return Err(denied());
        }
        let mcp_servers = active_mcp_names(&catalog, &live.state.selection)
            .into_iter()
            .filter(|name| {
                context
                    .mcp_servers
                    .as_ref()
                    .is_some_and(|prior| prior.contains(name))
            })
            .collect();
        Ok(Some(RuntimeCallScope {
            live,
            mcp_servers,
            lease,
        }))
    }

    pub(super) fn runtime_command(
        &self,
        session: &Session,
        username: &str,
        context: &super::context_impl::StepContext,
        pins: &RunPins,
        tool: &str,
        args: &Value,
    ) -> Result<String, String> {
        let scope = self
            .runtime_authorization(session, username, context, pins, tool)?
            .ok_or_else(|| "runtime capability is not available in this step".to_string())?;
        let state = &scope.live.state;
        let pinned_catalog = pins.is_pinned().then(|| {
            scope
                .live
                .eligible_catalog(pins.runtime_sources.as_ref())
                .into_iter()
                .filter(|item| context.runtime_registry.get(&item.id) == Some(&item.revision))
                .collect::<Vec<_>>()
        });
        let catalog = pinned_catalog.as_deref().unwrap_or(&scope.live.catalog);
        let result = if tool == crate::runtime_capability_privacy::FIND_TOOL {
            crate::runtime_capability_tools::find(state, catalog, args)?
        } else {
            let result = crate::runtime_capability_tools::set(
                &self.store,
                username,
                &session.id,
                state,
                catalog,
                args,
                session.agent != "plan" && !pins.is_pinned(),
                Some(scope.live.stored_cap.as_deref()),
            )?;
            if result["revision"].as_i64() != Some(state.revision) {
                self.publish_event(
                    username,
                    "session.capabilities.changed",
                    serde_json::json!({"sessionId":session.id,"revision":result["revision"]}),
                );
            }
            result
        };
        Ok(result.to_string())
    }

    pub(super) fn runtime_mcp_scope(
        &self,
        session: &Session,
        username: &str,
        context: &StepContext,
        pins: &RunPins,
        tool: &str,
    ) -> Result<Option<RuntimeCallScope>, String> {
        let scope = self.runtime_authorization(session, username, context, pins, tool)?;
        if scope.as_ref().is_some_and(|scope| scope.lease.is_none()) {
            return Err("runtime capability offer changed; wait for the next step".to_string());
        }
        Ok(scope)
    }

    /// Final in-transport check. Never acquire ConfigStore or start a
    /// sandbox/connection here: reload may hold its write lock while waiting
    /// out this transport. The user directory is shared and the role map
    /// is restart-only; registry/policy/negotiated schema are independently
    /// checked by the lease holder in McpManager.
    fn still_selected(
        &self,
        session: &Session,
        username: &str,
        pins: &RunPins,
        scope: &RuntimeCallScope,
    ) -> Result<(), String> {
        let denied = || "runtime capability offer changed; wait for the next step".to_string();
        let lease = scope.lease.as_ref().ok_or_else(denied)?;
        let item = scope
            .live
            .catalog
            .iter()
            .find(|item| item.id == lease.id)
            .ok_or_else(denied)?;
        let selected = self
            .store
            .check_runtime_dispatch_state(&session.id, username, |state| {
                state.agent == session.agent
                    && state.selection.selection.active(&item.id)
                    && state.selection.selection.workspace_root
                        == scope.live.state.selection.workspace_root
                    && state
                        .mcp_servers
                        .as_ref()
                        .is_none_or(|names| names.contains(&item.name))
                    && pins
                        .mcp_servers
                        .as_ref()
                        .is_none_or(|names| names.contains(&item.name))
                    && self.app_config.active_user(username).is_some()
                    && self.app_config.permissions_for_user(username) == scope.live.permissions
            })
            .map_err(|_| denied())?;
        if !selected {
            return Err(denied());
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn runtime_mcp_call(
        &self,
        session: &Session,
        username: &str,
        spec: &crate::agents::AgentSpec,
        pins: &RunPins,
        scope: &RuntimeCallScope,
        tool: &str,
        args: &Value,
        cancel: &Arc<AtomicBool>,
    ) -> Result<String, String> {
        let lease = scope
            .lease
            .as_ref()
            .ok_or_else(|| "runtime capability is not available".to_string())?;
        let check = || self.still_selected(session, username, pins, scope);
        self.mcp.call_runtime(
            spec.id,
            tool,
            args,
            cancel,
            &scope.live.permissions,
            &crate::mcp::McpPrincipal {
                username: username.to_string(),
                session_id: Some(session.id.clone()),
            },
            &scope.mcp_servers,
            lease,
            false,
            &check,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn runtime_browser_call(
        &self,
        session: &Session,
        username: &str,
        spec: &crate::agents::AgentSpec,
        pins: &RunPins,
        scope: &RuntimeCallScope,
        tool: &str,
        args: &Value,
        cancel: &Arc<AtomicBool>,
        underlying_gate: &mut dyn FnMut(&str, &Value) -> Result<(), String>,
    ) -> Result<String, String> {
        let manager = self
            .browser
            .as_ref()
            .ok_or_else(|| crate::browser::BROWSER_GATE_ERROR.to_string())?;
        let check = || self.still_selected(session, username, pins, scope);
        if manager.runtime_backend_name().is_some() {
            let lease = scope
                .lease
                .as_ref()
                .ok_or_else(|| "runtime capability is not available".to_string())?;
            // The browser facade's generic rule is not a substitute for
            // the selected MCP tool's own ask/block/custom policy. Evaluate
            // that exact name and the normalized parameters the backend
            // will receive, then the final lease rechecks current approval.
            let normalized = crate::browser::tools::parse_browser_call(tool, args)?.arguments();
            underlying_gate(lease.gate_name(), &normalized)?;
            manager.call_runtime(
                tool,
                args,
                username,
                &session.id,
                spec.id,
                &scope.live.permissions,
                Some(&scope.mcp_servers),
                cancel,
                Some((lease, &check)),
            )
        } else {
            manager.call(
                tool,
                args,
                username,
                &session.id,
                spec.id,
                &scope.live.permissions,
                Some(&scope.mcp_servers),
                cancel,
            )
        }
    }
}
