//! A native opt-in dispatch lease binds the actual offered tool to one
//! registered server instance and exact negotiated schema/classification.
//! A same-instance reconnect with identical schema is permitted: this is
//! not a physical connection-generation pin. The final callback under the
//! selected transport mutex is the admission point; revocation before it
//! prevents RPC, revocation after admission cannot unsend an in-flight call.
//! No lease is persisted or shared.
use super::{McpManager, McpPrincipal, McpTool, Server};
use crate::runtime_capability::CapabilityId;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

const DENIED: &str = "runtime capability offer changed; wait for the next step";

#[derive(Clone)]
pub(crate) struct RuntimeMcpLease {
    server: Arc<Server>,
    pub(crate) id: CapabilityId,
    full_name: String,
    name: String,
    tool: String,
    owner: Option<String>,
    signature: [u8; 32],
    revision: i64,
}

pub(crate) type RuntimeMcpGuard<'a> = (&'a RuntimeMcpLease, &'a dyn Fn() -> Result<(), String>);

impl RuntimeMcpLease {
    pub(crate) fn gate_name(&self) -> &str {
        &self.full_name
    }

    /// Pinned runs can narrow their previously negotiated offer, never
    /// replace it with an equivalent-looking new server/schema instance.
    pub(crate) fn same_offer(&self, old: &Self) -> bool {
        Arc::ptr_eq(&self.server, &old.server)
            && self.signature == old.signature
            && self.full_name == old.full_name
            && self.owner == old.owner
            && self.revision == old.revision
    }
}

impl std::fmt::Debug for RuntimeMcpLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RuntimeMcpLease(<private>)")
    }
}

fn signature(tool: &McpTool) -> [u8; 32] {
    Sha256::digest(
        serde_json::to_vec(&(
            &tool.name,
            &tool.description,
            &tool.schema,
            &tool.annotations,
        ))
        .expect("serialize negotiated MCP tool"),
    )
    .into()
}

struct Target {
    server: Arc<Server>,
    name: String,
    tool: String,
    owner: Option<String>,
}

impl McpManager {
    /// Non-blocking lookup: in a call-held connection mutex, waiting on a
    /// manager write lock can deadlock with reload stopping that connection.
    /// A concurrent registry transition is unavailable until the next step.
    fn runtime_target(
        &self,
        agent: &str,
        principal: &McpPrincipal,
        permissions: &[String],
        names: &[String],
        full_name: &str,
    ) -> Option<Target> {
        let (encoded, tool) = super::parse_full_name(full_name)?;
        let (server, name, owner) =
            if let Some((owner, name)) = super::user_servers::parse_tool_id(&encoded) {
                if agent == "plan"
                    || owner != principal.username
                    || !*self.user_servers_enabled.try_read().ok()?
                {
                    return None;
                }
                let entries = self.user_servers.try_read().ok()?;
                let entry = entries.get(&(owner.clone(), name.clone()))?;
                if !entry.enabled {
                    return None;
                }
                (entry.server.clone(), name, Some(owner))
            } else {
                let allowed = self.allow.try_read().ok()?;
                if !allowed
                    .get(agent)
                    .is_some_and(|list| list.contains(&encoded))
                {
                    return None;
                }
                let server = self
                    .servers
                    .try_read()
                    .ok()?
                    .iter()
                    .find(|s| s.config.name == encoded)?
                    .clone();
                (server, encoded, None)
            };
        if !names.contains(&name) || !self.may_use(&server, permissions) || server.is_disabled() {
            return None;
        }
        Some(Target {
            server,
            name,
            tool,
            owner,
        })
    }

    fn runtime_policy_matches(
        &self,
        agent: &str,
        target: &Target,
        revision: i64,
        tool: &McpTool,
    ) -> bool {
        if target.owner.is_none()
            && (self
                .check_tool_callable(&target.name, &target.tool)
                .is_err()
                || !self.tool_offered(&target.name, &target.tool)
                || (agent == "plan"
                    && !self.plan_mcp_allowed(
                        &target.name,
                        &target.tool,
                        Some(tool.classification()),
                    )))
        {
            return false;
        }
        self.runtime_metadata_revision(agent, &target.server, target.owner.is_some())
            == Some(revision)
    }

    /// The offer path has already connected selected servers, so a lease is
    /// captured without further connection attempts. For a browser facade,
    /// the provider sees the native strict browser schema instead of the
    /// underlying MCP schema; capture the negotiated raw lease anyway.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn runtime_lease(
        &self,
        agent: &str,
        principal: &McpPrincipal,
        permissions: &[String],
        names: &[String],
        full_name: &str,
        expected: Option<&Value>,
        revision: i64,
    ) -> Option<RuntimeMcpLease> {
        let target = self.runtime_target(agent, principal, permissions, names, full_name)?;
        let tools = target.server.tools_selected(Some(principal));
        let tool = tools.iter().find(|tool| tool.name == target.tool)?;
        if !self.runtime_policy_matches(agent, &target, revision, tool) {
            return None;
        }
        if let Some(expected) = expected {
            let description = if target.owner.is_some() {
                format!("{} (user MCP server {})", tool.description, target.name)
            } else {
                format!("{} (MCP server {})", tool.description, target.name)
            };
            let actual = crate::mcp_policy_gate::scrubbed_tool_definition(
                &target.server.config,
                full_name,
                &description,
                &tool.schema,
            );
            if &actual != expected {
                return None;
            }
        }
        Some(RuntimeMcpLease {
            id: Self::capability_id_for_tool(&principal.username, full_name)?,
            full_name: full_name.to_string(),
            name: target.name,
            tool: target.tool,
            owner: target.owner,
            signature: signature(tool),
            server: target.server,
            revision,
        })
    }

    /// Final call path for leased tools. The callback must read only cheap
    /// owner/session policy, never a ConfigStore snapshot or network (reload
    /// holds that write lock while stopping old connection entries).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn call_runtime(
        &self,
        agent: &str,
        full_name: &str,
        arguments: &Value,
        cancel: &Arc<AtomicBool>,
        permissions: &[String],
        principal: &McpPrincipal,
        names: &[String],
        lease: &RuntimeMcpLease,
        browser_internal: bool,
        still_selected: &dyn Fn() -> Result<(), String>,
    ) -> Result<String, String> {
        let denied = || DENIED.to_string();
        if full_name != lease.full_name
            || (!browser_internal && crate::browser::is_browser_mcp_call_name(full_name))
        {
            return Err(denied());
        }
        let target = self
            .runtime_target(agent, principal, permissions, names, full_name)
            .ok_or_else(denied)?;
        if !Arc::ptr_eq(&target.server, &lease.server)
            || target.owner != lease.owner
            || target.name != lease.name
            || target.tool != lease.tool
        {
            return Err(denied());
        }
        still_selected()?;
        let headers =
            super::principal_headers(&target.server.config, &target.tool, Some(principal));
        let mut secrets = crate::mcp_policy_gate::server_secrets(&target.server.config);
        if let Some(headers) = &headers {
            secrets.push(headers.assertion.clone());
        }
        target
            .server
            .ensure_selected(self.timeout(), Some(principal))
            .map_err(|error| crate::mcp_policy_store::scrub_text(&error, &secrets))?;
        if target.owner.is_none() {
            self.sync_tool_policy(&target.name);
        }
        // This check runs with the selected entry's transport connection
        // locked; a replacement/reconnect cannot swap the tool under us.
        let check = |live: &McpTool| -> Result<(), String> {
            let current = self
                .runtime_target(agent, principal, permissions, names, full_name)
                .ok_or_else(denied)?;
            if !Arc::ptr_eq(&current.server, &lease.server)
                || signature(live) != lease.signature
                || !self.runtime_policy_matches(agent, &current, lease.revision, live)
            {
                return Err(denied());
            }
            still_selected()?;
            // Review/registry changes which occurred during the session
            // admission check must not slip through the earlier policy
            // read. Later revocations remain allowed to stop future RPCs,
            // not retroactively unsend an admitted one.
            let current = self
                .runtime_target(agent, principal, permissions, names, full_name)
                .ok_or_else(denied)?;
            if !Arc::ptr_eq(&current.server, &lease.server)
                || !self.runtime_policy_matches(agent, &current, lease.revision, live)
            {
                return Err(denied());
            }
            Ok(())
        };
        let result = target.server.call_selected_checked(
            &target.tool,
            arguments,
            cancel,
            self.timeout(),
            headers.as_ref(),
            Some(principal),
            Some(&check),
        );
        match result {
            Ok(text) => Ok(crate::mcp_policy_store::scrub_text(
                text.chars().take(32 * 1024).collect::<String>().as_str(),
                &secrets,
            )
            .chars()
            .take(32 * 1024)
            .collect()),
            Err(error) => Err(crate::mcp_policy_store::scrub_text(&error, &secrets)),
        }
    }
}

#[cfg(test)]
#[path = "runtime_dispatch_tests.rs"]
mod tests;
