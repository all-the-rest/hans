//! Metadata-only MCP catalog for runtime discovery. Never calls ensure,
//! connects a user server, reads full tool schemas into output or grants
//! access based on a remembered activation.
use super::{McpManager, Server};
use crate::mcp_policy_gate::server_secrets;
use crate::runtime_capability::{CapabilityId, CapabilityMetadata, Exposure};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;

fn metadata(
    server: &Server,
    own: bool,
    defaults: &BTreeMap<CapabilityId, Exposure>,
    approved_revisions: &[String],
) -> Result<CapabilityMetadata, String> {
    let name = &server.config.name;
    let prefix = if own { "mcp:user:" } else { "mcp:operator:" };
    let id = CapabilityId::parse(&format!("{prefix}{name}"))?;
    let description = crate::mcp_policy_store::scrub_text(
        server.config.description.as_deref().unwrap_or(name),
        &server_secrets(&server.config),
    )
    .chars()
    .filter(|character| !character.is_control())
    .take(128)
    .collect::<String>();
    let exposure = defaults.get(&id).copied().unwrap_or(Exposure::OnDemand);
    let digest = Sha256::digest(
        serde_json::to_vec(&(id.as_str(), &description, approved_revisions))
            .map_err(|error| error.to_string())?,
    );
    let mut revision = [0; 8];
    // Keep within the exact JSON integer range for client interoperability.
    revision[2..].copy_from_slice(&digest[..6]);
    let revision = i64::from_be_bytes(revision).max(1);
    Ok(CapabilityMetadata {
        id,
        name: name.clone(),
        description,
        exposure,
        revision,
    })
}

fn approved_revisions(store: &crate::db::Store, name: &str, agent: &str) -> Option<Vec<String>> {
    let rows = crate::mcp_policy_store::list_tools(store, name).ok()?;
    let mut approved: Vec<String> = rows
        .into_iter()
        .filter(|tool| tool.approved && !tool.pending && tool.enabled && tool.mode != "block")
        .filter(|tool| agent != "plan" || tool.approved_classification.as_deref() == Some("read"))
        .filter_map(|tool| serde_json::to_string(&(tool.tool, tool.mode, tool.fingerprint?)).ok())
        .collect();
    approved.sort();
    (!approved.is_empty()).then_some(approved)
}

impl McpManager {
    /// The current sanitized registry revision, independent of global
    /// exposure defaults. Used for final negotiated lease authorization.
    pub(super) fn runtime_metadata_revision(
        &self,
        agent: &str,
        server: &Server,
        own: bool,
    ) -> Option<i64> {
        // The negotiated lease caller already checks the specific tool's
        // live classification. Do not query Server::info/live_tools here:
        // the connection may be locked by the final lease guard.
        let revisions = if own {
            Vec::new()
        } else if let Some(attach) = self.tool_policy_attach_get() {
            if crate::mcp_policy_store::server_initialized(&attach.store, &server.config.name)
                .ok()?
            {
                approved_revisions(&attach.store, &server.config.name, agent)?
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        metadata(server, own, &BTreeMap::new(), &revisions)
            .ok()
            .map(|item| item.revision)
    }

    /// Resolve a model-facing MCP name to the typed owner-scoped capability
    /// identity without contacting any server.
    pub fn capability_id_for_tool(owner: &str, full_name: &str) -> Option<CapabilityId> {
        let (server, _) = super::parse_full_name(full_name)?;
        if let Some((tool_owner, name)) = super::user_servers::parse_tool_id(&server) {
            if tool_owner != owner {
                return None;
            }
            CapabilityId::parse(&format!("mcp:user:{name}")).ok()
        } else {
            CapabilityId::parse(&format!("mcp:operator:{server}")).ok()
        }
    }

    /// None means no known authorized read/approved tool for this server.
    /// An as-yet uninitialized general server may be discovered from its
    /// configured metadata, but all schemas still go through normal review.
    fn authorized_metadata_revisions(&self, agent: &str, server: &Server) -> Option<Vec<String>> {
        let name = &server.config.name;
        if let Some(attach) = self.tool_policy_attach_get() {
            let initialized =
                crate::mcp_policy_store::server_initialized(&attach.store, name).ok()?;
            if initialized {
                return approved_revisions(&attach.store, name, agent);
            }
        }
        // A plan agent must not discover an unknown server's write capability.
        if agent == "plan" {
            let any_read = server.live_tools().iter().any(|tool| {
                self.tool_offered(name, &tool.name)
                    && self.plan_mcp_allowed(name, &tool.name, Some(tool.classification()))
            });
            if !any_read {
                return None;
            }
        }
        Some(Vec::new())
    }

    /// Only metadata of the current owner, agent and hard cap. No discovery
    /// operation can open a connection. User-owned servers retain their
    /// existing owner-implicit policy and are never included for plan.
    pub fn capability_catalog(
        &self,
        agent: &str,
        owner: &str,
        permissions: &[String],
        hard_cap: Option<&[String]>,
        defaults: &BTreeMap<CapabilityId, Exposure>,
    ) -> Vec<CapabilityMetadata> {
        let selected = |name: &str| hard_cap.is_none_or(|cap| cap.iter().any(|item| item == name));
        let operator = self
            .servers
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let mut catalog = Vec::new();
        for server in operator {
            let name = &server.config.name;
            if !selected(name)
                || !self.allowed(agent, name)
                || !self.may_use(&server, permissions)
                || server.is_disabled()
            {
                continue;
            }
            let Some(revisions) = self.authorized_metadata_revisions(agent, &server) else {
                continue;
            };
            if let Ok(item) = metadata(&server, false, defaults, &revisions) {
                catalog.push(item);
            }
        }
        if agent != "plan" && self.user_servers_enabled() && crate::config::valid_username(owner) {
            let own: Vec<Arc<Server>> = self
                .user_servers
                .read()
                .unwrap_or_else(|error| error.into_inner())
                .iter()
                .filter(|(key, entry)| key.0 == owner && entry.enabled)
                .map(|(_, entry)| entry.server.clone())
                .collect();
            for server in own {
                if selected(&server.config.name)
                    && !server.is_disabled()
                    && self.may_use(&server, permissions)
                    && self.server(&server.config.name).is_none()
                {
                    if let Ok(item) = metadata(&server, true, defaults, &[]) {
                        catalog.push(item);
                    }
                }
            }
        }
        catalog.sort_by(|a, b| a.id.cmp(&b.id));
        catalog
    }
}

#[cfg(test)]
#[path = "capabilities_tests.rs"]
mod tests;
