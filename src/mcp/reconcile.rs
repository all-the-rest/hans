//! Config-file reconciler for MCP servers (issue #97, Phase 1).
//!
//! The operator file is the source of truth on reload. Servers whose full
//! configuration is byte-for-byte unchanged keep their existing `Arc` — and
//! therefore their live connection, toggle and backoff state. Added or
//! changed servers get a fresh connection that starts **disabled** (the same
//! fail-closed posture as an API-added server): a changed tool list stays
//! pending review under #63 until an admin connects and approves it. Removed
//! servers leave both tool offering and the call gate. No configuration value
//! or secret is logged or returned; only names are used internally.

use super::{McpManager, Server};
use crate::config::{McpConfig, McpServerConfig};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

pub(super) fn signature(config: &McpServerConfig) -> String {
    // Debug includes every field (including credentials) but never leaves
    // this function: it is only compared in memory, never logged or returned.
    format!("{config:?}")
}

impl McpManager {
    pub(crate) fn reconcile(&self, config: &McpConfig) {
        *self
            .timeout
            .write()
            .unwrap_or_else(|error| error.into_inner()) =
            Duration::from_millis(config.timeout_ms.max(1000));
        // `mcp.userServers.enabled` is hot-reloadable like the timeout; the
        // persisted per-user rows are reconciled separately from the store.
        *self
            .user_servers_enabled
            .write()
            .unwrap_or_else(|error| error.into_inner()) = config.user_servers_enabled;
        if !config.user_servers_enabled {
            for entry in self
                .user_servers
                .read()
                .unwrap_or_else(|error| error.into_inner())
                .values()
            {
                entry.server.stop_all();
            }
        }

        let previous = self
            .servers
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let mut next: Vec<Arc<Server>> = Vec::with_capacity(config.servers.len());
        let mut retired: Vec<Arc<Server>> = Vec::new();
        for server in &previous {
            let wanted = config
                .servers
                .iter()
                .find(|candidate| candidate.name == server.config.name);
            if wanted.is_some_and(|wanted| signature(wanted) == signature(&server.config)) {
                next.push(server.clone());
            } else {
                retired.push(server.clone());
            }
        }

        let mut seen = BTreeSet::new();
        let mut added = Vec::new();
        for wanted in &config.servers {
            if !seen.insert(wanted.name.as_str()) {
                continue;
            }
            if next.iter().any(|server| server.config.name == wanted.name) {
                continue;
            }
            let server = Arc::new(Server::new(
                wanted.clone(),
                self.events_enabled,
                self.sandbox.clone(),
            ));
            server.set_enabled(false, self.timeout());
            added.push(server.clone());
            next.push(server);
        }

        {
            let mut slots = self
                .servers
                .write()
                .unwrap_or_else(|error| error.into_inner());
            *slots = next;
        }
        {
            let mut allow = self
                .allow
                .write()
                .unwrap_or_else(|error| error.into_inner());
            *allow = config.agents.clone();
        }

        // Dropping the manager's Arc stops trusted singletons and every
        // sandboxed pool entry; an explicit stop also clears auth/backoff.
        let attach = self.tool_policy_attach_get();
        let configured: BTreeSet<&str> = config
            .servers
            .iter()
            .map(|server| server.name.as_str())
            .collect();
        for server in retired {
            let name = server.config.name.clone();
            server.stop_all();
            if let Some(attach) = &attach {
                if configured.contains(name.as_str()) {
                    // Changed configuration: keep the server row and force
                    // every tool back to pending/disabled. A bare row would
                    // let the next connect bootstrap-approve the new list.
                    seed_pending(&attach.store, &attach.owner, &name);
                } else {
                    let _ = crate::mcp_policy_store::delete_server(&attach.store, &name);
                }
            }
        }
        for server in added {
            if let Some(attach) = &attach {
                seed_pending(&attach.store, &attach.owner, &server.config.name);
            }
            self.sync_tool_policy(&server.config.name);
        }
    }
}

/// Seed the #63 server row and reset all of its tools to pending/disabled,
/// so a later connect never bootstrap-approves a changed tool list. If the
/// reset fails, still try to create the bare row (fail closed).
fn seed_pending(store: &crate::db::Store, owner: &str, name: &str) {
    if crate::mcp_policy_store::reset_tools(store, name, owner).is_err() {
        let _ = crate::mcp_policy_store::ensure_server_row(store, name, owner);
    }
}
