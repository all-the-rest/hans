//! Owner-aware runtime registry for user-owned MCP servers (issue #103).
//!
//! Operator servers stay global and name-keyed (`McpManager::server`). User
//! servers are keyed by `(owner, name)`, so two owners may use the same name.
//! Their tools get an owner-encoded server id (`mcp__u<hex owner>.<hex
//! name>__<tool>`) so a call resolves back to exactly one owner's server. A
//! foreign owner's id is indistinguishable from an unknown server: no
//! existence leak. `plan` gets no user server tools at all.

use super::{McpPrincipal, McpServerConfig, PREFIX};
use crate::mcp_policy_gate::scrubbed_tool_definition;
// Re-exported for the HTTP layer: the cap refusal is a fixed public string.
pub(crate) use super::user_slots::CONNECTION_LIMIT_ERROR;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

pub(crate) type UserKey = (String, String);

#[derive(Clone)]
pub(crate) struct UserServerEntry {
    pub(crate) server: Arc<super::Server>,
    pub(crate) enabled: bool,
}

/// Servers removed from the runtime registry whose connections are still
/// live. Dropping this stops them; callers that hold `CONFIG_WRITE_LOCK`
/// keep it until after the guard is dropped so `stop_all` (which waits for an
/// in-flight RPC on the connection mutex) cannot stall reload or other users.
pub(crate) struct RetiredServers(Vec<Arc<super::Server>>);

impl Drop for RetiredServers {
    fn drop(&mut self) {
        for server in self.0.drain(..) {
            server.stop_all();
        }
    }
}

/// Enforce the user-server invariant set at the registration boundary. Both
/// `add_user_server` and `reconcile_user_servers` run every config through
/// here, so no caller can smuggle an operator-only transport or policy field
/// into the runtime even if the persisted row was hand-edited.
fn normalize_user_config(mut config: McpServerConfig) -> McpServerConfig {
    config.hardened_egress = true;
    config.command = None;
    config.args.clear();
    config.env.clear();
    config.permission = None;
    config.principal_secret = None;
    config.sandbox = false;
    config.sandbox_env.clear();
    config.sandbox_allow_network = false;
    config.managed_by = None;
    config
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn dehex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let pair = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(pair, 16).ok()?);
    }
    Some(out)
}

/// Tool-name safe server id. Hex contains no `__` (the MCP separator), so the
/// existing `parse_full_name` keeps working unchanged.
pub(crate) fn tool_id(owner: &str, name: &str) -> String {
    format!("u{}.{}", hex(owner.as_bytes()), hex(name.as_bytes()))
}

pub(crate) fn parse_tool_id(id: &str) -> Option<(String, String)> {
    let body = id.strip_prefix('u')?;
    let (owner_hex, name_hex) = body.split_once('.')?;
    let owner = String::from_utf8(dehex(owner_hex)?).ok()?;
    let name = String::from_utf8(dehex(name_hex)?).ok()?;
    if !crate::config::valid_username(&owner)
        || name.is_empty()
        || name.len() > 64
        || !crate::config::valid_mcp_server_name(&name)
    {
        return None;
    }
    Some((owner, name))
}

impl super::McpManager {
    /// `(servers per user, concurrent connections per user, idle TTL seconds)`.
    /// The HTTP API reports these numbers and the runtime enforces the
    /// connection cap ([`super::user_slots`]); this is the one source for all
    /// three.
    pub(crate) fn user_server_quotas() -> (usize, usize, u64) {
        (
            crate::user_mcp_store::MAX_SERVERS_PER_USER,
            crate::user_mcp_store::MAX_CONCURRENT_PER_USER,
            crate::user_mcp_store::IDLE_TTL_SECONDS,
        )
    }

    /// The owner's shared connection budget, created on first use.
    fn owner_slots(&self, owner: &str) -> Arc<super::user_slots::OwnerSlots> {
        let mut slots = self
            .user_slots
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        slots
            .entry(owner.to_string())
            .or_insert_with(|| {
                super::user_slots::OwnerSlots::new(crate::user_mcp_store::MAX_CONCURRENT_PER_USER)
            })
            .clone()
    }

    /// Reserve one of the owner's live-connection slots, or `None` at the cap.
    pub(crate) fn user_connection_slot(
        &self,
        owner: &str,
    ) -> Option<super::user_slots::ConnectionSlot> {
        self.owner_slots(owner).try_acquire()
    }

    /// Live user-server connections for one owner (slots held right now).
    #[cfg(test)]
    pub(crate) fn user_connection_count(&self, owner: &str) -> usize {
        self.user_slots
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(owner)
            .map(|slots| slots.active())
            .unwrap_or(0)
    }

    pub(crate) fn user_servers_enabled(&self) -> bool {
        *self
            .user_servers_enabled
            .read()
            .unwrap_or_else(|error| error.into_inner())
    }

    /// Global admin kill switch. Disabling stops every live user connection
    /// immediately; enabling does not reconnect until the next step asks for
    /// the tools (config -> reconcile -> per-step re-resolution).
    #[cfg(test)]
    pub(crate) fn set_user_servers_enabled(&self, enabled: bool) {
        *self
            .user_servers_enabled
            .write()
            .unwrap_or_else(|error| error.into_inner()) = enabled;
        if !enabled {
            for entry in self
                .user_servers
                .read()
                .unwrap_or_else(|error| error.into_inner())
                .values()
            {
                entry.server.stop_all();
            }
        }
    }

    // Runtime mutators below (add/remove/set_enabled/kill switch) change only
    // EPHEMERAL in-memory state. The persisted `user_mcp_servers` rows are the
    // source of truth: a later `reconcile_user_servers` wins over any of these
    // calls, and sessions re-resolve the registry at their next step. Keep
    // them crate-visible so no external caller can confuse the two layers.
    //
    /// Register one user server in the runtime. The operator name space is
    /// reserved, so a user name colliding with an operator server is refused.
    /// No agent allowlist entry is added: ownership is the implicit allowlist.
    #[cfg(test)]
    pub(crate) fn add_user_server(
        &self,
        owner: &str,
        config: McpServerConfig,
        enabled: bool,
    ) -> Result<(), String> {
        if !self.user_servers_enabled() {
            return Err("user MCP servers are disabled".to_string());
        }
        if !crate::config::valid_username(owner) {
            return Err("invalid user MCP server owner".to_string());
        }
        if self.server(&config.name).is_some() {
            return Err("MCP server name is reserved by the operator".to_string());
        }
        let config = normalize_user_config(config);
        let key = (owner.to_string(), config.name.clone());
        let server = Arc::new(
            super::Server::new(config, self.events_enabled, self.sandbox.clone())
                .with_slots(self.owner_slots(owner)),
        );
        let mut slots = self
            .user_servers
            .write()
            .unwrap_or_else(|error| error.into_inner());
        if slots.contains_key(&key) {
            return Err("user MCP server already exists".to_string());
        }
        slots.insert(key, UserServerEntry { server, enabled });
        Ok(())
    }

    /// Remove one runtime entry WITHOUT stopping it: the returned guard stops
    /// the connection when dropped, so a caller holding the config write lock
    /// can release it first. `None` = unknown/foreign.
    pub(crate) fn take_user_server(&self, owner: &str, name: &str) -> Option<RetiredServers> {
        let entry = self
            .user_servers
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&(owner.to_string(), name.to_string()))?;
        Some(RetiredServers(vec![entry.server]))
    }

    #[cfg(test)]
    pub(crate) fn remove_user_server(&self, owner: &str, name: &str) -> bool {
        match self.take_user_server(owner, name) {
            Some(retired) => {
                drop(retired);
                true
            }
            None => false,
        }
    }

    /// Remove every runtime entry of one owner WITHOUT stopping it; dropping
    /// the guard stops the detached connections. A caller holding the config
    /// write lock takes them under the lock and drops the guard after release,
    /// so a concurrent enable that reconciles the persisted rows in between
    /// keeps its freshly registered entries.
    pub(crate) fn take_user_servers(&self, owner: &str) -> RetiredServers {
        let removed: Vec<UserServerEntry> = {
            let mut slots = self
                .user_servers
                .write()
                .unwrap_or_else(|error| error.into_inner());
            let keys: Vec<UserKey> = slots.keys().filter(|key| key.0 == owner).cloned().collect();
            keys.into_iter()
                .filter_map(|key| slots.remove(&key))
                .collect()
        };
        RetiredServers(removed.into_iter().map(|entry| entry.server).collect())
    }

    pub(crate) fn remove_user_servers(&self, owner: &str) -> usize {
        let retired = self.take_user_servers(owner);
        let count = retired.0.len();
        drop(retired);
        count
    }

    /// Global admin removal of every user server and its live connection.
    #[cfg(test)]
    pub(crate) fn remove_all_user_servers(&self) -> usize {
        let removed: Vec<UserServerEntry> = {
            let mut slots = self
                .user_servers
                .write()
                .unwrap_or_else(|error| error.into_inner());
            std::mem::take(&mut *slots).into_values().collect()
        };
        for entry in &removed {
            entry.server.stop_all();
        }
        removed.len()
    }

    #[cfg(test)]
    pub(crate) fn user_server_names(&self, owner: &str) -> Vec<String> {
        self.user_servers
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .filter(|(key, _)| key.0 == owner)
            .map(|(key, _)| key.1.clone())
            .collect()
    }

    pub(crate) fn user_server_info(
        &self,
        owner: &str,
        name: &str,
    ) -> Option<crate::mcp::McpServerInfo> {
        let server = self.user_server_for(owner, name)?;
        server.reap_if_idle();
        Some(server.info())
    }

    /// Internal: contains decrypted credentials, never serialize this.
    /// Used by owner-scoped `mcpServers` session validation.
    pub(crate) fn user_server_config(&self, owner: &str, name: &str) -> Option<McpServerConfig> {
        self.user_server_for(owner, name)
            .map(|server| server.config.clone())
    }

    pub(crate) fn user_server_for(&self, owner: &str, name: &str) -> Option<Arc<super::Server>> {
        self.user_servers
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .get(&(owner.to_string(), name.to_string()))
            .map(|entry| entry.server.clone())
    }

    /// Owner-scoped throwaway probe for `POST …/user-servers/:name/test`.
    /// Same bounded handshake as the operator route, but the lookup is
    /// `(owner, name)`: a foreign owner's name is exactly an unknown server.
    pub(crate) fn probe_user_server(
        &self,
        owner: &str,
        name: &str,
        principal: &McpPrincipal,
    ) -> Result<super::McpProbe, String> {
        let server = self
            .user_server_for(owner, name)
            .ok_or_else(|| format!("unknown MCP server: {name}"))?;
        // A probe opens a throwaway connection: it counts against the same
        // per-owner cap and releases the slot when the handshake is done.
        let _slot = self
            .user_connection_slot(owner)
            .ok_or_else(|| super::user_slots::CONNECTION_LIMIT_ERROR.to_string())?;
        let timeout = self.timeout().min(std::time::Duration::from_secs(30));
        let (connection, tools) = server.probe(timeout, Some(principal))?;
        Ok(super::McpProbe {
            protocol_version: connection.protocol_version.clone(),
            tools: tools.into_iter().map(|tool| tool.name).collect(),
        })
    }

    /// Owner-scoped real handshake retry for `POST …/reconnect`. Never touches
    /// another owner's entry; the fixed error class is returned on failure.
    /// The connection-cap refusal keeps its own class end-to-end (the HTTP
    /// layer answers its documented `409`); every other failure is classified.
    pub(crate) fn reconnect_user_server(
        &self,
        owner: &str,
        name: &str,
        principal: &McpPrincipal,
    ) -> Result<super::McpServerInfo, String> {
        let server = self
            .user_server_for(owner, name)
            .ok_or_else(|| format!("unknown MCP server: {name}"))?;
        match server.force_reconnect(self.timeout(), Some(principal)) {
            Ok(()) => Ok(server.info()),
            Err(error) if error == CONNECTION_LIMIT_ERROR => {
                Err(CONNECTION_LIMIT_ERROR.to_string())
            }
            Err(error) => Err(super::classify_probe_error(&error).to_string()),
        }
    }

    /// Owner-scoped manual stop for `POST …/stop`: drops the live connection
    /// now; the next call restarts transparently. `None` = unknown/foreign.
    pub(crate) fn stop_user_server(&self, owner: &str, name: &str) -> Option<super::McpServerInfo> {
        let server = self.user_server_for(owner, name)?;
        server.stop_all();
        Some(server.info())
    }

    fn user_server_enabled(&self, owner: &str, name: &str) -> bool {
        self.user_servers
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .get(&(owner.to_string(), name.to_string()))
            .is_some_and(|entry| entry.enabled)
    }

    /// Apply the persisted per-user rows to the runtime. Unchanged rows keep
    /// their `Arc` (and therefore their live connection). Changed rows start
    /// enabled — user servers need no tool approval. Retired entries are only
    /// REMOVED here; the returned [`RetiredServers`] stops their connections
    /// when dropped, so a caller holding the config write lock can drop the
    /// guard first and never stall reload/other writers behind an in-flight
    /// MCP call (up to `mcp.timeoutMs`). Sessions re-resolve this registry at
    /// their next step.
    pub(crate) fn reconcile_user_servers(
        &self,
        rows: Vec<(String, McpServerConfig, bool)>,
    ) -> RetiredServers {
        // Persisted rows are the source of truth, but they still pass through
        // the same invariant gate as an API create. Rows that collide with an
        // operator name are skipped so the operator namespace stays reserved
        // in both directions; such entries are retired below.
        let rows: Vec<(String, McpServerConfig, bool)> = rows
            .into_iter()
            .filter(|(owner, config, _)| {
                crate::config::valid_username(owner) && self.server(&config.name).is_none()
            })
            .map(|(owner, config, enabled)| (owner, normalize_user_config(config), enabled))
            .collect();
        let previous = self
            .user_servers
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let mut next: BTreeMap<UserKey, UserServerEntry> = BTreeMap::new();
        let mut retired = Vec::new();
        for ((owner, name), entry) in &previous {
            let wanted = rows.iter().find(|(candidate_owner, candidate, _)| {
                candidate_owner == owner && candidate.name == *name
            });
            if wanted.is_some_and(|(_, candidate, enabled)| {
                *enabled == entry.enabled
                    && super::reconcile::signature(candidate)
                        == super::reconcile::signature(&entry.server.config)
            }) {
                next.insert(
                    (owner.clone(), name.clone()),
                    UserServerEntry {
                        server: entry.server.clone(),
                        enabled: entry.enabled,
                    },
                );
            } else {
                retired.push(entry.server.clone());
            }
        }
        for (owner, config, enabled) in rows {
            let key = (owner.clone(), config.name.clone());
            if next.contains_key(&key) {
                continue;
            }
            let server = Arc::new(
                super::Server::new(config, self.events_enabled, self.sandbox.clone())
                    .with_slots(self.owner_slots(&owner)),
            );
            next.insert(key, UserServerEntry { server, enabled });
        }
        *self
            .user_servers
            .write()
            .unwrap_or_else(|error| error.into_inner()) = next;
        RetiredServers(retired)
    }
}

/// Tool definitions for the owner's own servers. Owner-implicit: there is no
/// `mcp.agents` entry and no tool approval step. `plan` sees nothing.
pub(crate) fn definitions(
    manager: &super::McpManager,
    agent: &str,
    permissions: &[String],
    session_servers: Option<&[String]>,
    principal: &McpPrincipal,
) -> Vec<Value> {
    if agent == "plan" || !manager.user_servers_enabled() {
        return Vec::new();
    }
    if !crate::config::valid_username(&principal.username) {
        return Vec::new();
    }
    let entries: Vec<(String, Arc<super::Server>)> = manager
        .user_servers
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .iter()
        .filter(|(key, entry)| key.0 == principal.username && entry.enabled)
        .map(|(key, entry)| (key.1.clone(), entry.server.clone()))
        .collect();
    let mut definitions = Vec::new();
    for (name, server) in entries {
        if let Some(selected) = session_servers {
            if !selected.iter().any(|candidate| candidate == &name) {
                continue;
            }
        }
        if server.is_disabled() {
            continue;
        }
        if !manager.may_use(&server, permissions) {
            continue;
        }
        if server
            .ensure_selected(manager.timeout(), Some(principal))
            .is_err()
        {
            continue;
        }
        let tools = server.tools_selected(Some(principal));
        for tool in tools.iter() {
            let full = format!(
                "{PREFIX}{}__{}",
                tool_id(&principal.username, &name),
                tool.name
            );
            definitions.push(scrubbed_tool_definition(
                &server.config,
                &full,
                &format!("{} (user MCP server {})", tool.description, name),
                &tool.schema,
            ));
        }
    }
    definitions
}

/// Call path for an owner-encoded tool id. A foreign owner is treated exactly
/// like an unknown server, so one user cannot probe another's inventory.
#[allow(clippy::too_many_arguments)]
pub(crate) fn call(
    manager: &super::McpManager,
    agent: &str,
    owner: &str,
    name: &str,
    tool: &str,
    arguments: &Value,
    cancel: &Arc<AtomicBool>,
    permissions: &[String],
    principal: Option<&McpPrincipal>,
    session_servers: Option<&[String]>,
) -> Result<String, String> {
    let unknown = || format!("unknown MCP server: {name}");
    if agent == "plan" || !manager.user_servers_enabled() {
        return Err(unknown());
    }
    let Some(principal) = principal else {
        return Err(unknown());
    };
    if principal.username != owner || !manager.user_server_enabled(owner, name) {
        return Err(unknown());
    }
    if let Some(selected) = session_servers {
        if !selected.iter().any(|candidate| candidate == name) {
            return Err(format!(
                "MCP server {name} is not selected for this session"
            ));
        }
    }
    let server = manager.user_server_for(owner, name).ok_or_else(unknown)?;
    if !manager.may_use(&server, permissions) {
        let required = server.config.permission.as_deref().unwrap_or("");
        return Err(format!("MCP server {name} requires permission {required}"));
    }
    if server.is_disabled() {
        return Err(format!("MCP server {name} is disconnected"));
    }
    let headers = super::principal_headers(&server.config, tool, Some(principal));
    // Build the scrub list BEFORE connecting: a transport failure from
    // `ensure_selected` can embed the full request URL (ureq Display).
    let mut secrets = crate::mcp_policy_gate::server_secrets(&server.config);
    if let Some(headers) = &headers {
        secrets.push(headers.assertion.clone());
    }
    if let Err(error) = server.ensure_selected(manager.timeout(), Some(principal)) {
        return Err(crate::mcp_policy_store::scrub_text(&error, &secrets));
    }
    let result = server.call_selected(
        tool,
        arguments,
        cancel,
        manager.timeout(),
        headers.as_ref(),
        Some(principal),
    );
    match result {
        Ok(text) => Ok(crate::mcp_policy_store::scrub_text(
            &text.chars().take(32 * 1024).collect::<String>(),
            &secrets,
        )),
        Err(error) => Err(crate::mcp_policy_store::scrub_text(&error, &secrets)),
    }
}

#[cfg(test)]
#[path = "user_servers_tests.rs"]
mod tests;
