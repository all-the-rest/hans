//! Minimal MCP (Model Context Protocol) client for stdio and HTTP servers.
//!
//! MCP servers are configured by the operator and run as trusted helper
//! processes outside the per-user sandbox. That is a deliberate boundary: an
//! MCP tool can do more than `shell` inside a workspace, so agents only get the
//! servers listed for them and `plan` gets none by default.
//!
//! Stdio servers speak newline-delimited JSON-RPC 2.0; HTTP servers receive
//! JSON-RPC POSTs and may answer with JSON or SSE frames. Every configured
//! server is started with Hans and restarted with exponential backoff after a
//! failure. A broken server does not prevent Hans from starting; it only makes
//! its tools unavailable until the retry succeeds.

use crate::config::{McpConfig, McpServerConfig};
pub use crate::mcp_errors::{
    auth_required_result, classify_probe_error, is_auth_failure, AUTH_REQUIRED,
};

mod capabilities;
mod runtime_dispatch;
pub(crate) use runtime_dispatch::{RuntimeMcpGuard, RuntimeMcpLease};
mod connection;
mod reconcile;
mod server;
mod user_slots;
// Ephemeral registry mutators back the user-server HTTP routes; the persisted
// rows remain the source of truth and reconcile wins.
pub(crate) mod user_servers;

use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock};
use std::time::Duration;

pub use server::McpServerInfo;
use server::Server;

pub const PREFIX: &str = "mcp__";

/// Authenticated principal for one MCP call (#75): the Hans user (and
/// Hans session, when the call belongs to one) the call runs for.
/// Propagated to HTTP MCP servers as a signed assertion; stdio
/// servers never receive it (trusted operator processes by design).
#[derive(Clone, Debug)]
pub struct McpPrincipal {
    pub username: String,
    pub session_id: Option<String>,
}

/// Signed per-call assertion headers for one HTTP `tools/call` (#75).
#[derive(Clone, Debug)]
pub struct PrincipalHeaders {
    pub username: String,
    pub session_id: Option<String>,
    pub timestamp: u64,
    pub assertion: String,
}

/// Per-call sandbox context for a sandboxed stdio MCP spawn (#77):
/// the sandbox and the authenticated username whose workspace/UID is used.
#[derive(Clone)]
pub(crate) struct SandboxUser {
    pub sandbox: Arc<crate::sandbox::Sandbox>,
    pub username: String,
}

fn hmac_sha256_hex(key: &str, message: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut key_block = [0u8; 64];
    let key_bytes = key.as_bytes();
    if key_bytes.len() > 64 {
        let digest = Sha256::digest(key_bytes);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key_bytes.len()].copy_from_slice(key_bytes);
    }
    let inner: Vec<u8> = key_block
        .iter()
        .map(|byte| byte ^ 0x36)
        .chain(message.bytes())
        .collect();
    let inner_hash = Sha256::digest(&inner);
    let outer: Vec<u8> = key_block
        .iter()
        .map(|byte| byte ^ 0x5c)
        .chain(inner_hash.iter().copied())
        .collect();
    Sha256::digest(&outer)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn principal_payload(
    timestamp: u64,
    server: &str,
    tool: &str,
    username: &str,
    session_id: &str,
) -> String {
    format!("hans-mcp-principal-v1\n{timestamp}\n{server}\n{tool}\n{username}\n{session_id}")
}

/// Recompute the assertion Hans sends for a call (server-side verify
/// helper for HTTP MCP servers; also used by tests).
pub fn principal_assertion(
    secret: &str,
    timestamp: u64,
    server: &str,
    tool: &str,
    username: &str,
    session_id: &str,
) -> String {
    hmac_sha256_hex(
        secret,
        &principal_payload(timestamp, server, tool, username, session_id),
    )
}

/// Constant-time verification of a received assertion against the
/// operator secret. A forged, absent or mismatched assertion fails.
pub fn verify_principal_assertion(
    secret: &str,
    timestamp: u64,
    server: &str,
    tool: &str,
    username: &str,
    session_id: &str,
    assertion: &str,
) -> bool {
    let expected = principal_assertion(secret, timestamp, server, tool, username, session_id);
    let (expected, actual) = (expected.as_bytes(), assertion.as_bytes());
    if expected.len() != actual.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(actual) {
        diff |= a ^ b;
    }
    diff == 0
}

pub(crate) fn principal_headers(
    config: &McpServerConfig,
    tool: &str,
    principal: Option<&McpPrincipal>,
) -> Option<PrincipalHeaders> {
    let secret = config.principal_secret.as_deref()?;
    let principal = principal?;
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    let assertion = principal_assertion(
        secret,
        timestamp,
        &config.name,
        tool,
        &principal.username,
        principal.session_id.as_deref().unwrap_or(""),
    );
    Some(PrincipalHeaders {
        username: principal.username.clone(),
        session_id: principal.session_id.clone(),
        timestamp,
        assertion,
    })
}

#[derive(Clone, Debug)]
pub struct McpTool {
    pub server: String,
    pub name: String,
    pub description: String,
    pub schema: Value,
    /// Server-supplied `annotations` object (or `null`); the only input
    /// to classification (#63 honesty rule, see `mcp_policy_store`).
    pub annotations: Value,
}

impl McpTool {
    pub fn full_name(&self) -> String {
        format!("{PREFIX}{}__{}", self.server, self.name)
    }

    pub fn classification(&self) -> &'static str {
        crate::mcp_policy_store::classify(&self.annotations)
    }
}

// Transport, Connection, parse_tools and flatten_result live in
// `mcp/connection.rs` (ratchet split, no behaviour change).

pub fn parse_full_name(full: &str) -> Option<(String, String)> {
    let rest = full.strip_prefix(PREFIX)?;
    let (server, tool) = rest.split_once("__")?;
    if server.is_empty() || tool.is_empty() {
        return None;
    }
    Some((server.to_string(), tool.to_string()))
}

/// Result of a bounded probe handshake (#62 `…/:name/test`): negotiated
/// protocol version plus the discovered tool names (raw; callers sanitize).
#[derive(Clone, Debug)]
pub struct McpProbe {
    pub protocol_version: String,
    pub tools: Vec<String>,
}

pub struct McpManager {
    /// `Arc<Server>` entries behind a lock so the #62 admin routes can add
    /// and remove servers at runtime. Methods clone the `Arc` and release
    /// the lock before any network work, preserving the previous
    /// per-server concurrency semantics.
    servers: RwLock<Vec<Arc<Server>>>,
    allow: RwLock<BTreeMap<String, Vec<String>>>,
    /// User-owned servers (#103), keyed by `(owner, name)`. Same names for
    /// different owners are allowed; ownership is the implicit allowlist.
    user_servers: RwLock<BTreeMap<user_servers::UserKey, user_servers::UserServerEntry>>,
    /// Per-owner live-connection budgets (#103), shared by every runtime
    /// entry of one owner across reconciles so the cap cannot be reset by
    /// re-registering a server.
    user_slots: std::sync::Mutex<BTreeMap<String, Arc<user_slots::OwnerSlots>>>,
    /// `mcp.userServers.enabled` global kill switch; hot-reloadable (#97).
    user_servers_enabled: RwLock<bool>,
    /// Hot-reloadable (#97); read through `timeout()` so a reload can update
    /// it without touching the other runtime state.
    timeout: RwLock<Duration>,
    events_enabled: bool,
    /// Process sandbox attached by `App::create` for `sandbox: true` stdio
    /// servers (#77); absent in standalone/tests means fail-closed.
    sandbox: Option<Arc<crate::sandbox::Sandbox>>,
    /// Per-tool policy store (#63), attached by `App::create`; `None`
    /// keeps the legacy standalone-manager behaviour (no snapshot gate).
    pub(crate) tool_policy: RwLock<Option<crate::mcp_policy_gate::PolicyAttach>>,
}

impl McpManager {
    /// Legacy-compatible constructor: event negotiation is OFF, so HTTP
    /// servers see the byte-identical legacy handshake as before #48.
    /// Sandboxed stdio servers fail closed (`sandbox-unavailable`) here
    /// because no `Sandbox` is attached; use `with_sandbox` for those.
    pub fn new(config: &McpConfig) -> Self {
        Self::with_options(config, false, None)
    }

    /// `events_enabled` must mirror `automations.enabled`: only then do
    /// HTTP servers get the modern offer (with legacy retry on failure).
    pub fn with_events_enabled(config: &McpConfig, events_enabled: bool) -> Self {
        Self::with_options(config, events_enabled, None)
    }

    /// Full constructor used by `App::create` (#77): attaches the process
    /// sandbox so configured `sandbox: true` stdio servers can spawn
    /// per-session confined children lazily. Trusted servers keep their
    /// eager singleton startup exactly as before.
    pub fn with_sandbox(
        config: &McpConfig,
        events_enabled: bool,
        sandbox: Arc<crate::sandbox::Sandbox>,
    ) -> Self {
        Self::with_options(config, events_enabled, Some(sandbox))
    }

    fn with_options(
        config: &McpConfig,
        events_enabled: bool,
        sandbox: Option<Arc<crate::sandbox::Sandbox>>,
    ) -> Self {
        let timeout = Duration::from_millis(config.timeout_ms.max(1000));
        let servers: Vec<Arc<Server>> = config
            .servers
            .iter()
            .cloned()
            .map(|server| Arc::new(Server::new(server, events_enabled, sandbox.clone())))
            .collect();
        // Lifecycle per issue #9: trusted stdio/HTTP servers start with the
        // Hans process (a broken server is logged once and retried with
        // backoff, never preventing startup). Sandboxed stdio servers are
        // started lazily per `(server, session)` pool entry on first use so
        // startup never creates an unauthenticated confined process.
        for server in &servers {
            let _ = server.ensure_without_principal(timeout);
        }
        Self {
            servers: RwLock::new(servers),
            allow: RwLock::new(config.agents.clone()),
            user_servers: RwLock::new(BTreeMap::new()),
            user_slots: std::sync::Mutex::new(BTreeMap::new()),
            user_servers_enabled: RwLock::new(config.user_servers_enabled),
            timeout: RwLock::new(timeout),
            events_enabled,
            sandbox,
            tool_policy: RwLock::new(None),
        }
    }

    pub(crate) fn timeout(&self) -> Duration {
        *self
            .timeout
            .read()
            .unwrap_or_else(|error| error.into_inner())
    }

    pub fn events_enabled(&self) -> bool {
        self.events_enabled
    }

    pub fn empty() -> Self {
        Self {
            servers: RwLock::new(Vec::new()),
            allow: RwLock::new(BTreeMap::new()),
            user_servers: RwLock::new(BTreeMap::new()),
            user_slots: std::sync::Mutex::new(BTreeMap::new()),
            user_servers_enabled: RwLock::new(true),
            timeout: RwLock::new(Duration::from_secs(30)),
            events_enabled: false,
            sandbox: None,
            tool_policy: RwLock::new(None),
        }
    }

    fn allowed(&self, agent: &str, server: &str) -> bool {
        self.allow
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(agent)
            .is_some_and(|servers| servers.iter().any(|name| name == server))
    }

    pub(crate) fn server(&self, name: &str) -> Option<Arc<Server>> {
        self.servers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|server| server.config.name == name)
            .cloned()
    }

    /// Fail-closed role gate: a server without `permission` keeps the old
    /// behavior, while a gated server needs the exact permission or `"*"`.
    fn may_use(&self, server: &Server, permissions: &[String]) -> bool {
        match &server.config.permission {
            None => true,
            Some(required) => permissions
                .iter()
                .any(|granted| granted == "*" || granted == required),
        }
    }

    /// Tool definitions an agent may use. A server that is starting again
    /// after a failure is skipped until its backoff expires.
    ///
    /// Legacy signature preserved for trusted servers/tests: it passes no
    /// principal, so sandboxed stdio servers offer no tools (fail closed).
    pub fn tool_definitions(
        &self,
        agent: &str,
        permissions: &[String],
        session_servers: Option<&[String]>,
    ) -> Vec<Value> {
        self.tool_definitions_with_principal(agent, permissions, session_servers, None)
    }

    /// Tool definitions for one authenticated principal/session (#77):
    /// sandboxed stdio servers use the entry keyed by `(server, session_id)`
    /// and never share a process across sessions.
    pub fn tool_definitions_with_principal(
        &self,
        agent: &str,
        permissions: &[String],
        session_servers: Option<&[String]>,
        principal: Option<&McpPrincipal>,
    ) -> Vec<Value> {
        // An agent without an operator allowlist entry gets no operator
        // servers, but may still see its own user servers (#103).
        let names = self
            .allow
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(agent)
            .cloned()
            .unwrap_or_default();
        let mut definitions = Vec::new();
        for name in &names {
            if let Some(selected) = session_servers {
                if !selected.iter().any(|candidate| candidate == name) {
                    continue;
                }
            }
            let Some(server) = self.server(name) else {
                continue;
            };
            if !self.may_use(&server, permissions) || server.is_disabled() {
                continue;
            }
            if server.is_sandboxed() && principal.is_none() {
                continue;
            }
            if server.ensure_selected(self.timeout(), principal).is_err() {
                continue;
            }
            self.sync_tool_policy(name);
            let tools = server.tools_selected(principal);
            for tool in tools.iter() {
                if !self.tool_offered(name, &tool.name) {
                    continue;
                }
                if agent == "plan"
                    && !self.plan_mcp_allowed(name, &tool.name, Some(tool.classification()))
                {
                    continue;
                }
                definitions.push(crate::mcp_policy_gate::scrubbed_tool_definition(
                    &server.config,
                    &tool.full_name(),
                    &format!("{} (MCP server {})", tool.description, tool.server),
                    &tool.schema,
                ));
            }
        }
        // User-owned servers (#103) are owner-implicit: their tools appear for
        // the authenticated owner only, never for `plan`, with no approval.
        if let Some(principal) = principal {
            definitions.extend(user_servers::definitions(
                self,
                agent,
                permissions,
                session_servers,
                principal,
            ));
        }
        definitions
    }

    /// Model-facing call path. The shared browser surface owns every
    /// `browser_*` name, including when a server publishes one under an MCP
    /// full name: such a call is refused here with the fixed browser gate
    /// error before any permission or policy check can let it through.
    #[allow(clippy::too_many_arguments)]
    pub fn call(
        &self,
        agent: &str,
        full_name: &str,
        arguments: &Value,
        cancel: &Arc<AtomicBool>,
        permissions: &[String],
        principal: Option<&McpPrincipal>,
        session_servers: Option<&[String]>,
    ) -> Result<String, String> {
        if crate::browser::is_browser_mcp_call_name(full_name) {
            return Err(crate::browser::BROWSER_GATE_ERROR.to_string());
        }
        self.call_internal(
            agent,
            full_name,
            arguments,
            cancel,
            permissions,
            principal,
            session_servers,
        )
    }

    /// Internal path used only by [`crate::browser::BrowserManager`] for the
    /// `engine: "mcp"` backend. No agent tool maps to this method: a model can
    /// only reach `call`, so the browser surface stays behind its own gates.
    #[allow(clippy::too_many_arguments)]
    pub fn call_internal(
        &self,
        agent: &str,
        full_name: &str,
        arguments: &Value,
        cancel: &Arc<AtomicBool>,
        permissions: &[String],
        principal: Option<&McpPrincipal>,
        session_servers: Option<&[String]>,
    ) -> Result<String, String> {
        let (server_name, tool) = parse_full_name(full_name)
            .ok_or_else(|| format!("invalid MCP tool name: {full_name}"))?;
        // User servers are owner-encoded; a foreign owner's id is answered
        // like an unknown server so existence never leaks.
        if let Some((owner, name)) = user_servers::parse_tool_id(&server_name) {
            return user_servers::call(
                self,
                agent,
                &owner,
                &name,
                &tool,
                arguments,
                cancel,
                permissions,
                principal,
                session_servers,
            );
        }
        if !self.allowed(agent, &server_name) {
            return Err(format!(
                "MCP server {server_name} is not available to the {agent} agent"
            ));
        }
        let server = self
            .server(&server_name)
            .ok_or_else(|| format!("unknown MCP server: {server_name}"))?;
        if !self.may_use(&server, permissions) {
            let required = server.config.permission.as_deref().unwrap_or("");
            return Err(format!(
                "MCP server {server_name} requires permission {required}"
            ));
        }
        if let Some(selected) = session_servers {
            if !selected.iter().any(|candidate| candidate == &server_name) {
                return Err(format!(
                    "MCP server {server_name} is not selected for this session"
                ));
            }
        }
        if server.is_disabled() {
            return Err(format!("MCP server {server_name} is disconnected"));
        }
        if server.is_sandboxed() {
            // Start/validate the selected pool entry first so policy sync,
            // callable checks and plan classification see this entry's tools.
            server.ensure_selected(self.timeout(), principal)?;
        }
        self.sync_tool_policy(&server_name);
        self.check_tool_callable(&server_name, &tool)?;
        if agent == "plan" {
            let tools = if server.is_sandboxed() {
                server.tools_selected(principal)
            } else {
                self.live_tools_for_policy(&server_name)
            };
            let live = tools
                .iter()
                .find(|candidate| candidate.name == tool)
                .map(|candidate| candidate.classification().to_string());
            if !self.plan_mcp_allowed(&server_name, &tool, live.as_deref()) {
                return Err("MCP tool is not available to the plan agent".to_string());
            }
        }
        let headers = principal_headers(&server.config, &tool, principal);
        let result = server.call_selected(
            &tool,
            arguments,
            cancel,
            self.timeout(),
            headers.as_ref(),
            principal,
        );
        let mut secrets = crate::mcp_policy_gate::server_secrets(&server.config);
        if let Some(headers) = &headers {
            // The per-call assertion is credential material too: scrub
            // it (and the secret, via server_secrets) from anything
            // the server echoes back into model-visible text/logs.
            secrets.push(headers.assertion.clone());
        }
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

    pub fn server_names(&self) -> Vec<String> {
        self.servers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|server| server.config.name.clone())
            .collect()
    }

    /// Negotiated state for one server without forcing a reconnect.
    pub fn server_info(&self, name: &str) -> Option<McpServerInfo> {
        let server = self.server(name)?;
        server.reap_if_idle();
        Some(server.info())
    }

    /// Manually stop a server's live connection (#79 admin stop):
    /// trusted singletons stop their connection; sandboxed servers stop all
    /// currently pooled entries (legacy context-free API). The next call
    /// restarts transparently. `false` = unknown.
    pub fn stop_server(&self, name: &str) -> bool {
        let Some(server) = self.server(name) else {
            return false;
        };
        server.stop_all();
        true
    }

    /// Manual stop of one sandboxed pool entry identified by username and
    /// optional session id (#77; `None` = deterministic `user:<name>`
    /// fallback entry). Trusted servers stop their singleton regardless.
    /// `Err` = invalid identification; `Ok(None)` = unknown server/entry.
    pub fn stop_server_entry(
        &self,
        name: &str,
        username: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<Option<McpServerInfo>, String> {
        let Some(server) = self.server(name) else {
            return Ok(None);
        };
        if !server.is_sandboxed() {
            server.stop_all();
            return Ok(Some(server.info()));
        }
        let Some(username) = username.map(str::trim).filter(|value| !value.is_empty()) else {
            return Err("username is required to stop a sandboxed MCP entry".to_string());
        };
        if session_id.is_some_and(|id| id.is_empty() || id.chars().any(char::is_control)) {
            return Err("invalid session id".to_string());
        }
        Ok(server.stop_entry(username, session_id))
    }

    /// Reap every idle-expired connection (#79; called lazily from
    /// status reads and `ensure`, and available for server ticks). Includes
    /// user-owned servers: an idle user connection must release its
    /// per-owner slot even when nobody touches that owner's inventory.
    pub fn reap_idle_servers(&self) {
        let servers = self
            .servers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        for server in &servers {
            server.reap_if_idle();
        }
        let user_servers: Vec<Arc<Server>> = self
            .user_servers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|entry| entry.server.clone())
            .collect();
        for server in &user_servers {
            server.reap_if_idle();
        }
    }

    pub fn all_server_infos(&self) -> Vec<McpServerInfo> {
        self.reap_idle_servers();
        self.servers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|server| server.info())
            .collect()
    }

    /// Runtime configuration snapshot for one server (admin routes only;
    /// contains credentials — never serialize this into a response).
    pub fn server_config(&self, name: &str) -> Option<McpServerConfig> {
        self.server(name).map(|server| server.config.clone())
    }

    /// Register a newly created server (#62). It starts runtime-disabled
    /// (the #58 toggle state, reset on restart) and is not connected until
    /// an admin connects it; `agents` names receive the allowlist entry.
    pub fn add_server(
        &self,
        config: McpServerConfig,
        agents: &[&str],
    ) -> Result<McpServerInfo, String> {
        let name = config.name.clone();
        let server = Arc::new(Server::new(
            config,
            self.events_enabled,
            self.sandbox.clone(),
        ));
        server.set_enabled(false, self.timeout());
        {
            let mut servers = self.servers.write().unwrap_or_else(|e| e.into_inner());
            if servers.iter().any(|entry| entry.config.name == name) {
                return Err("MCP server already exists".to_string());
            }
            servers.push(server.clone());
        }
        {
            let mut allow = self.allow.write().unwrap_or_else(|e| e.into_inner());
            for agent in agents {
                let entry = allow.entry(agent.to_string()).or_default();
                if !entry.iter().any(|existing| existing == &name) {
                    entry.push(name.clone());
                }
            }
        }
        Ok(server.info())
    }

    /// Remove a server from the runtime registry and every agent allowlist
    /// (#62 delete). Dropping the last `Arc` disconnects/kills it.
    pub fn remove_server(&self, name: &str) -> bool {
        let removed = {
            let mut servers = self.servers.write().unwrap_or_else(|e| e.into_inner());
            let before = servers.len();
            servers.retain(|entry| entry.config.name != name);
            servers.len() != before
        };
        if removed {
            let mut allow = self.allow.write().unwrap_or_else(|e| e.into_inner());
            for list in allow.values_mut() {
                list.retain(|entry| entry != name);
            }
        }
        removed
    }

    /// Bounded temporary handshake (#62 test): `initialize` +
    /// `notifications/initialized` + `tools/list` against the configured
    /// server on a throwaway connection. Never touches the live
    /// connection, toggle, backoff or `needs_auth` state.
    pub fn probe_server(&self, name: &str) -> Result<McpProbe, String> {
        self.probe_server_with_principal(name, None)
    }

    /// Probe with a principal so an admin test of a sandboxed stdio server
    /// spawns a throwaway confined process under that user's workspace.
    pub fn probe_server_with_principal(
        &self,
        name: &str,
        principal: Option<&McpPrincipal>,
    ) -> Result<McpProbe, String> {
        let server = self
            .server(name)
            .ok_or_else(|| "MCP server not found".to_string())?;
        let timeout = self.timeout().min(Duration::from_secs(30));
        let (connection, tools) = server.probe(timeout, principal)?;
        Ok(McpProbe {
            protocol_version: connection.protocol_version.clone(),
            tools: tools.into_iter().map(|tool| tool.name).collect(),
        })
    }

    /// Reconnect (#62): clear runtime failure state, enable, and retry the
    /// real handshake. On failure the fixed class (`authentication_failed`
    /// / `timeout` / `unavailable`) is returned and `needs_auth` reflects
    /// an auth failure in the inventory.
    pub fn reconnect_server(&self, name: &str) -> Result<McpServerInfo, String> {
        self.reconnect_server_with_principal(name, None)
    }

    /// Reconnect with a principal: for sandboxed servers this targets the
    /// selected pool entry (admin fallback is username-scoped).
    pub fn reconnect_server_with_principal(
        &self,
        name: &str,
        principal: Option<&McpPrincipal>,
    ) -> Result<McpServerInfo, String> {
        let server = self
            .server(name)
            .ok_or_else(|| "MCP server not found".to_string())?;
        match server.force_reconnect(self.timeout(), principal) {
            Ok(()) => {
                self.sync_tool_policy(name);
                Ok(server.info())
            }
            Err(error) => Err(classify_probe_error(&error).to_string()),
        }
    }

    /// Attempt to (re)start one server and report its negotiated state.
    pub fn ensure_server(&self, name: &str) -> Result<McpServerInfo, String> {
        let server = self
            .server(name)
            .ok_or_else(|| format!("unknown MCP server: {name}"))?;
        server.ensure_without_principal(self.timeout())?;
        self.sync_tool_policy(name);
        Ok(server.info())
    }

    /// Runtime connect/disconnect (#58). Unknown names are the only error;
    /// a failed reconnect after enabling is reported via `status`.
    pub fn set_enabled(&self, name: &str, enabled: bool) -> Result<McpServerInfo, String> {
        let server = self
            .server(name)
            .ok_or_else(|| "MCP server not found".to_string())?;
        let info = server.set_enabled(enabled, self.timeout());
        if enabled {
            self.sync_tool_policy(name);
        }
        Ok(info)
    }

    /// Sanitized (name, description) tool pairs for the inventory endpoint.
    pub fn server_tool_infos(&self, name: &str) -> Vec<(String, String)> {
        self.server(name)
            .map(|server| server.tool_infos())
            .unwrap_or_default()
    }

    /// Configured agent ids whose allowlist includes this server.
    pub fn agents_for_server(&self, name: &str) -> Vec<String> {
        self.allow
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, servers)| servers.iter().any(|server| server == name))
            .map(|(agent, _)| agent.clone())
            .collect()
    }

    /// Whether the role permissions pass this server's permission gate.
    /// `None` means the server does not exist.
    pub fn permission_allows(&self, name: &str, permissions: &[String]) -> Option<bool> {
        self.server(name)
            .map(|server| self.may_use(&server, permissions))
    }

    /// Pure allowlist + permission check (no network): `None` = unknown server.
    pub fn can_access(
        &self,
        agent: &str,
        server_name: &str,
        permissions: &[String],
    ) -> Option<bool> {
        let server = self.server(server_name)?;
        Some(self.allowed(agent, server_name) && self.may_use(&server, permissions))
    }

    /// Whether any configured agent has this server in its allowlist. The
    /// agent-less HTTP discovery endpoint uses this as its fail-closed gate.
    pub fn allowlisted_for_any_agent(&self, name: &str) -> bool {
        self.allow
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|servers| servers.iter().any(|server| server == name))
    }

    /// Cached (or freshly listed) event types for a capable server. Never
    /// calls `events/list` on a server that did not negotiate the extension.
    pub fn list_events(
        &self,
        name: &str,
        force: bool,
    ) -> Result<Vec<crate::mcp_events::EventType>, String> {
        let server = self
            .server(name)
            .ok_or_else(|| format!("unknown MCP server: {name}"))?;
        server.list_events(self.timeout(), force)
    }

    pub fn list_events_arc(
        &self,
        name: &str,
        force: bool,
    ) -> Result<Arc<Vec<crate::mcp_events::EventType>>, String> {
        let server = self
            .server(name)
            .ok_or_else(|| format!("unknown MCP server: {name}"))?;
        server.list_events_arc(self.timeout(), force)
    }

    /// Current payload schema for one event, freshly listed (`force`).
    /// Fail-closed: absent event, unsupported schema, or a server that
    /// offers no events all error — callers must not dispatch unvalidated.
    pub fn payload_schema_for(&self, server_name: &str, event: &str) -> Result<Value, String> {
        if !self.events_enabled {
            return Err(format!(
                "MCP server {server_name} offers no push events (events disabled)"
            ));
        }
        let server = self
            .server(server_name)
            .ok_or_else(|| format!("unknown MCP server: {server_name}"))?;
        server.ensure_without_principal(self.timeout())?;
        if !server.info().events_capable {
            return Err(format!("MCP server {server_name} offers no push events"));
        }
        let types = server.list_events_arc(self.timeout(), true)?;
        if let Some(found) = types.iter().find(|candidate| candidate.name == event) {
            return Ok(found.payload_schema.clone());
        }
        if server.unsupported_events().iter().any(|name| name == event) {
            return Err(format!(
                "event {event} on MCP server {server_name} has an unsupported schema"
            ));
        }
        Err(format!(
            "event {event} on MCP server {server_name} is no longer available"
        ))
    }

    /// Endpoint facts for one listener thread; does not hold any lock.
    pub fn stream_endpoint(&self, name: &str) -> Result<crate::mcp_events::StreamEndpoint, String> {
        let server = self
            .server(name)
            .ok_or_else(|| format!("unknown MCP server: {name}"))?;
        server.stream_endpoint(self.timeout())
    }

    /// Fail-closed validation for an `event` automation trigger: the server
    /// must exist, be allowlisted for the session's agent, pass the owner's
    /// permission gate, offer push events, and the trigger args must match
    /// the event's input schema (strict subset, fail-closed).
    pub fn validate_event_trigger(
        &self,
        agent: &str,
        permissions: &[String],
        server_name: &str,
        event: &str,
        args: &Value,
    ) -> Result<crate::mcp_events::EventType, String> {
        let server = self
            .server(server_name)
            .ok_or_else(|| format!("unknown MCP server: {server_name}"))?;
        if !self.allowed(agent, server_name) {
            return Err(format!(
                "MCP server {server_name} is not available to the {agent} agent"
            ));
        }
        if !self.may_use(&server, permissions) {
            let required = server.config.permission.as_deref().unwrap_or("");
            return Err(format!(
                "MCP server {server_name} requires permission {required}"
            ));
        }
        server.ensure_without_principal(self.timeout())?;
        if !server.info().events_capable {
            return Err(format!("MCP server {server_name} offers no push events"));
        }
        if !self.events_enabled {
            return Err(format!(
                "MCP server {server_name} offers no push events (events disabled)"
            ));
        }
        let types = server.list_events(self.timeout(), false)?;
        let found = match types.into_iter().find(|candidate| candidate.name == event) {
            Some(found) => found,
            None => {
                if server.unsupported_events().iter().any(|name| name == event) {
                    return Err(format!(
                        "event {event} on MCP server {server_name} has an unsupported schema"
                    ));
                }
                return Err(format!("MCP server {server_name} has no event {event}"));
            }
        };
        if !found.delivery.iter().any(|kind| kind == "push") {
            return Err(format!(
                "event {event} on MCP server {server_name} does not offer push delivery"
            ));
        }
        crate::mcp_events::validate_schema(args, &found.input_schema).map_err(|error| {
            format!("event args do not match the inputSchema of {event}: {error}")
        })?;
        Ok(found)
    }
}

pub use crate::mcp_echo::echo_server;

#[cfg(test)]
#[path = "mcp_tests.rs"]
mod tests;
