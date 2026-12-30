//! Per-server MCP lifecycle (#77): trusted singleton connections and
//! per-session sandboxed stdio pool entries share the same backoff,
//! idle/stop and tool state machine.

use super::connection::{flatten_result, Connection, Transport};
use super::user_slots::{ConnectionSlot, OwnerSlots, CONNECTION_LIMIT_ERROR};
use super::{McpPrincipal, McpTool, PrincipalHeaders, SandboxUser};
type RuntimeToolGuard<'a> = &'a dyn Fn(&McpTool) -> Result<(), String>;
use crate::config::McpServerConfig;
use crate::sandbox::{is_sandbox_unavailable_error, Sandbox};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Backoff {
    attempts: u32,
    next_retry: Option<Instant>,
}

impl Backoff {
    /// Exponential backoff, capped at 30 s, after a failed start or call.
    fn record_failure(&mut self) {
        self.attempts = self.attempts.saturating_add(1);
        let shift = self.attempts.saturating_sub(1).min(6);
        let delay = Duration::from_millis(500u64 << shift).min(Duration::from_secs(30));
        self.next_retry = Some(Instant::now() + delay);
    }

    fn cooling_down(&self) -> bool {
        self.next_retry.is_some_and(|next| Instant::now() < next)
    }
}

fn effective_idle_ttl(config: &McpServerConfig) -> Option<u64> {
    config
        .idle_ttl_seconds
        .or_else(|| config.sandbox.then_some(3600))
}

/// A live connection plus the per-owner slot it holds (if any). The slot is
/// released exactly when this value is dropped (invalidate/stop/reap/replace),
/// so the owner's connection count always mirrors live transports.
struct LiveConnection {
    connection: Connection,
    _slot: Option<ConnectionSlot>,
}

impl Deref for LiveConnection {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        &self.connection
    }
}

impl DerefMut for LiveConnection {
    fn deref_mut(&mut self) -> &mut Connection {
        &mut self.connection
    }
}

#[derive(Default)]
struct Entry {
    needs_auth: AtomicBool,
    connection: Mutex<Option<LiveConnection>>,
    tools: Mutex<Vec<McpTool>>,
    events_cache: Mutex<Option<Arc<Vec<crate::mcp_events::EventType>>>>,
    events_unsupported: Mutex<Vec<String>>,
    events_fetch: Mutex<()>,
    warned: Mutex<bool>,
    backoff: Mutex<Backoff>,
    last_used_at: Mutex<Option<i64>>,
    stopped_at: Mutex<Option<i64>>,
}

struct EntrySnapshot {
    connected: bool,
    protocol_version: Option<String>,
    events_capable: bool,
    needs_auth: bool,
    cooling_down: bool,
    warned: bool,
    stopped: bool,
    last_used_at: Option<i64>,
    stopped_at: Option<i64>,
}

impl Entry {
    fn clear_events_cache(&self) {
        *self.events_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.events_unsupported
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    fn cached_events(&self) -> Option<Arc<Vec<crate::mcp_events::EventType>>> {
        self.events_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn unsupported_events(&self) -> Vec<String> {
        self.events_unsupported
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn is_connected(&self) -> bool {
        self.connection
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    fn snapshot(&self) -> EntrySnapshot {
        let (connected, protocol_version, events_capable) = {
            let guard = self.connection.lock().unwrap_or_else(|e| e.into_inner());
            match guard.as_ref() {
                Some(connection) => (
                    true,
                    Some(connection.protocol_version.clone()),
                    connection.events_capable,
                ),
                None => (false, None, false),
            }
        };
        let needs_auth = self.needs_auth.load(Ordering::Relaxed);
        let cooling_down = self
            .backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cooling_down();
        let warned = *self.warned.lock().unwrap_or_else(|e| e.into_inner());
        let stopped_at = *self.stopped_at.lock().unwrap_or_else(|e| e.into_inner());
        let last_used_at = *self.last_used_at.lock().unwrap_or_else(|e| e.into_inner());
        EntrySnapshot {
            connected,
            protocol_version,
            events_capable,
            needs_auth,
            cooling_down,
            warned,
            stopped: stopped_at.is_some(),
            last_used_at,
            stopped_at,
        }
    }

    fn invalidate(&self) {
        *self.connection.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.clear_events_cache();
        self.record_failure();
    }

    fn touch(&self) {
        *self.last_used_at.lock().unwrap_or_else(|e| e.into_inner()) = Some(crate::db::now_ms());
        *self.stopped_at.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn idle_expired(&self, ttl: Option<u64>) -> bool {
        let Some(ttl) = ttl.filter(|seconds| *seconds > 0) else {
            return false;
        };
        let last = *self.last_used_at.lock().unwrap_or_else(|e| e.into_inner());
        let Some(last) = last else {
            return false;
        };
        self.is_connected() && crate::db::now_ms() - last > (ttl as i64) * 1000
    }

    /// Stop the live connection deliberately (idle expiry or manual
    /// admin stop #79): unlike `invalidate`, no failure is recorded,
    /// so the next call restarts transparently without backoff.
    fn stop_connection(&self) {
        let had_connection = {
            let mut connection = self.connection.lock().unwrap_or_else(|e| e.into_inner());
            connection.take().is_some()
        };
        self.clear_events_cache();
        let mut stopped_at = self.stopped_at.lock().unwrap_or_else(|e| e.into_inner());
        // Idempotent stop: repeated enforcement/inventory reads after a stop
        // must not keep moving `stoppedAt` forward.
        if had_connection || stopped_at.is_none() {
            *stopped_at = Some(crate::db::now_ms());
        }
    }

    /// Legacy #58 disconnect: drop the connection and caches without
    /// stamping `stopped_at`, preserving byte-identical trusted toggle
    /// responses/inventory (the #79 idle/manual stop stamps separately).
    fn disconnect_legacy(&self) {
        *self.connection.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.clear_events_cache();
    }

    fn clear_tools(&self) {
        *self.tools.lock().unwrap_or_else(|e| e.into_inner()) = Vec::new();
    }

    fn reap_if_idle(&self, ttl: Option<u64>) -> bool {
        if self.idle_expired(ttl) {
            self.stop_connection();
            true
        } else {
            false
        }
    }

    fn record_failure(&self) {
        self.backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_failure();
    }

    /// Mark an HTTP 401/403 failure (#161): the server needs (upstream)
    /// authorization, so inventory reads `needs_auth` and cached tools are
    /// withdrawn until a later handshake succeeds (which clears the flag in
    /// `ensure`). Other errors leave the flag untouched.
    fn note_auth_failure(&self, error: &str) {
        if super::is_auth_failure(error) {
            self.needs_auth.store(true, Ordering::Relaxed);
            self.clear_tools();
        }
    }

    fn force_reset(&self) {
        self.needs_auth.store(false, Ordering::Relaxed);
        *self.backoff.lock().unwrap_or_else(|e| e.into_inner()) = Backoff::default();
        *self.warned.lock().unwrap_or_else(|e| e.into_inner()) = false;
        *self.connection.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.clear_tools();
        self.clear_events_cache();
    }

    fn ensure(
        &self,
        config: &McpServerConfig,
        events_enabled: bool,
        timeout: Duration,
        sandbox_user: Option<&SandboxUser>,
        slots: Option<&Arc<OwnerSlots>>,
    ) -> Result<(), String> {
        self.reap_if_idle(effective_idle_ttl(config));
        if self
            .backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cooling_down()
        {
            return Err(format!(
                "MCP server {} is cooling down after a failure",
                config.name
            ));
        }
        let mut connection = self.connection.lock().unwrap_or_else(|e| e.into_inner());
        if connection.is_some() {
            self.touch();
            return Ok(());
        }
        // Reserve the owner's connection slot BEFORE the transport starts:
        // concurrent connects (steps, probes, reconnects) can then never
        // exceed the cap. A failed start drops the slot again.
        let slot = match slots {
            Some(slots) => match slots.try_acquire() {
                Some(slot) => Some(slot),
                None => return Err(CONNECTION_LIMIT_ERROR.to_string()),
            },
            None => None,
        };
        match Connection::start(config, timeout, events_enabled, sandbox_user) {
            Ok((started, tools)) => {
                *self.tools.lock().unwrap_or_else(|e| e.into_inner()) = tools;
                *self.backoff.lock().unwrap_or_else(|e| e.into_inner()) = Backoff::default();
                self.needs_auth.store(false, Ordering::Relaxed);
                self.clear_events_cache();
                *connection = Some(LiveConnection {
                    connection: started,
                    _slot: slot,
                });
                self.touch();
                Ok(())
            }
            Err(error) => {
                drop(connection);
                self.note_auth_failure(&error);
                if !is_sandbox_unavailable_error(&error) {
                    self.record_failure();
                }
                let mut warned = self.warned.lock().unwrap_or_else(|e| e.into_inner());
                if !*warned {
                    *warned = true;
                    eprintln!("hans: MCP server {} unavailable: {error}", config.name);
                }
                Err(error)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn request_value(
        &self,
        config: &McpServerConfig,
        events_enabled: bool,
        method: &str,
        params: Value,
        cancel: &Arc<AtomicBool>,
        timeout: Duration,
        slots: Option<&Arc<OwnerSlots>>,
    ) -> Result<Value, String> {
        self.ensure(config, events_enabled, timeout, None, slots)?;
        let result = {
            let mut guard = self.connection.lock().unwrap_or_else(|e| e.into_inner());
            let connection = guard
                .as_mut()
                .ok_or_else(|| format!("MCP server {} is not running", config.name))?;
            connection.request(method, params, Some(cancel), None)
        };
        match result {
            Ok(value) => Ok(value),
            Err(error) => {
                self.note_auth_failure(&error);
                if error != "MCP call aborted" && !error.starts_with("MCP error:") {
                    self.invalidate();
                }
                Err(error)
            }
        }
    }

    fn call_live(
        &self,
        config: &McpServerConfig,
        tool: &str,
        arguments: &Value,
        cancel: &Arc<AtomicBool>,
        principal: Option<&PrincipalHeaders>,
        runtime_check: Option<RuntimeToolGuard<'_>>,
    ) -> Result<String, String> {
        self.touch();
        let result = {
            let mut guard = self.connection.lock().unwrap_or_else(|e| e.into_inner());
            let connection = guard
                .as_mut()
                .ok_or_else(|| format!("MCP server {} is not running", config.name))?;
            if let Some(check) = runtime_check {
                let current = self
                    .tools
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .find(|candidate| candidate.name == tool)
                    .cloned()
                    .ok_or_else(|| {
                        "runtime capability offer changed; wait for the next step".to_string()
                    })?;
                check(&current)?;
            }
            connection.request(
                "tools/call",
                json!({"name": tool, "arguments": arguments}),
                Some(cancel),
                principal,
            )
        };
        match result {
            Ok(value) => {
                let text = flatten_result(&value);
                // Upstream-auth failure reported as an `isError` result
                // (#161): the handshake was fine, but this server's tools
                // need a sign-in it does not have. Withdraw the tools and
                // mark `needs_auth`; the backoff retry in `ensure` re-probes
                // after sign-in and clears the flag on success. The caller
                // still receives this call's fixed error text verbatim.
                if super::auth_required_result(&value) {
                    self.needs_auth.store(true, Ordering::Relaxed);
                    self.clear_tools();
                    self.invalidate();
                }
                Ok(text)
            }
            Err(error) => {
                self.note_auth_failure(&error);
                if error != "MCP call aborted" {
                    self.invalidate();
                }
                Err(error)
            }
        }
    }
}

#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpServerInfo {
    pub name: String,
    pub protocol_version: Option<String>,
    pub events_capable: bool,
    pub permission: Option<String>,
    pub connected: bool,
    /// Deterministic runtime status: `disabled`, `ready`, `needs_auth`
    /// (last handshake or tool call failed 401/403, or a tool reported the
    /// fixed `needs_auth:` upstream-auth code, #62/#161), `backing-off`, `failed`
    /// (a previous start warned), `starting`, `stopped`, or
    /// `sandbox-unavailable` (#77 fail-closed sandboxed stdio).
    pub status: String,
    pub disabled: bool,
    /// Configured description for the sanitized inventory (#62); never a
    /// command, url or credential.
    pub description: Option<String>,
    /// Idle lifetime (#79): configured TTL seconds (None = exempt).
    pub idle_ttl_seconds: Option<u64>,
    /// Last interaction timestamp (ms), when known.
    pub last_used_at: Option<i64>,
    /// Last deliberate stop timestamp (manual or idle expiry), when known.
    pub stopped_at: Option<i64>,
    /// `"api"` for UI/API-created servers (#62/#80), absent for
    /// operator-file servers — inventory consumers use it to tell
    /// removable rows from operator-confined ones after reload.
    #[serde(rename = "managedBy", skip_serializing_if = "Option::is_none")]
    pub managed_by: Option<String>,
    /// Whether this entry opts into per-session sandboxed stdio (#77).
    pub sandbox: bool,
    /// Whether the sandboxed stdio process may create INET sockets (#77).
    pub sandbox_allow_network: bool,
}

fn entry_status(state: &EntrySnapshot) -> &'static str {
    if state.connected {
        "ready"
    } else if state.needs_auth {
        "needs_auth"
    } else if state.cooling_down {
        "backing-off"
    } else if state.warned {
        "failed"
    } else if state.stopped {
        "stopped"
    } else {
        "starting"
    }
}

pub(crate) struct Server {
    pub(crate) config: McpServerConfig,
    events_enabled: bool,
    /// Runtime-only disconnect (#58): reset on restart, never persisted.
    disabled: AtomicBool,
    sandbox: Option<Arc<Sandbox>>,
    sandbox_unavailable: AtomicBool,
    /// Per-owner live-connection budget (#103). `None` for operator servers,
    /// which are not subject to the user cap.
    slots: Option<Arc<OwnerSlots>>,
    singleton: Arc<Entry>,
    /// Sandboxed stdio pool (#77), keyed `session:<user>:<session_id>` or
    /// deterministic fallback `user:<username>` for admin/direct calls.
    entries: Mutex<BTreeMap<String, Arc<Entry>>>,
}

impl Server {
    pub(super) fn new(
        config: McpServerConfig,
        events_enabled: bool,
        sandbox: Option<Arc<Sandbox>>,
    ) -> Self {
        let unavailable = config.sandbox
            && sandbox
                .as_ref()
                .is_none_or(|sandbox| sandbox.confinement_problem().is_some());
        Self {
            config,
            events_enabled,
            disabled: AtomicBool::new(false),
            sandbox,
            sandbox_unavailable: AtomicBool::new(unavailable),
            slots: None,
            singleton: Arc::new(Entry::default()),
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    /// Attach the owner's connection budget (user-owned servers only).
    pub(super) fn with_slots(mut self, slots: Arc<OwnerSlots>) -> Self {
        self.slots = Some(slots);
        self
    }

    pub(super) fn is_sandboxed(&self) -> bool {
        self.config.sandbox
    }

    pub(super) fn is_disabled(&self) -> bool {
        self.disabled.load(Ordering::Relaxed)
    }

    pub(super) fn sandbox_unavailable(&self) -> bool {
        self.enforce_confinement()
    }

    fn fixed_unavailable_error(&self) -> String {
        format!("MCP server {} is sandbox-unavailable", self.config.name)
    }

    /// Throwaway probe handshake in the right mode: trusted servers use
    /// their normal transport; sandboxed stdio servers need a sandbox user
    /// and fail closed when confinement is unavailable.
    pub(super) fn probe(
        &self,
        timeout: Duration,
        principal: Option<&McpPrincipal>,
    ) -> Result<(Connection, Vec<McpTool>), String> {
        if !self.config.sandbox {
            return Connection::start(&self.config, timeout, self.events_enabled, None);
        }
        if self.enforce_confinement() {
            return Err(self.fixed_unavailable_error());
        }
        let user = self.sandbox_user(principal)?;
        match Connection::start(&self.config, timeout, self.events_enabled, Some(&user)) {
            Ok(result) => {
                // A concurrent unavailability transition may have run
                // stop_all before this probe's process was spawned; re-check
                // and drop the throwaway connection instead of returning it.
                if self.enforce_confinement() {
                    return Err(self.fixed_unavailable_error());
                }
                Ok(result)
            }
            Err(error) if is_sandbox_unavailable_error(&error) => {
                self.mark_sandbox_unavailable(&error);
                Err(self.fixed_unavailable_error())
            }
            Err(error) => Err(error),
        }
    }

    fn mark_sandbox_unavailable(&self, reason: &str) {
        if !self.sandbox_unavailable.swap(true, Ordering::Relaxed) {
            eprintln!(
                "hans: MCP server {} sandbox-unavailable: {reason}",
                self.config.name
            );
        }
        // Fail closed for the whole server: no previously pooled sandboxed
        // process may stay alive once confinement is reported unavailable.
        self.stop_all();
    }

    /// Re-check live confinement availability. When a previously usable
    /// sandbox became unavailable (e.g. helper removed/non-executable),
    /// persist the state and stop every existing pooled sandboxed process.
    fn enforce_confinement(&self) -> bool {
        if !self.config.sandbox {
            return false;
        }
        let problem = match &self.sandbox {
            Some(sandbox) => sandbox.confinement_problem(),
            None => Some("sandbox is not attached".to_string()),
        };
        if let Some(reason) = problem {
            self.mark_sandbox_unavailable(&reason);
            true
        } else if self.sandbox_unavailable.load(Ordering::Relaxed) {
            self.stop_all();
            true
        } else {
            false
        }
    }

    fn pool_key_for(&self, principal: Option<&McpPrincipal>) -> Result<String, String> {
        let Some(principal) = principal else {
            return Err(format!(
                "sandboxed MCP server {} requires an authenticated principal",
                self.config.name
            ));
        };
        let username = principal.username.trim();
        if username.is_empty() {
            return Err(format!(
                "sandboxed MCP server {} requires an authenticated principal",
                self.config.name
            ));
        }
        match principal.session_id.as_deref().filter(|id| !id.is_empty()) {
            Some(session_id) => Ok(format!("session:{username}:{session_id}")),
            None => Ok(format!("user:{username}")),
        }
    }

    fn entry_for(&self, principal: Option<&McpPrincipal>) -> Result<Arc<Entry>, String> {
        if !self.config.sandbox {
            return Ok(self.singleton.clone());
        }
        let key = self.pool_key_for(principal)?;
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        Ok(entries
            .entry(key)
            .or_insert_with(|| Arc::new(Entry::default()))
            .clone())
    }

    fn sandbox_user(&self, principal: Option<&McpPrincipal>) -> Result<SandboxUser, String> {
        let Some(principal) = principal.filter(|p| !p.username.trim().is_empty()) else {
            return Err(format!(
                "sandboxed MCP server {} requires an authenticated principal",
                self.config.name
            ));
        };
        let Some(sandbox) = &self.sandbox else {
            return Err(self.fixed_unavailable_error());
        };
        Ok(SandboxUser {
            sandbox: sandbox.clone(),
            username: principal.username.trim().to_string(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn info_from(
        &self,
        disabled: bool,
        unavailable: bool,
        protocol_version: Option<String>,
        events_capable: bool,
        connected: bool,
        status: &str,
        last_used_at: Option<i64>,
        stopped_at: Option<i64>,
    ) -> McpServerInfo {
        let (protocol_version, events_capable, connected) = if disabled || unavailable {
            (None, false, false)
        } else {
            (protocol_version, events_capable, connected)
        };
        McpServerInfo {
            name: self.config.name.clone(),
            protocol_version,
            events_capable,
            permission: self.config.permission.clone(),
            connected,
            status: if disabled {
                "disabled".to_string()
            } else if unavailable {
                "sandbox-unavailable".to_string()
            } else {
                status.to_string()
            },
            disabled,
            description: self.config.description.clone(),
            idle_ttl_seconds: effective_idle_ttl(&self.config),
            last_used_at,
            stopped_at,
            managed_by: self.config.managed_by.clone(),
            sandbox: self.config.sandbox,
            sandbox_allow_network: self.config.sandbox_allow_network,
        }
    }

    /// Snapshot of negotiated state without holding locks afterwards.
    pub(super) fn info(&self) -> McpServerInfo {
        let disabled = self.is_disabled();
        if !self.config.sandbox {
            let state = self.singleton.snapshot();
            let status = entry_status(&state);
            return self.info_from(
                disabled,
                false,
                state.protocol_version,
                state.events_capable,
                state.connected,
                status,
                state.last_used_at,
                state.stopped_at,
            );
        }
        let unavailable = self.sandbox_unavailable();
        let entries: Vec<Arc<Entry>> = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        let states: Vec<EntrySnapshot> = entries.iter().map(|entry| entry.snapshot()).collect();
        let connected_state = states.iter().find(|state| state.connected);
        let connected = connected_state.is_some();
        let protocol_version = connected_state.and_then(|state| state.protocol_version.clone());
        let events_capable = connected_state.is_some_and(|state| state.events_capable);
        let status = if connected {
            "ready"
        } else if states.iter().any(|state| state.needs_auth) {
            "needs_auth"
        } else if states.iter().any(|state| state.cooling_down) {
            "backing-off"
        } else if states.iter().any(|state| state.warned) {
            "failed"
        } else if states.iter().any(|state| state.stopped) {
            "stopped"
        } else {
            // An available sandboxed pool with no live entry yet is ready
            // to start lazily on the first session call.
            "ready"
        };
        let last_used_at = states.iter().filter_map(|state| state.last_used_at).max();
        let stopped_at = states.iter().filter_map(|state| state.stopped_at).max();
        self.info_from(
            disabled,
            unavailable,
            protocol_version,
            events_capable,
            connected,
            status,
            last_used_at,
            stopped_at,
        )
    }

    fn entry_info(&self, entry: &Entry) -> McpServerInfo {
        let disabled = self.is_disabled();
        let unavailable = self.sandbox_unavailable();
        let state = entry.snapshot();
        let status = entry_status(&state);
        self.info_from(
            disabled,
            unavailable,
            state.protocol_version,
            state.events_capable,
            state.connected,
            status,
            state.last_used_at,
            state.stopped_at,
        )
    }

    fn live_tool_list(&self) -> Vec<McpTool> {
        if !self.config.sandbox {
            return self
                .singleton
                .tools
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
        }
        let entries: Vec<Arc<Entry>> = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for entry in entries {
            if !entry.is_connected() {
                continue;
            }
            for tool in entry.tools.lock().unwrap_or_else(|e| e.into_inner()).iter() {
                if seen.insert(tool.name.clone()) {
                    out.push(tool.clone());
                }
            }
        }
        out
    }

    /// Tool (name, description) pairs for the sanitized inventory. Empty
    /// unless connected, so stale tools of a dead/disabled server never show.
    pub(super) fn tool_infos(&self) -> Vec<(String, String)> {
        if self.is_disabled() || !self.info().connected {
            return Vec::new();
        }
        self.live_tool_list()
            .into_iter()
            .map(|tool| (tool.name, tool.description))
            .collect()
    }

    /// Live tools of the current connection (empty unless connected).
    pub(crate) fn live_tools(&self) -> Vec<McpTool> {
        if self.is_disabled() || !self.info().connected {
            return Vec::new();
        }
        self.live_tool_list()
    }

    /// Tools of the selected sandbox entry (or the trusted singleton),
    /// without starting anything. Missing sandbox entry = empty (fail closed).
    pub(super) fn tools_selected(&self, principal: Option<&McpPrincipal>) -> Vec<McpTool> {
        if !self.config.sandbox {
            return self
                .singleton
                .tools
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
        }
        let Ok(key) = self.pool_key_for(principal) else {
            return Vec::new();
        };
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries
            .get(&key)
            .map(|entry| {
                entry
                    .tools
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
            })
            .unwrap_or_default()
    }

    /// Force a fresh handshake + `tools/list` (#63 refresh/reconnect):
    /// drops the connection (waiting out any in-flight RPC) and re-ensures.
    pub(super) fn force_reconnect(
        &self,
        timeout: Duration,
        principal: Option<&McpPrincipal>,
    ) -> Result<(), String> {
        self.disabled.store(false, Ordering::Relaxed);
        if !self.config.sandbox {
            self.singleton.force_reset();
            return self.ensure_selected(timeout, principal);
        }
        if self.enforce_confinement() {
            return Err(self.fixed_unavailable_error());
        }
        if let Some(principal) = principal {
            let entry = self.entry_for(Some(principal))?;
            entry.force_reset();
            return self.ensure_selected(timeout, Some(principal)).map(|_| ());
        }
        let old: Vec<Arc<Entry>> = {
            let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let values = entries.values().cloned().collect();
            entries.clear();
            values
        };
        for entry in old {
            entry.force_reset();
        }
        Ok(())
    }

    /// Runtime connect/disconnect (#58). Disabling sets the flag first, then
    /// takes the connection: an in-flight RPC holds the connection mutex, so
    /// taking it waits for that call to finish (documented semantics) and
    /// dropping the connection kills a stdio child. Backoff is kept on
    /// disable; enabling resets backoff/warned state and tries to reconnect,
    /// with any failure reflected in `info().status`, never as an error here.
    pub(super) fn set_enabled(&self, enabled: bool, timeout: Duration) -> McpServerInfo {
        if enabled {
            self.disabled.store(false, Ordering::Relaxed);
            self.singleton.needs_auth.store(false, Ordering::Relaxed);
            if self.config.sandbox {
                let _ = self.enforce_confinement();
            } else {
                *self
                    .singleton
                    .backoff
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Backoff::default();
                *self
                    .singleton
                    .warned
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = false;
                let _ = self.ensure_selected(timeout, None);
            }
        } else {
            self.disabled.store(true, Ordering::Relaxed);
            if self.config.sandbox {
                let old: Vec<Arc<Entry>> = {
                    let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
                    let values = entries.values().cloned().collect();
                    entries.clear();
                    values
                };
                for entry in old {
                    entry.stop_connection();
                    entry.clear_tools();
                }
            } else {
                self.singleton.disconnect_legacy();
                self.singleton.clear_tools();
            }
        }
        self.info()
    }

    pub(super) fn ensure_without_principal(&self, timeout: Duration) -> Result<(), String> {
        if self.is_disabled() {
            return Err(format!("MCP server {} is disconnected", self.config.name));
        }
        if self.config.sandbox {
            if self.enforce_confinement() {
                return Err(self.fixed_unavailable_error());
            }
            // Sandboxed stdio servers start lazily per authenticated session;
            // a context-free admin/inventory probe starts no trusted process.
            return Ok(());
        }
        self.singleton.ensure(
            &self.config,
            self.events_enabled,
            timeout,
            None,
            self.slots.as_ref(),
        )
    }

    pub(crate) fn ensure_selected(
        &self,
        timeout: Duration,
        principal: Option<&McpPrincipal>,
    ) -> Result<(), String> {
        if self.is_disabled() {
            return Err(format!("MCP server {} is disconnected", self.config.name));
        }
        if !self.config.sandbox {
            return self.singleton.ensure(
                &self.config,
                self.events_enabled,
                timeout,
                None,
                self.slots.as_ref(),
            );
        }
        if self.enforce_confinement() {
            return Err(self.fixed_unavailable_error());
        }
        let entry = self.entry_for(principal)?;
        let user = self.sandbox_user(principal)?;
        if let Err(error) = entry.ensure(
            &self.config,
            self.events_enabled,
            timeout,
            Some(&user),
            self.slots.as_ref(),
        ) {
            if is_sandbox_unavailable_error(&error) {
                self.mark_sandbox_unavailable(&error);
                return Err(self.fixed_unavailable_error());
            }
            return Err(error);
        }
        // Fail-closed race guard: if confinement became unavailable while
        // this entry was starting (another thread may already have run
        // stop_all before the connection was installed), stop every pooled
        // process again, including the one just installed.
        if self.enforce_confinement() {
            return Err(self.fixed_unavailable_error());
        }
        Ok(())
    }

    fn ensure_and_touch_selected(
        &self,
        timeout: Duration,
        principal: Option<&McpPrincipal>,
    ) -> Result<Arc<Entry>, String> {
        self.ensure_selected(timeout, principal)?;
        if !self.config.sandbox {
            return Ok(self.singleton.clone());
        }
        let key = self.pool_key_for(principal)?;
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries
            .get(&key)
            .cloned()
            .ok_or_else(|| format!("MCP server {} is not running", self.config.name))
    }

    pub(crate) fn call_selected(
        &self,
        tool: &str,
        arguments: &Value,
        cancel: &Arc<AtomicBool>,
        timeout: Duration,
        principal: Option<&PrincipalHeaders>,
        mcp_principal: Option<&McpPrincipal>,
    ) -> Result<String, String> {
        self.call_selected_checked(
            tool,
            arguments,
            cancel,
            timeout,
            principal,
            mcp_principal,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn call_selected_checked(
        &self,
        tool: &str,
        arguments: &Value,
        cancel: &Arc<AtomicBool>,
        timeout: Duration,
        principal: Option<&PrincipalHeaders>,
        mcp_principal: Option<&McpPrincipal>,
        runtime_check: Option<RuntimeToolGuard<'_>>,
    ) -> Result<String, String> {
        let entry = self.ensure_and_touch_selected(timeout, mcp_principal)?;
        entry.call_live(
            &self.config,
            tool,
            arguments,
            cancel,
            principal,
            runtime_check,
        )
    }

    /// One JSON-RPC request against the live trusted connection. Used for
    /// `events/list`; a failure invalidates the connection like `call` does.
    fn request_value(
        &self,
        method: &str,
        params: Value,
        cancel: &Arc<AtomicBool>,
        timeout: Duration,
    ) -> Result<Value, String> {
        if self.config.sandbox {
            return Err(format!(
                "MCP server {} offers no push events (stdio)",
                self.config.name
            ));
        }
        self.singleton.request_value(
            &self.config,
            self.events_enabled,
            method,
            params,
            cancel,
            timeout,
            self.slots.as_ref(),
        )
    }

    /// Paginated `events/list`, cached per connection until forced refresh.
    /// Single-flight: concurrent callers share one fetch (fetch lock held
    /// only across the fetch; cache lock is separate and brief).
    pub(super) fn list_events(
        &self,
        timeout: Duration,
        force: bool,
    ) -> Result<Vec<crate::mcp_events::EventType>, String> {
        Ok((*self.list_events_arc(timeout, force)?).clone())
    }

    pub(super) fn list_events_arc(
        &self,
        timeout: Duration,
        force: bool,
    ) -> Result<Arc<Vec<crate::mcp_events::EventType>>, String> {
        if self.config.sandbox {
            return Err(format!(
                "MCP server {} offers no push events (stdio)",
                self.config.name
            ));
        }
        if !force {
            if let Some(cached) = self.singleton.cached_events() {
                return Ok(cached);
            }
        }
        let _fetch = self
            .singleton
            .events_fetch
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !force {
            if let Some(cached) = self.singleton.cached_events() {
                return Ok(cached);
            }
        }
        self.ensure_selected(timeout, None)?;
        if !self.info().events_capable {
            return Err(format!(
                "MCP server {} offers no push events",
                self.config.name
            ));
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let mut all = Vec::new();
        let mut unsupported: Vec<String> = Vec::new();
        let mut cursor: Option<String> = None;
        let mut finished = false;
        for _ in 0..100 {
            let mut params = json!({});
            if let Some(cursor) = &cursor {
                params["cursor"] = json!(cursor);
            }
            let page = self.request_value("events/list", params, &cancel, timeout)?;
            let (mut types, mut skipped) = crate::mcp_events::parse_event_types_detailed(&page)?;
            unsupported.append(&mut skipped);
            all.append(&mut types);
            let next = page
                .get("nextCursor")
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty())
                .map(str::to_string);
            match next {
                None => {
                    finished = true;
                    break;
                }
                Some(next) if cursor.as_deref() == Some(next.as_str()) => {
                    return Err(format!(
                        "MCP server {} repeated an events/list cursor",
                        self.config.name
                    ))
                }
                Some(next) => cursor = Some(next),
            }
        }
        if !finished {
            return Err(format!(
                "MCP server {} exceeded 100 events/list pages",
                self.config.name
            ));
        }
        let shared = Arc::new(all);
        *self
            .singleton
            .events_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(shared.clone());
        *self
            .singleton
            .events_unsupported
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = unsupported;
        Ok(shared)
    }

    pub(super) fn unsupported_events(&self) -> Vec<String> {
        self.singleton.unsupported_events()
    }

    /// Clone the HTTP endpoint facts a listener thread needs, without holding
    /// the connection mutex across the long-lived stream.
    pub(super) fn stream_endpoint(
        &self,
        timeout: Duration,
    ) -> Result<crate::mcp_events::StreamEndpoint, String> {
        if self.config.sandbox {
            return Err(format!(
                "MCP server {} offers no push events (stdio)",
                self.config.name
            ));
        }
        self.ensure_selected(timeout, None)?;
        let guard = self
            .singleton
            .connection
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let connection = guard
            .as_ref()
            .ok_or_else(|| format!("MCP server {} is not running", self.config.name))?;
        if !connection.events_capable {
            return Err(format!(
                "MCP server {} offers no push events",
                self.config.name
            ));
        }
        match &connection.transport {
            Transport::Http { url, .. } => Ok(crate::mcp_events::StreamEndpoint {
                url: url.clone(),
                session_id: connection.session_id.clone(),
                protocol_version: connection.protocol_version.clone(),
            }),
            Transport::Stdio(_) => Err(format!(
                "MCP server {} offers no push events (stdio)",
                self.config.name
            )),
        }
    }

    pub(super) fn reap_if_idle(&self) {
        let ttl = effective_idle_ttl(&self.config);
        self.singleton.reap_if_idle(ttl);
        if !self.config.sandbox {
            return;
        }
        let entries: Vec<Arc<Entry>> = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for entry in entries {
            entry.reap_if_idle(ttl);
        }
    }

    /// Stop the trusted singleton (legacy #79) or every sandbox pool entry
    /// (context-free server-wide stop). `false` only when unknown handling
    /// is done by the manager; this always succeeds for a known server.
    pub(super) fn stop_all(&self) {
        if !self.config.sandbox {
            self.singleton.stop_connection();
            return;
        }
        let entries: Vec<Arc<Entry>> = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for entry in entries {
            entry.stop_connection();
        }
    }

    /// Stop one sandboxed pool entry identified by username + optional
    /// session id (None = deterministic fallback entry `user:<username>`).
    /// Returns the stopped entry's status snapshot, or None if absent.
    pub(super) fn stop_entry(
        &self,
        username: &str,
        session_id: Option<&str>,
    ) -> Option<McpServerInfo> {
        if !self.config.sandbox {
            return None;
        }
        let principal = McpPrincipal {
            username: username.to_string(),
            session_id: session_id.map(str::to_string),
        };
        let key = self.pool_key_for(Some(&principal)).ok()?;
        let entry = {
            let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            entries.get(&key).cloned()?
        };
        entry.stop_connection();
        Some(self.entry_info(&entry))
    }
}
