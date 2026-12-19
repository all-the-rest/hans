//! Shared browser tool manager (#88/#91).
//!
//! One strict tool surface, two backends. The manager owns the per-session
//! context state, the readiness barrier, idle reaping and the concurrency
//! caps; the CDP and MCP backends only implement how a validated call reaches
//! a page. Every call passes the same gates, cap and untrusted-data formatter.

use super::actions::parse_action;
use super::config::role_can_use_browser;
use super::control::BrowserControl;
use super::engine::{
    format_ax_tree, Context, EngineState, ProfileSource, ResolvedProfile, SandboxProfileSource,
    DEFAULT_ENGINE_WAIT,
};
use super::frames::SCRUB_SCRIPT;
use super::tools::{
    finalize_browser_error, finalize_browser_output, is_browser_surface_name, is_browser_tool,
    parse_browser_call, validate_result_url, BrowserCall,
};
use crate::browser_sandbox::{BrowserProfiles, BROWSER_UNAVAILABLE_PREFIX};
use crate::config::BrowserEngine;
use crate::mcp::McpPrincipal;
use base64::Engine;
use serde_json::{json, Value};
use std::collections::{btree_map::Entry, BTreeMap};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Fixed errors: no page data, URL, argument or backend detail reaches the
/// model through a failure path.
pub const BROWSER_GATE_ERROR: &str = "browser tools are unavailable (disabled, not permitted, plan agent, or network access disabled)";
pub const BROWSER_START_ERROR: &str = "browser engine is unavailable (start failed or unsupported)";
pub const BROWSER_BUSY_ERROR: &str = "browser is busy (concurrency limit reached)";
pub const BROWSER_TAB_ERROR: &str = "unknown or stale tabID for this session";

const CDP_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_RESULT_URLS: usize = 64;

pub type BrowserHook = Arc<dyn Fn(&str, &Value) -> Result<String, String> + Send + Sync>;
pub type RateLimitHook = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;
/// Authoritative `(owner, session)` existence check used at context install.
pub type SessionExists = dyn Fn(&str, &str) -> bool + Send + Sync;

type Key = (String, String);

struct Inner {
    /// Contexts are keyed by the authenticated `(username, session_id)`.
    /// Each is behind its own lock so CDP I/O never holds the map lock; lock
    /// order is always `inner` → context, never the reverse. `inner` is never
    /// held across a `source.*` call: those take `BrowserProfiles`' lifecycle
    /// and per-owner locks, so the cross-component order is
    /// drive → source (lifecycle → owner) and drive → `inner`, never the
    /// reverse. `forget_session` takes only `inner`; session deletion no
    /// longer holds the browser lifecycle guard.
    contexts: BTreeMap<Key, Arc<Mutex<Context>>>,
    /// In-flight calls only. Context counts are derived from `contexts` and
    /// are deliberately never mixed into these counters: a reaper tick or a
    /// session deletion must not erase live reservations.
    in_flight_per_user: BTreeMap<String, usize>,
    in_flight_global: usize,
    /// Forget epoch per session key, bumped by [`BrowserManager::forget_session`]
    /// while drives are in flight. A start carries the epoch it saw when it
    /// reserved and refuses to install its context after a bump, so a session
    /// deletion cannot be undone by a concurrent start. That closes a delete
    /// racing an already-reserved start; a start that reserves *after* the
    /// bump is closed by the session-existence check at install (a deleted
    /// session row is authoritative, while a failed deletion leaves the
    /// session usable). Entries are pruned when the owner's in-flight count
    /// drains.
    forgotten: BTreeMap<Key, u64>,
    next_forget: u64,
    /// Monotonic per-owner generation, bumped by [`BrowserManager::remove_user`]
    /// under the drive lock. A start carries the generation it saw at
    /// reservation and refuses to install afterwards, so a call already
    /// waiting on the drive lock cannot recreate the profile the deletion just
    /// removed.
    owner_generations: BTreeMap<String, u64>,
    /// One drive lock per owner. Sessions of the same user share the single
    /// browser profile/process (#105), so their CDP calls are serialized:
    /// two sessions never drive that profile in parallel. Locks are only
    /// taken outside `inner`.
    owner_drive_locks: BTreeMap<String, Arc<Mutex<()>>>,
}

/// What a start saw under `inner` when it reserved its in-flight slot. Both
/// values are re-checked at install: a session deletion bumps the forget
/// epoch, an owner profile deletion bumps the owner generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reservation {
    forget_epoch: u64,
    owner_generation: u64,
}

impl Inner {
    /// Whether a reserved start may install its context. `session_exists` is
    /// read from the store by the caller outside this lock. A tombstone with
    /// the reservation's own epoch still means the start reserved after the
    /// session was dropped, so existence is the authority there; a differing
    /// epoch means the drop happened during the start.
    fn install_allowed(&self, key: &Key, reservation: Reservation, session_exists: bool) -> bool {
        session_exists
            && self.forgotten.get(key).copied().unwrap_or(0) == reservation.forget_epoch
            && self.owner_generations.get(&key.0).copied().unwrap_or(0)
                == reservation.owner_generation
    }
}

fn lock(inner: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    inner.lock().unwrap_or_else(|error| error.into_inner())
}

fn lock_context(context: &Arc<Mutex<Context>>) -> MutexGuard<'_, Context> {
    context.lock().unwrap_or_else(|error| error.into_inner())
}

pub struct BrowserManager {
    config: Arc<crate::config::Config>,
    mcp: Arc<crate::mcp::McpManager>,
    source: Arc<dyn ProfileSource>,
    secrets: Vec<String>,
    inner: Mutex<Inner>,
    wait: Duration,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// Optional #92 owner-control guard. Tests using a fake profile source
    /// deliberately leave it unset so #91 semantics and tests stay
    /// unchanged; production sets it in `App::create`.
    control: Option<Arc<BrowserControl>>,
    /// Authoritative session-existence check read at install, outside every
    /// browser lock (it queries the store). Unset in tests that use a fake
    /// source, where the forget epoch alone applies.
    session_exists: Option<Arc<SessionExists>>,
}

/// One bounded, scrubbed JPEG still produced by the engine (#92).
#[derive(Clone, Debug)]
pub struct CapturedFrame {
    pub jpeg: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub tab_id: String,
}

impl BrowserManager {
    /// Production constructor. The only profile source is the #90 registry;
    /// there is deliberately no runtime switch to skip its fail-closed gates.
    pub fn new(
        config: Arc<crate::config::Config>,
        mcp: Arc<crate::mcp::McpManager>,
        profiles: Arc<BrowserProfiles>,
    ) -> Self {
        Self::from_source(config, mcp, Arc::new(SandboxProfileSource { profiles }))
    }

    fn from_source(
        config: Arc<crate::config::Config>,
        mcp: Arc<crate::mcp::McpManager>,
        source: Arc<dyn ProfileSource>,
    ) -> Self {
        let secrets = super::tools::browser_secrets(&config.mcp, &[]);
        Self {
            config,
            mcp,
            source,
            secrets,
            inner: Mutex::new(Inner {
                contexts: BTreeMap::new(),
                in_flight_per_user: BTreeMap::new(),
                in_flight_global: 0,
                forgotten: BTreeMap::new(),
                next_forget: 0,
                owner_generations: BTreeMap::new(),
                owner_drive_locks: BTreeMap::new(),
            }),
            wait: DEFAULT_ENGINE_WAIT,
            clock: Arc::new(|| crate::db::now_ms().max(0) as u64),
            control: None,
            session_exists: None,
        }
    }

    /// Wire the owner-only #92 control guard in production. No test-only
    /// source can set it, so a fake engine never implies a visible-surface
    /// capability. Visible frame/action/control routes keep enforcing their
    /// attachment in `browser_http`; headless agent tools need none.
    pub fn set_control_guard(&mut self, control: Arc<BrowserControl>) {
        self.control = Some(control);
    }

    /// Wire the authoritative session-existence check used at install. It is
    /// called without any browser lock held (it reads the store).
    pub fn set_session_check(&mut self, check: Arc<SessionExists>) {
        self.session_exists = Some(check);
    }

    fn session_exists(&self, username: &str, session_id: &str) -> bool {
        self.session_exists
            .as_ref()
            .is_none_or(|check| check(username, session_id))
    }

    /// Test-only seam: a fake profile source pointing at a fake `AF_UNIX`
    /// server. `App::create` never calls this; production cannot skip #90.
    #[doc(hidden)]
    pub fn with_test_source(
        config: Arc<crate::config::Config>,
        mcp: Arc<crate::mcp::McpManager>,
        source: Arc<dyn ProfileSource>,
        wait: Duration,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Self {
        let mut manager = Self::from_source(config, mcp, source);
        manager.wait = wait;
        manager.clock = clock;
        manager
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    /// Per-owner drive lock, pruning entries no other caller still holds.
    /// Always acquired without holding `inner`.
    fn acquire_drive_lock(&self, username: &str) -> Arc<Mutex<()>> {
        let mut inner = lock(&self.inner);
        inner
            .owner_drive_locks
            .retain(|_, drive| Arc::strong_count(drive) > 1);
        inner
            .owner_drive_locks
            .entry(username.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// Test-only observation hook for manager-level concurrency tests. In CDP
    /// mode every context owns exactly one client, so this doubles as the live
    /// client count.
    #[doc(hidden)]
    pub fn context_count(&self) -> usize {
        lock(&self.inner).contexts.len()
    }

    /// All gates that decide whether any browser tool exists. `plan` is
    /// excluded by classification; identity comes from the authenticated
    /// principal, not from tool arguments.
    pub fn available(&self, username: &str, agent: &str) -> bool {
        if !self.config.browser.enabled
            || !self.config.sandbox.allow_network
            || agent == "plan"
            || !role_can_use_browser(&self.config, username)
        {
            return false;
        }
        if self.config.browser.engine == BrowserEngine::Mcp {
            return self.config.browser.server.as_deref().is_some_and(|name| {
                self.mcp
                    .permission_allows(name, &self.config.permissions_for_user(username))
                    == Some(true)
            });
        }
        true
    }

    /// Strict definitions, identical for both backends. Empty when gated.
    pub fn tool_definitions(&self, username: &str, agent: &str) -> Vec<Value> {
        if !self.available(username, agent) {
            return Vec::new();
        }
        super::tools::browser_tool_definitions()
    }

    /// The shared surface owns every `browser_*` name: never advertise a
    /// second, potentially looser schema from an MCP server's `tools/list`.
    pub fn filter_mcp_definitions(&self, definitions: Vec<Value>) -> Vec<Value> {
        definitions
            .into_iter()
            .filter(|definition| {
                !is_browser_surface_name(definition["function"]["name"].as_str().unwrap_or(""))
            })
            .collect()
    }

    fn gate_error(&self) -> String {
        finalize_browser_error(
            BROWSER_GATE_ERROR,
            &self.secrets,
            self.config.browser.max_text_bytes,
        )
    }

    /// Reserve one in-flight slot and return what the start saw at reservation
    /// time. A later [`Self::forget_session`] or [`Self::remove_user`] bumps one
    /// of the values, so the caller's start can detect that its session or
    /// owner data was dropped meanwhile.
    fn reserve(&self, inner: &mut Inner, username: &str, key: &Key) -> Result<Reservation, String> {
        let used = inner.in_flight_per_user.get(username).copied().unwrap_or(0);
        if used >= self.config.browser.max_concurrent_per_user
            || inner.in_flight_global >= self.config.browser.max_concurrent_global
        {
            return Err(BROWSER_BUSY_ERROR.to_string());
        }
        *inner
            .in_flight_per_user
            .entry(username.to_string())
            .or_insert(0) += 1;
        inner.in_flight_global += 1;
        Ok(Reservation {
            forget_epoch: inner.forgotten.get(key).copied().unwrap_or(0),
            owner_generation: inner.owner_generations.get(username).copied().unwrap_or(0),
        })
    }

    fn release(&self, inner: &mut Inner, username: &str) {
        if let Some(used) = inner.in_flight_per_user.get_mut(username) {
            *used = used.saturating_sub(1);
            if *used == 0 {
                inner.in_flight_per_user.remove(username);
                // No drive of this owner is left that could still carry an
                // older epoch, so the forget tombstones are no longer needed.
                inner.forgotten.retain(|(owner, _), _| owner != username);
            }
        }
        inner.in_flight_global = inner.in_flight_global.saturating_sub(1);
    }

    fn record_failure(&self, inner: &mut Inner, key: &Key, error: &str) {
        // A tombstoned session may already be deleted: never resurrect a
        // context for it through the failure path. (A failed deletion leaves
        // the session usable; the next call simply retries without an entry.)
        if inner.forgotten.contains_key(key) {
            return;
        }
        // Only a policy/sandbox capability gap is sticky (Unsupported).
        // Generic "unavailable" text is not: a CDP socket or peer-credential
        // error is transient and must stay retryable (Failed).
        let state = if error.starts_with(BROWSER_UNAVAILABLE_PREFIX)
            || error.contains("allowNetwork")
            || error.contains("sandbox")
        {
            EngineState::Unsupported
        } else {
            EngineState::Failed
        };
        let entry = inner.contexts.entry(key.clone()).or_default();
        let mut context = lock_context(entry);
        context.state = state;
        context.error = Some(crate::mcp_policy_store::scrub_text(error, &self.secrets));
    }

    /// Readiness barrier: bounded wait, then one fixed error. A context that
    /// failed or is unsupported never retries inside the same TTL window.
    /// Two concurrent first calls install exactly one context: the loser
    /// reuses the winner's and drops its own (unused) CDP client.
    ///
    /// Callers hold the owner drive lock; the reservation predates it, so it
    /// is re-validated before any source call. The install re-check below
    /// still covers deletions racing the start.
    fn ensure_context(
        &self,
        username: &str,
        session_id: &str,
        reservation: Reservation,
    ) -> Result<(), String> {
        let key = (username.to_string(), session_id.to_string());
        let session_exists = self.session_exists(username, session_id);
        if !lock(&self.inner).install_allowed(&key, reservation, session_exists) {
            return Err(BROWSER_START_ERROR.to_string());
        }
        // Fast path: clone the entry out of the map so no source call or CDP
        // work ever runs while the map lock is held.
        let existing = lock(&self.inner).contexts.get(&key).cloned();
        if let Some(shared) = existing {
            let mut context = lock_context(&shared);
            match context.state {
                EngineState::Failed | EngineState::Unsupported => {
                    return Err(BROWSER_START_ERROR.to_string())
                }
                EngineState::Ready
                    if self.config.browser.engine == BrowserEngine::Cdp
                        && context
                            .client
                            .as_ref()
                            .is_none_or(|client| client.is_closed()) => {}
                EngineState::Ready => {
                    context.last_used_ms = self.now();
                    drop(context);
                    // Never call the source under `inner` (lock-order note).
                    self.source.touch(username, session_id);
                    return Ok(());
                }
                EngineState::Starting => {}
            }
        }
        // Never hold a lock across a slow start: concurrency caps must be
        // visible to other calls while a profile is starting.
        let deadline = Instant::now() + self.wait;
        loop {
            let resolved: ResolvedProfile =
                match self.source.ensure_ready(username, session_id, &[]) {
                    Ok(profile) => profile,
                    Err(error) => {
                        let mut inner = lock(&self.inner);
                        self.record_failure(&mut inner, &key, &error);
                        return Err(BROWSER_START_ERROR.to_string());
                    }
                };
            match resolved.state {
                EngineState::Ready => {
                    let mut context = Context {
                        last_used_ms: self.now(),
                        ..Default::default()
                    };
                    if self.config.browser.engine == BrowserEngine::Cdp {
                        let callback = context.buffers.callback();
                        match crate::browser::cdp::CdpClient::connect(
                            &resolved.socket_path,
                            resolved.expected_peer_uid,
                            CDP_TIMEOUT,
                            callback,
                        ) {
                            Ok(client) => {
                                let cancel = Arc::new(AtomicBool::new(false));
                                for method in [
                                    "Runtime.enable",
                                    "Log.enable",
                                    "Network.enable",
                                    "Page.enable",
                                ] {
                                    let _ = client.request(
                                        method,
                                        json!({}),
                                        None,
                                        CDP_TIMEOUT,
                                        &cancel,
                                    );
                                }
                                context.client = Some(Arc::new(client));
                            }
                            Err(error) => {
                                let mut inner = lock(&self.inner);
                                self.record_failure(&mut inner, &key, &error);
                                return Err(BROWSER_START_ERROR.to_string());
                            }
                        }
                    }
                    context.state = EngineState::Ready;
                    // Atomic re-check: both racing first calls can reach here.
                    // Install exactly one context; the loser reuses the winner's
                    // context and its unused CdpClient is closed on drop. The
                    // store check runs outside the inner lock; a deletion that
                    // commits between it and the install is caught by the
                    // forget epoch, a deletion before it by absence.
                    let session_exists = self.session_exists(username, session_id);
                    {
                        let mut inner = lock(&self.inner);
                        if !inner.install_allowed(&key, reservation, session_exists) {
                            // The session or the owner's profile was dropped
                            // while this start was in flight: never
                            // resurrect its context.
                            return Err(BROWSER_START_ERROR.to_string());
                        }
                        match inner.contexts.entry(key.clone()) {
                            Entry::Vacant(entry) => {
                                entry.insert(Arc::new(Mutex::new(context)));
                            }
                            Entry::Occupied(mut entry) => {
                                let reusable = {
                                    let installed = lock_context(entry.get());
                                    installed.state == EngineState::Ready
                                        && (self.config.browser.engine != BrowserEngine::Cdp
                                            || installed
                                                .client
                                                .as_ref()
                                                .is_some_and(|client| !client.is_closed()))
                                };
                                if !reusable {
                                    entry.insert(Arc::new(Mutex::new(context)));
                                }
                            }
                        }
                    }
                    self.source.touch(username, session_id);
                    return Ok(());
                }
                EngineState::Starting => {
                    if Instant::now() >= deadline {
                        let mut inner = lock(&self.inner);
                        self.record_failure(&mut inner, &key, "browser start timed out");
                        return Err(BROWSER_START_ERROR.to_string());
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                EngineState::Failed | EngineState::Unsupported => {
                    let mut inner = lock(&self.inner);
                    self.record_failure(&mut inner, &key, "browser start refused");
                    return Err(BROWSER_START_ERROR.to_string());
                }
            }
        }
    }

    /// Dispatch one already-validated call to the CDP backend. The caller
    /// holds only this context's lock, never the shared context map, so slow
    /// CDP roundtrips cannot block other users or the idle reaper.
    fn execute_cdp(
        &self,
        context: &mut Context,
        call: &BrowserCall,
        cancel: &Arc<AtomicBool>,
    ) -> Result<String, String> {
        let client = context
            .client
            .clone()
            .ok_or_else(|| BROWSER_START_ERROR.to_string())?;
        let request = |method: &str, params: Value, tab: Option<&super::engine::Tab>| {
            client.request(
                method,
                params,
                tab.map(|tab| tab.session_id.as_str()),
                CDP_TIMEOUT,
                cancel,
            )
        };
        match call {
            BrowserCall::Tabs => Ok(context.snapshot_json()),
            BrowserCall::Open { url } => {
                let created = request("Target.createTarget", json!({"url": url}), None)?;
                let target_id = created
                    .get("targetId")
                    .and_then(Value::as_str)
                    .ok_or("CDP createTarget returned no targetId")?;
                let attached = request(
                    "Target.attachToTarget",
                    json!({"targetId": target_id, "flatten": true}),
                    None,
                )?;
                let session = attached
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                context.next_tab += 1;
                let tab_id = format!("tab-{}", context.next_tab);
                context.tabs.insert(
                    tab_id.clone(),
                    super::engine::Tab {
                        target_id: target_id.to_string(),
                        session_id: session,
                        url: url.clone(),
                        title: String::new(),
                        focused: context.tabs.is_empty(),
                    },
                );
                Ok(json!({"tabID": tab_id, "url": url}).to_string())
            }
            BrowserCall::Navigate { tab_id, url } => {
                let tab = context.tab(tab_id).ok_or(BROWSER_TAB_ERROR)?;
                let result = request("Page.navigate", json!({"url": url}), Some(tab))?;
                if let Some(final_url) = result.get("url").and_then(Value::as_str) {
                    validate_result_url(final_url)?;
                }
                let tab = context.tabs.get_mut(tab_id).ok_or(BROWSER_TAB_ERROR)?;
                tab.url = url.clone();
                Ok(json!({"url": url}).to_string())
            }
            BrowserCall::Focus { tab_id } => {
                let tab = context.tab(tab_id).ok_or(BROWSER_TAB_ERROR)?;
                request(
                    "Target.activateTarget",
                    json!({"targetId": tab.target_id}),
                    None,
                )?;
                for (id, entry) in context.tabs.iter_mut() {
                    entry.focused = id == tab_id;
                }
                Ok(json!({"tabID": tab_id, "focused": true}).to_string())
            }
            BrowserCall::Close { tab_id } => {
                let tab = context.tab(tab_id).ok_or(BROWSER_TAB_ERROR)?;
                request(
                    "Target.closeTarget",
                    json!({"targetId": tab.target_id}),
                    None,
                )?;
                context.tabs.remove(tab_id);
                Ok(json!({"closed": true}).to_string())
            }
            BrowserCall::Snapshot { tab_id, depth } => {
                let tab = context.tab(tab_id).ok_or(BROWSER_TAB_ERROR)?;
                let tree = request("Accessibility.getFullAXTree", json!({}), Some(tab))?;
                let nodes = tree
                    .get("nodes")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                Ok(format_ax_tree(&nodes, *depth))
            }
            BrowserCall::Find { tab_id, query } => {
                let tab = context.tab(tab_id).ok_or(BROWSER_TAB_ERROR)?;
                let tree = request("Accessibility.getFullAXTree", json!({}), Some(tab))?;
                let nodes = tree
                    .get("nodes")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let needle = query.to_ascii_lowercase();
                let lines: Vec<String> = format_ax_tree(&nodes, None)
                    .lines()
                    .filter(|line| line.to_ascii_lowercase().contains(&needle))
                    .take(256)
                    .map(str::to_string)
                    .collect();
                if lines.is_empty() {
                    Ok("no matches".to_string())
                } else {
                    Ok(lines.join("\n"))
                }
            }
            BrowserCall::Evaluate { tab_id, expression } => {
                let tab = context.tab(tab_id).ok_or(BROWSER_TAB_ERROR)?;
                let result = request(
                    "Runtime.evaluate",
                    json!({"expression": expression, "returnByValue": true}),
                    Some(tab),
                )?;
                let value = result.get("result").unwrap_or(&Value::Null);
                let rendered = value
                    .get("value")
                    .map(|value| match value {
                        Value::String(text) => text.clone(),
                        other => other.to_string(),
                    })
                    .or_else(|| {
                        value
                            .get("description")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .or_else(|| {
                        value
                            .get("exceptionDetails")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .unwrap_or_default();
                Ok(rendered)
            }
            BrowserCall::Console { tab_id, limit } => {
                if context.tab(tab_id).is_none() {
                    return Err(BROWSER_TAB_ERROR.to_string());
                }
                Ok(context.buffers.console_lines(*limit).join("\n"))
            }
            BrowserCall::NetworkList { tab_id, limit } => {
                if context.tab(tab_id).is_none() {
                    return Err(BROWSER_TAB_ERROR.to_string());
                }
                Ok(context.buffers.network_lines(*limit).join("\n"))
            }
        }
    }

    /// Dispatch the same validated call to the configured external MCP server.
    /// `McpManager` supplies the signed principal/session headers and applies
    /// its own tool policy before the request leaves Hans. The session subset
    /// stays a hard cap here too: with no stored subset (`None`) the backend is
    /// reachable, an empty or excluding subset denies it like any MCP server.
    #[allow(clippy::too_many_arguments)]
    fn execute_mcp(
        &self,
        tool: &str,
        call: &BrowserCall,
        username: &str,
        session_id: &str,
        agent: &str,
        permissions: &[String],
        session_servers: Option<&[String]>,
        cancel: &Arc<AtomicBool>,
    ) -> Result<String, String> {
        let server = self
            .config
            .browser
            .server
            .as_deref()
            .ok_or(BROWSER_GATE_ERROR)?;
        let full_name = format!("mcp__{server}__{tool}");
        self.mcp.call_internal(
            agent,
            &full_name,
            &call.arguments(),
            cancel,
            permissions,
            Some(&McpPrincipal {
                username: username.to_string(),
                session_id: Some(session_id.to_string()),
            }),
            session_servers,
        )
    }

    /// Validate one shared browser tool call end to end. Chat tools and Code
    /// Mode globals both land here, so no path can bypass gates or caps.
    #[allow(clippy::too_many_arguments)]
    pub fn call(
        &self,
        tool: &str,
        args: &Value,
        username: &str,
        session_id: &str,
        agent: &str,
        permissions: &[String],
        session_servers: Option<&[String]>,
        cancel: &Arc<AtomicBool>,
    ) -> Result<String, String> {
        if !self.available(username, agent) || !is_browser_tool(tool) {
            return Err(self.gate_error());
        }
        if let Some(control) = &self.control {
            if is_browser_surface_name(tool) || tool.starts_with("browser_") {
                control
                    .authorize_agent(username, session_id)
                    .map_err(|error| error.to_string())?;
            }
        }
        let max_bytes = self.config.browser.max_text_bytes;
        let call = parse_browser_call(tool, args)
            .map_err(|error| finalize_browser_error(&error, &self.secrets, max_bytes))?;
        let key = (username.to_string(), session_id.to_string());
        let reservation = {
            let mut inner = lock(&self.inner);
            self.reserve(&mut inner, username, &key)?
        };
        let outcome = match self.config.browser.engine {
            // Only the built-in engine needs a local #90 profile. The MCP
            // backend talks to an external server and must not start one.
            //
            // All sessions of one user share the single browser profile and
            // process (#105): take the per-owner drive lock *before*
            // `ensure_context` so setup CDP traffic (connect + enable) is
            // serialized too, not just the caller's own commands.
            BrowserEngine::Cdp => {
                let drive_lock = self.acquire_drive_lock(username);
                let _drive = drive_lock.lock().unwrap_or_else(|error| error.into_inner());
                self.ensure_context(username, session_id, reservation)
                    .and_then(|_| {
                        let shared = {
                            let inner = lock(&self.inner);
                            inner
                                .contexts
                                .get(&key)
                                .cloned()
                                .ok_or(BROWSER_START_ERROR)?
                        };
                        // Map lock released: only this session's context is locked
                        // during the (potentially slow) CDP roundtrips.
                        let mut context = lock_context(&shared);
                        self.execute_cdp(&mut context, &call, cancel)
                    })
            }
            BrowserEngine::Mcp => self.execute_mcp(
                tool,
                &call,
                username,
                session_id,
                agent,
                permissions,
                session_servers,
                cancel,
            ),
        };
        {
            let mut inner = lock(&self.inner);
            self.release(&mut inner, username);
        }
        match outcome {
            Ok(text) => {
                validate_result_urls(&text)?;
                Ok(finalize_browser_output(
                    tool,
                    &text,
                    &self.secrets,
                    max_bytes,
                ))
            }
            Err(error) => Err(finalize_browser_error(&error, &self.secrets, max_bytes)),
        }
    }

    /// Capture one scrubbed, bounded JPEG still from the active tab. Only
    /// the configured CDP backend can produce frames; MCP servers never see
    /// a screenshot request. The scrub script is fixed and server-authored.
    #[doc(hidden)]
    pub fn capture_frame(
        &self,
        username: &str,
        session_id: &str,
        agent: &str,
        attachment_id: &str,
    ) -> Result<CapturedFrame, String> {
        if !self.available(username, agent) || self.config.browser.engine != BrowserEngine::Cdp {
            return Err(BROWSER_GATE_ERROR.to_string());
        }
        // The frame pump drives the shared browser like any agent call, but
        // the owner's own live view must keep updating while its attachment
        // holds the lease: only leases held by *another* attachment block it.
        if let Some(control) = &self.control {
            control
                .authorize_frame_pump(username, session_id, attachment_id)
                .map_err(|error| error.to_string())?;
        }
        let max_bytes = self.config.browser.max_text_bytes;
        let max_width = self.config.browser.frames.max_width;
        let max_frame_bytes = self.config.browser.frames.max_bytes;
        let key = (username.to_string(), session_id.to_string());
        let reservation = {
            let mut inner = lock(&self.inner);
            self.reserve(&mut inner, username, &key)?
        };
        let drive_lock = self.acquire_drive_lock(username);
        let _drive = drive_lock.lock().unwrap_or_else(|error| error.into_inner());
        let outcome = self
            .ensure_context(username, session_id, reservation)
            .and_then(|_| {
                let shared = {
                    let inner = lock(&self.inner);
                    inner
                        .contexts
                        .get(&key)
                        .cloned()
                        .ok_or(BROWSER_START_ERROR)?
                };
                let context = lock_context(&shared);
                let tab_id = context
                    .tabs
                    .iter()
                    .find(|(_, tab)| tab.focused)
                    .map(|(id, _)| id.clone())
                    .or_else(|| context.tabs.keys().next().cloned())
                    .ok_or(BROWSER_TAB_ERROR)?;
                let tab = context.tabs.get(&tab_id).ok_or(BROWSER_TAB_ERROR)?.clone();
                let client = context
                    .client
                    .clone()
                    .ok_or_else(|| BROWSER_START_ERROR.to_string())?;
                let cancel = Arc::new(AtomicBool::new(false));
                client.request(
                    "Runtime.evaluate",
                    json!({"expression": SCRUB_SCRIPT, "returnByValue": true}),
                    Some(&tab.session_id),
                    CDP_TIMEOUT,
                    &cancel,
                )?;
                let result = client.request(
                "Page.captureScreenshot",
                json!({
                    "format": "jpeg",
                    "quality": 70,
                    "fromSurface": false,
                    "captureBeyondViewport": false,
                    "clip": {"x": 0, "y": 0, "width": max_width, "height": max_width, "scale": 1},
                }),
                Some(&tab.session_id),
                CDP_TIMEOUT,
                &cancel,
            )?;
                let encoded = result
                    .get("data")
                    .and_then(Value::as_str)
                    .ok_or("screenshot returned no data")?;
                let jpeg = base64::engine::general_purpose::STANDARD
                    .decode(encoded.as_bytes())
                    .map_err(|_| "malformed screenshot data")?;
                if jpeg.is_empty() || jpeg.len() > max_frame_bytes {
                    return Err("frame exceeds the byte cap".to_string());
                }
                Ok(CapturedFrame {
                    jpeg,
                    width: result
                        .get("width")
                        .and_then(Value::as_u64)
                        .map(|value| value.min(max_width as u64) as u32)
                        .unwrap_or(max_width),
                    height: result
                        .get("height")
                        .and_then(Value::as_u64)
                        .map(|value| value.min(max_width as u64) as u32)
                        .unwrap_or(max_width),
                    tab_id,
                })
            });
        {
            let mut inner = lock(&self.inner);
            self.release(&mut inner, username);
        }
        outcome.map_err(|error| finalize_browser_error(&error, &self.secrets, max_bytes))
    }

    /// Execute one owner-authorized input action through the same engine and
    /// #90 profile as headless tools. The result contains status and ids only:
    /// no page text, URL or argument is returned or published.
    #[doc(hidden)]
    pub fn owner_action(
        &self,
        username: &str,
        session_id: &str,
        agent: &str,
        tab_id: &str,
        action: &str,
        args: &Value,
    ) -> Result<Value, String> {
        if !self.available(username, agent) || self.config.browser.engine != BrowserEngine::Cdp {
            return Err(BROWSER_GATE_ERROR.to_string());
        }
        let max_bytes = self.config.browser.max_text_bytes;
        let parsed = parse_action(action, args)
            .map_err(|error| finalize_browser_error(&error, &self.secrets, max_bytes))?;
        let key = (username.to_string(), session_id.to_string());
        let reservation = {
            let mut inner = lock(&self.inner);
            self.reserve(&mut inner, username, &key)?
        };
        let drive_lock = self.acquire_drive_lock(username);
        let _drive = drive_lock.lock().unwrap_or_else(|error| error.into_inner());
        let outcome = self
            .ensure_context(username, session_id, reservation)
            .and_then(|_| {
                let shared = {
                    let inner = lock(&self.inner);
                    inner
                        .contexts
                        .get(&key)
                        .cloned()
                        .ok_or(BROWSER_START_ERROR)?
                };
                let context = lock_context(&shared);
                let tab = context.tabs.get(tab_id).ok_or(BROWSER_TAB_ERROR)?;
                let client = context
                    .client
                    .clone()
                    .ok_or_else(|| BROWSER_START_ERROR.to_string())?;
                let cancel = Arc::new(AtomicBool::new(false));
                for (method, params) in parsed.to_cdp(tab) {
                    client.request(&method, params, Some(&tab.session_id), CDP_TIMEOUT, &cancel)?;
                }
                Ok(())
            });
        {
            let mut inner = lock(&self.inner);
            self.release(&mut inner, username);
        }
        outcome.map_err(|error| finalize_browser_error(&error, &self.secrets, max_bytes))?;
        Ok(json!({"ok": true, "tabID": tab_id, "action": parsed.name()}))
    }

    /// Best effort: a prewarmed profile only removes first-call latency. It
    /// never reports failure to the session and never skips a start gate.
    pub fn prewarm(&self, username: &str, session_id: &str) {
        if self.config.browser.engine != BrowserEngine::Cdp
            || !self.config.browser.prewarm
            || !self.available(username, "general")
        {
            return;
        }
        {
            let inner = lock(&self.inner);
            if inner
                .contexts
                .contains_key(&(username.to_string(), session_id.to_string()))
            {
                return;
            }
        }
        let key = (username.to_string(), session_id.to_string());
        let reservation = {
            let mut inner = lock(&self.inner);
            match self.reserve(&mut inner, username, &key) {
                Ok(epoch) => epoch,
                Err(_) => return,
            }
        };
        // Participate in per-owner serialization: a prewarm is a real start
        // and must hold the drive lock so the idle reaper cannot stop the
        // browser mid-setup.
        let drive_lock = self.acquire_drive_lock(username);
        {
            let _drive = drive_lock.lock().unwrap_or_else(|error| error.into_inner());
            let _ = self.ensure_context(username, session_id, reservation);
        }
        let mut inner = lock(&self.inner);
        self.release(&mut inner, username);
    }

    /// Idle reaper. Uses the smaller of `browser.idleTTL` and
    /// `browser.sandbox.idleTTL`: a context must never stay `Ready` after the
    /// profile registry may have stopped its process. The profile registry
    /// reaper uses `browser.sandbox.idleTTL` (the HTTP reaper calls both).
    pub fn reap_idle(&self, now_ms: u64) {
        let ttl = self
            .config
            .browser
            .idle_ttl_ms()
            .min(self.config.browser.sandbox_idle_ttl_ms());
        // Collect candidate owners first. Contexts are only removed once this
        // tick actually holds the owner's drive lock, so a contended tick
        // leaves them in place for the next retry instead of dropping the
        // only handle and never stopping the process.
        let idle_owners: Vec<String> = {
            let inner = lock(&self.inner);
            let mut owners = std::collections::BTreeSet::new();
            for (key, context) in &inner.contexts {
                if now_ms.saturating_sub(lock_context(context).last_used_ms) > ttl {
                    owners.insert(key.0.clone());
                }
            }
            owners.into_iter().collect()
        };
        for owner in &idle_owners {
            // Serialize the stop decision with any in-flight drive/start of
            // the same owner: a reserved call or prewarm may not have a
            // context installed yet but is already using the shared browser.
            // Never block the shared reaper thread on that owner: when the
            // drive lock is contended, keep the contexts and retry next tick.
            let drive_lock = self.acquire_drive_lock(owner);
            let Ok(_drive) = drive_lock.try_lock() else {
                continue;
            };
            let stop = {
                let mut inner = lock(&self.inner);
                // Re-check under the drive lock: a call may have touched the
                // context while this tick was deciding.
                let keys: Vec<Key> = inner
                    .contexts
                    .iter()
                    .filter(|((key_owner, _), context)| {
                        key_owner == owner
                            && now_ms.saturating_sub(lock_context(context).last_used_ms) > ttl
                    })
                    .map(|(key, _)| key.clone())
                    .collect();
                for key in &keys {
                    inner.contexts.remove(key);
                }
                // The profile is shared per owner (#105): stop the one
                // browser only when no context of that owner remains.
                !inner.contexts.keys().any(|(other, _)| other == owner)
                    && inner.in_flight_per_user.get(owner).copied().unwrap_or(0) == 0
            };
            if stop {
                let _ = self.source.stop(owner);
            }
        }
        // In-flight reservations are untouched: only contexts were reaped.
    }

    /// Drop only this session's in-memory context. The persistent browser
    /// profile and process are shared per owner (#105), so session deletion
    /// never calls the profile source here: sibling sessions keep the one
    /// browser running, and the owner's profile data stays on disk. In-flight
    /// reservations still belong to their running calls and are released by
    /// those calls. While a drive is in flight it may be about to install this
    /// session's context, so the drop bumps a forget epoch: the start compares
    /// it under `inner` and refuses to resurrect the context. With no
    /// in-flight drive there is nothing to invalidate.
    pub fn forget_session(&self, username: &str, session_id: &str) {
        let mut inner = lock(&self.inner);
        let key = (username.to_string(), session_id.to_string());
        inner.contexts.remove(&key);
        if inner.in_flight_per_user.get(username).copied().unwrap_or(0) > 0 {
            inner.next_forget = inner.next_forget.wrapping_add(1).max(1);
            let epoch = inner.next_forget;
            inner.forgotten.insert(key, epoch);
        }
    }

    pub fn remove_user(&self, username: &str) -> Result<(), String> {
        // Serialize with in-flight drives before dropping their CDP clients
        // and the shared profile.
        let drive_lock = self.acquire_drive_lock(username);
        let _drive = drive_lock.lock().unwrap_or_else(|error| error.into_inner());
        {
            let mut inner = lock(&self.inner);
            inner.contexts.retain(|(owner, _), _| owner != username);
            // Waiting starts of this owner carry the old generation and will
            // refuse to install; tombstones of the owner are obsolete.
            *inner
                .owner_generations
                .entry(username.to_string())
                .or_insert(0) += 1;
            inner.forgotten.retain(|(owner, _), _| owner != username);
        }
        self.source.remove_user(username)
    }

    /// Owner-initiated deletion of stored browser data (#105). Serialized
    /// with in-flight calls of the same owner; every session context of that
    /// owner is dropped because the shared profile/process is gone.
    pub fn clear_owner_data(&self, username: &str) -> Result<(), String> {
        self.remove_user(username)
    }

    pub fn stop_all(&self) {
        {
            let mut inner = lock(&self.inner);
            inner.contexts.clear();
        }
        // Shutdown terminates processes but keeps persistent profile data.
        self.source.stop_all();
    }

    /// Code Mode hook. Every global repeats the same gates and rate limit as a
    /// chat tool call; no new identity or session argument is accepted.
    pub fn code_hook(
        manager: Option<Arc<Self>>,
        username: String,
        session_id: String,
        agent: &'static str,
        cancel: Arc<AtomicBool>,
        rate_limit: RateLimitHook,
        session_servers: Option<&[String]>,
    ) -> Option<BrowserHook> {
        let manager = manager?;
        // No browser_* globals when the surface is gated off: otherwise
        // Code Mode would advertise tools that can never succeed.
        if !manager.available(&username, agent) {
            return None;
        }
        // Own the subset for the 'static hook; the same hard cap as chat
        // dispatch applies, never a force-added backend server.
        let session_servers = session_servers.map(<[String]>::to_vec);
        Some(Arc::new(move |tool: &str, args: &Value| {
            rate_limit(tool)?;
            let permissions = manager.config.permissions_for_user(&username);
            manager.call(
                tool,
                args,
                &username,
                &session_id,
                agent,
                &permissions,
                session_servers.as_deref(),
                &cancel,
            )
        }))
    }
}

/// Defensive final-URL check: redirects or a misbehaving backend must not
/// reintroduce a disallowed scheme or credential-bearing URL into the model.
fn validate_result_urls(text: &str) -> Result<(), String> {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Ok(());
    };
    let mut seen = 0usize;
    let mut stack = vec![value];
    while let Some(value) = stack.pop() {
        match value {
            Value::Object(object) => {
                if let Some(url) = object.get("url").and_then(Value::as_str) {
                    seen += 1;
                    if seen > MAX_RESULT_URLS {
                        break;
                    }
                    validate_result_url(url)?;
                }
                for (_, nested) in object {
                    if seen < MAX_RESULT_URLS {
                        stack.push(nested);
                    }
                }
            }
            Value::Array(items) => {
                for nested in items {
                    if seen < MAX_RESULT_URLS {
                        stack.push(nested);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::engine::{Context, EngineState, ResolvedProfile};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    struct CountingSource {
        starts: AtomicUsize,
        stops: AtomicUsize,
    }

    impl ProfileSource for CountingSource {
        fn ensure_ready(
            &self,
            _username: &str,
            _session_id: &str,
            _args: &[String],
        ) -> Result<ResolvedProfile, String> {
            self.starts.fetch_add(1, Ordering::SeqCst);
            Err("not expected in these tests".to_string())
        }
        fn touch(&self, _username: &str, _session_id: &str) {}
        fn stop(&self, _username: &str) -> Result<bool, String> {
            self.stops.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        }
        fn remove_user(&self, _username: &str) -> Result<(), String> {
            Ok(())
        }
        fn stop_all(&self) -> usize {
            0
        }
    }

    fn test_config(browser: Value) -> Arc<crate::config::Config> {
        let dir = std::env::temp_dir().join(format!(
            "hans-manager-unit-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let value = json!({
            "secret": "0123456789abcdef0123456789abcdef",
            "db": dir.join("hans.db"),
            "users": [{"username": "alice", "passwordHash": "scrypt$1$a$b", "role": "admin"}],
            "provider": {"type": "fake"},
            "sandbox": {"dataDir": dir.join("sandboxes")},
            "browser": browser,
        });
        Arc::new(
            crate::config::validate_config(&value, &dir.join("hans.json").to_string_lossy())
                .unwrap(),
        )
    }

    fn manager_with(browser: Value) -> (BrowserManager, Arc<CountingSource>) {
        let config = test_config(browser);
        let source = Arc::new(CountingSource {
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
        });
        let manager = BrowserManager::with_test_source(
            config.clone(),
            Arc::new(crate::mcp::McpManager::new(&config.mcp)),
            source.clone(),
            Duration::from_millis(10),
            Arc::new(|| 0),
        );
        (manager, source)
    }

    fn install_context(manager: &BrowserManager, session: &str, last_used: u64) {
        manager.inner.lock().unwrap().contexts.insert(
            ("alice".to_string(), session.to_string()),
            Arc::new(Mutex::new(Context {
                state: EngineState::Ready,
                last_used_ms: last_used,
                ..Default::default()
            })),
        );
    }

    #[test]
    fn contended_reap_keeps_expired_context_for_the_next_tick() {
        let (manager, source) = manager_with(json!({"idleTTL": 1, "sandbox": {"idleTTL": 1}}));
        install_context(&manager, "ses_1", 0);
        let drive = manager.acquire_drive_lock("alice");
        let guard = drive.lock().unwrap();
        manager.reap_idle(1_000_000);
        assert_eq!(
            manager.context_count(),
            1,
            "a contended tick must keep the context so the next tick retries"
        );
        assert_eq!(source.stops.load(Ordering::SeqCst), 0);
        drop(guard);
        manager.reap_idle(1_000_000);
        assert_eq!(manager.context_count(), 0);
        assert_eq!(source.stops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn manager_idle_ttl_never_outlives_the_profile_sandbox_ttl() {
        let (manager, _source) = manager_with(json!({"idleTTL": 300, "sandbox": {"idleTTL": 1}}));
        install_context(&manager, "ses_1", 0);
        manager.reap_idle(2_000);
        assert_eq!(
            manager.context_count(),
            0,
            "the profile TTL must not stop the process under a Ready context"
        );
    }

    #[test]
    fn transient_cdp_errors_stay_retryable_but_capability_gaps_are_sticky() {
        let (manager, _source) = manager_with(json!({}));
        let key = ("alice".to_string(), "ses_1".to_string());
        let mut inner = manager.inner.lock().unwrap();
        let mut state_after = |error: &str| {
            manager.record_failure(&mut inner, &key, error);
            let context = inner.contexts.get(&key).unwrap().clone();
            let state = context.lock().unwrap().state;
            state
        };
        // A peer-credential read failure is transient: retry, don't stick.
        assert_eq!(
            state_after("browser CDP peer credentials unavailable"),
            EngineState::Failed
        );
        assert_eq!(
            state_after("browser CDP socket unavailable: connection refused"),
            EngineState::Failed
        );
        // A sandbox/policy gap would fail identically on retry.
        assert_eq!(
            state_after("browser sandbox unavailable: local runtime"),
            EngineState::Unsupported
        );
        assert_eq!(
            state_after("sandbox.allowNetwork is false"),
            EngineState::Unsupported
        );
    }

    #[test]
    fn forget_epoch_invalidates_a_start_that_reserved_before_the_drop() {
        let (manager, _source) = manager_with(json!({}));
        let key = ("alice".to_string(), "ses_1".to_string());
        let reservation = {
            let mut inner = manager.inner.lock().unwrap();
            manager.reserve(&mut inner, "alice", &key).unwrap()
        };
        manager.forget_session("alice", "ses_1");
        let current = {
            let inner = manager.inner.lock().unwrap();
            inner.forgotten.get(&key).copied().unwrap_or(0)
        };
        assert_ne!(
            reservation.forget_epoch, current,
            "the drop must be visible to the start"
        );
        // Draining the reservation prunes the tombstone again.
        {
            let mut inner = manager.inner.lock().unwrap();
            manager.release(&mut inner, "alice");
        }
        assert!(manager.inner.lock().unwrap().forgotten.is_empty());
    }

    #[test]
    fn a_start_reserving_after_the_drop_is_stopped_by_session_existence() {
        let (manager, _source) = manager_with(json!({}));
        let key = ("alice".to_string(), "ses_1".to_string());
        // Keep one drive in flight so `forget_session` records a tombstone,
        // then reserve again: this second start reads the bumped epoch as its
        // baseline and the epoch comparison alone would accept it.
        let _first = {
            let mut inner = manager.inner.lock().unwrap();
            manager.reserve(&mut inner, "alice", &key).unwrap()
        };
        manager.forget_session("alice", "ses_1");
        let second = {
            let mut inner = manager.inner.lock().unwrap();
            manager.reserve(&mut inner, "alice", &key).unwrap()
        };
        let inner = manager.inner.lock().unwrap();
        assert!(
            !inner.install_allowed(&key, second, false),
            "the deleted session row must win over the post-drop baseline"
        );
        assert!(
            inner.install_allowed(&key, second, true),
            "a failed deletion keeps the session usable"
        );
    }

    #[test]
    fn owner_generation_invalidates_a_start_that_reserved_before_the_delete() {
        let (manager, source) = manager_with(json!({}));
        let key = ("alice".to_string(), "ses_1".to_string());
        let reservation = {
            let mut inner = manager.inner.lock().unwrap();
            manager.reserve(&mut inner, "alice", &key).unwrap()
        };
        manager.remove_user("alice").unwrap();
        {
            let inner = manager.inner.lock().unwrap();
            assert!(
                !inner.install_allowed(&key, reservation, true),
                "a call waiting on the drive lock must not recreate the profile"
            );
        }
        // The stale start is refused before it reaches the source.
        let drive = manager.acquire_drive_lock("alice");
        let _drive = drive.lock().unwrap();
        assert_eq!(
            manager.ensure_context("alice", "ses_1", reservation),
            Err(BROWSER_START_ERROR.to_string())
        );
        assert_eq!(source.starts.load(Ordering::SeqCst), 0);
        // A reservation taken after the deletion is new activity.
        let fresh = {
            let mut inner = manager.inner.lock().unwrap();
            manager.reserve(&mut inner, "alice", &key).unwrap()
        };
        assert!(manager
            .inner
            .lock()
            .unwrap()
            .install_allowed(&key, fresh, true));
    }

    #[test]
    fn a_forgotten_session_never_regains_a_context_through_a_failure() {
        let (manager, _source) = manager_with(json!({}));
        let key = ("alice".to_string(), "ses_1".to_string());
        let mut inner = manager.inner.lock().unwrap();
        inner.forgotten.insert(key.clone(), 1);
        manager.record_failure(&mut inner, &key, "browser start refused");
        assert!(!inner.contexts.contains_key(&key));
    }
}
