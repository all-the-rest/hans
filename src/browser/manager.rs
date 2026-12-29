//! Shared browser tool manager (#88/#91).
//!
//! One strict tool surface, two backends. The manager owns the per-session
//! context state, the readiness barrier, idle reaping and the concurrency
//! caps; the CDP and MCP backends only implement how a validated call reaches
//! a page. Every call passes the same gates, cap and untrusted-data formatter.

use super::actions::parse_action;
use super::cdp::CdpClient;
use super::control::BrowserControl;
use super::engine::{
    Context, EngineState, EventBuffers, ProfileSource, ResolvedProfile, SandboxProfileSource,
    DEFAULT_ENGINE_WAIT,
};
use super::redaction::capture_redacted;
use super::tools::{
    finalize_browser_error, finalize_browser_output, is_browser_surface_name, is_browser_tool,
    parse_browser_call, validate_result_url, BrowserCall,
};
use crate::browser_sandbox::BrowserProfiles;
use crate::config::BrowserEngine;
use base64::Engine;
use serde_json::{json, Value};
use std::collections::{btree_map::Entry, BTreeMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Fixed errors: no page data, URL, argument or backend detail reaches the
/// model through a failure path.
pub const BROWSER_GATE_ERROR: &str = "browser tools are unavailable (disabled, not permitted, plan agent, or network access disabled)";
pub const BROWSER_START_ERROR: &str = "browser engine is unavailable (start failed or unsupported)";
pub const BROWSER_BUSY_ERROR: &str = "browser is busy (concurrency limit reached)";
pub const BROWSER_TAB_ERROR: &str = "unknown or stale tabID for this session";
/// Fixed pipe failure: in pipe mode there is no Unix socket to fall back to.
pub const BROWSER_PIPE_ERROR: &str = "browser CDP pipe is unavailable";

#[path = "manager_offer.rs"]
mod offer_impl;

#[path = "manager_dispatch.rs"]
mod dispatch_impl;

const CDP_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_RESULT_URLS: usize = 64;

pub type BrowserHook = Arc<dyn Fn(&str, &Value) -> Result<String, String> + Send + Sync>;
pub type RateLimitHook = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;
/// Authoritative `(owner, session)` existence check used at context install.
pub type SessionExists = dyn Fn(&str, &str) -> bool + Send + Sync;

type Key = (String, String);

/// One shared CDP connection per owner for the pipe transport. Chromium's
/// `--remote-debugging-pipe` is a single duplex connection for the whole
/// browser process, unlike the socket transport where every session context
/// can open its own WebSocket. All session contexts of the owner therefore
/// share the client (and its event buffers); the entry lives until the
/// owner's browser is stopped.
struct OwnerPipe {
    client: Arc<CdpClient>,
    buffers: EventBuffers,
}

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
    /// removed. This is unrelated to `BrowserArtifacts`'s equally named
    /// per-owner generation: that one guards sealed frame rows, this one
    /// guards in-memory contexts, and each `remove_user` bumps only its own.
    owner_generations: BTreeMap<String, u64>,
    /// One drive lock per owner. Sessions of the same user share the single
    /// browser profile/process (#105), so their CDP calls are serialized:
    /// two sessions never drive that profile in parallel. Locks are only
    /// taken outside `inner`.
    owner_drive_locks: BTreeMap<String, Arc<Mutex<()>>>,
    /// Owners whose implicit starts are on hold after an owner-initiated
    /// profile deletion. The frame pump must not recreate the profile it just
    /// deleted; `browser_open` or a new attachment lifts the hold (#158).
    restart_holds: BTreeMap<String, ()>,
    /// Shared pipe CDP connection per owner (pipe transport only).
    owner_pipes: BTreeMap<String, OwnerPipe>,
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
    /// Whether `reservation` still matches the session's forget epoch and the
    /// owner's generation. One definition for both users (the install check
    /// and the Ready fast path) so the two cannot drift apart.
    fn reservation_current(&self, key: &Key, reservation: Reservation) -> bool {
        self.forgotten.get(key).copied().unwrap_or(0) == reservation.forget_epoch
            && self.owner_generations.get(&key.0).copied().unwrap_or(0)
                == reservation.owner_generation
    }

    /// Whether a reserved start may install its context. `session_exists` is
    /// read from the store by the caller outside this lock. A tombstone with
    /// the reservation's own epoch still means the start reserved after the
    /// session was dropped, so existence is the authority there; a differing
    /// epoch means the drop happened during the start.
    fn install_allowed(&self, key: &Key, reservation: Reservation, session_exists: bool) -> bool {
        session_exists && self.reservation_current(key, reservation)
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
    /// Encoded JPEG size, or `None` when the bytes carry no readable frame
    /// header. Callers publish that as an explicit "unknown", never a guess
    /// (#160).
    pub width: Option<u32>,
    pub height: Option<u32>,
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
                restart_holds: BTreeMap::new(),
                owner_pipes: BTreeMap::new(),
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

    fn record_failure(&self, inner: &mut Inner, key: &Key, error: &str, reservation: Reservation) {
        // A tombstoned session may already be deleted: never resurrect a
        // context for it through the failure path. (A failed deletion leaves
        // the session usable; the next call simply retries without an entry.)
        if inner.forgotten.contains_key(key) {
            return;
        }
        // Same rule for an owner deletion: a call that reserved before
        // `remove_user` must not install a Failed context afterwards (it would
        // keep the deleted owner alive in the map until the reaper runs).
        if inner.owner_generations.get(&key.0).copied().unwrap_or(0) != reservation.owner_generation
        {
            return;
        }
        // Only a policy/sandbox capability gap is sticky (Unsupported).
        // Generic "unavailable" text is not: a CDP socket or peer-credential
        // error is transient and must stay retryable (Failed). A dead browser
        // spawner thread is sticky: it lives in a `OnceLock` for the whole
        // process, so a retry can never recover. The rule itself lives in
        // `is_browser_unavailable_error` so every browser error is classified
        // in one place instead of by a broad substring.
        let state = if crate::browser_sandbox::is_browser_unavailable_error(error) {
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
    /// is re-validated after the fast path, before any source call. The
    /// install re-check below still covers deletions racing the start.
    fn ensure_context(
        &self,
        username: &str,
        session_id: &str,
        reservation: Reservation,
    ) -> Result<(), String> {
        let key = (username.to_string(), session_id.to_string());
        // Fast path: clone the entry out of the map so no source call or CDP
        // work ever runs while the map lock is held. No store read happens
        // here: the reservation is re-validated just before the start loop.
        // The check below is a snapshot, not a hold: `inner` is released
        // before the context lock, so a deletion racing in between is not
        // observed here. That is deliberate - the fast path is an
        // availability shortcut for a Ready context of the same owner, never
        // an authorization; a start that has to install re-checks under
        // `inner` via install_allowed below.
        let existing = {
            let inner = lock(&self.inner);
            // An owner profile deletion outranks implicit starts: the frame
            // pump (or any other non-explicit caller) must not recreate the
            // profile until `browser_open` or a new attachment lifts the
            // hold (#158). Checked before the fast path so even a leftover
            // context cannot be driven while the owner's data is gone.
            if inner.restart_holds.contains_key(username) {
                return Err(BROWSER_START_ERROR.to_string());
            }
            if inner.reservation_current(&key, reservation) {
                inner.contexts.get(&key).cloned()
            } else {
                None
            }
        };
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
        // Re-validate the reservation only when a start is actually needed:
        // the fast path above deliberately does no store read, so a Ready
        // context stays cheap and a transient DB error cannot fail it.
        let session_exists = self.session_exists(username, session_id);
        if !lock(&self.inner).install_allowed(&key, reservation, session_exists) {
            return Err(BROWSER_START_ERROR.to_string());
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
                        self.record_failure(&mut inner, &key, &error, reservation);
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
                        match self.cdp_client(username, &resolved) {
                            Ok((client, buffers)) => {
                                context.client = Some(client);
                                context.buffers = buffers;
                            }
                            Err(error) => {
                                let mut inner = lock(&self.inner);
                                self.record_failure(&mut inner, &key, &error, reservation);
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
                        self.record_failure(
                            &mut inner,
                            &key,
                            "browser start timed out",
                            reservation,
                        );
                        return Err(BROWSER_START_ERROR.to_string());
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                EngineState::Failed | EngineState::Unsupported => {
                    let mut inner = lock(&self.inner);
                    self.record_failure(&mut inner, &key, "browser start refused", reservation);
                    return Err(BROWSER_START_ERROR.to_string());
                }
            }
        }
    }

    /// Resolve the CDP client for one owner.
    ///
    /// Pipe transport: the browser process has exactly one CDP connection, so
    /// the first session context creates it from the process pipe and every
    /// later context of that owner shares the same `Arc` and event buffers. A
    /// cached client whose browser died is replaced on the next start.
    ///
    /// Socket transport (or a test source without a pipe): each context keeps
    /// its own RFC 6455 client over `<profile>/cdp.sock`.
    fn cdp_client(
        &self,
        username: &str,
        resolved: &ResolvedProfile,
    ) -> Result<(Arc<CdpClient>, EventBuffers), String> {
        if self.config.browser.sandbox.transport == crate::config::BrowserTransport::Pipe {
            let cached = {
                let inner = lock(&self.inner);
                inner
                    .owner_pipes
                    .get(username)
                    .map(|pipe| (pipe.client.clone(), pipe.buffers.clone()))
            };
            if let Some((client, buffers)) = cached {
                if !client.is_closed() {
                    return Ok((client, buffers));
                }
            }
            let Some(pipe) = self.source.take_pipe(username) else {
                // The client is gone (closed pipe, already taken, or the
                // browser died) and pipe mode never creates a Unix socket:
                // falling through to the WebSocket path would connect to a
                // path that does not exist - or, worse, a stale planted one.
                // Fail closed: stop the owner browser and drop the cached
                // client so the next call starts a fresh browser/pipe.
                let _ = self.source.stop(username);
                lock(&self.inner).owner_pipes.remove(username);
                return Err(BROWSER_PIPE_ERROR.to_string());
            };
            let buffers = EventBuffers::default();
            let client = Arc::new(CdpClient::from_pipe(
                pipe.stdout,
                pipe.stdin,
                buffers.callback(),
            )?);
            let cancel = Arc::new(AtomicBool::new(false));
            for method in [
                "Runtime.enable",
                "Log.enable",
                "Network.enable",
                "Page.enable",
            ] {
                let _ = client.request(method, json!({}), None, CDP_TIMEOUT, &cancel);
            }
            let mut inner = lock(&self.inner);
            inner.owner_pipes.insert(
                username.to_string(),
                OwnerPipe {
                    client: client.clone(),
                    buffers: buffers.clone(),
                },
            );
            return Ok((client, buffers));
        }
        let buffers = EventBuffers::default();
        let client = CdpClient::connect(
            &resolved.socket_path,
            resolved.expected_peer_uid,
            CDP_TIMEOUT,
            buffers.callback(),
        )?;
        let cancel = Arc::new(AtomicBool::new(false));
        for method in [
            "Runtime.enable",
            "Log.enable",
            "Network.enable",
            "Page.enable",
        ] {
            let _ = client.request(method, json!({}), None, CDP_TIMEOUT, &cancel);
        }
        Ok((Arc::new(client), buffers))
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
        self.call_runtime(
            tool,
            args,
            username,
            session_id,
            agent,
            permissions,
            session_servers,
            cancel,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn call_runtime(
        &self,
        tool: &str,
        args: &Value,
        username: &str,
        session_id: &str,
        agent: &str,
        permissions: &[String],
        session_servers: Option<&[String]>,
        cancel: &Arc<AtomicBool>,
        runtime: Option<crate::mcp::RuntimeMcpGuard<'_>>,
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
        // An explicit `browser_open` is owner/agent intent to start again
        // after a profile deletion; it lifts the pump hold (#158). Other
        // tools do not: they need a tab that the deletion removed anyway.
        if matches!(call, BrowserCall::Open { .. }) {
            self.lift_start_hold(username);
        }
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
                runtime,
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
        cancel: &Arc<AtomicBool>,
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
        let _drive = match drive_lock.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                self.release(&mut lock(&self.inner), username);
                return Err(BROWSER_BUSY_ERROR.to_string());
            }
        };
        let outcome: Result<CapturedFrame, String> = (|| {
            if cancel.load(Ordering::Relaxed) {
                return Err(BROWSER_BUSY_ERROR.to_string());
            }
            if let Some(control) = &self.control {
                control
                    .authorize_frame_pump(username, session_id, attachment_id)
                    .map_err(|error| error.to_string())?;
            }
            self.ensure_context(username, session_id, reservation)?;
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
            // Do not retain the context mutex while waiting on CDP:
            // the shared reaper must never wait for a slow preview.
            drop(context);
            let result =
                capture_redacted(&client, &tab.session_id, max_width, CDP_TIMEOUT, cancel)?;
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
            // `Page.captureScreenshot` returns no dimensions, and the
            // clip is capped at the viewport: report the size actually
            // encoded in the JPEG (after caps) or an explicit unknown
            // (#160), never the requested maximum.
            let (width, height) = super::jpeg::jpeg_dimension_fields(&jpeg);
            Ok(CapturedFrame {
                jpeg,
                width,
                height,
                tab_id,
            })
        })();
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
                // A context may be driven by another request. Skipping it
                // keeps this global maintenance pass non-blocking.
                if let Ok(context) = context.try_lock() {
                    if now_ms.saturating_sub(context.last_used_ms) > ttl {
                        owners.insert(key.0.clone());
                    }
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
                // The process is gone: its pipe client (if any) is dead and
                // must not be reused by the next start.
                lock(&self.inner).owner_pipes.remove(owner);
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
    ///
    /// Every in-process session deletion calls this. Out-of-process retention
    /// pruning does not: the owner's persistent browser profile deliberately
    /// survives, and the idle reaper bounds the leftover context. The Ready
    /// fast path in [`Self::ensure_context`] therefore compares the
    /// reservation's forget epoch and owner generation instead of trusting a
    /// map entry alone.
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

    /// Owner removal (user wipe): drop everything of this owner, including a
    /// restart hold from an earlier profile deletion. A recreated account with
    /// the same name must not inherit it (#158).
    pub fn remove_user(&self, username: &str) -> Result<(), String> {
        self.remove_user_records(username, false)
    }

    fn remove_user_records(&self, username: &str, keep_restart_hold: bool) -> Result<(), String> {
        // Serialize with in-flight drives before dropping their CDP clients
        // and the shared profile.
        let drive_lock = self.acquire_drive_lock(username);
        let _drive = drive_lock.lock().unwrap_or_else(|error| error.into_inner());
        {
            let mut inner = lock(&self.inner);
            inner.contexts.retain(|(owner, _), _| owner != username);
            // Drop the shared pipe client with the owner's browser.
            inner.owner_pipes.remove(username);
            if !keep_restart_hold {
                inner.restart_holds.remove(username);
            }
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
    ///
    /// The hold is set *before* the removal: a capture that reserves between
    /// the deletion's generation bump and a later hold would otherwise start
    /// the browser again. In-flight starts carry the old generation and are
    /// refused; later implicit starts are refused by the hold (#158).
    pub fn clear_owner_data(&self, username: &str) -> Result<(), String> {
        lock(&self.inner)
            .restart_holds
            .insert(username.to_string(), ());
        // Keep the hold through the removal: it is what blocks implicit
        // starts until `browser_open` or a new attachment (#158).
        self.remove_user_records(username, true)
    }

    /// Whether implicit starts are on hold for `owner` after a profile
    /// deletion (#158).
    pub(crate) fn starts_held(&self, owner: &str) -> bool {
        lock(&self.inner).restart_holds.contains_key(owner)
    }

    /// Lift the restart hold: an explicit start (`browser_open`) or a new
    /// browser attachment is owner intent to start again (#158).
    pub(crate) fn lift_start_hold(&self, owner: &str) {
        lock(&self.inner).restart_holds.remove(owner);
    }

    pub fn stop_all(&self) {
        {
            let mut inner = lock(&self.inner);
            inner.contexts.clear();
            inner.owner_pipes.clear();
            // Shutdown resets the in-memory lifecycle: a restart hold (and
            // the attachment snapshot behind it) must not survive into the
            // next run or a recreated owner (#158).
            inner.restart_holds.clear();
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
        // No browser_* globals when the surface is gated off or the session
        // subset excludes the MCP backend: otherwise Code Mode would
        // advertise tools that can never succeed.
        if !manager.available(&username, agent) || !manager.subset_allows_backend(session_servers) {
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
#[path = "manager_tests.rs"]
mod tests;
