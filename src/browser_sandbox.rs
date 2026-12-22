//! Fail-closed per-user browser sandbox registry (#90/#105).
//!
//! There is exactly one persistent profile per user at
//! `<sandbox.dataDir>/<username>/browser/profile`, shared by every session of
//! that user. In root mode the per-user base is root-owned `0710` (group = the
//! user's sandbox GID), the shared `browser/` parent is root-owned `0710` with
//! the reserved traversal GID `999`, and the profile itself is owned by the
//! user's dedicated sandbox UID/GID with mode `0700`. Only with
//! `browser.sandbox.transport: "socket"` is a CDP socket derived at
//! `<profile>/cdp.sock`; the default pipe transport uses the helper's
//! stdin/stdout and creates none. No tool argument ever supplies a path.
//!
//! Exactly one browser process runs per user: `start` reuses a live profile and
//! a per-owner lock serializes start/stop/reap, while the browser manager
//! serializes actual CDP use across sessions of the same owner. The idle
//! reaper terminates the process (RAM) but leaves the profile directory on
//! disk, so the next call restarts with the same cookies/logins/storage.
//! Session deletion and server shutdown also keep the data; only an explicit
//! owner deletion or a user wipe removes it. A per-user disk cap is enforced
//! fail-closed before every start and re-checked by the idle reaper, which
//! stops a running browser that grew past it.
//!
//! `start` fails closed before creating or spawning anything when the browser
//! is disabled, `sandbox.allowNetwork` is false, Landlock/local runtime is not
//! confined, the helper is missing, or root cannot drop to a dedicated UID/GID.

use crate::browser_paths::{binary_accessible_for_ids, remove_browser_tree_in_base};
use crate::browser_profile_dirs::{
    ensure_profile_dir, remove_stale_socket, tree_disk_usage, WalkError, BROWSER_PROFILE_DIR_NAME,
};
use crate::config::{BrowserTransport, Config};
use crate::db::now_ms;
use crate::sandbox::{BrowserLaunch, Sandbox, BROWSER_SOCKET_NAME, MAX_UNIX_SOCKET_PATH_BYTES};
use std::collections::BTreeMap;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::Child;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

#[path = "browser_sandbox_cdp.rs"]
mod cdp;
pub use cdp::CdpPipe;

pub const BROWSER_UNAVAILABLE_PREFIX: &str = "browser sandbox unavailable: ";

/// Whether a browser start error is a capability gap that a retry cannot fix.
/// The manager maps this to the sticky `Unsupported` state; everything else
/// stays retryable (`Failed`). Only the fixed policy/confinement texts qualify:
/// a transient helper-spawn failure also contains "sandbox" but must be
/// retried, so the rule is spelled out here instead of matching that word.
pub(crate) fn is_browser_unavailable_error(error: &str) -> bool {
    error.starts_with(BROWSER_UNAVAILABLE_PREFIX)
        || error.contains("allowNetwork")
        || error.contains(crate::sandbox::BROWSER_SPAWNER_DEAD)
}

/// Per-user cap for persistent browser profile data. Chrome profiles (cache,
/// storage, service workers) grow quickly; 512 MiB matches the helper's
/// per-file `RLIMIT_FSIZE` and bounds total disk use per user. It is enforced
/// fail-closed before every start: no browser process is started on an
/// over-cap profile (the profile directory is still opened, validated and
/// re-secured first) and its data is kept until the owner deletes it.
pub const BROWSER_PROFILE_DISK_CAP_BYTES: u64 = 512 * 1024 * 1024;

/// While a `Ready` browser is live, the idle reaper re-measures its profile
/// tree at most this often per owner. The server reaper ticks every 200 ms;
/// a full recursive walk per tick and owner would be far too expensive.
const DISK_USAGE_RECHECK_MS: u64 = 5_000;

const DISK_CAP_EXCEEDED_REASON: &str = "browser profile disk cap exceeded; browser process stopped";
const DISK_CHECK_FAILED_REASON: &str =
    "browser profile disk usage check failed; browser process stopped";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserProfileState {
    Starting,
    Ready,
    Failed,
    Unsupported,
}

impl BrowserProfileState {
    pub fn as_str(self) -> &'static str {
        match self {
            BrowserProfileState::Starting => "starting",
            BrowserProfileState::Ready => "ready",
            BrowserProfileState::Failed => "failed",
            BrowserProfileState::Unsupported => "unsupported",
        }
    }
}

/// Public snapshot of one profile. `error` is fixed/sanitized text and never
/// includes environment values or credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserProfile {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub profile_dir: PathBuf,
    pub socket_path: PathBuf,
    pub state: BrowserProfileState,
    pub pid: Option<u32>,
    pub started_at_ms: u64,
    pub last_used_ms: u64,
    pub error: Option<String>,
}

impl BrowserProfile {
    pub fn is_ready(&self) -> bool {
        self.state == BrowserProfileState::Ready
    }
}

pub fn valid_session_id(session_id: &str) -> bool {
    let bytes = session_id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

trait BrowserProcess: Send {
    fn pid(&self) -> u32;
    fn is_alive(&mut self) -> bool;
    fn terminate(&mut self);
    /// Move the CDP pipe ends out of the process exactly once. The default
    /// keeps test/in-process processes (no pipe) unchanged.
    fn take_cdp_pipe(&mut self) -> Option<CdpPipe> {
        None
    }
}

struct RealBrowserProcess {
    child: Child,
    pid: i32,
    reaped: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LeaderState {
    Exited,
    Running,
    Unknown,
}

impl RealBrowserProcess {
    fn new(child: Child) -> Self {
        let pid = child.id() as i32;
        Self {
            child,
            pid,
            reaped: false,
        }
    }

    /// Check the direct child with `WNOWAIT` without reaping it: the zombie
    /// keeps the PID/PGID reserved for later group signalling. EINTR is
    /// retried; unknown waitid errors are reported as unknown (callers treat
    /// those as alive, never as exited).
    fn leader_state(&self) -> LeaderState {
        loop {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::waitid(
                    libc::P_PID,
                    self.pid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if rc == 0 {
                return if unsafe { info.si_pid() } != 0 {
                    LeaderState::Exited
                } else {
                    LeaderState::Running
                };
            }
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return LeaderState::Unknown;
        }
    }

    fn leader_exited_nowait(&self) -> bool {
        self.leader_state() == LeaderState::Exited
    }

    fn group_alive(&self) -> Option<bool> {
        let rc = unsafe { libc::kill(-self.pid, 0) };
        if rc == 0 {
            return Some(true);
        }
        if std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            Some(false)
        } else {
            None
        }
    }
}

impl BrowserProcess for RealBrowserProcess {
    fn pid(&self) -> u32 {
        self.pid.max(0) as u32
    }

    fn is_alive(&mut self) -> bool {
        if self.reaped {
            return false;
        }
        // Unknown waitid failures (e.g. ECHILD under an ignored SIGCHLD) are
        // not evidence that the process exited: keep treating it as alive so a
        // live browser is never reaped/deleted by mistake.
        !self.leader_exited_nowait()
    }

    fn take_cdp_pipe(&mut self) -> Option<CdpPipe> {
        if self.reaped {
            return None;
        }
        CdpPipe::take(&mut self.child)
    }

    fn terminate(&mut self) {
        if self.reaped {
            return;
        }
        // Terminate the whole process group (helper execs the browser tree in
        // its own group). Never reap the leader before the final SIGKILL: a
        // reaped PID/PGID can be recycled, so signal first, reap afterwards.
        let leader_exited = self.leader_exited_nowait();
        unsafe {
            libc::kill(-self.pid, libc::SIGTERM);
        }
        if !leader_exited {
            let grace = Instant::now() + Duration::from_millis(300);
            while Instant::now() < grace {
                if self.leader_exited_nowait() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        // Always SIGKILL the group too: children can outlive a SIGTERM'd
        // leader. Reap the direct child with a bounded wait so an
        // uninterruptible child cannot stall the caller indefinitely; if the
        // reap times out, a later terminate/Drop retries it (`reaped` stays
        // false).
        unsafe {
            libc::kill(-self.pid, libc::SIGKILL);
        }
        let reap_deadline = Instant::now() + Duration::from_millis(500);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) | Err(_) => {
                    self.reaped = true;
                    break;
                }
                Ok(None) => {
                    if Instant::now() >= reap_deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
        if !self.reaped {
            return;
        }
        // Adopted descendants are drained by the supervisor inside the
        // browser helper (a subreaper that only ever waits for its own
        // descendants, #159): the server never adopts browser orphans, so
        // there is nothing to reap here.
        // Even when the leader was already a zombie, descendants may remain
        // in the process group. Confirm the group is gone after SIGKILL (the
        // leader's pid/pgid was pinned until the reap above).
        let group_grace = Instant::now() + Duration::from_millis(300);
        while Instant::now() < group_grace {
            if self.group_alive() == Some(false) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for RealBrowserProcess {
    fn drop(&mut self) {
        self.terminate();
    }
}

struct Entry {
    username: String,
    uid: u32,
    gid: u32,
    profile_dir: PathBuf,
    socket_path: PathBuf,
    state: BrowserProfileState,
    pid: Option<u32>,
    started_at_ms: u64,
    last_used_ms: u64,
    error: Option<String>,
    process: Option<Box<dyn BrowserProcess>>,
    generation: u64,
    /// Last completed disk-usage measurement `(at_ms, bytes)`. The idle
    /// reaper measures a live `Ready` profile at most every
    /// [`DISK_USAGE_RECHECK_MS`] instead of walking the whole tree per tick.
    last_usage: Option<(u64, u64)>,
}

impl Entry {
    fn snapshot(&self) -> BrowserProfile {
        BrowserProfile {
            username: self.username.clone(),
            uid: self.uid,
            gid: self.gid,
            profile_dir: self.profile_dir.clone(),
            socket_path: self.socket_path.clone(),
            state: self.state,
            pid: self.pid,
            started_at_ms: self.started_at_ms,
            last_used_ms: self.last_used_ms,
            error: self.error.clone(),
        }
    }

    fn is_active(&self) -> bool {
        self.state == BrowserProfileState::Ready && self.process.is_some()
    }

    /// Starting profiles reserve a concurrency slot even though no process
    /// exists yet, so concurrent starts cannot exceed the configured caps.
    fn is_reserved(&self) -> bool {
        self.state == BrowserProfileState::Starting || self.is_active()
    }
}

struct Inner {
    /// Exactly one entry per owner: the persistent profile is shared by all
    /// sessions of that user.
    profiles: BTreeMap<String, Entry>,
    /// Per-owner lifecycle locks: two sessions of the same user never
    /// start/stop/reap the shared profile in parallel.
    owner_locks: BTreeMap<String, Arc<Mutex<()>>>,
    next_generation: u64,
}

type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

#[cfg(test)]
struct TestLaunch {
    pub username: String,
    pub session_id: String,
    /// Simulated sandbox IDs from [`test_launch_ids`] - never the real
    /// process UID/GID, because the in-process spawner does not drop
    /// privileges.
    pub uid: u32,
    /// See [`TestLaunch::uid`].
    pub gid: u32,
    pub profile_dir: PathBuf,
    pub socket_path: PathBuf,
    pub binary: PathBuf,
    pub args: Vec<String>,
    pub memory_max_bytes: u64,
    pub max_processes: u32,
    pub env_allowlist: Vec<String>,
}

#[cfg(test)]
type TestSpawner =
    Arc<dyn Fn(&TestLaunch) -> Result<Box<dyn BrowserProcess>, String> + Send + Sync>;

enum Backend {
    Sandbox,
    #[cfg(test)]
    Test(TestSpawner),
}

/// Test-only replacement for the on-disk usage walk.
#[cfg(test)]
type UsageWalk = Arc<dyn Fn(&std::path::Path) -> Result<u64, WalkError> + Send + Sync>;

pub struct BrowserProfiles {
    config: crate::config::BrowserConfig,
    sandbox: Arc<Sandbox>,
    clock: Clock,
    backend: Backend,
    inner: Mutex<Inner>,
    lifecycle: RwLock<()>,
    closed: AtomicBool,
    disk_cap_bytes: AtomicU64,
    /// Test seam: replace the on-disk usage walk so retry behavior is
    /// deterministic without provoking a real EMFILE/ENFILE/EIO.
    #[cfg(test)]
    walk: Mutex<Option<UsageWalk>>,
}

/// Alias matching the issue wording (`BrowserSandbox`).
pub type BrowserSandbox = BrowserProfiles;

fn lock(inner: &Mutex<Inner>) -> std::sync::MutexGuard<'_, Inner> {
    inner.lock().unwrap_or_else(|error| error.into_inner())
}

pub(crate) fn unavailable(reason: impl Into<String>) -> String {
    format!("{BROWSER_UNAVAILABLE_PREFIX}{}", reason.into())
}

fn validate_owner(username: &str) -> Result<(), String> {
    if !crate::config::valid_username(username) {
        return Err(unavailable("invalid browser sandbox username"));
    }
    Ok(())
}

fn validate_session_id(session_id: &str) -> Result<(), String> {
    if !valid_session_id(session_id) {
        return Err(
            "browser session id must match ^[A-Za-z0-9_-]{1,128}$ (path separators are refused)"
                .to_string(),
        );
    }
    Ok(())
}

#[cfg(test)]
fn current_ids() -> (u32, u32) {
    unsafe { (libc::geteuid(), libc::getegid()) }
}

/// Simulated launch shape of the in-process test spawner: always a dedicated
/// non-root UID/GID, regardless of the privileges the suite runs with, so
/// `sudo cargo test` does not collapse the shape to root (0/0). This is
/// documentation of the fixture, not a real identity: no privilege drop
/// happens in-process, and real UID separation is only exercised by the
/// root-gated `tests/isolation.rs` browser test.
#[cfg(test)]
fn test_launch_ids() -> (u32, u32) {
    (20000, 20000)
}

impl BrowserProfiles {
    pub fn new(config: Arc<Config>, sandbox: Arc<Sandbox>) -> Self {
        Self {
            config: config.browser.clone(),
            sandbox,
            clock: Arc::new(|| now_ms().max(0) as u64),
            backend: Backend::Sandbox,
            inner: Mutex::new(Inner {
                profiles: BTreeMap::new(),
                owner_locks: BTreeMap::new(),
                next_generation: 0,
            }),
            lifecycle: RwLock::new(()),
            closed: AtomicBool::new(false),
            disk_cap_bytes: AtomicU64::new(BROWSER_PROFILE_DISK_CAP_BYTES),
            #[cfg(test)]
            walk: Mutex::new(None),
        }
    }

    #[cfg(test)]
    fn new_for_test(
        config: Arc<Config>,
        sandbox: Arc<Sandbox>,
        clock: Clock,
        spawner: TestSpawner,
    ) -> Self {
        Self {
            config: config.browser.clone(),
            sandbox,
            clock,
            backend: Backend::Test(spawner),
            inner: Mutex::new(Inner {
                profiles: BTreeMap::new(),
                owner_locks: BTreeMap::new(),
                next_generation: 0,
            }),
            lifecycle: RwLock::new(()),
            closed: AtomicBool::new(false),
            disk_cap_bytes: AtomicU64::new(BROWSER_PROFILE_DISK_CAP_BYTES),
            #[cfg(test)]
            walk: Mutex::new(None),
        }
    }

    /// Measure the owner's browser tree, with the test walk override when one
    /// was installed.
    fn measure_disk_usage(&self, root: &std::path::Path) -> Result<u64, WalkError> {
        #[cfg(test)]
        if let Some(walk) = self
            .walk
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
        {
            return walk(root);
        }
        tree_disk_usage(root)
    }

    fn acquire_owner_lock(&self, username: &str) -> Arc<Mutex<()>> {
        let mut inner = lock(&self.inner);
        inner
            .owner_locks
            .retain(|_, lock| Arc::strong_count(lock) > 1);
        inner
            .owner_locks
            .entry(username.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    pub fn idle_ttl_ms(&self) -> u64 {
        self.config.sandbox.idle_ttl_ms()
    }

    /// Test seam for exercising the disk cap without writing hundreds of MiB.
    #[cfg(test)]
    pub(crate) fn disk_cap_bytes(&self) -> u64 {
        self.disk_cap_bytes.load(Ordering::SeqCst)
    }

    /// Test seam for exercising the disk cap without writing hundreds of MiB.
    #[cfg(test)]
    pub(crate) fn set_disk_cap_bytes_for_test(&self, bytes: u64) {
        self.disk_cap_bytes.store(bytes, Ordering::SeqCst);
    }

    /// Deterministic profile path derivation; validates the owner and socket
    /// length without creating anything. Never accepts a caller-supplied path.
    /// The path is per user, not per session: all sessions of one user share
    /// the same persistent profile.
    pub fn profile_dir(&self, username: &str) -> Result<PathBuf, String> {
        validate_owner(username)?;
        let profile = self
            .sandbox
            .paths(username)
            .base
            .join("browser")
            .join(BROWSER_PROFILE_DIR_NAME);
        // The AF_UNIX path limit only applies to the socket transport; the
        // default pipe transport creates no socket, so a deep dataDir stays
        // usable there.
        if self.config.sandbox.transport == BrowserTransport::Socket {
            let socket = profile.join(BROWSER_SOCKET_NAME);
            if socket.as_os_str().as_bytes().len() > MAX_UNIX_SOCKET_PATH_BYTES {
                return Err(format!(
                    "browser socket path is too long for AF_UNIX (max {MAX_UNIX_SOCKET_PATH_BYTES} bytes)"
                ));
            }
        }
        Ok(profile)
    }

    /// Derived CDP socket path for `transport: "socket"`: directly inside
    /// the per-user profile directory and never influenced by tool input or
    /// session content. The pipe transport creates no socket.
    pub fn socket_path(&self, username: &str) -> Result<PathBuf, String> {
        let profile = self.profile_dir(username)?;
        Ok(profile.join(BROWSER_SOCKET_NAME))
    }

    fn config_problem(&self) -> Option<String> {
        if !self.config.enabled {
            return Some("browser is disabled in config".to_string());
        }
        if !self.sandbox.config().allow_network {
            return Some(
                "sandbox.allowNetwork is false; browser processes are disabled".to_string(),
            );
        }
        if !self.config.sandbox.enabled {
            return Some(
                "browser.sandbox.enabled is false (no unsandboxed browser mode)".to_string(),
            );
        }
        if self.config.sandbox.binary.is_none() {
            return Some("browser.sandbox.binary is not configured".to_string());
        }
        if self.config.sandbox.socket_dir.is_none() {
            return Some("browser.sandbox.socketDir is not configured".to_string());
        }
        None
    }

    fn unsupported_entry(&self, username: &str, reason: String) -> Entry {
        let dirs = self.sandbox.paths(username);
        let profile_dir = dirs.base.join("browser").join(BROWSER_PROFILE_DIR_NAME);
        let socket_path = profile_dir.join(BROWSER_SOCKET_NAME);
        let now = self.now();
        Entry {
            username: username.to_string(),
            uid: 0,
            gid: 0,
            profile_dir,
            socket_path,
            state: BrowserProfileState::Unsupported,
            pid: None,
            started_at_ms: now,
            last_used_ms: now,
            error: Some(reason),
            process: None,
            generation: 0,
            last_usage: None,
        }
    }

    fn fail_entry(&self, username: &str, error: String) -> Entry {
        let mut entry = self.unsupported_entry(username, error);
        entry.state = BrowserProfileState::Failed;
        entry
    }

    /// Best-effort cleanup of dead `Ready` processes for other owners before a
    /// start. Called with the lifecycle read guard held but WITHOUT holding any
    /// per-owner lock; each dead owner is cleaned under its own non-blocking
    /// lock so process termination completes before that owner can be
    /// restarted or stopped. Busy owners are skipped (the owner of the lock
    /// will handle them), so a slow spawner never blocks unrelated starts.
    /// The persistent profile directory is never deleted here.
    fn prune_dead_profiles(&self) {
        let owners: Vec<String> = {
            let inner = lock(&self.inner);
            inner
                .profiles
                .iter()
                .filter(|(_, entry)| entry.state == BrowserProfileState::Ready)
                .map(|(owner, _)| owner.clone())
                .collect()
        };
        for owner in owners {
            if self.closed.load(Ordering::SeqCst) {
                break;
            }
            let owner_lock = self.acquire_owner_lock(&owner);
            let Ok(_owner_guard) = owner_lock.try_lock() else {
                continue;
            };
            let process = {
                let mut inner = lock(&self.inner);
                let dead = inner
                    .profiles
                    .get_mut(&owner)
                    .map(|entry| {
                        if entry.state == BrowserProfileState::Ready {
                            let alive = entry
                                .process
                                .as_mut()
                                .map(|process| process.is_alive())
                                .unwrap_or(false);
                            !alive
                        } else {
                            false
                        }
                    })
                    .unwrap_or(false);
                if dead {
                    inner.profiles.remove(&owner).and_then(|e| e.process)
                } else {
                    None
                }
            };
            if let Some(mut process) = process {
                process.terminate();
            }
        }
    }

    /// Prune the owner's entry before starting under its per-owner lock. The
    /// caller holds the owner lock and lifecycle read guard, so cleanup here
    /// cannot race a concurrent start/stop for the same owner. A dead
    /// process is terminated but its persistent profile stays.
    fn prune_before_start(&self, owner: &str) -> Result<Option<BrowserProfile>, String> {
        let mut process: Option<Box<dyn BrowserProcess>> = None;
        {
            let mut inner = lock(&self.inner);
            let now = self.now();
            if let Some(existing) = inner.profiles.get_mut(owner) {
                if existing.state == BrowserProfileState::Ready {
                    let alive = existing
                        .process
                        .as_mut()
                        .map(|process| process.is_alive())
                        .unwrap_or(false);
                    if alive {
                        existing.last_used_ms = now;
                        return Ok(Some(existing.snapshot()));
                    }
                    if let Some(entry) = inner.profiles.remove(owner) {
                        process = entry.process;
                    }
                } else if existing.state == BrowserProfileState::Starting {
                    return Err("browser profile is already starting".to_string());
                } else {
                    inner.profiles.remove(owner);
                }
            }
        }
        if let Some(mut process) = process {
            process.terminate();
        }
        Ok(None)
    }

    /// Lazily start (or reuse) the one persistent browser profile of a user.
    /// Returns a snapshot on success; on any failure no trusted/unsandboxed
    /// process is started and the stored profile data is kept.
    pub fn start(&self, username: &str, session_id: &str) -> Result<BrowserProfile, String> {
        self.start_with_args(username, session_id, &[])
    }

    /// Like [`Self::start`] with engine arguments. The session id is validated
    /// for its existing contract but never selects the profile path: all
    /// sessions of a user share `<base>/browser/profile`. Socket path and
    /// profile directory are derived exclusively server-side.
    pub fn start_with_args(
        &self,
        username: &str,
        session_id: &str,
        args: &[String],
    ) -> Result<BrowserProfile, String> {
        validate_owner(username)?;
        validate_session_id(session_id)?;
        let profile_dir = self.profile_dir(username)?;
        let base = self.sandbox.paths(username).base;
        // Shared lifecycle guard across the slow setup/spawn phase:
        // stop_all/remove_user take the exclusive guard and therefore never
        // tear down paths/profiles under an in-flight start. The per-owner lock
        // serializes concurrent start/stop for the same shared profile without
        // blocking the global registry lock, so `Starting` is observable and
        // unrelated users proceed concurrently.
        let _lifecycle = self
            .lifecycle
            .read()
            .unwrap_or_else(|error| error.into_inner());
        if self.closed.load(Ordering::SeqCst) {
            return Err(unavailable("browser profiles are shutting down"));
        }
        // Clean up other owners' dead Ready profiles before taking our own
        // owner lock (per-owner locking only, so no nested lock ordering).
        self.prune_dead_profiles();
        let owner_lock = self.acquire_owner_lock(username);
        let _owner_guard = owner_lock.lock().unwrap_or_else(|error| error.into_inner());
        if self.closed.load(Ordering::SeqCst) {
            return Err(unavailable("browser profiles are shutting down"));
        }
        if let Some(profile) = self.prune_before_start(username)? {
            return Ok(profile);
        }

        let (uid, gid, binary, env_allowlist, max_memory, max_processes, generation, now) = {
            let mut inner = lock(&self.inner);
            if self.closed.load(Ordering::SeqCst) {
                return Err(unavailable("browser profiles are shutting down"));
            }
            if let Some(entry) = inner.profiles.get(username) {
                match entry.state {
                    BrowserProfileState::Ready | BrowserProfileState::Starting => {
                        return Err("browser profile is already starting".to_string());
                    }
                    BrowserProfileState::Failed | BrowserProfileState::Unsupported => {
                        inner.profiles.remove(username);
                    }
                }
            }
            let now = self.now();
            let total_active = inner
                .profiles
                .values()
                .filter(|entry| entry.is_reserved())
                .count();
            // There is exactly one entry per owner, so the per-user profile cap
            // is structurally satisfied (at most one reserved entry). The
            // configurable per-user limit still bounds in-flight calls in
            // `BrowserManager::reserve`; only the global profile cap needs a
            // branch here.
            if total_active >= self.config.max_concurrent_global {
                let message = format!(
                    "browser global concurrency cap reached (max {})",
                    self.config.max_concurrent_global
                );
                inner.profiles.insert(
                    username.to_string(),
                    self.fail_entry(username, message.clone()),
                );
                return Err(message);
            }
            if let Some(problem) = self.config_problem() {
                let message = unavailable(problem);
                inner.profiles.insert(
                    username.to_string(),
                    self.unsupported_entry(username, message.clone()),
                );
                return Err(message);
            }
            let resolved = match &self.backend {
                Backend::Sandbox => {
                    if let Some(problem) = self.sandbox.browser_confinement_problem() {
                        let message = unavailable(problem);
                        inner.profiles.insert(
                            username.to_string(),
                            self.unsupported_entry(username, message.clone()),
                        );
                        return Err(message);
                    }
                    let (uid, gid) = match self.sandbox.browser_uid_for(username) {
                        Ok(ids) => ids,
                        Err(error) => {
                            let message = unavailable(error);
                            inner.profiles.insert(
                                username.to_string(),
                                self.unsupported_entry(username, message.clone()),
                            );
                            return Err(message);
                        }
                    };
                    let Some(binary) = self.config.sandbox.binary.clone() else {
                        let message = unavailable("browser.sandbox.binary is not configured");
                        inner.profiles.insert(
                            username.to_string(),
                            self.unsupported_entry(username, message.clone()),
                        );
                        return Err(message);
                    };
                    (
                        uid,
                        gid,
                        binary,
                        self.config.sandbox.env_allowlist.clone(),
                        self.config.sandbox.max_memory_bytes,
                        self.config.sandbox.max_processes,
                    )
                }
                #[cfg(test)]
                Backend::Test(_) => {
                    // The injected spawner runs in-process without a UID
                    // drop. Report the simulated dedicated non-root shape
                    // anyway, so tests keep covering it under `sudo`.
                    let (uid, gid) = test_launch_ids();
                    let Some(binary) = self.config.sandbox.binary.clone() else {
                        let message = unavailable("browser.sandbox.binary is not configured");
                        inner.profiles.insert(
                            username.to_string(),
                            self.unsupported_entry(username, message.clone()),
                        );
                        return Err(message);
                    };
                    (
                        uid,
                        gid,
                        binary,
                        self.config.sandbox.env_allowlist.clone(),
                        self.config.sandbox.max_memory_bytes,
                        self.config.sandbox.max_processes,
                    )
                }
            };
            inner.next_generation = inner.next_generation.wrapping_add(1).max(1);
            let generation = inner.next_generation;
            let socket_path = profile_dir.join(BROWSER_SOCKET_NAME);
            inner.profiles.insert(
                username.to_string(),
                Entry {
                    username: username.to_string(),
                    uid: resolved.0,
                    gid: resolved.1,
                    profile_dir: profile_dir.clone(),
                    socket_path,
                    state: BrowserProfileState::Starting,
                    pid: None,
                    started_at_ms: now,
                    last_used_ms: now,
                    error: None,
                    process: None,
                    generation,
                    last_usage: None,
                },
            );
            (
                resolved.0, resolved.1, resolved.2, resolved.3, resolved.4, resolved.5, generation,
                now,
            )
        };

        let owner = match &self.backend {
            Backend::Sandbox => Some((uid, gid)),
            #[cfg(test)]
            Backend::Test(_) => None,
        };
        let setup = (|| -> Result<(), String> {
            match &self.backend {
                Backend::Sandbox => {
                    binary_accessible_for_ids(&binary, uid, gid).map_err(unavailable)?;
                    self.sandbox
                        .ensure(username)
                        .map_err(|error| format!("browser sandbox unavailable: {error}"))?;
                }
                #[cfg(test)]
                Backend::Test(_) => {
                    std::fs::create_dir_all(&base).map_err(|error| {
                        format!("cannot prepare browser base {}: {error}", base.display())
                    })?;
                }
            }
            ensure_profile_dir(&base, owner).map_err(unavailable)?;
            remove_stale_socket(&profile_dir, BROWSER_SOCKET_NAME).map_err(unavailable)?;
            // Per-user disk cap: checked before every spawn against the whole
            // browser tree (profile plus any leftover legacy directories).
            // The profile directory above is already opened/validated by
            // `ensure_profile_dir`; over-cap data starts no process and the
            // owner must delete it.
            let used = tree_disk_usage(&base.join("browser"))
                .map_err(|error| unavailable(error.to_string()))?;
            let cap = self.disk_cap_bytes.load(Ordering::SeqCst);
            if used > cap {
                return Err(unavailable(format!(
                    "browser profile disk cap exceeded ({used} of {cap} bytes); delete stored browser data to continue"
                )));
            }
            Ok(())
        })();
        if let Err(message) = setup {
            self.fail_starting(username, generation, &message);
            return Err(message);
        }
        let socket_path = profile_dir.join(BROWSER_SOCKET_NAME);

        if self.closed.load(Ordering::SeqCst) {
            self.abort_starting(username, generation);
            return Err(unavailable("browser profiles are shutting down"));
        }

        let cdp_pipe = self.config.sandbox.transport == BrowserTransport::Pipe;
        // Hans builds the Chromium arguments for its own launcher; the test
        // backend keeps the caller's raw args (its fake browser inspects them).
        let launch_args: Vec<String> = match &self.backend {
            Backend::Sandbox => {
                let mut combined = Vec::new();
                if cdp_pipe {
                    combined.extend(cdp::default_browser_args(&profile_dir));
                }
                combined.extend(args.iter().cloned());
                combined
            }
            #[cfg(test)]
            Backend::Test(_) => args.to_vec(),
        };
        let spawned: Result<Box<dyn BrowserProcess>, String> = match &self.backend {
            Backend::Sandbox => {
                let launch = BrowserLaunch {
                    username,
                    uid,
                    gid,
                    profile: &profile_dir,
                    socket: &socket_path,
                    binary: &binary,
                    args: &launch_args,
                    memory_max_bytes: max_memory,
                    max_processes,
                    env_allowlist: &env_allowlist,
                    cdp_pipe,
                };
                match self.sandbox.spawn_browser_process(&launch) {
                    Ok(child) => {
                        Ok(Box::new(RealBrowserProcess::new(child)) as Box<dyn BrowserProcess>)
                    }
                    Err(error) => Err(error),
                }
            }
            #[cfg(test)]
            Backend::Test(spawner) => {
                let launch = TestLaunch {
                    username: username.to_string(),
                    session_id: session_id.to_string(),
                    uid,
                    gid,
                    profile_dir: profile_dir.clone(),
                    socket_path: socket_path.clone(),
                    binary,
                    args: args.to_vec(),
                    memory_max_bytes: max_memory,
                    max_processes,
                    env_allowlist,
                };
                spawner(&launch)
            }
        };

        let mut inner = lock(&self.inner);
        let current = inner
            .profiles
            .get(username)
            .map(|entry| {
                entry.generation == generation && entry.state == BrowserProfileState::Starting
            })
            .unwrap_or(false);
        if !current || self.closed.load(Ordering::SeqCst) {
            if current {
                inner.profiles.remove(username);
            }
            drop(inner);
            if let Ok(mut process) = spawned {
                process.terminate();
            }
            return Err(unavailable(if self.closed.load(Ordering::SeqCst) {
                "browser profiles are shutting down"
            } else {
                "browser profile disappeared while starting"
            }));
        }
        match spawned {
            Ok(process) => {
                let pid = process.pid();
                if let Some(entry) = inner.profiles.get_mut(username) {
                    entry.process = Some(process);
                    entry.pid = Some(pid);
                    entry.state = BrowserProfileState::Ready;
                    entry.error = None;
                    entry.started_at_ms = now;
                    entry.last_used_ms = now;
                    return Ok(entry.snapshot());
                }
                drop(inner);
                Err("browser profile disappeared while starting".to_string())
            }
            Err(error) => {
                let message = if error.starts_with(BROWSER_UNAVAILABLE_PREFIX)
                    || error.starts_with("browser ")
                {
                    error
                } else {
                    format!("browser start failed: {error}")
                };
                if let Some(entry) = inner.profiles.get_mut(username) {
                    entry.state = BrowserProfileState::Failed;
                    entry.process = None;
                    entry.pid = None;
                    entry.error = Some(message.clone());
                }
                drop(inner);
                Err(message)
            }
        }
    }

    fn fail_starting(&self, owner: &str, generation: u64, message: &str) {
        let mut inner = lock(&self.inner);
        if let Some(entry) = inner.profiles.get_mut(owner) {
            if entry.generation == generation && entry.state == BrowserProfileState::Starting {
                entry.state = BrowserProfileState::Failed;
                entry.process = None;
                entry.pid = None;
                entry.error = Some(message.to_string());
            }
        }
    }

    fn abort_starting(&self, owner: &str, generation: u64) {
        let mut inner = lock(&self.inner);
        let matches = inner
            .profiles
            .get(owner)
            .map(|entry| {
                entry.generation == generation && entry.state == BrowserProfileState::Starting
            })
            .unwrap_or(false);
        if matches {
            inner.profiles.remove(owner);
        }
    }

    /// Update the idle timer for the owner's live profile. Returns false when
    /// no ready profile exists. The session id is part of the caller contract
    /// but never selects a profile.
    pub fn touch(&self, username: &str, session_id: &str) -> bool {
        if validate_owner(username).is_err() || validate_session_id(session_id).is_err() {
            return false;
        }
        let mut inner = lock(&self.inner);
        let now = self.now();
        if let Some(entry) = inner.profiles.get_mut(username) {
            if entry.state == BrowserProfileState::Ready {
                entry.last_used_ms = now;
                return true;
            }
        }
        false
    }

    /// Non-mutating snapshot of the owner's profile. Dead-process cleanup
    /// happens in the synchronized lifecycle paths (`start`, `reap_idle`,
    /// `stop`), so callers observing status never terminate processes or
    /// delete profile directories outside the per-owner lock.
    pub fn profile(&self, username: &str) -> Option<BrowserProfile> {
        if validate_owner(username).is_err() {
            return None;
        }
        let inner = lock(&self.inner);
        inner.profiles.get(username).map(Entry::snapshot)
    }

    /// Snapshot every known profile (for status/diagnostics/tests).
    pub fn profiles(&self) -> Vec<BrowserProfile> {
        let inner = lock(&self.inner);
        inner.profiles.values().map(Entry::snapshot).collect()
    }

    pub fn active_count(&self) -> usize {
        let inner = lock(&self.inner);
        inner
            .profiles
            .values()
            .filter(|entry| entry.is_active())
            .count()
    }

    /// Terminate the owner's browser process group, wait, and remove its
    /// registry entry. The persistent profile directory stays on disk.
    /// Returns whether an entry existed.
    pub fn stop(&self, username: &str) -> Result<bool, String> {
        // Participate in lifecycle synchronization so remove_owner_data/
        // stop_all cannot return while this stop is still terminating a process.
        let _lifecycle = self
            .lifecycle
            .read()
            .unwrap_or_else(|error| error.into_inner());
        validate_owner(username)?;
        let owner_lock = self.acquire_owner_lock(username);
        let _owner_guard = owner_lock.lock().unwrap_or_else(|error| error.into_inner());
        let entry = {
            let mut inner = lock(&self.inner);
            inner.profiles.remove(username)
        };
        let existed = entry.is_some();
        if let Some(mut entry) = entry {
            if let Some(mut process) = entry.process.take() {
                process.terminate();
            }
        }
        Ok(existed)
    }

    /// Owner-initiated deletion of all stored browser data for one user:
    /// terminate the process, then remove the whole `browser/` tree through
    /// FD-relative no-follow deletion (a planted symlink is unlinked as a
    /// link, never followed).
    pub fn remove_owner_data(&self, username: &str) -> Result<(), String> {
        validate_owner(username)?;
        let _lifecycle = self
            .lifecycle
            .write()
            .unwrap_or_else(|error| error.into_inner());
        let owner_lock = self.acquire_owner_lock(username);
        let _owner_guard = owner_lock.lock().unwrap_or_else(|error| error.into_inner());
        let entry = {
            let mut inner = lock(&self.inner);
            inner.profiles.remove(username)
        };
        if let Some(mut entry) = entry {
            if let Some(mut process) = entry.process.take() {
                process.terminate();
            }
        }
        remove_browser_tree_in_base(&self.sandbox.paths(username).base).map(|_| ())
    }

    /// User wipe: same as [`Self::remove_owner_data`]; kept as the existing
    /// name used by `App::wipe_user_data`.
    pub fn remove_user(&self, username: &str) -> Result<(), String> {
        self.remove_owner_data(username)
    }

    /// Terminate every browser process (shutdown). The persistent profile
    /// directories are deliberately kept so the next server run reuses the
    /// cookies/logins. Returns the number of registry entries removed.
    pub fn stop_all(&self) -> usize {
        // Close the registry before taking entries: any start that already
        // holds the lock completes and is then taken here, while later or
        // waiting starts fail closed.
        self.closed.store(true, Ordering::SeqCst);
        // Wait for any in-flight start to observe `closed` and unwind before
        // taking entries, then no new start can recreate profiles.
        let _lifecycle = self
            .lifecycle
            .write()
            .unwrap_or_else(|error| error.into_inner());
        let entries: Vec<Entry> = {
            let mut inner = lock(&self.inner);
            std::mem::take(&mut inner.profiles).into_values().collect()
        };
        let count = entries.len();
        for mut entry in entries {
            if let Some(mut process) = entry.process.take() {
                process.terminate();
            }
        }
        count
    }

    /// Deterministic idle reaper: kills process groups whose profile has not
    /// been touched within `browser.sandbox.idleTTL`, waits, and drops their
    /// registry entries. It also stops a running browser whose profile tree
    /// exceeds the per-user disk cap, and ages out `Starting` entries left
    /// behind by a panicked start. The on-disk profile is never deleted, so the
    /// next start reuses the same cookies/logins. Returns the number of
    /// profiles reaped.
    ///
    /// The disk cap is re-checked here because a running browser can grow far
    /// past it between starts. Only a live `Ready` profile is measured, at most
    /// every [`DISK_USAGE_RECHECK_MS`] per owner: the walk is a full recursive
    /// tree scan and the reaper ticks every 200 ms. A transient walk error
    /// (EMFILE/ENFILE/EIO) is retried once, then fails closed; permanent
    /// depth/budget/validation errors fail closed immediately (the process is
    /// stopped, the data kept, the entry marked `Failed`); an unreadable tree
    /// is never treated as under-cap. A browser can still grow
    /// past the cap between measurements, which is the documented residual.
    pub fn reap_idle(&self, now_ms: u64) -> usize {
        let ttl_ms = self.idle_ttl_ms();
        let cap = self.disk_cap_bytes.load(Ordering::SeqCst);
        let owners: Vec<String> = {
            let inner = lock(&self.inner);
            inner.profiles.keys().cloned().collect()
        };
        #[derive(Clone, Copy)]
        enum Mode {
            Skip,
            TryLock,
        }
        let mut reaped = 0usize;
        for owner in owners {
            // Never block the shared reaper thread on an owner: a slow live
            // start or a long termination must not stall unrelated owners.
            // An expired entry is retried on the next tick once the lock is
            // free. A Starting entry younger than the TTL is left alone.
            let mode = {
                let inner = lock(&self.inner);
                match inner.profiles.get(&owner) {
                    None => Mode::Skip,
                    Some(entry) if entry.state == BrowserProfileState::Starting => {
                        if now_ms.saturating_sub(entry.started_at_ms) >= ttl_ms {
                            Mode::TryLock
                        } else {
                            Mode::Skip
                        }
                    }
                    Some(_) => Mode::TryLock,
                }
            };
            // Serialize each reap with start/stop for that owner and with
            // global remove_owner_data/stop_all.
            let _lifecycle = match mode {
                Mode::Skip => continue,
                Mode::TryLock => self
                    .lifecycle
                    .read()
                    .unwrap_or_else(|error| error.into_inner()),
            };
            let owner_lock = self.acquire_owner_lock(&owner);
            let _owner_guard = match owner_lock.try_lock() {
                Ok(guard) => guard,
                Err(_) => continue,
            };
            let mut process: Option<Box<dyn BrowserProcess>> = None;
            let mut measure = false;
            {
                let mut inner = lock(&self.inner);
                let Some(entry) = inner.profiles.get_mut(&owner) else {
                    continue;
                };
                match entry.state {
                    BrowserProfileState::Starting => {
                        if now_ms.saturating_sub(entry.started_at_ms) >= ttl_ms {
                            inner.profiles.remove(&owner);
                            reaped += 1;
                        }
                        continue;
                    }
                    BrowserProfileState::Failed | BrowserProfileState::Unsupported => {
                        if now_ms.saturating_sub(entry.last_used_ms) >= ttl_ms {
                            inner.profiles.remove(&owner);
                            reaped += 1;
                        }
                        continue;
                    }
                    BrowserProfileState::Ready => {
                        let alive = entry
                            .process
                            .as_mut()
                            .map(|process| process.is_alive())
                            .unwrap_or(false);
                        let expired = now_ms.saturating_sub(entry.last_used_ms) >= ttl_ms;
                        if !alive {
                            process = entry.process.take();
                            entry.state = BrowserProfileState::Failed;
                            entry.pid = None;
                            entry.error = Some("browser process exited".to_string());
                            if expired {
                                inner.profiles.remove(&owner);
                                reaped += 1;
                            }
                        } else if expired {
                            if let Some(entry) = inner.profiles.remove(&owner) {
                                process = entry.process;
                            }
                            reaped += 1;
                        } else {
                            // Only a live, unexpired Ready profile is worth a
                            // full walk, and only once per recheck interval.
                            measure = entry
                                .last_usage
                                .map(|(at, _)| now_ms.saturating_sub(at) >= DISK_USAGE_RECHECK_MS)
                                .unwrap_or(true);
                        }
                    }
                }
            }
            if let Some(mut process) = process {
                process.terminate();
            }
            if !measure {
                continue;
            }
            // Measure outside `inner`; the owner lock keeps starts/stops of
            // this owner out, so the tree cannot be replaced mid-walk.
            let root = self.sandbox.paths(&owner).base.join("browser");
            let used = match self.measure_disk_usage(&root) {
                Ok(bytes) => Ok(bytes),
                // Retry once only for transient errno-class failures
                // (EMFILE, ENFILE, EIO): depth/budget/validation errors would
                // repeat identically and must fail closed immediately.
                Err(error) if error.is_transient() => self.measure_disk_usage(&root),
                Err(error) => Err(error),
            };
            let mut process: Option<Box<dyn BrowserProcess>> = None;
            {
                let mut inner = lock(&self.inner);
                let Some(entry) = inner.profiles.get_mut(&owner) else {
                    continue;
                };
                if entry.state != BrowserProfileState::Ready {
                    continue;
                }
                match used {
                    Ok(bytes) => {
                        entry.last_usage = Some((now_ms, bytes));
                        if bytes > cap {
                            // Stop the process but keep the data: the owner
                            // must delete it. A new start still opens and
                            // validates the profile before the cap check, but
                            // it never spawns a browser on over-cap data.
                            process = entry.process.take();
                            entry.state = BrowserProfileState::Failed;
                            entry.pid = None;
                            entry.error = Some(DISK_CAP_EXCEEDED_REASON.to_string());
                            reaped += 1;
                        }
                    }
                    Err(_) => {
                        // Fail closed like the start path: an unreadable or
                        // oversized tree must never count as under-cap.
                        process = entry.process.take();
                        entry.state = BrowserProfileState::Failed;
                        entry.pid = None;
                        entry.error = Some(DISK_CHECK_FAILED_REASON.to_string());
                        reaped += 1;
                    }
                }
            }
            if let Some(mut process) = process {
                process.terminate();
            }
        }
        reaped
    }
}

impl Drop for BrowserProfiles {
    fn drop(&mut self) {
        self.stop_all();
    }
}

#[cfg(test)]
#[path = "browser_sandbox_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "browser_sandbox_cdp_tests.rs"]
mod cdp_tests;
