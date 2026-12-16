//! Fail-closed per-session browser sandbox registry (#90).
//!
//! A profile is keyed by `(username, session_id)` and lives at
//! `<sandbox.dataDir>/<username>/browser/<sessionID>`. In root mode the
//! per-user base is root-owned `0710` (group = the user's sandbox GID), the
//! shared `browser/` parent is root-owned `0710` with the reserved traversal
//! GID `999`, and the profile itself is owned by the user's dedicated sandbox
//! UID/GID with mode `0700`. The derived CDP socket is always
//! `<profile>/cdp.sock`; no tool argument ever supplies a path. Profiles are
//! ephemeral and deleted on idle reap, session deletion, user wipe and server
//! shutdown.
//!
//! `start` fails closed before creating or spawning anything when the browser
//! is disabled, `sandbox.allowNetwork` is false, Landlock/local runtime is not
//! confined, the helper is missing, or root cannot drop to a dedicated UID/GID.

use crate::browser_paths::{
    binary_accessible_for_ids, remove_browser_tree_in_base, remove_profile_in_base,
};
use crate::browser_profile_dirs::ensure_profile_dirs;
use crate::config::Config;
use crate::db::now_ms;
use crate::sandbox::{BrowserLaunch, Sandbox, BROWSER_SOCKET_NAME, MAX_UNIX_SOCKET_PATH_BYTES};
use std::collections::BTreeMap;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

pub const BROWSER_UNAVAILABLE_PREFIX: &str = "browser sandbox unavailable: ";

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
    pub session_id: String,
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

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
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
}

type PendingKeyCleanup = (PathBuf, String, Option<Box<dyn BrowserProcess>>);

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
    session_id: String,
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
}

impl Entry {
    fn snapshot(&self) -> BrowserProfile {
        BrowserProfile {
            username: self.username.clone(),
            session_id: self.session_id.clone(),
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
    profiles: BTreeMap<(String, String), Entry>,
    key_locks: BTreeMap<(String, String), Arc<Mutex<()>>>,
    next_generation: u64,
}

type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

#[cfg(test)]
struct TestLaunch {
    pub username: String,
    pub session_id: String,
    pub uid: u32,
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

pub struct BrowserProfiles {
    config: crate::config::BrowserConfig,
    sandbox: Arc<Sandbox>,
    clock: Clock,
    backend: Backend,
    inner: Mutex<Inner>,
    lifecycle: RwLock<()>,
    closed: AtomicBool,
}

/// Alias matching the issue wording (`BrowserSandbox`).
pub type BrowserSandbox = BrowserProfiles;

fn lock(inner: &Mutex<Inner>) -> std::sync::MutexGuard<'_, Inner> {
    inner.lock().unwrap_or_else(|error| error.into_inner())
}

fn unavailable(reason: impl Into<String>) -> String {
    format!("{BROWSER_UNAVAILABLE_PREFIX}{}", reason.into())
}

fn validate_key(username: &str, session_id: &str) -> Result<(), String> {
    if !crate::config::valid_username(username) {
        return Err("invalid browser sandbox username".to_string());
    }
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

impl BrowserProfiles {
    pub fn new(config: Arc<Config>, sandbox: Arc<Sandbox>) -> Self {
        Self {
            config: config.browser.clone(),
            sandbox,
            clock: Arc::new(|| now_ms().max(0) as u64),
            backend: Backend::Sandbox,
            inner: Mutex::new(Inner {
                profiles: BTreeMap::new(),
                key_locks: BTreeMap::new(),
                next_generation: 0,
            }),
            lifecycle: RwLock::new(()),
            closed: AtomicBool::new(false),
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
                key_locks: BTreeMap::new(),
                next_generation: 0,
            }),
            lifecycle: RwLock::new(()),
            closed: AtomicBool::new(false),
        }
    }

    fn acquire_key_lock(&self, key: &(String, String)) -> Arc<Mutex<()>> {
        let mut inner = lock(&self.inner);
        inner
            .key_locks
            .retain(|_, lock| Arc::strong_count(lock) > 1);
        inner
            .key_locks
            .entry(key.clone())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    pub fn idle_ttl_ms(&self) -> u64 {
        self.config.sandbox.idle_ttl_ms()
    }

    /// Deterministic profile path derivation; validates the key and socket
    /// length without creating anything. Never accepts a caller-supplied path.
    pub fn profile_dir(&self, username: &str, session_id: &str) -> Result<PathBuf, String> {
        validate_key(username, session_id)?;
        let profile = self
            .sandbox
            .paths(username)
            .base
            .join("browser")
            .join(session_id);
        let socket = profile.join(BROWSER_SOCKET_NAME);
        if socket.as_os_str().as_bytes().len() > MAX_UNIX_SOCKET_PATH_BYTES {
            return Err(format!(
                "browser socket path is too long for AF_UNIX (max {MAX_UNIX_SOCKET_PATH_BYTES} bytes)"
            ));
        }
        Ok(profile)
    }

    /// Derived CDP socket path: always directly inside the per-session profile
    /// directory and never influenced by tool input or session content.
    pub fn socket_path(&self, username: &str, session_id: &str) -> Result<PathBuf, String> {
        let profile = self.profile_dir(username, session_id)?;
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

    fn unsupported_entry(&self, username: &str, session_id: &str, reason: String) -> Entry {
        let dirs = self.sandbox.paths(username);
        let profile_dir = dirs.base.join("browser").join(session_id);
        let socket_path = profile_dir.join(BROWSER_SOCKET_NAME);
        let now = self.now();
        Entry {
            username: username.to_string(),
            session_id: session_id.to_string(),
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
        }
    }

    fn fail_entry(&self, username: &str, session_id: &str, error: String) -> Entry {
        let mut entry = self.unsupported_entry(username, session_id, error);
        entry.state = BrowserProfileState::Failed;
        entry
    }

    /// Best-effort cleanup of dead `Ready` processes for other keys before a
    /// start. Called with the lifecycle read guard held but WITHOUT holding any
    /// per-key lock; each dead key is cleaned under its own non-blocking key
    /// lock so process termination completes before that key can be restarted
    /// or stopped. Busy keys are skipped (the owner of the lock will handle
    /// them), so a slow spawner never blocks unrelated starts.
    fn prune_dead_profiles(&self) {
        let keys: Vec<(String, String)> = {
            let inner = lock(&self.inner);
            inner
                .profiles
                .iter()
                .filter(|(_, entry)| entry.state == BrowserProfileState::Ready)
                .map(|(key, _)| key.clone())
                .collect()
        };
        for key in keys {
            if self.closed.load(Ordering::SeqCst) {
                break;
            }
            let key_lock = self.acquire_key_lock(&key);
            let Ok(_key_guard) = key_lock.try_lock() else {
                continue;
            };
            let cleanup = {
                let mut inner = lock(&self.inner);
                let dead = inner
                    .profiles
                    .get_mut(&key)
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
                    inner.profiles.remove(&key).map(|entry| {
                        (
                            self.sandbox.paths(&entry.username).base,
                            entry.session_id,
                            entry.process,
                        )
                    })
                } else {
                    None
                }
            };
            if let Some((base, session_id, process)) = cleanup {
                if let Some(mut process) = process {
                    process.terminate();
                }
                // Keep the registry lock across the existence check and
                // deletion so a concurrent start for the same key cannot lose
                // its new profile.
                let inner = lock(&self.inner);
                if !inner.profiles.contains_key(&key) {
                    let _ = remove_profile_in_base(&base, &session_id);
                }
            }
        }
    }

    /// Prune the requested key before starting under its per-key lock. The
    /// caller holds the key lock and lifecycle read guard, so cleanup here
    /// cannot race a concurrent start/stop for the same key.
    fn prune_before_start(&self, key: &(String, String)) -> Result<Option<BrowserProfile>, String> {
        let mut cleanup: Option<PendingKeyCleanup> = None;
        {
            let mut inner = lock(&self.inner);
            let now = self.now();
            if let Some(existing) = inner.profiles.get_mut(key) {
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
                    if let Some(entry) = inner.profiles.remove(key) {
                        cleanup = Some((
                            self.sandbox.paths(&entry.username).base,
                            entry.session_id,
                            entry.process,
                        ));
                    }
                } else if existing.state == BrowserProfileState::Starting {
                    return Err("browser profile is already starting".to_string());
                } else {
                    inner.profiles.remove(key);
                }
            }
        }
        if let Some((base, session_id, process)) = cleanup {
            if let Some(mut process) = process {
                process.terminate();
            }
            let inner = lock(&self.inner);
            if !inner.profiles.contains_key(key) {
                let _ = remove_profile_in_base(&base, &session_id);
            }
        }
        Ok(None)
    }

    /// Lazily start the per-session browser profile. Returns a snapshot on
    /// success; on any failure no trusted/unsandboxed process is started.
    pub fn start(&self, username: &str, session_id: &str) -> Result<BrowserProfile, String> {
        self.start_with_args(username, session_id, &[])
    }

    /// Like [`Self::start`] with engine arguments (used by #91 later). Socket
    /// path/profile directory are still derived exclusively server-side.
    pub fn start_with_args(
        &self,
        username: &str,
        session_id: &str,
        args: &[String],
    ) -> Result<BrowserProfile, String> {
        validate_key(username, session_id)?;
        self.profile_dir(username, session_id)?;
        let base = self.sandbox.paths(username).base;
        let key = (username.to_string(), session_id.to_string());
        // Shared lifecycle guard across the slow setup/spawn phase:
        // stop_all/remove_user take the exclusive guard and therefore never
        // tear down paths/profiles under an in-flight start. The per-key lock
        // serializes concurrent start/stop for this exact profile without
        // blocking the global registry lock, so `Starting` is observable and
        // unrelated users/sessions proceed concurrently.
        let _lifecycle = self
            .lifecycle
            .read()
            .unwrap_or_else(|error| error.into_inner());
        if self.closed.load(Ordering::SeqCst) {
            return Err(unavailable("browser profiles are shutting down"));
        }
        // Clean up other keys' dead Ready profiles before taking our own key
        // lock (per-key locking only, so no nested key-lock ordering exists).
        self.prune_dead_profiles();
        let key_lock = self.acquire_key_lock(&key);
        let _key_guard = key_lock.lock().unwrap_or_else(|error| error.into_inner());
        if self.closed.load(Ordering::SeqCst) {
            return Err(unavailable("browser profiles are shutting down"));
        }
        if let Some(profile) = self.prune_before_start(&key)? {
            return Ok(profile);
        }

        let (uid, gid, binary, env_allowlist, max_memory, max_processes, generation, now) = {
            let mut inner = lock(&self.inner);
            if self.closed.load(Ordering::SeqCst) {
                return Err(unavailable("browser profiles are shutting down"));
            }
            if let Some(entry) = inner.profiles.get(&key) {
                match entry.state {
                    BrowserProfileState::Ready | BrowserProfileState::Starting => {
                        return Err("browser profile is already starting".to_string());
                    }
                    BrowserProfileState::Failed | BrowserProfileState::Unsupported => {
                        inner.profiles.remove(&key);
                    }
                }
            }
            let now = self.now();
            let total_active = inner
                .profiles
                .values()
                .filter(|entry| entry.is_reserved())
                .count();
            let user_active = inner
                .profiles
                .values()
                .filter(|entry| entry.is_reserved() && entry.username == username)
                .count();
            if user_active >= self.config.max_concurrent_per_user {
                let message = format!(
                    "browser concurrency cap reached for user (max {})",
                    self.config.max_concurrent_per_user
                );
                inner.profiles.insert(
                    key.clone(),
                    self.fail_entry(username, session_id, message.clone()),
                );
                return Err(message);
            }
            if total_active >= self.config.max_concurrent_global {
                let message = format!(
                    "browser global concurrency cap reached (max {})",
                    self.config.max_concurrent_global
                );
                inner.profiles.insert(
                    key.clone(),
                    self.fail_entry(username, session_id, message.clone()),
                );
                return Err(message);
            }
            if let Some(problem) = self.config_problem() {
                let message = unavailable(problem);
                inner.profiles.insert(
                    key.clone(),
                    self.unsupported_entry(username, session_id, message.clone()),
                );
                return Err(message);
            }
            let resolved = match &self.backend {
                Backend::Sandbox => {
                    if let Some(problem) = self.sandbox.browser_confinement_problem() {
                        let message = unavailable(problem);
                        inner.profiles.insert(
                            key.clone(),
                            self.unsupported_entry(username, session_id, message.clone()),
                        );
                        return Err(message);
                    }
                    let (uid, gid) = match self.sandbox.browser_uid_for(username) {
                        Ok(ids) => ids,
                        Err(error) => {
                            let message = unavailable(error);
                            inner.profiles.insert(
                                key.clone(),
                                self.unsupported_entry(username, session_id, message.clone()),
                            );
                            return Err(message);
                        }
                    };
                    let Some(binary) = self.config.sandbox.binary.clone() else {
                        let message = unavailable("browser.sandbox.binary is not configured");
                        inner.profiles.insert(
                            key.clone(),
                            self.unsupported_entry(username, session_id, message.clone()),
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
                    let (current_uid, current_gid) = current_ids();
                    // The injected spawner runs without a real UID drop; keep
                    // the launch shape non-root even when tests run as root.
                    let (uid, gid) = if current_uid == 0 {
                        (20000, 20000)
                    } else {
                        (current_uid, current_gid)
                    };
                    let Some(binary) = self.config.sandbox.binary.clone() else {
                        let message = unavailable("browser.sandbox.binary is not configured");
                        inner.profiles.insert(
                            key.clone(),
                            self.unsupported_entry(username, session_id, message.clone()),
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
            let profile_dir = base.join("browser").join(session_id);
            let socket_path = profile_dir.join(BROWSER_SOCKET_NAME);
            inner.profiles.insert(
                key.clone(),
                Entry {
                    username: username.to_string(),
                    session_id: session_id.to_string(),
                    uid: resolved.0,
                    gid: resolved.1,
                    profile_dir,
                    socket_path,
                    state: BrowserProfileState::Starting,
                    pid: None,
                    started_at_ms: now,
                    last_used_ms: now,
                    error: None,
                    process: None,
                    generation,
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
        let setup = (|| -> Result<PathBuf, String> {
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
            ensure_profile_dirs(&base, session_id, owner).map_err(unavailable)
        })();
        let profile_dir = match setup {
            Ok(path) => path,
            Err(message) => {
                self.fail_starting(&key, generation, &base, session_id, &message);
                return Err(message);
            }
        };
        let socket_path = profile_dir.join(BROWSER_SOCKET_NAME);

        if self.closed.load(Ordering::SeqCst) {
            self.abort_starting(&key, generation, &base, session_id);
            return Err(unavailable("browser profiles are shutting down"));
        }

        let spawned: Result<Box<dyn BrowserProcess>, String> = match &self.backend {
            Backend::Sandbox => {
                let launch = BrowserLaunch {
                    username,
                    uid,
                    gid,
                    profile: &profile_dir,
                    socket: &socket_path,
                    binary: &binary,
                    args,
                    memory_max_bytes: max_memory,
                    max_processes,
                    env_allowlist: &env_allowlist,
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
            .get(&key)
            .map(|entry| {
                entry.generation == generation && entry.state == BrowserProfileState::Starting
            })
            .unwrap_or(false);
        if !current || self.closed.load(Ordering::SeqCst) {
            if current {
                inner.profiles.remove(&key);
            }
            drop(inner);
            if let Ok(mut process) = spawned {
                process.terminate();
            }
            let _ = remove_profile_in_base(&base, session_id);
            return Err(unavailable(if self.closed.load(Ordering::SeqCst) {
                "browser profiles are shutting down"
            } else {
                "browser profile disappeared while starting"
            }));
        }
        match spawned {
            Ok(process) => {
                let pid = process.pid();
                if let Some(entry) = inner.profiles.get_mut(&key) {
                    entry.process = Some(process);
                    entry.pid = Some(pid);
                    entry.state = BrowserProfileState::Ready;
                    entry.error = None;
                    entry.started_at_ms = now;
                    entry.last_used_ms = now;
                    return Ok(entry.snapshot());
                }
                drop(inner);
                let _ = remove_profile_in_base(&base, session_id);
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
                if let Some(entry) = inner.profiles.get_mut(&key) {
                    entry.state = BrowserProfileState::Failed;
                    entry.process = None;
                    entry.pid = None;
                    entry.error = Some(message.clone());
                }
                drop(inner);
                let _ = remove_profile_in_base(&base, session_id);
                Err(message)
            }
        }
    }

    fn fail_starting(
        &self,
        key: &(String, String),
        generation: u64,
        base: &Path,
        session_id: &str,
        message: &str,
    ) {
        let updated = {
            let mut inner = lock(&self.inner);
            match inner.profiles.get_mut(key) {
                Some(entry)
                    if entry.generation == generation
                        && entry.state == BrowserProfileState::Starting =>
                {
                    entry.state = BrowserProfileState::Failed;
                    entry.process = None;
                    entry.pid = None;
                    entry.error = Some(message.to_string());
                    true
                }
                _ => false,
            }
        };
        if updated {
            let _ = remove_profile_in_base(base, session_id);
        }
    }

    fn abort_starting(
        &self,
        key: &(String, String),
        generation: u64,
        base: &Path,
        session_id: &str,
    ) {
        let removed = {
            let mut inner = lock(&self.inner);
            let matches = inner
                .profiles
                .get(key)
                .map(|entry| {
                    entry.generation == generation && entry.state == BrowserProfileState::Starting
                })
                .unwrap_or(false);
            if matches {
                inner.profiles.remove(key);
                true
            } else {
                false
            }
        };
        if removed {
            let _ = remove_profile_in_base(base, session_id);
        }
    }

    /// Update the idle timer for a live profile. Returns false when no ready
    /// profile exists for the key.
    pub fn touch(&self, username: &str, session_id: &str) -> bool {
        if validate_key(username, session_id).is_err() {
            return false;
        }
        let key = (username.to_string(), session_id.to_string());
        let mut inner = lock(&self.inner);
        let now = self.now();
        if let Some(entry) = inner.profiles.get_mut(&key) {
            if entry.state == BrowserProfileState::Ready {
                entry.last_used_ms = now;
                return true;
            }
        }
        false
    }

    /// Non-mutating snapshot of one profile. Dead-process cleanup happens in
    /// the synchronized lifecycle paths (`start`, `reap_idle`, `stop`), so
    /// callers observing status never terminate processes or delete profile
    /// directories outside the per-key lock.
    pub fn profile(&self, username: &str, session_id: &str) -> Option<BrowserProfile> {
        if validate_key(username, session_id).is_err() {
            return None;
        }
        let key = (username.to_string(), session_id.to_string());
        let inner = lock(&self.inner);
        inner.profiles.get(&key).map(Entry::snapshot)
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

    /// Terminate one profile's process group, wait, remove its profile and
    /// registry entry. Returns whether an entry or profile directory existed.
    pub fn stop(&self, username: &str, session_id: &str) -> Result<bool, String> {
        // Participate in lifecycle synchronization so remove_user/stop_all
        // cannot return while this stop is still terminating a process.
        let _lifecycle = self
            .lifecycle
            .read()
            .unwrap_or_else(|error| error.into_inner());
        self.stop_without_lifecycle_lock(username, session_id)
    }

    fn stop_without_lifecycle_lock(
        &self,
        username: &str,
        session_id: &str,
    ) -> Result<bool, String> {
        validate_key(username, session_id)?;
        let base = self.sandbox.paths(username).base;
        let key = (username.to_string(), session_id.to_string());
        let key_lock = self.acquire_key_lock(&key);
        let _key_guard = key_lock.lock().unwrap_or_else(|error| error.into_inner());
        let entry = {
            let mut inner = lock(&self.inner);
            inner.profiles.remove(&key)
        };
        let existed = entry.is_some();
        if let Some(mut entry) = entry {
            if let Some(mut process) = entry.process.take() {
                process.terminate();
            }
        }
        let removed = {
            let inner = lock(&self.inner);
            if inner.profiles.contains_key(&key) {
                false
            } else {
                remove_profile_in_base(&base, session_id)?
            }
        };
        Ok(existed || removed)
    }

    pub fn remove_session(&self, username: &str, session_id: &str) -> Result<(), String> {
        self.stop(username, session_id).map(|_| ())
    }

    /// Run a closure while holding the exclusive lifecycle guard (blocks all
    /// browser starts/stops/reaps). Used by session deletion so profile
    /// cleanup and the atomic DB tree delete cannot race a new browser start.
    pub(crate) fn with_exclusive_lifecycle<T>(&self, f: impl FnOnce() -> T) -> T {
        let _lifecycle = self
            .lifecycle
            .write()
            .unwrap_or_else(|error| error.into_inner());
        f()
    }

    /// Stop one session while the caller already holds the exclusive
    /// lifecycle guard via `with_exclusive_lifecycle`.
    pub(crate) fn remove_session_exclusive(
        &self,
        username: &str,
        session_id: &str,
    ) -> Result<(), String> {
        self.stop_without_lifecycle_lock(username, session_id)
            .map(|_| ())
    }

    /// Terminate all profiles of one user and remove the per-user browser
    /// directory (including stale profiles not in this registry).
    pub fn remove_user(&self, username: &str) -> Result<(), String> {
        if !crate::config::valid_username(username) {
            return Err("invalid browser sandbox username".to_string());
        }
        let _lifecycle = self
            .lifecycle
            .write()
            .unwrap_or_else(|error| error.into_inner());
        loop {
            let entries: Vec<Entry> = {
                let mut inner = lock(&self.inner);
                let keys: Vec<(String, String)> = inner
                    .profiles
                    .keys()
                    .filter(|(user, _)| user == username)
                    .cloned()
                    .collect();
                keys.into_iter()
                    .filter_map(|key| inner.profiles.remove(&key))
                    .collect()
            };
            if !entries.is_empty() {
                for mut entry in entries {
                    if let Some(mut process) = entry.process.take() {
                        process.terminate();
                    }
                }
                continue;
            }
            // Delete under the lock after confirming no concurrent start
            // recreated an entry for this user; process waits stay outside.
            let inner = lock(&self.inner);
            if inner.profiles.keys().any(|(user, _)| user == username) {
                drop(inner);
                continue;
            }
            // Remove the entire browser tree through FD-relative no-follow
            // deletion: a planted symlink at `browser` is unlinked as a link
            // and never followed outside the user base.
            return remove_browser_tree_in_base(&self.sandbox.paths(username).base).map(|_| ());
        }
    }

    /// Terminate and delete every profile (shutdown/owner wipe). Returns the
    /// number of registry entries removed.
    pub fn stop_all(&self) -> usize {
        // Close the registry before taking entries: any start that already
        // holds the lock completes and is then taken here, while later or
        // waiting starts fail closed and cannot recreate a profile that this
        // shutdown sweep would delete under a live process.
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
            let base = self.sandbox.paths(&entry.username).base;
            let _ = remove_profile_in_base(&base, &entry.session_id);
        }
        count
    }

    /// Deterministic idle reaper: kills process groups whose profile has not
    /// been touched within `browser.sandbox.idleTTL`, waits, and deletes the
    /// profile directories. Returns the number of idle profiles reaped.
    pub fn reap_idle(&self, now_ms: u64) -> usize {
        let ttl_ms = self.idle_ttl_ms();
        let keys: Vec<(String, String)> = {
            let inner = lock(&self.inner);
            inner.profiles.keys().cloned().collect()
        };
        let mut reaped = 0usize;
        for key in keys {
            // Skip in-flight starts without waiting on their per-key lock (a
            // slow spawner must not stall the reaper for unrelated keys).
            {
                let inner = lock(&self.inner);
                match inner.profiles.get(&key) {
                    Some(entry) if entry.state != BrowserProfileState::Starting => {}
                    _ => continue,
                }
            }
            // Serialize each reap with start/stop for that key and with global
            // remove_user/stop_all: process termination and profile deletion must
            // finish before a fresh start may recreate/use the same path.
            let _lifecycle = self
                .lifecycle
                .read()
                .unwrap_or_else(|error| error.into_inner());
            let key_lock = self.acquire_key_lock(&key);
            let _key_guard = key_lock.lock().unwrap_or_else(|error| error.into_inner());
            let base = self.sandbox.paths(&key.0).base;
            let mut process: Option<Box<dyn BrowserProcess>> = None;
            let mut cleanup = false;
            {
                let mut inner = lock(&self.inner);
                let Some(entry) = inner.profiles.get_mut(&key) else {
                    continue;
                };
                match entry.state {
                    BrowserProfileState::Starting => {
                        // An in-flight start owns this entry and will transition
                        // it to Ready/Failed itself; never age it out mid-spawn.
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
                            cleanup = true;
                            if expired {
                                inner.profiles.remove(&key);
                                reaped += 1;
                            }
                        } else if expired {
                            if let Some(entry) = inner.profiles.remove(&key) {
                                process = entry.process;
                            }
                            cleanup = true;
                            reaped += 1;
                        }
                    }
                    BrowserProfileState::Failed | BrowserProfileState::Unsupported => {
                        if now_ms.saturating_sub(entry.last_used_ms) >= ttl_ms {
                            inner.profiles.remove(&key);
                            cleanup = true;
                            reaped += 1;
                        }
                    }
                }
            }
            if let Some(mut process) = process {
                process.terminate();
            }
            if cleanup {
                let _ = remove_profile_in_base(&base, &key.1);
            }
        }
        reaped
    }
}

/// Remove one stale profile directory purely on disk (no running server
/// registry), used by offline retention pruning after archived session trees
/// are deleted. Key validation prevents path traversal; the same symlink-safe
/// removal as the live registry is used.
pub fn remove_stale_session_profile(
    sandbox_data_dir: &Path,
    username: &str,
    session_id: &str,
) -> Result<(), String> {
    validate_key(username, session_id)?;
    let base = sandbox_data_dir.join(username);
    remove_profile_in_base(&base, session_id).map(|_| ())
}

impl Drop for BrowserProfiles {
    fn drop(&mut self) {
        self.stop_all();
    }
}

#[cfg(test)]
#[path = "browser_sandbox_tests.rs"]
mod tests;
