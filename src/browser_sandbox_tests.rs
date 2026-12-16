/// Unit tests for the browser sandbox registry (#90).
///
/// These run unprivileged in CI by injecting a fake process spawner: no real
/// helper, UID drop or browser is needed. The real Landlock/UID/seccomp path
/// is covered by the root-guarded `tests/isolation.rs::browser_profile_isolation`.
use super::*;
use crate::browser::engine::ProfileSource;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hans-browser-sandbox-{name}-{}-{}-{}",
        std::process::id(),
        crate::db::now_ms(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

const FAKE_BROWSER: &str = r#"#!/bin/sh
printf 'pwd=%s\n' "$PWD" > "$HOME/browser-probe.txt"
printf 'user=%s\n' "$USER" >> "$HOME/browser-probe.txt"
printf 'tmp=%s\n' "$TMPDIR" >> "$HOME/browser-probe.txt"
printf 'arg=%s\n' "${1:-}" >> "$HOME/browser-probe.txt"
exec sleep 30
"#;

fn fixture(
    name: &str,
    max_user: usize,
    max_global: usize,
    ttl: u64,
    allow_network: bool,
) -> (PathBuf, Arc<Config>, Arc<Sandbox>) {
    let dir = temp_dir(name);
    let binary = dir.join("fake-browser");
    std::fs::write(&binary, FAKE_BROWSER).unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    let socket_dir = dir.join("run");
    std::fs::create_dir_all(&socket_dir).unwrap();
    std::fs::set_permissions(&socket_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let data_dir = dir.join("sandboxes");
    let value = serde_json::json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": "scrypt$1$a$b", "role": "admin"},
            {"username": "bob", "passwordHash": "scrypt$1$a$c", "role": "user"}
        ],
        "sandbox": {
            "runtime": "auto",
            "dataDir": data_dir,
            "uidBase": 20000,
            "allowNetwork": allow_network
        },
        "browser": {
            "enabled": true,
            "maxConcurrentPerUser": max_user,
            "maxConcurrentGlobal": max_global,
            "sandbox": {
                "binary": binary,
                "socketDir": socket_dir,
                "idleTTL": ttl,
                "envAllowlist": ["TZ"]
            }
        }
    });
    let config = Arc::new(
        crate::config::validate_config(&value, &dir.join("hans.json").to_string_lossy()).unwrap(),
    );
    let sandbox = Arc::new(Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap());
    (dir, config, sandbox)
}

fn spawn_fake_browser(launch: &TestLaunch) -> Result<Box<dyn BrowserProcess>, String> {
    assert!(!launch.username.is_empty());
    assert!(valid_session_id(&launch.session_id));
    assert!(launch.uid != 0 && launch.gid != 0);
    assert_eq!(
        launch.socket_path.parent(),
        Some(launch.profile_dir.as_path())
    );
    assert!(launch.profile_dir.is_dir());
    assert!(launch.profile_dir.join("tmp").is_dir());
    assert!(launch.binary.is_file());
    assert!(launch.memory_max_bytes > 0 && launch.max_processes > 0);
    assert!(launch.env_allowlist.iter().any(|name| name == "TZ"));
    let mut command = Command::new(&launch.binary);
    command
        .args(&launch.args)
        .current_dir(&launch.profile_dir)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", &launch.profile_dir)
        .env("TMPDIR", launch.profile_dir.join("tmp"))
        .env("USER", format!("hans-{}", launch.username))
        .env("LANG", "C.UTF-8")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command.process_group(0);
    let child = command.spawn().map_err(|error| error.to_string())?;
    Ok(Box::new(RealBrowserProcess::new(child)))
}

fn wait_for_probe(path: &Path) -> String {
    for _ in 0..200 {
        if let Ok(text) = std::fs::read_to_string(path) {
            if text.contains("arg=") {
                return text;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("fake browser did not write {}", path.display());
}

fn process_dead(pid: i32) -> bool {
    if unsafe { libc::kill(pid, 0) } != 0 {
        return true;
    }
    // An orphaned grandchild may linger as a zombie until init reaps it.
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        if let Some((_, rest)) = stat.rsplit_once(')') {
            if rest.trim_start().starts_with('Z') {
                return true;
            }
        }
    }
    false
}

fn wait_dead(pid: i32) {
    for _ in 0..200 {
        if process_dead(pid) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("browser process {pid} must be terminated");
}

struct SlowTerminateProcess {
    alive: Arc<AtomicBool>,
    terminate_started: Arc<AtomicBool>,
    terminated: Arc<AtomicBool>,
    terminate_calls: Arc<AtomicUsize>,
}

impl SlowTerminateProcess {
    fn new() -> Self {
        Self {
            alive: Arc::new(AtomicBool::new(true)),
            terminate_started: Arc::new(AtomicBool::new(false)),
            terminated: Arc::new(AtomicBool::new(false)),
            terminate_calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl BrowserProcess for SlowTerminateProcess {
    fn pid(&self) -> u32 {
        4242
    }

    fn is_alive(&mut self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    fn terminate(&mut self) {
        self.terminate_calls.fetch_add(1, Ordering::SeqCst);
        self.terminate_started.store(true, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(300));
        self.terminated.store(true, Ordering::SeqCst);
        self.alive.store(false, Ordering::SeqCst);
    }
}

#[test]
fn session_id_and_socket_path_are_strictly_derived() {
    let (dir, config, sandbox) = fixture("paths", 2, 8, 300, true);
    let profiles = BrowserProfiles::new_for_test(
        config,
        sandbox.clone(),
        Arc::new(|| 1),
        Arc::new(spawn_fake_browser),
    );
    assert!(valid_session_id("ses_abc-123"));
    for bad in ["", "..", "a/b", "a\\b", "a.b", "a b", "../alice"] {
        assert!(!valid_session_id(bad), "{bad:?}");
        assert!(profiles.socket_path("alice", bad).is_err());
    }
    assert!(!valid_session_id(&"x".repeat(129)));
    let profile = profiles.profile_dir("alice", "ses_1").unwrap();
    assert_eq!(
        profile,
        sandbox.paths("alice").base.join("browser").join("ses_1")
    );
    assert_eq!(
        profiles.socket_path("alice", "ses_1").unwrap(),
        profile.join("cdp.sock")
    );
    // Tool arguments can never alter the socket path; a 128-char session id
    // would also overflow the AF_UNIX path limit and is refused before spawn.
    assert!(profiles.profile_dir("alice", &"x".repeat(128)).is_err());
    assert!(profiles.start("alice", "../alice").is_err());
    assert!(profiles.start("../alice", "ses_1").is_err());
    assert!(!sandbox.paths("alice").base.exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn planted_browser_parent_is_refused_instead_of_adopted() {
    let dir = temp_dir("planted-parent");
    let base = dir.join("user-base");
    std::fs::create_dir_all(base.join("browser")).unwrap();
    std::fs::set_permissions(base.join("browser"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let error =
        crate::browser_profile_dirs::ensure_profile_dirs(&base, "ses_1", Some((20000, 20000)))
            .unwrap_err();
    assert!(error.contains("refusing to adopt"), "{error}");
    assert!(!base.join("browser").join("ses_1").exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn concurrent_root_owned_profile_dir_setup_serializes_parent_creation() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping root-owned profile dir setup test: not root");
        return;
    }
    let dir = temp_dir("root-parent-race");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o711)).unwrap();
    let base = std::fs::canonicalize(&dir).unwrap();
    let handles: Vec<_> = (0..8)
        .map(|index| {
            let base = base.clone();
            std::thread::spawn(move || {
                crate::browser_profile_dirs::ensure_profile_dirs(
                    &base,
                    &format!("ses_root_{index}"),
                    Some((20000, 20000)),
                )
            })
        })
        .collect();
    for handle in handles {
        let profile = handle.join().unwrap().unwrap();
        let metadata = std::fs::symlink_metadata(&profile).unwrap();
        assert_eq!(metadata.uid(), 20000);
        assert_eq!(metadata.gid(), 20000);
        assert_eq!(metadata.mode() & 0o777, 0o700);
    }
    let parent = std::fs::symlink_metadata(base.join("browser")).unwrap();
    assert_eq!(parent.uid(), 0);
    assert_eq!(parent.gid(), crate::sandbox::BROWSER_TRAVERSAL_GID);
    assert_eq!(parent.mode() & 0o777, 0o710);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn symlink_profile_is_refused_without_touching_target() {
    let (dir, config, sandbox) = fixture("symlink", 2, 8, 300, true);
    let profiles = BrowserProfiles::new_for_test(
        config,
        sandbox.clone(),
        Arc::new(|| 10),
        Arc::new(spawn_fake_browser),
    );
    let base = sandbox.paths("alice").base;
    std::fs::create_dir_all(base.join("browser")).unwrap();
    let outside = dir.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("keep.txt"), "untouched").unwrap();
    std::os::unix::fs::symlink(&outside, base.join("browser").join("ses_link")).unwrap();
    let error = profiles.start("alice", "ses_link").unwrap_err();
    assert!(error.contains("not a real directory"), "{error}");
    assert_eq!(
        std::fs::read_to_string(outside.join("keep.txt")).unwrap(),
        "untouched"
    );
    assert_eq!(
        profiles.profile("alice", "ses_link").unwrap().state,
        BrowserProfileState::Failed
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn lifecycle_idle_reap_and_delete_cascade() {
    let (dir, config, sandbox) = fixture("lifecycle", 2, 8, 1, true);
    let now = Arc::new(AtomicU64::new(1000));
    let clock_now = now.clone();
    let profiles = BrowserProfiles::new_for_test(
        config,
        sandbox.clone(),
        Arc::new(move || clock_now.load(Ordering::Relaxed)),
        Arc::new(spawn_fake_browser),
    );
    let args = vec!["--probe".to_string()];
    let started = profiles.start_with_args("alice", "ses_1", &args).unwrap();
    assert_eq!(started.state, BrowserProfileState::Ready);
    assert_eq!(started.state.as_str(), "ready");
    assert!(started.profile_dir.exists());
    assert!(started.profile_dir.join("tmp").is_dir());
    assert_eq!(
        std::fs::metadata(&started.profile_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let pid = started.pid.unwrap();
    assert!(pid > 0);
    assert_eq!(started.socket_path, started.profile_dir.join("cdp.sock"));
    let probe = wait_for_probe(&started.profile_dir.join("browser-probe.txt"));
    assert!(probe.contains(&format!("pwd={}", started.profile_dir.display())));
    assert!(probe.contains("user=hans-alice"));
    assert!(probe.contains(&format!(
        "tmp={}",
        started.profile_dir.join("tmp").display()
    )));
    assert!(probe.contains("arg=--probe"));

    // Lazy start reuses the ready profile.
    let same = profiles.start("alice", "ses_1").unwrap();
    assert_eq!(same.pid, started.pid);
    // Touch resets the idle timer.
    now.store(1400, Ordering::Relaxed);
    assert!(profiles.touch("alice", "ses_1"));
    assert_eq!(profiles.reap_idle(1900), 0, "TTL is measured from touch");
    assert!(started.profile_dir.exists());
    now.store(2400, Ordering::Relaxed);
    assert_eq!(profiles.reap_idle(2400), 1);
    assert!(!started.profile_dir.exists());
    assert!(profiles.profile("alice", "ses_1").is_none());
    wait_dead(pid as i32);

    // Session stop deletes the profile and terminates the process group.
    let restarted = profiles.start("alice", "ses_2").unwrap();
    let pid = restarted.pid.unwrap() as i32;
    assert!(profiles.remove_session("alice", "ses_2").is_ok());
    assert!(!restarted.profile_dir.exists());
    assert!(profiles.profile("alice", "ses_2").is_none());
    wait_dead(pid);

    // User wipe removes all profiles + stale directories, leaving others.
    let alice = profiles.start("alice", "ses_3").unwrap();
    let bob = profiles.start("bob", "ses_4").unwrap();
    let alice_pid = alice.pid.unwrap() as i32;
    assert!(alice.profile_dir.exists() && bob.profile_dir.exists());
    profiles.remove_user("alice").unwrap();
    assert!(!alice.profile_dir.exists());
    assert!(!sandbox.paths("alice").base.join("browser").exists());
    assert!(bob.profile_dir.exists());
    wait_dead(alice_pid);
    assert_eq!(profiles.stop_all(), 1);
    assert!(!bob.profile_dir.exists());
    let error = profiles.start("bob", "ses_after_stop").unwrap_err();
    assert!(error.contains("shutting down"), "{error}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn concurrency_caps_release_after_stop_and_mark_failed() {
    let (dir, config, sandbox) = fixture("caps", 1, 2, 300, true);
    let profiles = BrowserProfiles::new_for_test(
        config,
        sandbox,
        Arc::new(|| 10),
        Arc::new(spawn_fake_browser),
    );
    assert!(profiles.start("alice", "ses_1").is_ok());
    let error = profiles.start("alice", "ses_2").unwrap_err();
    assert!(error.contains("concurrency cap"), "{error}");
    assert_eq!(
        profiles.profile("alice", "ses_2").unwrap().state,
        BrowserProfileState::Failed
    );
    assert_eq!(
        profiles.profile("alice", "ses_2").unwrap().state.as_str(),
        "failed"
    );
    assert!(profiles.start("bob", "ses_3").is_ok());
    assert_eq!(profiles.active_count(), 2);
    let error = profiles.start("carol", "ses_4").unwrap_err();
    assert!(error.contains("global concurrency cap"), "{error}");
    profiles.stop("alice", "ses_1").unwrap();
    assert_eq!(profiles.active_count(), 1);
    assert!(profiles.start("carol", "ses_4").is_ok());
    profiles.stop_all();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn failed_and_unsupported_entries_age_out_after_ttl() {
    let (dir, config, sandbox) = fixture("terminal-reap", 1, 8, 1, true);
    let now = Arc::new(AtomicU64::new(100));
    let clock_now = now.clone();
    let profiles = BrowserProfiles::new_for_test(
        config,
        sandbox,
        Arc::new(move || clock_now.load(Ordering::Relaxed)),
        Arc::new(spawn_fake_browser),
    );
    assert!(profiles.start("alice", "ses_live").is_ok());
    let error = profiles.start("alice", "ses_failed").unwrap_err();
    assert!(error.contains("concurrency cap"), "{error}");
    assert_eq!(
        profiles.profile("alice", "ses_failed").unwrap().state,
        BrowserProfileState::Failed
    );
    // Advance past the sandbox TTL: both the live profile and the terminal
    // failure entry must leave the registry.
    now.store(2000, Ordering::Relaxed);
    assert_eq!(profiles.reap_idle(2000), 2);
    assert!(profiles.profiles().is_empty());
    assert!(!profiles
        .profile_dir("alice", "ses_failed")
        .unwrap()
        .exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn spawn_failure_cleans_profile_and_marks_failed() {
    let (dir, config, sandbox) = fixture("fail", 2, 8, 300, true);
    let profiles = BrowserProfiles::new_for_test(
        config,
        sandbox,
        Arc::new(|| 10),
        Arc::new(|_| Err("helper failed".to_string())),
    );
    let error = profiles.start("alice", "ses_1").unwrap_err();
    assert!(error.contains("helper failed"), "{error}");
    let snapshot = profiles.profile("alice", "ses_1").unwrap();
    assert_eq!(snapshot.state, BrowserProfileState::Failed);
    assert!(!snapshot.profile_dir.exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn local_runtime_with_allow_network_false_refuses_without_spawning() {
    let (dir, config, sandbox) = fixture("unsupported", 2, 8, 300, false);
    let profiles = BrowserProfiles::new(config, sandbox);
    // Production backend: local runtime/non-root/allowNetwork=false must
    // fail closed and never create a profile directory or spawn.
    let error = profiles.start("alice", "ses_1").unwrap_err();
    assert!(error.contains("browser sandbox unavailable"), "{error}");
    assert!(error.contains("allowNetwork"), "{error}");
    let snapshot = profiles.profile("alice", "ses_1").unwrap();
    assert_eq!(snapshot.state, BrowserProfileState::Unsupported);
    assert_eq!(snapshot.state.as_str(), "unsupported");
    assert!(!profiles.profile_dir("alice", "ses_1").unwrap().exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn symlink_swapped_browser_parent_is_never_followed() {
    let (dir, config, sandbox) = fixture("cleanup-symlink", 2, 8, 300, true);
    let profiles = BrowserProfiles::new_for_test(
        config,
        sandbox.clone(),
        Arc::new(|| 10),
        Arc::new(spawn_fake_browser),
    );
    let started = profiles.start("alice", "ses_1").unwrap();
    let base = sandbox.paths("alice").base;
    let outside = dir.join("outside-cleanup");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("keep.txt"), "untouched").unwrap();
    // Simulate a same-UID attacker renaming browser/ and planting a symlink
    // to an outside directory before cleanup runs.
    let renamed = base.join("browser-old");
    std::fs::rename(base.join("browser"), &renamed).unwrap();
    std::os::unix::fs::symlink(&outside, base.join("browser")).unwrap();
    let error = profiles.remove_session("alice", "ses_1").unwrap_err();
    assert!(error.contains("symlink"), "{error}");
    assert_eq!(
        std::fs::read_to_string(outside.join("keep.txt")).unwrap(),
        "untouched"
    );
    // The renamed original profile remains untouched and no outside path is
    // resolved or deleted through the planted symlink.
    assert!(renamed.join("ses_1").is_dir());
    assert!(!started.profile_dir.exists());
    // User wipe removes the planted symlink itself without following it.
    profiles.remove_user("alice").unwrap();
    assert_eq!(
        std::fs::read_to_string(outside.join("keep.txt")).unwrap(),
        "untouched"
    );
    assert!(std::fs::symlink_metadata(base.join("browser")).is_err());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn stop_kills_whole_browser_process_group_including_children() {
    let (dir, config, sandbox) = fixture("group-kill", 2, 8, 300, true);
    let binary = config.browser.sandbox.binary.clone().unwrap();
    std::fs::write(
        &binary,
        "#!/bin/sh\nsleep 30 &\necho $! > \"$HOME/group-child.pid\"\nwait\n",
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    let profiles = BrowserProfiles::new_for_test(
        config,
        sandbox,
        Arc::new(|| 10),
        Arc::new(spawn_fake_browser),
    );
    let started = profiles.start("alice", "ses_group").unwrap();
    let leader = started.pid.unwrap() as i32;
    let pid_file = started.profile_dir.join("group-child.pid");
    let mut child_pid = None;
    for _ in 0..200 {
        if let Ok(text) = std::fs::read_to_string(&pid_file) {
            if let Ok(pid) = text.trim().parse::<i32>() {
                child_pid = Some(pid);
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let child_pid = child_pid.expect("fake browser must write child pid");
    assert!(child_pid > 0 && child_pid != leader);
    assert!(!process_dead(child_pid), "child must start alive");
    profiles.remove_session("alice", "ses_group").unwrap();
    wait_dead(leader);
    wait_dead(child_pid);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn binary_must_be_executable_by_sandbox_uid_and_gid() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("binary-access");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let binary = dir.join("fake-browser");
    std::fs::write(&binary, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    let error = binary_accessible_for_ids(&binary, 20000, 20000).unwrap_err();
    assert!(error.contains("not executable by sandbox UID"), "{error}");
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    binary_accessible_for_ids(&binary, 20000, 20000).unwrap();

    // Writable by the target sandbox UID/GID (owner write, group write for
    // the target/traversal GID, or world-writable) must fail closed.
    let (current_uid, current_gid) = current_ids();
    let error = binary_accessible_for_ids(&binary, current_uid, current_gid).unwrap_err();
    assert!(error.contains("writable by sandbox"), "{error}");
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o775)).unwrap();
    let error = binary_accessible_for_ids(&binary, 20000, current_gid).unwrap_err();
    assert!(error.contains("writable by sandbox"), "{error}");
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o777)).unwrap();
    let error = binary_accessible_for_ids(&binary, 20000, 20000).unwrap_err();
    assert!(error.contains("writable by sandbox"), "{error}");
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();

    // A world-writable, non-sticky ancestor directory is refused as well.
    let world = dir.join("world");
    std::fs::create_dir_all(&world).unwrap();
    let nested = world.join("fake-browser");
    std::fs::write(&nested, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&world, std::fs::Permissions::from_mode(0o777)).unwrap();
    let error = binary_accessible_for_ids(&nested, 20000, 20000).unwrap_err();
    assert!(
        error.contains("directory is writable by sandbox"),
        "{error}"
    );
    std::fs::set_permissions(&world, std::fs::Permissions::from_mode(0o755)).unwrap();
    binary_accessible_for_ids(&nested, 20000, 20000).unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn starting_state_is_observable_and_does_not_block_registry() {
    use std::sync::{Condvar, Mutex};
    let (dir, config, sandbox) = fixture("starting", 1, 2, 300, true);
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let gate_spawner = gate.clone();
    let spawner: TestSpawner = Arc::new(move |launch| {
        if launch.username == "alice" {
            let (lock, condvar) = &*gate_spawner;
            let mut open = lock.lock().unwrap();
            while !*open {
                open = condvar.wait(open).unwrap();
            }
        }
        spawn_fake_browser(launch)
    });
    let profiles = Arc::new(BrowserProfiles::new_for_test(
        config,
        sandbox,
        Arc::new(|| 10),
        spawner,
    ));
    let starter = profiles.clone();
    let handle = std::thread::spawn(move || starter.start("alice", "ses_slow"));

    let mut saw_starting = false;
    for _ in 0..300 {
        if let Some(snapshot) = profiles.profile("alice", "ses_slow") {
            if snapshot.state == BrowserProfileState::Starting {
                saw_starting = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(saw_starting, "Starting must be visible via profile()");
    // Even an aggressively advanced clock must not reap an in-flight start.
    assert_eq!(profiles.reap_idle(u64::MAX), 0);

    // The concurrency slot is reserved while Starting and a different user
    // can start without waiting for alice's blocked spawner.
    let error = profiles.start("alice", "ses_second").unwrap_err();
    assert!(error.contains("concurrency cap"), "{error}");
    let bob = profiles.start("bob", "ses_other").unwrap();
    assert_eq!(bob.state, BrowserProfileState::Ready);

    {
        let (lock, condvar) = &*gate;
        *lock.lock().unwrap() = true;
        condvar.notify_all();
    }
    let started = handle.join().unwrap().unwrap();
    assert_eq!(started.state, BrowserProfileState::Ready);
    assert_eq!(
        profiles.profile("alice", "ses_slow").unwrap().state,
        BrowserProfileState::Ready
    );
    profiles.stop_all();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn concurrent_first_starts_for_same_user_share_browser_parent_safely() {
    let (dir, config, sandbox) = fixture("c", 8, 16, 300, true);
    let profiles = Arc::new(BrowserProfiles::new_for_test(
        config,
        sandbox.clone(),
        Arc::new(|| 10),
        Arc::new(spawn_fake_browser),
    ));
    let mut handles = Vec::new();
    for index in 0..8 {
        let profiles = profiles.clone();
        let session_id = format!("s{index}");
        handles.push(std::thread::spawn(move || {
            profiles.start("alice", &session_id)
        }));
    }
    for handle in handles {
        let started = handle.join().unwrap().unwrap();
        assert_eq!(started.state, BrowserProfileState::Ready);
    }
    assert_eq!(profiles.active_count(), 8);
    profiles.stop_all();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn start_waits_for_idle_reap_to_finish_terminating_old_process() {
    let (dir, config, sandbox) = fixture("reap-start", 2, 8, 1, true);
    let now = Arc::new(AtomicU64::new(1000));
    let clock_now = now.clone();
    let spawn_after_terminate = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let template = SlowTerminateProcess::new();
    let terminate_started = template.terminate_started.clone();
    let terminated = template.terminated.clone();
    let started_process = template.terminate_started.clone();
    let terminated_process = template.terminated.clone();
    let alive_process = template.alive.clone();
    let terminate_calls_process = template.terminate_calls.clone();
    let terminated_spawner = terminated.clone();
    let spawn_after = spawn_after_terminate.clone();
    let spawner: TestSpawner = Arc::new(move |launch| {
        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            Ok(Box::new(SlowTerminateProcess {
                alive: alive_process.clone(),
                terminate_started: started_process.clone(),
                terminated: terminated_process.clone(),
                terminate_calls: terminate_calls_process.clone(),
            }))
        } else {
            spawn_after.store(terminated_spawner.load(Ordering::SeqCst), Ordering::SeqCst);
            spawn_fake_browser(launch)
        }
    });
    let profiles = Arc::new(BrowserProfiles::new_for_test(
        config,
        sandbox.clone(),
        Arc::new(move || clock_now.load(Ordering::Relaxed)),
        spawner,
    ));
    let first = profiles.start("alice", "ses_race").unwrap();
    assert_eq!(first.pid, Some(4242));
    now.store(5000, Ordering::Relaxed);
    let reaper = profiles.clone();
    let reap_handle = std::thread::spawn(move || reaper.reap_idle(5000));
    for _ in 0..200 {
        if terminate_started.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(terminate_started.load(Ordering::SeqCst));
    // Reap holds the per-key lock while terminating; start must wait instead
    // of recreating the profile under the still-terminating process.
    let restarted = profiles.start("alice", "ses_race").unwrap();
    assert_eq!(restarted.state, BrowserProfileState::Ready);
    assert_ne!(restarted.pid, Some(4242));
    assert!(terminated.load(Ordering::SeqCst));
    assert!(
        spawn_after_terminate.load(Ordering::SeqCst),
        "new spawn must wait until old process termination completed"
    );
    assert_eq!(reap_handle.join().unwrap(), 1);
    profiles.stop_all();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn profile_snapshot_is_non_mutating_for_dead_process() {
    let (dir, config, sandbox) = fixture("profile-dead", 2, 8, 300, true);
    let template = SlowTerminateProcess::new();
    let alive = template.alive.clone();
    let terminate_calls = template.terminate_calls.clone();
    let alive_process = alive.clone();
    let terminate_started_process = template.terminate_started.clone();
    let terminated_process = template.terminated.clone();
    let terminate_calls_process = template.terminate_calls.clone();
    let spawner: TestSpawner = Arc::new(move |_launch| {
        Ok(Box::new(SlowTerminateProcess {
            alive: alive_process.clone(),
            terminate_started: terminate_started_process.clone(),
            terminated: terminated_process.clone(),
            terminate_calls: terminate_calls_process.clone(),
        }))
    });
    let profiles = BrowserProfiles::new_for_test(config, sandbox.clone(), Arc::new(|| 10), spawner);
    let started = profiles.start("alice", "ses_dead").unwrap();
    assert_eq!(started.pid, Some(4242));
    alive.store(false, Ordering::SeqCst);
    // A read-only snapshot must not terminate/clean a dead process outside
    // the key/lifecycle synchronization.
    let first = profiles.profile("alice", "ses_dead").unwrap();
    let second = profiles.profile("alice", "ses_dead").unwrap();
    assert_eq!(first.state, BrowserProfileState::Ready);
    assert_eq!(second.state, BrowserProfileState::Ready);
    assert_eq!(second.pid, Some(4242));
    assert_eq!(terminate_calls.load(Ordering::SeqCst), 0);
    assert!(started.profile_dir.exists());

    // The synchronized reaper still observes the dead process, terminates it
    // under the key lock and removes the stale directory.
    assert_eq!(profiles.reap_idle(10), 0);
    let failed = profiles.profile("alice", "ses_dead").unwrap();
    assert_eq!(failed.state, BrowserProfileState::Failed);
    assert_eq!(failed.pid, None);
    assert!(!started.profile_dir.exists());
    assert_eq!(terminate_calls.load(Ordering::SeqCst), 1);
    profiles.stop_all();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cross_key_dead_cleanup_completes_before_restart_spawns() {
    let (dir, config, sandbox) = fixture("cross-prune", 4, 8, 300, true);
    let template = SlowTerminateProcess::new();
    let alive = template.alive.clone();
    let terminate_started = template.terminate_started.clone();
    let terminated = template.terminated.clone();
    let terminate_calls = template.terminate_calls.clone();
    let spawn_after_terminate = Arc::new(AtomicBool::new(false));
    let first_spawn = Arc::new(AtomicBool::new(true));
    let alive_process = template.alive.clone();
    let started_process = template.terminate_started.clone();
    let terminated_process = template.terminated.clone();
    let terminate_calls_process = template.terminate_calls.clone();
    let terminated_spawner = terminated.clone();
    let spawn_after = spawn_after_terminate.clone();
    let spawner: TestSpawner = Arc::new(move |launch| {
        if first_spawn.swap(false, Ordering::SeqCst) {
            Ok(Box::new(SlowTerminateProcess {
                alive: alive_process.clone(),
                terminate_started: started_process.clone(),
                terminated: terminated_process.clone(),
                terminate_calls: terminate_calls_process.clone(),
            }))
        } else {
            if launch.username == "alice" && launch.session_id == "ses_dead" {
                spawn_after.store(terminated_spawner.load(Ordering::SeqCst), Ordering::SeqCst);
            }
            spawn_fake_browser(launch)
        }
    });
    let profiles = Arc::new(BrowserProfiles::new_for_test(
        config,
        sandbox.clone(),
        Arc::new(|| 10),
        spawner,
    ));
    let first = profiles.start("alice", "ses_dead").unwrap();
    assert_eq!(first.pid, Some(4242));
    alive.store(false, Ordering::SeqCst);

    // Bob's start cleans up Alice's dead Ready profile. The cleanup must hold
    // Alice's per-key lock through termination, so a concurrent Alice restart
    // cannot recreate the profile before the old process is terminated.
    let bob_profiles = profiles.clone();
    let bob_handle = std::thread::spawn(move || bob_profiles.start("bob", "ses_b"));
    for _ in 0..200 {
        if terminate_started.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(terminate_started.load(Ordering::SeqCst));
    let alice_profiles = profiles.clone();
    let alice_handle = std::thread::spawn(move || alice_profiles.start("alice", "ses_dead"));
    let bob = bob_handle.join().unwrap().unwrap();
    let alice = alice_handle.join().unwrap().unwrap();
    assert_eq!(bob.state, BrowserProfileState::Ready);
    assert_eq!(alice.state, BrowserProfileState::Ready);
    assert_ne!(alice.pid, Some(4242));
    assert!(terminated.load(Ordering::SeqCst));
    assert!(terminate_calls.load(Ordering::SeqCst) >= 1);
    assert!(
        spawn_after_terminate.load(Ordering::SeqCst),
        "restart must wait until cross-key cleanup finished terminating"
    );
    profiles.stop_all();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn production_profile_source_observes_a_concurrent_first_start() {
    let (_dir, config, sandbox) = fixture("source-race", 2, 4, 300, true);
    let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let entered = Arc::new(AtomicBool::new(false));
    let spawn_gate = gate.clone();
    let spawn_entered = entered.clone();
    let spawner: TestSpawner = Arc::new(move |launch: &TestLaunch| {
        let (lock, condvar) = &*spawn_gate;
        let mut released = lock.lock().unwrap();
        spawn_entered.store(true, Ordering::SeqCst);
        while !*released {
            released = condvar.wait(released).unwrap();
        }
        drop(released);
        spawn_fake_browser(launch)
    });
    let profiles = Arc::new(BrowserProfiles::new_for_test(
        config,
        sandbox,
        Arc::new(|| 10),
        spawner,
    ));
    let source = Arc::new(crate::browser::engine::SandboxProfileSource {
        profiles: profiles.clone(),
    });

    let first_source = source.clone();
    let first = std::thread::spawn(move || first_source.ensure_ready("alice", "ses_race", &[]));
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !entered.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(entered.load(Ordering::SeqCst));
    assert_eq!(
        profiles.profile("alice", "ses_race").unwrap().state,
        BrowserProfileState::Starting
    );

    let (sender, receiver) = std::sync::mpsc::channel();
    let second_source = source.clone();
    let second = std::thread::spawn(move || {
        let result = second_source.ensure_ready("alice", "ses_race", &[]);
        let _ = sender.send(result);
    });
    let observed = receiver
        .recv_timeout(Duration::from_secs(1))
        .expect("a concurrent first call must not block on the other start's key lock");
    assert!(observed.is_ok(), "{observed:?}");
    assert!(matches!(
        observed.unwrap().state,
        BrowserProfileState::Starting | BrowserProfileState::Ready
    ));

    {
        let (lock, condvar) = &*gate;
        *lock.lock().unwrap() = true;
        condvar.notify_all();
    }
    assert!(first.join().unwrap().is_ok());
    let _ = second.join();
    profiles.stop_all();
}
