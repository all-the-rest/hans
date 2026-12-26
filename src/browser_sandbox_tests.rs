/// Unit tests for the browser sandbox registry (#90).
///
/// These run unprivileged in CI by injecting a fake process spawner: no real
/// helper, UID drop or browser is needed. The real Landlock/UID/seccomp path
/// is covered by the root-guarded `tests/isolation.rs::browser_profile_isolation`.
use super::*;
use crate::browser::engine::ProfileSource;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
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
    // See config/tests.rs: fixtures must use canonical paths (no /var symlink).
    std::fs::canonicalize(&dir).unwrap()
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
    // The binary's directory is granted read-only to the browser, so it must
    // not contain dataDir/socketDir/db/config.
    let binary_dir = dir.join("bin");
    std::fs::create_dir_all(&binary_dir).unwrap();
    let binary = binary_dir.join("fake-browser");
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
    // The test spawner runs in-process without a UID drop: `launch.uid`/`gid`
    // are the simulated shape from `test_launch_ids`, not the real process
    // IDs. This assertion only pins the documented simulation; real UID
    // separation is covered by the root-gated `tests/isolation.rs` browser
    // test.
    assert_eq!((launch.uid, launch.gid), test_launch_ids());
    assert_ne!(launch.uid, 0, "the simulated shape must never be root");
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
        // Session ids are still validated at the start boundary even though
        // they no longer select the profile path.
        assert!(profiles.start("alice", bad).is_err(), "{bad:?}");
    }
    assert!(!valid_session_id(&"x".repeat(129)));
    let profile = profiles.profile_dir("alice").unwrap();
    assert_eq!(
        profile,
        sandbox.paths("alice").base.join("browser").join("profile")
    );
    assert_eq!(
        profiles.socket_path("alice").unwrap(),
        profile.join("cdp.sock")
    );
    assert!(profiles.profile_dir("../alice").is_err());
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
        crate::browser_profile_dirs::ensure_profile_dir(&base, Some((20000, 20000))).unwrap_err();
    assert!(error.contains("refusing to adopt"), "{error}");
    assert!(!base.join("browser").join("profile").exists());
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
        .map(|_| {
            let base = base.clone();
            std::thread::spawn(move || {
                crate::browser_profile_dirs::ensure_profile_dir(&base, Some((20000, 20000)))
            })
        })
        .collect();
    let expected = base.join("browser").join("profile");
    for handle in handles {
        let profile = handle.join().unwrap().unwrap();
        assert_eq!(profile, expected, "all sessions share one profile dir");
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
    std::os::unix::fs::symlink(&outside, base.join("browser").join("profile")).unwrap();
    let error = profiles.start("alice", "ses_link").unwrap_err();
    assert!(error.contains("not a real directory"), "{error}");
    assert_eq!(
        std::fs::read_to_string(outside.join("keep.txt")).unwrap(),
        "untouched"
    );
    assert_eq!(
        profiles.profile("alice").unwrap().state,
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

    // A second session of the same user reuses the same profile and process;
    // it never starts a second browser.
    let same = profiles.start("alice", "ses_2").unwrap();
    assert_eq!(same.pid, started.pid);
    assert_eq!(same.profile_dir, started.profile_dir);
    assert_eq!(profiles.active_count(), 1);
    // Touch resets the idle timer.
    now.store(1400, Ordering::Relaxed);
    assert!(profiles.touch("alice", "ses_2"));
    assert_eq!(profiles.reap_idle(1900), 0, "TTL is measured from touch");
    assert!(started.profile_dir.exists());
    now.store(2400, Ordering::Relaxed);
    assert_eq!(profiles.reap_idle(2400), 1);
    // Idle reap stops the process (RAM) but keeps the profile data on disk.
    assert!(started.profile_dir.exists(), "profile survives idle reap");
    assert!(profiles.profile("alice").is_none());
    wait_dead(pid as i32);

    // The next use restarts the process with the same profile directory.
    let restarted = profiles.start("alice", "ses_3").unwrap();
    let restarted_pid = restarted.pid.unwrap() as i32;
    assert_eq!(restarted.profile_dir, started.profile_dir);
    assert_ne!(restarted.pid, started.pid);
    // Session deletion only drops the in-memory context in the manager; the
    // shared profile stays on disk and ready here.
    assert!(restarted.profile_dir.exists());
    assert_eq!(
        profiles.profile("alice").unwrap().state,
        BrowserProfileState::Ready
    );
    profiles.stop("alice").unwrap();
    wait_dead(restarted_pid);
    assert!(restarted.profile_dir.exists(), "stop keeps the profile");

    // User wipe removes the owner's profile tree, leaving other users.
    let alice = profiles.start("alice", "ses_4").unwrap();
    let bob = profiles.start("bob", "ses_5").unwrap();
    let alice_pid = alice.pid.unwrap() as i32;
    assert!(alice.profile_dir.exists() && bob.profile_dir.exists());
    profiles.remove_user("alice").unwrap();
    assert!(!alice.profile_dir.exists());
    assert!(!sandbox.paths("alice").base.join("browser").exists());
    assert!(bob.profile_dir.exists());
    wait_dead(alice_pid);
    // Shutdown terminates processes but keeps persistent profile data too.
    assert_eq!(profiles.stop_all(), 1);
    assert!(bob.profile_dir.exists(), "shutdown keeps the profile");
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
    let alice = profiles.start("alice", "ses_1").unwrap();
    // A second session of the same user shares the one profile instead of
    // consuming another concurrency slot.
    let alice_again = profiles.start("alice", "ses_2").unwrap();
    assert_eq!(alice_again.pid, alice.pid);
    assert!(profiles.start("bob", "ses_3").is_ok());
    assert_eq!(profiles.active_count(), 2);
    let error = profiles.start("carol", "ses_4").unwrap_err();
    assert!(error.contains("global concurrency cap"), "{error}");
    assert_eq!(
        profiles.profile("carol").unwrap().state,
        BrowserProfileState::Failed
    );
    assert_eq!(profiles.profile("carol").unwrap().state.as_str(), "failed");
    profiles.stop("alice").unwrap();
    assert_eq!(profiles.active_count(), 1);
    assert!(profiles.start("carol", "ses_4").is_ok());
    profiles.stop_all();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn failed_and_unsupported_entries_age_out_after_ttl() {
    let (dir, config, sandbox) = fixture("terminal-reap", 1, 1, 1, true);
    let now = Arc::new(AtomicU64::new(100));
    let clock_now = now.clone();
    let profiles = BrowserProfiles::new_for_test(
        config,
        sandbox,
        Arc::new(move || clock_now.load(Ordering::Relaxed)),
        Arc::new(spawn_fake_browser),
    );
    let live = profiles.start("alice", "ses_live").unwrap();
    let error = profiles.start("bob", "ses_failed").unwrap_err();
    assert!(error.contains("global concurrency cap"), "{error}");
    assert_eq!(
        profiles.profile("bob").unwrap().state,
        BrowserProfileState::Failed
    );
    // Advance past the sandbox TTL: both the live profile entry and the
    // terminal failure entry must leave the registry, but the persistent
    // profile data of the live owner stays on disk.
    now.store(2000, Ordering::Relaxed);
    assert_eq!(profiles.reap_idle(2000), 2);
    assert!(profiles.profiles().is_empty());
    assert!(live.profile_dir.exists(), "reap never deletes stored data");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn spawn_failure_marks_failed_and_keeps_profile() {
    let (dir, config, sandbox) = fixture("fail", 2, 8, 300, true);
    let profiles = BrowserProfiles::new_for_test(
        config,
        sandbox.clone(),
        Arc::new(|| 10),
        Arc::new(|_| Err("helper failed".to_string())),
    );
    // Plant existing browser data; a failed start must never delete it.
    let profile = profiles.profile_dir("alice").unwrap();
    std::fs::create_dir_all(profile.join("tmp")).unwrap();
    let marker = profile.join("Cookies");
    std::fs::write(&marker, "persisted-login").unwrap();
    let error = profiles.start("alice", "ses_1").unwrap_err();
    assert!(error.contains("helper failed"), "{error}");
    let snapshot = profiles.profile("alice").unwrap();
    assert_eq!(snapshot.state, BrowserProfileState::Failed);
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "persisted-login");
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
    let snapshot = profiles.profile("alice").unwrap();
    assert_eq!(snapshot.state, BrowserProfileState::Unsupported);
    assert_eq!(snapshot.state.as_str(), "unsupported");
    assert!(!profiles.profile_dir("alice").unwrap().exists());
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
    // Owner deletion removes the planted symlink itself without following it.
    profiles.remove_owner_data("alice").unwrap();
    assert_eq!(
        std::fs::read_to_string(outside.join("keep.txt")).unwrap(),
        "untouched"
    );
    assert!(std::fs::symlink_metadata(base.join("browser")).is_err());
    // The renamed original profile remains untouched; no outside path was
    // resolved or deleted through the planted symlink.
    assert!(renamed.join("profile").is_dir());
    assert!(!started.profile_dir.exists());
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
    profiles.stop("alice").unwrap();
    wait_dead(leader);
    wait_dead(child_pid);
    // The leader is reaped by `terminate` (try_wait), not merely a zombie:
    // `/proc/<pid>` disappears only for a fully reaped process.
    assert!(
        !std::path::Path::new(&format!("/proc/{leader}")).exists(),
        "the group leader must be reaped, not left as a zombie"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn binary_must_be_executable_by_sandbox_uid_and_gid() {
    use std::os::unix::fs::PermissionsExt;
    // Ancestors must be traversable by the sandbox UID; macOS's per-user
    // temp tree is 0700, so use world-traversable /tmp like the sticky test.
    let tmp_root = std::fs::canonicalize("/tmp").unwrap();
    let dir = tmp_root.join(format!(
        "hans-browser-sandbox-binary-access-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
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
        if let Some(snapshot) = profiles.profile("alice") {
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

    // A second session of the same user queues behind the in-flight start;
    // it never starts a parallel browser for the shared profile.
    let (sender, receiver) = std::sync::mpsc::channel();
    let second_profiles = profiles.clone();
    let second = std::thread::spawn(move || {
        let _ = sender.send(second_profiles.start("alice", "ses_second"));
    });
    assert!(
        receiver.recv_timeout(Duration::from_millis(100)).is_err(),
        "second session must wait for the shared profile"
    );
    // A different user can start without waiting for alice's blocked spawner.
    let bob = profiles.start("bob", "ses_other").unwrap();
    assert_eq!(bob.state, BrowserProfileState::Ready);

    {
        let (lock, condvar) = &*gate;
        *lock.lock().unwrap() = true;
        condvar.notify_all();
    }
    let started = handle.join().unwrap().unwrap();
    assert_eq!(started.state, BrowserProfileState::Ready);
    let second_started = receiver
        .recv_timeout(Duration::from_secs(5))
        .expect("queued session must start after the first")
        .unwrap();
    second.join().unwrap();
    assert_eq!(second_started.pid, started.pid, "one process per user");
    assert_eq!(second_started.profile_dir, started.profile_dir);
    assert_eq!(
        profiles.profile("alice").unwrap().state,
        BrowserProfileState::Ready
    );
    profiles.stop_all();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn concurrent_first_starts_for_same_user_share_one_profile() {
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
    let mut pids = Vec::new();
    let mut dirs = Vec::new();
    for handle in handles {
        let started = handle.join().unwrap().unwrap();
        assert_eq!(started.state, BrowserProfileState::Ready);
        pids.push(started.pid);
        dirs.push(started.profile_dir);
    }
    assert!(pids.windows(2).all(|pair| pair[0] == pair[1]));
    assert!(dirs.windows(2).all(|pair| pair[0] == pair[1]));
    assert_eq!(profiles.active_count(), 1, "exactly one browser per user");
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
    let first = profiles.profile("alice").unwrap();
    let second = profiles.profile("alice").unwrap();
    assert_eq!(first.state, BrowserProfileState::Ready);
    assert_eq!(second.state, BrowserProfileState::Ready);
    assert_eq!(second.pid, Some(4242));
    assert_eq!(terminate_calls.load(Ordering::SeqCst), 0);
    assert!(started.profile_dir.exists());

    // The synchronized reaper still observes the dead process and terminates
    // it under the owner lock, but keeps the persistent profile directory.
    assert_eq!(profiles.reap_idle(10), 0);
    let failed = profiles.profile("alice").unwrap();
    assert_eq!(failed.state, BrowserProfileState::Failed);
    assert_eq!(failed.pid, None);
    assert!(started.profile_dir.exists());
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
fn profile_is_shared_per_user_but_never_across_users() {
    let (dir, config, sandbox) = fixture("owner-scope", 2, 8, 300, true);
    let profiles = BrowserProfiles::new_for_test(
        config,
        sandbox,
        Arc::new(|| 10),
        Arc::new(spawn_fake_browser),
    );
    let alice = profiles.start("alice", "ses_a1").unwrap();
    std::fs::write(alice.profile_dir.join("Cookies"), "alice-login").unwrap();
    // A second session of alice sees the same stored data.
    let alice2 = profiles.start("alice", "ses_a2").unwrap();
    assert_eq!(alice2.profile_dir, alice.profile_dir);
    assert_eq!(
        std::fs::read_to_string(alice2.profile_dir.join("Cookies")).unwrap(),
        "alice-login"
    );
    // Bob gets a different directory owned by his own profile and cannot see
    // alice's data.
    let bob = profiles.start("bob", "ses_b1").unwrap();
    assert_ne!(bob.profile_dir, alice.profile_dir);
    assert!(!bob.profile_dir.join("Cookies").exists());
    profiles.stop_all();
    // Shutdown keeps both persistent profiles.
    assert!(alice.profile_dir.exists() && bob.profile_dir.exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn disk_cap_refuses_start_and_keeps_data() {
    let (dir, config, sandbox) = fixture("disk-cap", 2, 8, 300, true);
    let profiles = BrowserProfiles::new_for_test(
        config,
        sandbox,
        Arc::new(|| 10),
        Arc::new(spawn_fake_browser),
    );
    profiles.set_disk_cap_bytes_for_test(1024);
    assert_eq!(profiles.disk_cap_bytes(), 1024);
    let profile = profiles.profile_dir("alice").unwrap();
    std::fs::create_dir_all(profile.join("tmp")).unwrap();
    std::fs::write(profile.join("Cache"), vec![0u8; 2048]).unwrap();
    let error = profiles.start("alice", "ses_1").unwrap_err();
    assert!(error.contains("disk cap"), "{error}");
    assert_eq!(
        profiles.profile("alice").unwrap().state,
        BrowserProfileState::Failed
    );
    assert!(profile.join("Cache").exists(), "over-cap data is kept");
    // Raising the cap lets the same stored profile start again. Usage counts
    // allocated blocks including directory overhead (4 KiB per directory on
    // ext4), so the cap needs a margin above the tiny tree, not an exact size.
    profiles.set_disk_cap_bytes_for_test(1024 * 1024);
    let started = profiles.start("alice", "ses_2").unwrap();
    assert_eq!(started.state, BrowserProfileState::Ready);
    profiles.stop_all();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn idle_reaper_stops_browser_over_disk_cap_and_keeps_data() {
    let (dir, config, sandbox) = fixture("reap-cap", 2, 8, 300, true);
    let profiles = BrowserProfiles::new_for_test(
        config,
        sandbox,
        Arc::new(|| 10),
        Arc::new(spawn_fake_browser),
    );
    let started = profiles.start("alice", "ses_1").unwrap();
    let pid = started.pid.unwrap() as i32;
    std::fs::write(started.profile_dir.join("Cache"), vec![0u8; 4096]).unwrap();
    // Lower the cap only after the browser runs: allocated blocks include
    // directory overhead, so a tiny cap could otherwise refuse the first
    // start before the Cache file exists.
    profiles.set_disk_cap_bytes_for_test(1024);
    // The TTL is far away: the cap alone stops the running process.
    assert_eq!(profiles.reap_idle(profiles.now()), 1);
    let snapshot = profiles.profile("alice").unwrap();
    assert_eq!(snapshot.state, BrowserProfileState::Failed);
    assert!(snapshot.error.unwrap().contains("disk cap"));
    assert!(started.profile_dir.exists(), "over-cap data is kept");
    assert!(started.profile_dir.join("Cache").exists());
    wait_dead(pid);
    // A new start refuses over-cap data without spawning a browser.
    let error = profiles.start("alice", "ses_2").unwrap_err();
    assert!(error.contains("disk cap"), "{error}");
    profiles.remove_owner_data("alice").unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn stale_starting_entry_from_panicked_start_is_reaped() {
    let (dir, config, sandbox) = fixture("panic-start", 2, 8, 1, true);
    let now = Arc::new(AtomicU64::new(100));
    let clock_now = now.clone();
    let spawner: TestSpawner = Arc::new(|_| panic!("simulated spawner panic"));
    let profiles = Arc::new(BrowserProfiles::new_for_test(
        config,
        sandbox,
        Arc::new(move || clock_now.load(Ordering::Relaxed)),
        spawner,
    ));
    let starter = profiles.clone();
    let joined = std::thread::spawn(move || starter.start("alice", "ses_1")).join();
    assert!(joined.is_err(), "the start must have panicked");
    // The panic left the reservation behind with no live start to finish it.
    assert_eq!(
        profiles.profile("alice").unwrap().state,
        BrowserProfileState::Starting
    );
    now.store(2000, Ordering::Relaxed);
    assert_eq!(profiles.reap_idle(2000), 1);
    assert!(profiles.profile("alice").is_none());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn legacy_session_dirs_are_pruned_on_start_without_following_symlinks() {
    let (dir, config, sandbox) = fixture("legacy-dirs", 2, 8, 300, true);
    let profiles = BrowserProfiles::new_for_test(
        config,
        sandbox.clone(),
        Arc::new(|| 10),
        Arc::new(spawn_fake_browser),
    );
    let browser = sandbox.paths("alice").base.join("browser");
    let profile = browser.join("profile");
    std::fs::create_dir_all(profile.join("tmp")).unwrap();
    std::fs::write(profile.join("Cookies"), "keep-login").unwrap();
    let legacy = browser.join("ses_old");
    std::fs::create_dir_all(legacy.join("tmp")).unwrap();
    std::fs::write(legacy.join("Cookies"), "old").unwrap();
    let outside = dir.join("outside-legacy");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("keep.txt"), "untouched").unwrap();
    std::os::unix::fs::symlink(&outside, browser.join("ses_link")).unwrap();

    profiles.start("alice", "ses_new").unwrap();
    assert!(!legacy.exists(), "legacy per-session directory is removed");
    assert!(profile.join("Cookies").exists(), "current profile is kept");
    assert_eq!(
        std::fs::read_to_string(outside.join("keep.txt")).unwrap(),
        "untouched"
    );
    assert!(
        std::fs::symlink_metadata(browser.join("ses_link")).is_ok(),
        "a symlink is left as a link, never followed"
    );
    profiles.stop_all();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn stale_socket_cleanup_refuses_planted_entries_and_removes_a_real_socket() {
    // AF_UNIX paths are capped at ~104 bytes on macOS; keep this fixture
    // short under /tmp instead of the long canonical per-user temp path.
    let tmp_root = std::fs::canonicalize("/tmp").unwrap();
    let dir = tmp_root.join(format!(
        "hans-stale-sock-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let profile = dir.join("profile");
    std::fs::create_dir_all(&profile).unwrap();
    let outside = dir.join("outside.txt");
    std::fs::write(&outside, "untouched").unwrap();
    std::os::unix::fs::symlink(&outside, profile.join("cdp.sock")).unwrap();
    let error = crate::browser_profile_dirs::remove_stale_socket(&profile, "cdp.sock").unwrap_err();
    assert!(error.contains("not a socket"), "{error}");
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "untouched");

    std::fs::remove_file(profile.join("cdp.sock")).unwrap();
    std::fs::write(profile.join("cdp.sock"), "regular").unwrap();
    assert!(crate::browser_profile_dirs::remove_stale_socket(&profile, "cdp.sock").is_err());
    std::fs::remove_file(profile.join("cdp.sock")).unwrap();

    let listener = std::os::unix::net::UnixListener::bind(profile.join("cdp.sock")).unwrap();
    drop(listener);
    crate::browser_profile_dirs::remove_stale_socket(&profile, "cdp.sock").unwrap();
    assert!(!profile.join("cdp.sock").exists());
    // A missing socket is fine.
    crate::browser_profile_dirs::remove_stale_socket(&profile, "cdp.sock").unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn tree_disk_usage_counts_blocks_and_skips_symlinks() {
    let dir = temp_dir("tree-usage");
    let root = dir.join("tree");
    std::fs::create_dir_all(root.join("nested")).unwrap();
    std::fs::write(root.join("nested/data"), vec![0u8; 8192]).unwrap();
    let outside = dir.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("big"), vec![0u8; 1024 * 1024]).unwrap();
    std::os::unix::fs::symlink(outside.join("big"), root.join("link-file")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("link-dir")).unwrap();

    let usage = crate::browser_profile_dirs::tree_disk_usage(&root).unwrap();
    // Allocated blocks, not st_size: the 8 KiB file is counted ...
    assert!(usage >= 8192, "{usage}");
    // ... while symlink targets are never traversed.
    assert!(usage < 1024 * 1024, "symlink target counted: {usage}");
    assert_eq!(
        crate::browser_profile_dirs::tree_disk_usage(&dir.join("missing")).unwrap(),
        0
    );
    // A symlink as the root is refused, never followed.
    assert!(crate::browser_profile_dirs::tree_disk_usage(&root.join("link-dir")).is_err());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn tree_disk_usage_counts_directory_blocks_and_is_bounded() {
    use std::os::unix::fs::MetadataExt;
    let dir = temp_dir("tree-bounds");
    let root = dir.join("tree");
    std::fs::create_dir_all(root.join("a/b/c")).unwrap();
    std::fs::write(root.join("a/file"), vec![b'x'; 8192]).unwrap();
    let usage = crate::browser_profile_dirs::tree_disk_usage(&root).unwrap();
    let mut expected = std::fs::symlink_metadata(&root).unwrap().blocks() * 512;
    for path in [root.join("a"), root.join("a/b"), root.join("a/b/c")] {
        expected += std::fs::symlink_metadata(path).unwrap().blocks() * 512;
    }
    expected += std::fs::symlink_metadata(root.join("a/file"))
        .unwrap()
        .blocks()
        * 512;
    assert_eq!(usage, expected, "directory blocks are counted too");

    // Depth: root(0) -> a(1) -> b(2) -> c(3).
    assert!(crate::browser_profile_dirs::tree_disk_usage_with_limits(&root, 3, 100).is_ok());
    let error =
        crate::browser_profile_dirs::tree_disk_usage_with_limits(&root, 2, 100).unwrap_err();
    assert!(!error.is_transient(), "a depth error is not retryable");
    let error = error.to_string();
    assert!(error.contains("depth"), "{error}");
    // The removal endpoint shares the depth bound, so it cannot fix this:
    // only manual cleanup helps.
    assert!(error.contains("manually"), "{error}");
    assert!(!error.contains("DELETE /api/sessions"), "{error}");

    // Entries: a, b, file, c.
    assert!(crate::browser_profile_dirs::tree_disk_usage_with_limits(&root, 8, 4).is_ok());
    let error = crate::browser_profile_dirs::tree_disk_usage_with_limits(&root, 8, 3).unwrap_err();
    assert!(!error.is_transient(), "a budget error is not retryable");
    let error = error.to_string();
    assert!(error.contains("budget"), "{error}");
    assert!(error.contains("manually"), "{error}");
    assert!(!error.contains("DELETE /api/sessions"), "{error}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn idle_reaper_measures_a_live_profile_at_most_every_five_seconds() {
    let (dir, config, sandbox) = fixture("reap-cadence", 2, 8, 300, true);
    let profiles = BrowserProfiles::new_for_test(
        config,
        sandbox,
        Arc::new(|| 10),
        Arc::new(spawn_fake_browser),
    );
    profiles.set_disk_cap_bytes_for_test(64 * 1024);
    let started = profiles.start("alice", "ses_1").unwrap();
    // The first tick measures the small tree and caches the result.
    assert_eq!(profiles.reap_idle(10), 0);
    assert_eq!(
        profiles.profile("alice").unwrap().state,
        BrowserProfileState::Ready
    );
    std::fs::write(started.profile_dir.join("Cache"), vec![b'x'; 128 * 1024]).unwrap();
    // Within the 5 s window the cached measurement is reused: no stop yet.
    assert_eq!(profiles.reap_idle(1_010), 0);
    assert_eq!(
        profiles.profile("alice").unwrap().state,
        BrowserProfileState::Ready
    );
    // After 5 s the tree is measured again and the over-cap browser stops.
    assert_eq!(profiles.reap_idle(5_010), 1);
    let snapshot = profiles.profile("alice").unwrap();
    assert_eq!(snapshot.state, BrowserProfileState::Failed);
    assert!(snapshot.error.unwrap().contains("disk cap"));
    assert!(started.profile_dir.join("Cache").exists(), "data is kept");
    profiles.stop_all();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn idle_reaper_fails_closed_when_disk_usage_walk_errors() {
    let (dir, config, sandbox) = fixture("reap-walk-error", 2, 8, 300, true);
    let profiles = BrowserProfiles::new_for_test(
        config,
        sandbox.clone(),
        Arc::new(|| 10),
        Arc::new(spawn_fake_browser),
    );
    let started = profiles.start("alice", "ses_1").unwrap();
    let pid = started.pid.unwrap() as i32;
    let base = sandbox.paths("alice").base;
    // Replace the browser parent with a symlink: the no-follow walk errors.
    std::fs::rename(base.join("browser"), base.join("browser-moved")).unwrap();
    std::os::unix::fs::symlink(base.join("browser-moved"), base.join("browser")).unwrap();
    assert_eq!(profiles.reap_idle(10), 1);
    let snapshot = profiles.profile("alice").unwrap();
    assert_eq!(snapshot.state, BrowserProfileState::Failed);
    assert!(snapshot.error.unwrap().contains("disk usage check failed"));
    // A walk error never counts as under-cap: the process stops, data stays.
    assert!(base.join("browser-moved/profile").exists());
    wait_dead(pid);
    profiles.stop_all();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn transient_disk_walk_error_is_retried_before_failing_a_healthy_browser() {
    let (dir, config, sandbox) = fixture("reap-walk-retry", 2, 8, 300, true);
    let profiles = BrowserProfiles::new_for_test(
        config,
        sandbox,
        Arc::new(|| 10),
        Arc::new(spawn_fake_browser),
    );
    profiles.start("alice", "ses_1").unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let walk_calls = calls.clone();
    *profiles.walk.lock().unwrap() = Some(Arc::new(move |_| {
        if walk_calls.fetch_add(1, Ordering::SeqCst) == 0 {
            Err(WalkError::transient(
                "cannot read browser directory entry: Too many open files (os error 24)",
            ))
        } else {
            Ok(4096)
        }
    }));
    // The first walk error is transient: one retry keeps the healthy browser.
    assert_eq!(profiles.reap_idle(10), 0);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        profiles.profile("alice").unwrap().state,
        BrowserProfileState::Ready
    );
    profiles.stop_all();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn permanent_disk_walk_error_is_not_retried() {
    let (dir, config, sandbox) = fixture("walk-perm", 2, 8, 300, true);
    let profiles = BrowserProfiles::new_for_test(
        config,
        sandbox,
        Arc::new(|| 10),
        Arc::new(spawn_fake_browser),
    );
    profiles.start("alice", "ses_1").unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let walk_calls = calls.clone();
    *profiles.walk.lock().unwrap() = Some(Arc::new(move |_| {
        walk_calls.fetch_add(1, Ordering::SeqCst);
        Err(WalkError::permanent(
            "browser profile tree exceeds the walk entry budget",
        ))
    }));
    // A permanent error repeats identically: no retry, fail closed at once.
    assert_eq!(profiles.reap_idle(10), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        profiles.profile("alice").unwrap().state,
        BrowserProfileState::Failed
    );
    profiles.stop_all();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn reap_does_not_block_on_a_busy_owner_lock() {
    let (dir, config, sandbox) = fixture("reap-busy-lock", 2, 8, 1, true);
    let now = Arc::new(AtomicU64::new(1000));
    let clock_now = now.clone();
    let profiles = Arc::new(BrowserProfiles::new_for_test(
        config,
        sandbox,
        Arc::new(move || clock_now.load(Ordering::Relaxed)),
        Arc::new(spawn_fake_browser),
    ));
    let started = profiles.start("alice", "ses_1").unwrap();
    let pid = started.pid.unwrap() as i32;
    now.store(5000, Ordering::Relaxed);
    let owner_lock = profiles.acquire_owner_lock("alice");
    let guard = owner_lock.lock().unwrap();
    let reaper = profiles.clone();
    let (sender, receiver) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let _ = sender.send(reaper.reap_idle(5000));
    });
    let completed = receiver.recv_timeout(Duration::from_millis(500));
    drop(guard);
    assert!(
        completed.is_ok(),
        "the shared reaper must not block on an owner lock"
    );
    handle.join().unwrap();
    // The skipped tick left the entry in place, so a later tick reaps it.
    assert_eq!(profiles.reap_idle(5000), 1);
    wait_dead(pid);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn production_profile_source_maps_the_profile_uid_to_the_expected_peer_uid() {
    let (dir, config, sandbox) = fixture("source-peer-uid", 2, 4, 300, true);
    let profiles = Arc::new(BrowserProfiles::new_for_test(
        config,
        sandbox,
        Arc::new(|| 10),
        Arc::new(spawn_fake_browser),
    ));
    let source = crate::browser::engine::SandboxProfileSource {
        profiles: profiles.clone(),
    };
    let first = source.ensure_ready("alice", "ses_1", &[]).unwrap();
    // The simulated-fixture caveat is documented on
    // `ResolvedProfile::expected_peer_uid`; here only the mapping counts.
    assert_eq!(
        first.expected_peer_uid,
        profiles.profile("alice").unwrap().uid,
        "the production source must always carry the profile's sandbox UID"
    );
    // A ready profile is reused without a second start; the UID stays bound.
    let second = source.ensure_ready("alice", "ses_2", &[]).unwrap();
    assert_eq!(second.expected_peer_uid, first.expected_peer_uid);
    assert_eq!(
        profiles.profile("alice").unwrap().state,
        BrowserProfileState::Ready
    );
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
        profiles.profile("alice").unwrap().state,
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
