//! The security boundary: Landlock, seccomp and per-user workspaces.

use hans::config::{SandboxConfig, SandboxRuntime};
use hans::sandbox::{ExecOptions, Sandbox};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

fn sandbox(data_dir: PathBuf) -> Sandbox {
    Sandbox::create(
        SandboxConfig {
            runtime: SandboxRuntime::Landlock,
            data_dir,
            uid_base: 20000,
            command_timeout_ms: 10_000,
            max_output_bytes: 64 * 1024,
            code_timeout_ms: 10_000,
            code_max_output_bytes: 64 * 1024,
            code_max_heap_bytes: 32 * 1024 * 1024,
            cgroup_root: None,
            cgroup_memory_max_bytes: None,
            cgroup_pids_max: None,
        },
        None,
        &mut |_| {},
    )
    .expect("Landlock sandbox")
}

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hans-isolation-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ))
}

fn run(sandbox: &Sandbox, user: &str, command: &str) -> hans::sandbox::ExecResult {
    sandbox
        .exec(user, command, ExecOptions::default())
        .expect("exec")
}

#[test]
fn probe_verifies_landlock_and_seccomp() {
    let dir = temp_dir("probe");
    let sandbox = sandbox(dir.clone());
    let probe = sandbox.probe();
    assert!(probe.ok, "probe failed: {:?}", probe.reason);
    assert!(probe.abi.unwrap_or(0) >= 1);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn outside_paths_are_denied() {
    let dir = temp_dir("outside");
    let sandbox = sandbox(dir.clone());
    let case = run(&sandbox, "alice", "cat /etc/hostname");
    assert_ne!(case.code, 0, "reading /etc/hostname must fail: {case:?}");
    assert!(
        case.stderr.to_lowercase().contains("denied")
            || case.stderr.to_lowercase().contains("permission"),
        "{case:?}"
    );

    let proc_case = run(&sandbox, "alice", "cat /proc/self/cmdline");
    assert_ne!(
        proc_case.code, 0,
        "/proc must not be exposed: {proc_case:?}"
    );

    let escaped = dir.with_extension("escaped.txt");
    let write = run(
        &sandbox,
        "alice",
        &format!("echo escaped > '{}'", escaped.display()),
    );
    assert_ne!(write.code, 0, "writing outside the workspace must fail");
    assert!(!escaped.exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn symlinks_cannot_escape_the_workspace() {
    let dir = temp_dir("symlink");
    let outside = dir.with_extension("outside-secret.txt");
    std::fs::write(&outside, "host secret").unwrap();
    let sandbox = sandbox(dir.clone());
    let created = run(
        &sandbox,
        "alice",
        &format!("ln -s '{}' link && cat link", outside.display()),
    );
    assert_ne!(created.code, 0, "a symlink escape must fail: {created:?}");
    assert!(!created.stdout.contains("host secret"), "{created:?}");
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_file(outside);
}

#[test]
fn network_sockets_are_denied() {
    let dir = temp_dir("network");
    let sandbox = sandbox(dir.clone());
    let result = run(
        &sandbox,
        "alice",
        "python3 -c 'import socket; socket.socket(socket.AF_INET, socket.SOCK_STREAM)'",
    );
    assert_ne!(result.code, 0, "AF_INET socket must be denied: {result:?}");
    assert!(
        result.stderr.contains("Permission")
            || result.stderr.contains("Operation not permitted")
            || result.stderr.contains("EPERM"),
        "{result:?}"
    );
    // AF_UNIX remains available for ordinary tooling.
    let unix = run(
        &sandbox,
        "alice",
        "python3 -c 'import socket; s=socket.socket(socket.AF_UNIX); s.close()'",
    );
    assert_eq!(unix.code, 0, "AF_UNIX should be allowed: {unix:?}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn users_cannot_read_each_others_workspaces() {
    let dir = temp_dir("users");
    let sandbox = sandbox(dir.clone());
    let alice = sandbox.ensure("alice").unwrap();
    let write = run(&sandbox, "alice", "printf secret > private.txt");
    assert_eq!(write.code, 0, "{write:?}");
    let target = alice.workspace.join("private.txt");
    assert!(target.exists());

    let bob = sandbox.ensure("bob").unwrap();
    assert_ne!(bob.workspace, alice.workspace);
    let read = run(&sandbox, "bob", &format!("cat '{}'", target.display()));
    assert_ne!(read.code, 0, "bob must not read alice's file: {read:?}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn timeouts_kill_the_process_group() {
    let dir = temp_dir("timeout");
    let sandbox = sandbox(dir.clone());
    let cancel = AtomicBool::new(false);
    let started = std::time::Instant::now();
    let result = sandbox
        .exec(
            "alice",
            "sleep 30 & sleep 30; wait",
            ExecOptions {
                timeout_ms: Some(1_000),
                cancel: Some(&cancel),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(result.code, 124, "{result:?}");
    assert!(result.stderr.contains("killed after 1000 ms"));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_stops_a_command() {
    let dir = temp_dir("cancel");
    let sandbox = sandbox(dir.clone());
    let cancel = AtomicBool::new(false);
    let flag = &cancel;
    let started = std::time::Instant::now();
    let thread = std::thread::scope(|scope| {
        let handle = scope.spawn(|| {
            sandbox
                .exec(
                    "alice",
                    "sleep 30",
                    ExecOptions {
                        timeout_ms: Some(20_000),
                        cancel: Some(flag),
                        ..Default::default()
                    },
                )
                .unwrap()
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        handle.join().unwrap()
    });
    assert_eq!(thread.code, 130);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    let _ = std::fs::remove_dir_all(dir);
}

/// Runs only when the suite is executed as root (the Docker image does this).
#[test]
fn uid_isolation_applies_when_root() {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping UID isolation test: not root");
        return;
    }
    let dir = temp_dir("uid");
    let store = hans::db::Store::open(&dir.join("db.sqlite")).unwrap();
    let store = std::sync::Arc::new(store);
    let base = 20000;
    let uid_store = store.clone();
    let sandbox = Sandbox::create(
        SandboxConfig {
            runtime: SandboxRuntime::Landlock,
            data_dir: dir.join("sandboxes"),
            uid_base: base,
            command_timeout_ms: 10_000,
            max_output_bytes: 64 * 1024,
            code_timeout_ms: 10_000,
            code_max_output_bytes: 64 * 1024,
            code_max_heap_bytes: 32 * 1024 * 1024,
            cgroup_root: None,
            cgroup_memory_max_bytes: None,
            cgroup_pids_max: None,
        },
        Some(std::sync::Arc::new(move |user: &str| {
            uid_store.allocate_uid(user, base)
        })),
        &mut |_| {},
    )
    .unwrap();
    let result = run(&sandbox, "alice", "id -u");
    assert_eq!(result.code, 0, "{result:?}");
    let uid: u32 = result.stdout.trim().parse().unwrap();
    assert_eq!(uid, 20000, "{result:?}");
    let files = sandbox.ensure("alice").unwrap().workspace;
    use std::os::unix::fs::MetadataExt;
    assert_eq!(std::fs::metadata(&files).unwrap().uid(), 20000);
    let _ = std::fs::remove_dir_all(dir);
}
