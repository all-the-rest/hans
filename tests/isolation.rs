#![cfg(target_os = "linux")]
//! The security boundary: Landlock, seccomp and per-user workspaces.

use hans::config::{SandboxConfig, SandboxRuntime};
use hans::sandbox::{ExecOptions, Sandbox};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn sandbox_with_network(data_dir: PathBuf, allow_network: bool) -> Sandbox {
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
            allow_network,
            shared_folders: Vec::new(),
        },
        None,
        &mut |_| {},
    )
    .expect("Landlock sandbox")
}

fn sandbox(data_dir: PathBuf) -> Sandbox {
    sandbox_with_network(data_dir, false)
}

fn temp_dir(name: &str) -> PathBuf {
    // `mkdtemp` creates a unique 0700 directory atomically with a random
    // suffix. These directories are chowned by root in the root-only tests,
    // so a predictable (PID-derived) path could be pre-created as a symlink
    // by a local user on a shared host.
    let template = std::env::temp_dir().join(format!("hans-isolation-{name}-XXXXXX"));
    let mut bytes = template.into_os_string().into_vec();
    bytes.push(0);
    let created = unsafe { libc::mkdtemp(bytes.as_mut_ptr().cast()) };
    assert!(
        !created.is_null(),
        "mkdtemp failed: {}",
        std::io::Error::last_os_error()
    );
    bytes.pop();
    PathBuf::from(std::ffi::OsString::from_vec(bytes))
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
fn network_sockets_allowed_when_enabled() {
    let dir = temp_dir("network-enabled");
    let sandbox = sandbox_with_network(dir.clone(), true);
    let result = run(
        &sandbox,
        "alice",
        "python3 -c 'import socket; socket.socket(socket.AF_INET, socket.SOCK_STREAM).close()'",
    );
    assert_eq!(result.code, 0, "AF_INET socket must be allowed: {result:?}");
    // The filter only opens the two IP families: other families stay denied.
    let packet = run(
        &sandbox,
        "alice",
        "python3 -c 'import socket; socket.socket(socket.AF_PACKET, socket.SOCK_RAW)'",
    );
    assert_ne!(packet.code, 0, "AF_PACKET must stay denied: {packet:?}");
    let unix = run(
        &sandbox,
        "alice",
        "python3 -c 'import socket; s=socket.socket(socket.AF_UNIX); s.close()'",
    );
    assert_eq!(unix.code, 0, "AF_UNIX should be allowed: {unix:?}");
    let _ = std::fs::remove_dir_all(dir);
}

/// `process_vm_readv` is on the seccomp deny list; it must stay denied in both
/// network modes. (The socket false-branch jump is verified by code inspection
/// against the original filter's `LD nr` target.)
#[cfg(target_arch = "x86_64")]
#[test]
fn denied_syscalls_stay_denied_in_both_network_modes() {
    const PVM: &str = r#"import ctypes, os
class IOVec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]
src = ctypes.create_string_buffer(b"pvm", 8)
dst = ctypes.create_string_buffer(8)
li = IOVec(ctypes.addressof(dst), 8)
ri = IOVec(ctypes.addressof(src), 3)
f = ctypes.CDLL(None, use_errno=True).syscall
f.restype = ctypes.c_long
f.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
r = f(310, os.getpid(), ctypes.byref(li), 1, ctypes.byref(ri), 1, 0)
print(r, ctypes.get_errno())
"#;
    for allow in [false, true] {
        let dir = temp_dir(&format!("pvm-{allow}"));
        let workspace = dir.join("alice").join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(workspace.join("pvm.py"), PVM).unwrap();
        let sandbox = sandbox_with_network(dir.clone(), allow);
        let result = run(&sandbox, "alice", "python3 pvm.py");
        assert_eq!(
            result.stdout.trim(),
            "-1 1",
            "process_vm_readv must be denied (allow_network={allow}): {result:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// A real TCP download against a loopback fixture: no internet, no credentials.
/// The accept counter proves the request left the sandbox, so this catches a
/// Landlock ruleset that still denies CONNECT_TCP.
#[test]
fn local_http_download_follows_sandbox_network_flag() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback fixture");
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let served = Arc::new(AtomicUsize::new(0));
    let served_thread = served.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !stop_thread.load(Ordering::Relaxed)
            && served_thread.load(Ordering::Relaxed) == 0
            && Instant::now() < deadline
        {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    served_thread.fetch_add(1, Ordering::Relaxed);
                    let mut request = [0u8; 1024];
                    let _ = stream.read(&mut request);
                    let body = b"hans-fixture";
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(body);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let denied_dir = temp_dir("http-denied");
    let denied = sandbox_with_network(denied_dir.clone(), false);
    let blocked = run(
        &denied,
        "alice",
        &format!("curl -fsS --max-time 5 http://127.0.0.1:{port}/fixture"),
    );
    assert_ne!(
        blocked.code, 0,
        "network must be blocked by default: {blocked:?}"
    );
    assert_eq!(
        served.load(Ordering::Relaxed),
        0,
        "no request may leave a default sandbox"
    );
    let _ = std::fs::remove_dir_all(denied_dir);

    let allowed_dir = temp_dir("http-allowed");
    let allowed = sandbox_with_network(allowed_dir.clone(), true);
    let downloaded = run(
        &allowed,
        "alice",
        &format!("curl -fsS --max-time 5 http://127.0.0.1:{port}/fixture"),
    );
    assert_eq!(
        downloaded.code, 0,
        "download must succeed when enabled: {downloaded:?}"
    );
    assert!(downloaded.stdout.contains("hans-fixture"), "{downloaded:?}");
    assert_eq!(
        served.load(Ordering::Relaxed),
        1,
        "the request must leave the sandbox"
    );
    stop.store(true, Ordering::Relaxed);
    server.join().unwrap();
    let _ = std::fs::remove_dir_all(allowed_dir);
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
/// Dedicated Linux isolation validation must not report a prerequisite skip as success.
fn root_isolation_available() -> bool {
    if unsafe { libc::geteuid() } == 0 {
        return true;
    }
    assert!(
        std::env::var_os("HANS_REQUIRE_ROOT_ISOLATION").is_none(),
        "HANS_REQUIRE_ROOT_ISOLATION requires an ephemeral privileged Linux test runner"
    );
    eprintln!("skipping privileged isolation test: not root");
    false
}

#[test]
fn uid_isolation_applies_when_root() {
    if !root_isolation_available() {
        return;
    }
    let dir = temp_dir("uid");
    // `mkdtemp` creates the root 0700; the dropped sandbox UID must traverse
    // it to reach its workspace and data dirs. Inner directories keep their
    // own permissions.
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o711)).unwrap();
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
            allow_network: false,
            shared_folders: Vec::new(),
        },
        Some(std::sync::Arc::new(move |user: &str| {
            uid_store.allocate_uid(user, base)
        })),
        &mut |_| {},
    )
    .unwrap();
    use std::os::unix::fs::MetadataExt;
    let mut workspaces = Vec::new();
    for (user, expected_uid) in [("alice", 20000), ("bob", 20001)] {
        let result = run(&sandbox, user, "id -u");
        assert_eq!(result.code, 0, "{result:?}");
        let uid: u32 = result.stdout.trim().parse().unwrap();
        assert_eq!(uid, expected_uid, "{result:?}");

        let workspace = sandbox.ensure(user).unwrap().workspace;
        assert_eq!(std::fs::metadata(&workspace).unwrap().uid(), expected_uid);
        let write = run(&sandbox, user, &format!("printf {user} > private.txt"));
        assert_eq!(write.code, 0, "{write:?}");
        let read = run(&sandbox, user, "cat private.txt");
        assert_eq!(read.code, 0, "{read:?}");
        assert_eq!(read.stdout, user);
        workspaces.push(workspace);
    }
    assert_ne!(workspaces[0], workspaces[1]);
    for (user, foreign_index) in [("alice", 1), ("bob", 0)] {
        let foreign_file = workspaces[foreign_index].join("private.txt");
        let read = run(&sandbox, user, &format!("cat '{}'", foreign_file.display()));
        assert_ne!(read.code, 0, "private file must not be readable");
        let write = run(
            &sandbox,
            user,
            &format!("printf changed > '{}'", foreign_file.display()),
        );
        assert_ne!(write.code, 0, "private file must not be writable");
    }
    assert_eq!(
        std::fs::read_to_string(workspaces[0].join("private.txt")).unwrap(),
        "alice"
    );
    assert_eq!(
        std::fs::read_to_string(workspaces[1].join("private.txt")).unwrap(),
        "bob"
    );
    let _ = std::fs::remove_dir_all(dir);
}

fn make_shared(name: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = temp_dir(name);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// `fchown` through an `O_NOFOLLOW` descriptor: a symlink planted at `path`
/// is refused (`ELOOP`) instead of being followed to a foreign target.
fn try_chown_nofollow(path: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
    let text = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let fd = unsafe {
        libc::open(
            text.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let rc = unsafe { libc::fchown(fd, uid, gid) };
    let error = std::io::Error::last_os_error();
    unsafe { libc::close(fd) };
    if rc == 0 {
        Ok(())
    } else {
        Err(error)
    }
}

fn chown_nofollow(path: &Path, uid: u32, gid: u32) {
    try_chown_nofollow(path, uid, gid)
        .unwrap_or_else(|error| panic!("chown_nofollow {}: {error}", path.display()));
}

#[test]
fn chown_nofollow_refuses_a_planted_symlink() {
    let dir = temp_dir("chown-nofollow");
    let target = dir.join("target");
    std::fs::write(&target, b"").unwrap();
    let link = dir.join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    // Runs unprivileged too: `open(O_NOFOLLOW)` fails before any chown.
    let error = try_chown_nofollow(&link, 0, 0).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ELOOP), "{error}");
    let _ = std::fs::remove_dir_all(dir);
}

/// When the suite runs as root the sandbox drops to UID 20000; a fixture owned
/// by root must be handed over explicitly, as in `uid_isolation_applies_when_root`.
fn chown_to_sandbox_uid(path: &Path) {
    if unsafe { libc::geteuid() } == 0 {
        chown_nofollow(path, 20000, 20000);
    }
}

fn shared_sandbox(data_dir: PathBuf, shared: Vec<PathBuf>) -> Sandbox {
    let store = Arc::new(hans::db::Store::open(&data_dir.join("db.sqlite")).unwrap());
    let uid_store = store.clone();
    let resolver: hans::sandbox::UidResolver =
        Arc::new(move |user: &str| uid_store.allocate_uid(user, 20000));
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
            allow_network: false,
            shared_folders: shared,
        },
        Some(resolver),
        &mut |_| {},
    )
    .unwrap()
}

#[test]
fn shared_folder_is_readable_and_writable_via_shell() {
    let dir = temp_dir("shared-rw");
    let shared = make_shared("shared-rw");
    let seed = shared.join("seed.txt");
    std::fs::write(&seed, "shared payload").unwrap();
    chown_to_sandbox_uid(&shared);
    chown_to_sandbox_uid(&seed);
    let sandbox = shared_sandbox(dir.clone(), vec![shared.clone()]);

    let read = run(&sandbox, "alice", &format!("cat '{}'", seed.display()));
    assert_eq!(read.code, 0, "{read:?}");
    assert!(read.stdout.contains("shared payload"), "{read:?}");

    let written = shared.join("written.txt");
    let write = run(
        &sandbox,
        "alice",
        &format!("printf written > '{}'", written.display()),
    );
    assert_eq!(write.code, 0, "{write:?}");
    assert_eq!(std::fs::read_to_string(&written).unwrap(), "written");
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(shared);
}

#[test]
fn shared_folder_is_explicitly_accessible_to_two_distinct_owners() {
    if !root_isolation_available() {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("shared-two-owners");
    let shared = make_shared("shared-two-owners");
    // Respect the non-world-writable shared-folder contract. Root provisions
    // two readable files, each writable only by its respective synthetic UID.
    // The test proves the explicit shared folder grants Landlock access without
    // bypassing Unix permissions or exposing a private workspace.
    let seed = shared.join("seed.txt");
    std::fs::write(&seed, "shared fixture").unwrap();
    std::fs::set_permissions(&seed, std::fs::Permissions::from_mode(0o644)).unwrap();
    for (user, uid) in [("alice", 20000), ("bob", 20001)] {
        let target = shared.join(format!("{user}.txt"));
        std::fs::write(&target, "initial").unwrap();
        chown_nofollow(&target, uid, uid);
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let sandbox = shared_sandbox(dir.clone(), vec![shared.clone()]);
    for (user, expected_uid) in [("alice", 20000), ("bob", 20001)] {
        let own = sandbox.ensure(user).unwrap();
        assert_eq!(own.uid, expected_uid);
        let read = run(&sandbox, user, &format!("cat '{}'", seed.display()));
        assert_eq!(read.code, 0, "{read:?}");
        assert_eq!(read.stdout, "shared fixture");
        let target = shared.join(format!("{user}.txt"));
        let write = run(
            &sandbox,
            user,
            &format!("printf {user} > '{}'", target.display()),
        );
        assert_eq!(write.code, 0, "{write:?}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), user);
    }
    for (user, other) in [("alice", "bob"), ("bob", "alice")] {
        let target = shared.join(format!("{other}.txt"));
        let read = run(&sandbox, user, &format!("cat '{}'", target.display()));
        assert_eq!(read.code, 0, "{read:?}");
        assert_eq!(read.stdout, other);
        let write = run(
            &sandbox,
            user,
            &format!("printf denied > '{}'", target.display()),
        );
        assert_ne!(
            write.code, 0,
            "shared folder must not bypass file ownership"
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), other);
    }
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(shared);
}

#[test]
fn world_writable_shared_folder_is_refused_when_root() {
    if !root_isolation_available() {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("unsafe-shared");
    let shared = make_shared("unsafe-shared");
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
    let sandbox = shared_sandbox(dir.clone(), vec![shared.clone()]);
    let result = run(&sandbox, "alice", "printf never");
    assert_ne!(result.code, 0, "{result:?}");
    assert!(
        result.stderr.contains("must not be world-writable"),
        "{result:?}"
    );
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(shared);
}

#[test]
fn sibling_of_shared_folder_is_denied() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("shared-sibling");
    let shared = make_shared("shared-sibling");
    let sibling = make_shared("shared-sibling-secret");
    std::fs::set_permissions(&sibling, std::fs::Permissions::from_mode(0o700)).unwrap();
    let secret = sibling.join("secret.txt");
    std::fs::write(&secret, "sibling secret").unwrap();
    chown_to_sandbox_uid(&shared);
    chown_to_sandbox_uid(&secret);
    let sandbox = shared_sandbox(dir.clone(), vec![shared.clone()]);

    let read = run(&sandbox, "alice", &format!("cat '{}'", secret.display()));
    assert_ne!(read.code, 0, "sibling must stay denied: {read:?}");
    assert!(!read.stdout.contains("sibling secret"), "{read:?}");
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(shared);
    let _ = std::fs::remove_dir_all(sibling);
}

#[test]
fn symlink_escape_from_shared_is_denied() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("shared-symlink");
    let shared = make_shared("shared-symlink");
    let target_dir = make_shared("shared-symlink-target");
    let secret = target_dir.join("secret.txt");
    std::fs::write(&secret, "host secret").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();
    let link = shared.join("escape");
    std::os::unix::fs::symlink(&secret, &link).unwrap();
    chown_to_sandbox_uid(&shared);
    chown_to_sandbox_uid(&secret);
    let sandbox = shared_sandbox(dir.clone(), vec![shared.clone()]);

    let read = run(&sandbox, "alice", &format!("cat '{}'", link.display()));
    assert_ne!(read.code, 0, "symlink escape must be denied: {read:?}");
    assert!(!read.stdout.contains("host secret"), "{read:?}");
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(shared);
    let _ = std::fs::remove_dir_all(target_dir);
}

#[test]
fn shared_folder_does_not_expose_private_workspaces() {
    let dir = temp_dir("shared-private");
    let shared = make_shared("shared-private");
    let sandbox = shared_sandbox(dir.clone(), vec![shared.clone()]);
    let alice = sandbox.ensure("alice").unwrap();
    let write = run(&sandbox, "alice", "printf private > private.txt");
    assert_eq!(write.code, 0, "{write:?}");
    let target = alice.workspace.join("private.txt");
    assert!(target.exists());
    let read = run(&sandbox, "bob", &format!("cat '{}'", target.display()));
    assert_ne!(
        read.code, 0,
        "bob must not read alice's private file: {read:?}"
    );
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(shared);
}

#[test]
fn helper_rejects_shared_data_dir_and_unsafe_paths() {
    let dir = temp_dir("helper-shared");
    let workspace = dir.join("alice").join("workspace");
    let tmp = dir.join("alice").join("tmp");
    let data_dir = dir.join("sandboxes");
    for path in [&workspace, &tmp, &data_dir] {
        std::fs::create_dir_all(path).unwrap();
    }
    let real = make_shared("helper-target");
    let link = dir.join("shared-link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let missing = dir.join("missing-shared");

    for (label, shared) in [
        ("dataDir overlap", data_dir.clone()),
        ("symlink", link.clone()),
        ("missing path", missing.clone()),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_hans"))
            .arg("sandbox-exec")
            .arg("--workspace")
            .arg(&workspace)
            .arg("--tmp")
            .arg(&tmp)
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--shared")
            .arg(&shared)
            .arg("--")
            .arg("sh")
            .arg("-c")
            .arg("printf ok")
            .env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .output()
            .expect("run helper");
        assert_ne!(output.status.code(), Some(0), "{label} must fail closed");
    }

    let unknown = Command::new(env!("CARGO_BIN_EXE_hans"))
        .arg("sandbox-exec")
        .arg("--workspace")
        .arg(&workspace)
        .arg("--tmp")
        .arg(&tmp)
        .arg("--bogus")
        .arg("x")
        .arg("--")
        .arg("sh")
        .arg("-c")
        .arg("printf ok")
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .output()
        .expect("run helper");
    assert_ne!(unknown.status.code(), Some(0), "unknown flags must fail");
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(real);
}

/// Root-only browser profile isolation smoke (#90): dedicated UID/GID per
/// user, 0700 ephemeral profiles, Landlock denies workspace/sharedFolders/
/// config/db/secrets/other profile/`/proc`, no TCP listener, env scrubbing.
/// Runs only as root like `uid_isolation_applies_when_root`.
#[test]
fn concurrent_sandbox_ensure_first_start_is_serialized_per_user() {
    if !root_isolation_available() {
        return;
    }
    use std::os::unix::fs::MetadataExt;
    let dir = temp_dir("ensure-race");
    let sandbox = Arc::new(shared_sandbox(dir.clone(), Vec::new()));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let sandbox = sandbox.clone();
            std::thread::spawn(move || sandbox.ensure("alice"))
        })
        .collect();
    for handle in handles {
        let dirs = handle.join().unwrap().unwrap();
        assert_eq!(dirs.uid, 20000);
        assert_eq!(dirs.gid, 20000);
    }
    let base = sandbox.paths("alice").base;
    let metadata = std::fs::metadata(&base).unwrap();
    assert_eq!(metadata.uid(), 0);
    assert_eq!(metadata.gid(), 20000);
    assert_eq!(metadata.mode() & 0o777, 0o710);
    let workspace = sandbox.paths("alice").workspace;
    assert_eq!(std::fs::metadata(&workspace).unwrap().uid(), 20000);
    drop(sandbox);
    let _ = std::fs::remove_dir_all(dir);
}

#[path = "isolation/browser_profile.rs"]
mod browser_profile;

#[test]
fn confined_asset_writer_ordinary_lifecycle() {
    use sha2::{Digest, Sha256};
    use std::process::{Child, ExitStatus, Stdio};

    fn worker(dirs: &hans::sandbox::Dirs, id: &str, size: usize) -> Child {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hans"));
        command
            .arg("sandbox-exec")
            .arg("--workspace")
            .arg(&dirs.workspace)
            .arg("--tmp")
            .arg(&dirs.tmp)
            .arg("--parent-pid")
            .arg(std::process::id().to_string());
        if dirs.uid > 0 {
            command.arg("--uid").arg(dirs.uid.to_string());
            command.arg("--gid").arg(dirs.gid.to_string());
        }
        command
            .arg("--")
            .arg("hans-internal-asset-writer")
            .arg("write")
            .arg(id)
            .arg(size.to_string())
            .current_dir(&dirs.workspace)
            .env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("ordinary confined asset worker")
    }

    fn finish(child: &mut Child) -> ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("ordinary asset worker timed out");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn submit(dirs: &hans::sandbox::Dirs, id: &str, bytes: &[u8]) -> ExitStatus {
        let mut child = worker(dirs, id, bytes.len());
        let mut input = child.stdin.take().unwrap();
        let digest = format!("{:x}", Sha256::digest(bytes));
        input.write_all(digest.as_bytes()).unwrap();
        input.write_all(bytes).unwrap();
        drop(input);
        finish(&mut child)
    }

    let data = temp_dir("ordinary-asset-writer");
    let sandbox = sandbox(data.clone());
    let dirs = sandbox.ensure("assetfixture").unwrap();
    let original = b"\x00\xff\x01original";
    let id = "11111111111111111111111111111111";
    let path = dirs
        .workspace
        .join(".hans-assets")
        .join(format!("{id}.bin"));
    assert!(submit(&dirs, id, original).success());
    assert_eq!(std::fs::read(&path).unwrap(), original);
    // Lost result / ordinary explicit repeat must not overwrite an intact copy.
    assert!(submit(&dirs, id, original).success());
    assert_eq!(submit(&dirs, id, b"other").code(), Some(3));
    assert_eq!(std::fs::read(&path).unwrap(), original);

    let incomplete_id = "22222222222222222222222222222222";
    let mut incomplete = worker(&dirs, incomplete_id, 4);
    let mut input = incomplete.stdin.take().unwrap();
    input
        .write_all(format!("{:x}", Sha256::digest(b"abcd")).as_bytes())
        .unwrap();
    input.write_all(b"ab").unwrap();
    drop(input);
    assert!(!finish(&mut incomplete).success());
    assert!(!dirs
        .workspace
        .join(".hans-assets")
        .join(format!("{incomplete_id}.bin"))
        .exists());

    let cancelled_id = "33333333333333333333333333333333";
    let mut cancelled = worker(&dirs, cancelled_id, 4);
    let mut input = cancelled.stdin.take().unwrap();
    input
        .write_all(format!("{:x}", Sha256::digest(b"abcd")).as_bytes())
        .unwrap();
    input.write_all(b"ab").unwrap();
    // Cancellation before the complete input: no successful publication.
    cancelled.kill().unwrap();
    drop(input);
    assert!(!cancelled.wait().unwrap().success());
    assert!(!dirs
        .workspace
        .join(".hans-assets")
        .join(format!("{cancelled_id}.bin"))
        .exists());
    assert!(!dirs
        .workspace
        .join(".hans-assets")
        .join(format!("{cancelled_id}.pending"))
        .exists());
    std::fs::remove_dir_all(data).unwrap();
}
