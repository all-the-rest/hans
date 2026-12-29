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

#[test]
fn browser_profile_isolation() {
    if !root_isolation_available() {
        return;
    }
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    const SCRIPT: &str = r#"#!/usr/bin/env python3
import json, os, pathlib, socket, sys, time
workspace, shared, config, db, secret, other = sys.argv[1:7]
def readable(path):
    try:
        with open(path, "rb") as handle:
            handle.read(1)
        return True
    except Exception:
        return False
def read_status(path):
    try:
        with open(path, "rb") as handle:
            handle.read(1)
        return "read"
    except FileNotFoundError:
        return "missing"
    except PermissionError:
        return "denied"
    except Exception as error:
        return type(error).__name__
def can_bind_tcp():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return True
    except Exception:
        return False
    finally:
        sock.close()
def can_af_inet():
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.close()
        return True
    except Exception:
        return False
def can_af_unix():
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    path = os.path.join(os.getcwd(), "cdp.sock")
    try:
        if os.path.exists(path):
            os.unlink(path)
        sock.bind(path)
        return True
    except Exception:
        return False
    finally:
        sock.close()
def can_write_profile():
    try:
        pathlib.Path(os.getcwd(), "written.txt").write_text("ok")
        return True
    except Exception:
        return False
def can_write_workspace():
    try:
        pathlib.Path(os.path.dirname(workspace), "escape.txt").write_text("x")
        return True
    except Exception:
        return False
def cannot_rename_browser():
    base = os.path.dirname(os.path.dirname(workspace))
    try:
        os.rename(os.path.join(base, "browser"), os.path.join(base, "browser-swap"))
        return False
    except PermissionError:
        return True
    except Exception:
        return False
payload = {
    "uid": os.getuid(),
    "gid": os.getgid(),
    "cwd": os.getcwd(),
    "home": os.environ.get("HOME"),
    "tmpdir": os.environ.get("TMPDIR"),
    "user": os.environ.get("USER"),
    "socket_env": os.environ.get("HANS_BROWSER_SOCKET"),
    "env_keys": sorted(os.environ.keys()),
    "env_values": sorted(os.environ.values()),
    "env_safe": os.environ.get("SAFE_BROWSER_VAR"),
    "groups": sorted(os.getgroups()),
    "workspace_read": readable(workspace),
    "shared_read": readable(shared),
    "config_read": readable(config),
    "db_read": readable(db),
    "secret_read": readable(secret),
    "proc_read": readable("/proc/self/cmdline"),
    "other_profile_read": read_status(other),
    "tcp_bind": can_bind_tcp(),
    "af_inet": can_af_inet(),
    "af_unix": can_af_unix(),
    "profile_write": can_write_profile(),
    "workspace_write": can_write_workspace(),
    "base_rename_denied": cannot_rename_browser(),
}
pathlib.Path(os.environ["HOME"], "browser-probe.json").write_text(json.dumps(payload))
time.sleep(60)
"#;

    struct EnvGuard(Vec<(String, Option<std::ffi::OsString>)>);
    impl EnvGuard {
        fn set(&mut self, key: &str, value: &str) {
            self.0.push((key.to_string(), std::env::var_os(key)));
            std::env::set_var(key, value);
        }
    }
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (key, value) in self.0.drain(..) {
                match value {
                    Some(value) => std::env::set_var(&key, value),
                    None => std::env::remove_var(&key),
                }
            }
        }
    }

    fn wait_report(path: &Path) -> serde_json::Value {
        for _ in 0..500 {
            if let Ok(text) = std::fs::read_to_string(path) {
                if let Ok(value) = serde_json::from_str(&text) {
                    return value;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("browser probe did not write {}", path.display());
    }

    let dir = temp_dir("browser-profile");
    // `mkdtemp` creates the root 0700; the dropped sandbox UID must traverse
    // it to reach the fake browser and the shared folder, so grant execute
    // without listing. Everything below keeps its own permissions.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o711)).unwrap();
    let shared = dir.join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
    let shared_marker = shared.join("marker.txt");
    std::fs::write(&shared_marker, "shared-secret").unwrap();
    std::fs::set_permissions(&shared_marker, std::fs::Permissions::from_mode(0o644)).unwrap();
    let config_file = dir.join("hans.json");
    std::fs::write(&config_file, "config-secret-marker").unwrap();
    std::fs::set_permissions(&config_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let secret_file = dir.join("secret.txt");
    std::fs::write(&secret_file, "server-secret-marker").unwrap();
    std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let socket_dir = dir.join("run");
    std::fs::create_dir_all(&socket_dir).unwrap();
    std::fs::set_permissions(&socket_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    // The binary's directory is granted read-only to the browser, so it must
    // not contain dataDir/shared/config/db.
    let binary_dir = dir.join("bin");
    std::fs::create_dir_all(&binary_dir).unwrap();
    let binary = binary_dir.join("fake-browser");
    std::fs::write(&binary, SCRIPT).unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();

    let raw = serde_json::json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": "scrypt$1$a$b", "role": "admin"},
            {"username": "bob", "passwordHash": "scrypt$1$a$c", "role": "user"}
        ],
        "sandbox": {
            "runtime": "landlock",
            "dataDir": dir.join("s"),
            "uidBase": 20000,
            "allowNetwork": true,
            "sharedFolders": [shared]
        },
        "provider": {"type": "fake"},
        "browser": {
            "enabled": true,
            "maxConcurrentPerUser": 3,
            "maxConcurrentGlobal": 4,
            "sandbox": {
                "binary": binary,
                "socketDir": socket_dir,
                "idleTTL": 60,
                "maxMemory": 1073741824,
                "maxProcesses": 64,
                "envAllowlist": ["SAFE_BROWSER_VAR"]
            }
        }
    });
    let config = hans::config::validate_config(&raw, &config_file.to_string_lossy()).unwrap();
    let store = std::sync::Arc::new(hans::db::Store::open(&config.db).unwrap());
    let uid_store = store.clone();
    let resolver: hans::sandbox::UidResolver =
        std::sync::Arc::new(move |user: &str| uid_store.allocate_uid(user, 20000));
    let sandbox = std::sync::Arc::new(
        Sandbox::create(config.sandbox.clone(), Some(resolver), &mut |_| {}).unwrap(),
    );
    assert_eq!(sandbox.kind_str(), "landlock");
    let alice = sandbox.ensure("alice").unwrap();
    let bob = sandbox.ensure("bob").unwrap();
    let workspace_marker = alice.workspace.join("marker.txt");
    std::fs::write(&workspace_marker, "workspace-secret").unwrap();
    std::fs::set_permissions(&workspace_marker, std::fs::Permissions::from_mode(0o644)).unwrap();
    let bob_workspace_marker = bob.workspace.join("marker.txt");
    std::fs::write(&bob_workspace_marker, "bob-workspace-secret").unwrap();
    std::fs::set_permissions(
        &bob_workspace_marker,
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();

    let mut env = EnvGuard(Vec::new());
    env.set("SAFE_BROWSER_VAR", "allowed-marker");
    env.set("HANS_SECRET", "hans-secret-marker");
    env.set("OPENAI_API_KEY", "provider-secret-marker");
    env.set("ANTHROPIC_API_KEY", "provider2-secret-marker");
    env.set("HTTP_PROXY", "http://proxy-secret-marker");

    let profiles = hans::browser_sandbox::BrowserProfiles::new(
        std::sync::Arc::new(config.clone()),
        sandbox.clone(),
    );
    let bob_profile = profiles.profile_dir("bob").unwrap();
    let alice_profile = profiles.profile_dir("alice").unwrap();
    let base_args = |workspace: &Path, other: &Path| {
        vec![
            workspace.to_string_lossy().into_owned(),
            shared_marker.to_string_lossy().into_owned(),
            config_file.to_string_lossy().into_owned(),
            config.db.to_string_lossy().into_owned(),
            secret_file.to_string_lossy().into_owned(),
            other.to_string_lossy().into_owned(),
        ]
    };
    // Plant an existing alice-owned file inside alice's future profile before
    // bob starts, so bob's cross-user profile read assertion cannot pass via
    // ENOENT. Alice's later start adopts the persistent profile unchanged.
    let alice_target = alice_profile.join("cross-user-marker");
    let alice_browser_parent = alice_profile.parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&alice_profile).unwrap();
    std::fs::write(&alice_target, "alice-profile-secret").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        // Mirror the server's root-owned 0710/GID-999 browser parent so the
        // planted cross-user target lives in a real fixture, not in a directory
        // that profile setup would reject.
        std::fs::set_permissions(
            &alice_browser_parent,
            std::fs::Permissions::from_mode(0o710),
        )
        .unwrap();
        std::fs::set_permissions(&alice_profile, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&alice_target, std::fs::Permissions::from_mode(0o600)).unwrap();
        chown_nofollow(
            &alice_browser_parent,
            0,
            hans::sandbox::BROWSER_TRAVERSAL_GID,
        );
        for (path, uid) in [(&alice_profile, 20000u32), (&alice_target, 20000u32)] {
            chown_nofollow(path, uid, uid);
        }
    }
    let started_bob = profiles
        .start_with_args(
            "bob",
            "ses_bob",
            &base_args(&bob_workspace_marker, &alice_target),
        )
        .unwrap();
    let bob_report = wait_report(&bob_profile.join("browser-probe.json"));
    assert!(alice_target.exists(), "cross-user target must exist");
    let started_alice = profiles
        .start_with_args(
            "alice",
            "ses_alice",
            &base_args(&workspace_marker, &bob_profile.join("browser-probe.json")),
        )
        .unwrap();
    let alice_report = wait_report(&alice_profile.join("browser-probe.json"));
    let started_bob2 = profiles
        .start_with_args(
            "bob",
            "ses_bob2",
            &base_args(
                &bob_workspace_marker,
                &bob_profile.join("browser-probe.json"),
            ),
        )
        .unwrap();
    // A second session of the same user reuses the one profile and process.
    assert_eq!(started_bob2.profile_dir, bob_profile);
    assert_eq!(started_bob2.pid, started_bob.pid, "one process per user");

    for (label, snapshot, uid) in [
        ("alice", &started_alice, 20000u32),
        ("bob", &started_bob, 20001u32),
    ] {
        let metadata = std::fs::metadata(&snapshot.profile_dir).unwrap();
        assert_eq!(metadata.uid(), uid, "{label} profile owner");
        assert_eq!(metadata.mode() & 0o777, 0o700, "{label} profile mode");
        assert_eq!(
            snapshot.socket_path,
            snapshot.profile_dir.join("cdp.sock"),
            "{label} socket inside profile"
        );
        assert_eq!(
            snapshot.state,
            hans::browser_sandbox::BrowserProfileState::Ready
        );
        assert!(snapshot.pid.is_some());
        let parent = std::fs::metadata(snapshot.profile_dir.parent().unwrap()).unwrap();
        assert_eq!(parent.uid(), 0, "{label} browser parent owner");
        assert_eq!(
            parent.gid(),
            hans::sandbox::BROWSER_TRAVERSAL_GID,
            "{label} browser parent traversal group"
        );
        assert_eq!(parent.mode() & 0o777, 0o710, "{label} browser parent mode");
    }
    assert_ne!(alice_profile, bob_profile);
    for (label, uid) in [("alice", 20000u32), ("bob", 20001u32)] {
        let base = sandbox.paths(label).base;
        let metadata = std::fs::metadata(&base).unwrap();
        assert_eq!(metadata.uid(), 0, "{label} base owner must stay root");
        assert_eq!(metadata.gid(), uid, "{label} base group");
        assert_eq!(metadata.mode() & 0o777, 0o710, "{label} base mode");
    }

    for (label, report, uid, profile) in [
        ("alice", &alice_report, 20000u32, &alice_profile),
        ("bob", &bob_report, 20001u32, &bob_profile),
    ] {
        assert_eq!(report["uid"], serde_json::json!(uid), "{label}");
        assert_eq!(report["gid"], serde_json::json!(uid), "{label}");
        assert_eq!(
            report["cwd"],
            serde_json::json!(profile.to_string_lossy()),
            "{label}"
        );
        assert_eq!(
            report["home"],
            serde_json::json!(profile.to_string_lossy()),
            "{label}"
        );
        assert_eq!(
            report["tmpdir"],
            serde_json::json!(profile.join("tmp").to_string_lossy()),
            "{label}"
        );
        let expected_user = if label == "alice" {
            "hans-alice"
        } else {
            "hans-bob"
        };
        assert_eq!(report["user"], serde_json::json!(expected_user), "{label}");
        assert_eq!(
            report["socket_env"],
            serde_json::json!(profile.join("cdp.sock").to_string_lossy()),
            "{label}"
        );
        assert_eq!(report["env_safe"], "allowed-marker", "{label}");
        let groups: Vec<u32> = report["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_u64().unwrap() as u32)
            .collect();
        assert!(
            groups.contains(&hans::sandbox::BROWSER_TRAVERSAL_GID),
            "{label} must carry traversal group: {groups:?}"
        );
        assert_eq!(report["workspace_read"], false, "{label} workspace");
        assert_eq!(report["shared_read"], false, "{label} shared");
        assert_eq!(report["config_read"], false, "{label} config");
        assert_eq!(report["db_read"], false, "{label} db");
        assert_eq!(report["secret_read"], false, "{label} secret");
        assert_eq!(report["proc_read"], false, "{label} proc");
        assert_eq!(
            report["other_profile_read"], "denied",
            "{label} other profile"
        );
        assert_eq!(report["tcp_bind"], false, "{label} TCP listener");
        assert_eq!(report["af_inet"], true, "{label} AF_INET family");
        assert_eq!(report["af_unix"], true, "{label} AF_UNIX family");
        assert_eq!(report["profile_write"], true, "{label} profile write");
        assert_eq!(report["workspace_write"], false, "{label} workspace write");
        assert_eq!(
            report["base_rename_denied"], true,
            "{label} must not be able to rename browser entry"
        );
        let keys: Vec<&str> = report["env_keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        assert!(keys.contains(&"SAFE_BROWSER_VAR"));
        assert!(keys.contains(&"HOME"));
        assert!(keys.contains(&"TMPDIR"));
        assert!(keys.contains(&"PATH"));
        for forbidden in [
            "HANS_SECRET",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "HTTP_PROXY",
        ] {
            assert!(!keys.contains(&forbidden), "{label} leaked {forbidden}");
        }
        let text = std::fs::read_to_string(profile.join("browser-probe.json")).unwrap();
        for marker in [
            "hans-secret-marker",
            "provider-secret-marker",
            "provider2-secret-marker",
            "proxy-secret-marker",
        ] {
            assert!(!text.contains(marker), "{label} leaked env value {marker}");
        }
    }
    assert_eq!(alice_report["other_profile_read"], "denied");
    assert_eq!(bob_report["other_profile_read"], "denied");
    assert!(alice_profile.join("cdp.sock").exists());
    assert!(alice_profile.join("written.txt").exists());
    // The cross-user marker planted before bob's start survives alice's
    // start: adopting a persistent profile never deletes stored data.
    assert!(alice_target.exists());

    // A same-UID process without the browser's traversal group (the shell
    // sandbox runs with an empty supplementary list) cannot traverse the
    // root-owned browser parent directory to reach the CDP socket.
    {
        use std::os::unix::process::CommandExt;
        let mut probe = Command::new("/usr/bin/python3");
        probe
            .arg("-c")
            .arg(format!(
                "import os\ntry:\n os.stat({:?})\n print('VISIBLE')\nexcept PermissionError:\n print('DENIED')\n",
                alice_profile
            ))
            .env_clear()
            .env("PATH", "/usr/bin:/bin");
        unsafe {
            probe.pre_exec(|| {
                if libc::setgroups(0, std::ptr::null()) < 0
                    || libc::setgid(20000) < 0
                    || libc::setuid(20000) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let output = probe.output().expect("run same-UID DAC probe");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("DENIED"),
            "same-UID process must not traverse browser parent: stdout={stdout} stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // With one browser process per user (#105) there is no same-user sibling
    // browser process to probe any more: sessions of the same user share the
    // one profile/process by design (the user is the trust boundary).
    // Cross-user alice -> bob remains blocked by the root-owned 0710 user base
    // (group = owner GID) and dedicated UID, covered above.

    let pids: Vec<i32> = [started_alice.pid, started_bob.pid]
        .into_iter()
        .map(|pid| pid.unwrap() as i32)
        .collect();
    profiles.stop_all();
    // Shutdown terminates processes but keeps persistent profile data.
    for profile in [&alice_profile, &bob_profile] {
        assert!(
            profile.exists(),
            "profile must survive shutdown: {}",
            profile.display()
        );
    }
    for pid in pids {
        let mut dead = false;
        for _ in 0..200 {
            if unsafe { libc::kill(pid, 0) } != 0 {
                dead = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(dead, "browser pid {pid} must be terminated");
    }
    // Explicit owner deletion (or user wipe) removes it.
    profiles.remove_user("alice").unwrap();
    profiles.remove_user("bob").unwrap();
    for profile in [&alice_profile, &bob_profile] {
        assert!(
            !profile.exists(),
            "profile must be deleted by owner removal: {}",
            profile.display()
        );
    }
    drop(env);

    // Helper without --allow-network: AF_INET is denied by seccomp, AF_UNIX
    // remains available.
    let no_net_profile = dir.join("nonet");
    std::fs::create_dir_all(&no_net_profile).unwrap();
    std::fs::set_permissions(&no_net_profile, std::fs::Permissions::from_mode(0o700)).unwrap();
    let python = std::fs::canonicalize("/usr/bin/python3").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_hans"))
        .arg("sandbox-exec")
        .arg("--browser")
        .arg("--uid")
        .arg("20000")
        .arg("--gid")
        .arg("20000")
        .arg("--profile")
        .arg(&no_net_profile)
        .arg("--socket")
        .arg(no_net_profile.join("cdp.sock"))
        .arg("--parent-pid")
        .arg(std::process::id().to_string())
        .arg("--")
        .arg(&python)
        .arg("-c")
        .arg(
            "import socket, sys\n\
             try:\n socket.socket(socket.AF_INET, socket.SOCK_STREAM); inet=1\n\
             except Exception: inet=0\n\
             try:\n socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); unix=1\n\
             except Exception: unix=0\n\
             print(f'inet={inet} unix={unix}')\n",
        )
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run browser helper without network");
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("inet=0 unix=1"), "{stdout}");
    let _ = std::fs::remove_dir_all(&no_net_profile);

    // The helper forks a supervisor (#159): it must pass the browser's exit
    // status through and must not exit before an adopted grandchild is
    // reaped. The grandchild closes the captured pipes and sleeps briefly
    // after its parent (the "browser") exits 7; without the supervisor drain
    // the helper would return immediately and leave the grandchild to PID 1.
    {
        let supervisor_profile = dir.join("supervisor");
        std::fs::create_dir_all(&supervisor_profile).unwrap();
        std::fs::set_permissions(&supervisor_profile, std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let started = std::time::Instant::now();
        let output = Command::new(env!("CARGO_BIN_EXE_hans"))
            .arg("sandbox-exec")
            .arg("--browser")
            .arg("--uid")
            .arg("20000")
            .arg("--gid")
            .arg("20000")
            .arg("--profile")
            .arg(&supervisor_profile)
            .arg("--socket")
            .arg(supervisor_profile.join("cdp.sock"))
            .arg("--parent-pid")
            .arg(std::process::id().to_string())
            .arg("--")
            .arg(&python)
            .arg("-c")
            .arg(
                "import os, sys, time\n\
                 pid = os.fork()\n\
                 if pid == 0:\n os.close(1); os.close(2); time.sleep(1.5); os._exit(0)\n\
                 sys.exit(7)\n",
            )
            .env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run browser helper with a forking browser");
        assert_eq!(
            output.status.code(),
            Some(7),
            "the helper must pass the browser exit status through: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            started.elapsed() >= std::time::Duration::from_secs(1),
            "the helper must wait for adopted descendants before exiting ({:?})",
            started.elapsed()
        );
        let _ = std::fs::remove_dir_all(&supervisor_profile);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
