//! CDP pipe/transport tests of the browser sandbox registry, split out of
//! `browser_sandbox_tests.rs` to keep source files reviewable.

use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hans-browser-cdp-{name}-{}-{}-{}",
        std::process::id(),
        crate::db::now_ms(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    // See config/tests.rs: fixtures must use canonical paths (no /var symlink).
    std::fs::canonicalize(&dir).unwrap()
}

#[test]
fn cdp_pipe_take_moves_both_ends_exactly_once() {
    let mut child = Command::new("/bin/cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let first = cdp::CdpPipe::take(&mut child).expect("first take moves both ends");
    assert!(child.stdin.is_none());
    assert!(child.stdout.is_none());
    assert!(
        cdp::CdpPipe::take(&mut child).is_none(),
        "the pipe ends are only handed out once"
    );
    drop(first);
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn cdp_pipe_take_needs_both_ends() {
    let mut child = Command::new("/bin/cat")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(cdp::CdpPipe::take(&mut child).is_none());
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn default_browser_args_are_hans_built_for_the_pipe_transport() {
    let profile = Path::new("/srv/hans/sandboxes/alice/browser/profile");
    let args = cdp::default_browser_args(profile);
    for required in ["--remote-debugging-pipe", "--no-sandbox"] {
        assert!(
            args.iter().any(|arg| arg == required),
            "missing {required}: {args:?}"
        );
    }
    assert!(args
        .iter()
        .any(|arg| arg == &format!("--user-data-dir={}", profile.display())));
    // Every argument is one of Hans' own fixed flags: no operator, tool or
    // environment input is forwarded, and the profile appears exactly once.
    assert!(args.iter().all(|arg| arg.starts_with("--")));
    assert_eq!(
        args.iter()
            .filter(|arg| arg.contains(profile.to_str().unwrap()))
            .count(),
        1
    );
}

#[test]
fn socket_path_limit_only_applies_to_the_socket_transport() {
    let dir = temp_dir("socket-length");
    // Deep enough that <dataDir>/alice/browser/profile/cdp.sock exceeds the
    // AF_UNIX limit.
    let deep = dir.join("d".repeat(64));
    let binary_dir = dir.join("bin");
    std::fs::create_dir_all(&binary_dir).unwrap();
    let binary = binary_dir.join("fake-browser");
    std::fs::write(&binary, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    let socket_dir = dir.join("run");
    std::fs::create_dir_all(&socket_dir).unwrap();
    std::fs::set_permissions(&socket_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let value = serde_json::json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": "scrypt$1$a$b", "role": "admin"}],
        "sandbox": {"runtime": "auto", "dataDir": deep, "uidBase": 20000, "allowNetwork": true},
        "browser": {
            "enabled": true,
            "sandbox": {"binary": binary, "socketDir": socket_dir, "transport": "pipe"}
        }
    });
    let config = Arc::new(
        crate::config::validate_config(&value, &dir.join("hans.json").to_string_lossy()).unwrap(),
    );
    let sandbox = Arc::new(Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap());
    let mut profiles = BrowserProfiles::new(config, sandbox);
    let profile = profiles
        .profile_dir("alice")
        .expect("the default pipe transport creates no socket");
    assert!(
        profile
            .join(BROWSER_SOCKET_NAME)
            .as_os_str()
            .as_bytes()
            .len()
            > MAX_UNIX_SOCKET_PATH_BYTES
    );
    profiles.config.sandbox.transport = BrowserTransport::Socket;
    let error = profiles.profile_dir("alice").unwrap_err();
    assert!(error.contains("too long for AF_UNIX"), "{error}");
    let _ = std::fs::remove_dir_all(dir);
}
