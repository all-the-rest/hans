//! Privileged browser profile isolation fixtures for socket and default pipe.

use super::*;

#[test]
fn browser_profile_isolation() {
    browser_profile_isolation_for_transport(true);
}

#[test]
fn browser_profile_isolation_default_pipe() {
    browser_profile_isolation_for_transport(false);
}

fn browser_profile_isolation_for_transport(use_socket: bool) {
    if !root_isolation_available() {
        return;
    }
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    const SCRIPT: &str = r#"#!/usr/bin/env python3
import json, os, pathlib, socket, stat, sys, time
assert sys.argv.count("--hans-fixture-probe") == 1, "fixture probe sentinel must occur exactly once"
probe_index = sys.argv.index("--hans-fixture-probe")
probe_args = sys.argv[probe_index+1:]
assert len(probe_args) == 6 and all(os.path.isabs(path) for path in probe_args), "fixture paths must be explicit, not Chromium flags"
workspace, shared, config, db, secret, other = probe_args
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
    path = os.environ.get("HANS_BROWSER_SOCKET") or os.path.join(os.getcwd(), "probe.sock")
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
def fifo_fd(fd):
    try:
        return stat.S_ISFIFO(os.fstat(fd).st_mode)
    except OSError:
        return False
payload = {
    "uid": os.getuid(),
    "gid": os.getgid(),
    "cwd": os.getcwd(),
    "home": os.environ.get("HOME"),
    "tmpdir": os.environ.get("TMPDIR"),
    "user": os.environ.get("USER"),
    "socket_env": os.environ.get("HANS_BROWSER_SOCKET"),
    "cdp_pipe_fds": [fifo_fd(3), fifo_fd(4)],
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

    let mut raw = serde_json::json!({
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
    if use_socket {
        raw["browser"]["sandbox"]["transport"] = serde_json::json!("socket");
    }
    let config = hans::config::validate_config(&raw, &config_file.to_string_lossy()).unwrap();
    assert_eq!(
        config.browser.sandbox.transport.as_str(),
        if use_socket { "socket" } else { "pipe" }
    );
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
        for path in [
            workspace,
            shared_marker.as_path(),
            config_file.as_path(),
            config.db.as_path(),
            secret_file.as_path(),
            other,
        ] {
            assert!(
                path.exists(),
                "host-side fixture must exist: {}",
                path.display()
            );
        }
        vec![
            "--hans-fixture-probe".to_string(),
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
    assert!(
        bob_profile.join("browser-probe.json").exists(),
        "bob cross-user target must exist before alice starts"
    );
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
        if use_socket {
            assert_eq!(
                report["socket_env"],
                serde_json::json!(profile.join("cdp.sock").to_string_lossy()),
                "{label}"
            );
        } else {
            assert_eq!(
                report["socket_env"],
                serde_json::Value::Null,
                "{label}: pipe must not export socket path"
            );
            assert_eq!(
                report["cdp_pipe_fds"],
                serde_json::json!([true, true]),
                "{label}: CDP pipe descriptors"
            );
        }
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
    assert_eq!(alice_profile.join("cdp.sock").exists(), use_socket);
    assert_eq!(bob_profile.join("cdp.sock").exists(), use_socket);
    assert_eq!(alice_profile.join("probe.sock").exists(), !use_socket);
    assert_eq!(bob_profile.join("probe.sock").exists(), !use_socket);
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
