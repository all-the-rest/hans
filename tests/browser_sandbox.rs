//! Issue #90: fail-closed browser sandbox profile, strict config, helper
//! refusal paths, and cleanup hooks. The real kernel confinement test is
//! root-guarded in `tests/isolation.rs::browser_profile_isolation`.

use base64::Engine;
use hans::browser_sandbox::{valid_session_id, BrowserProfileState, BrowserProfiles};
use hans::config::{validate_config, BrowserEngine, Config};
use hans::http::{bind, serve_listener, App};
use hans::sandbox::Sandbox;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const ALICE_HASH: &str = "scrypt$16$test-salt-alice$PD5g5MXSF24JN7QKJ19OriT_q48tuOyOVOYeaCgJSPU";

fn temp_dir(name: &str) -> PathBuf {
    // Config/helper paths must be canonical; use short canonical /tmp
    // instead of macOS's long /private/var/... per-user temp tree.
    let tmp_root = std::fs::canonicalize("/tmp").unwrap();
    let dir = tmp_root.join(format!(
        "hans-bt-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct Fixture {
    dir: PathBuf,
    binary: PathBuf,
    socket_dir: PathBuf,
    data_dir: PathBuf,
    config_path: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let dir = temp_dir(name);
        // The browser helper grants the binary's whole directory read-only;
        // keep it out of the tree that holds dataDir/db/config/socketDir.
        let binary_dir = dir.join("bin");
        std::fs::create_dir_all(&binary_dir).unwrap();
        let binary = binary_dir.join("fake-browser");
        std::fs::write(&binary, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
        let socket_dir = dir.join("run");
        let data_dir = dir.join("sandboxes");
        for path in [&socket_dir, &data_dir] {
            std::fs::create_dir_all(path).unwrap();
        }
        std::fs::set_permissions(&socket_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config_path = dir.join("hans.json");
        Self {
            dir,
            binary,
            socket_dir,
            data_dir,
            config_path,
        }
    }

    fn base_value(&self) -> Value {
        json!({
            "secret": "0123456789abcdef0123456789abcdef",
            "host": "127.0.0.1",
            "port": 8787,
            "db": self.dir.join("hans.db"),
            "users": [
                {"username": "alice", "passwordHash": ALICE_HASH, "role": "admin"},
                {"username": "bob", "passwordHash": ALICE_HASH, "role": "user"}
            ],
            "sandbox": {
                "runtime": "auto",
                "dataDir": self.data_dir,
                "uidBase": 23000,
                "commandTimeoutMs": 10000,
                "maxOutputBytes": 65536,
                "codeTimeoutMs": 5000,
                "codeMaxOutputBytes": 65536,
                "codeMaxHeapBytes": 33554432,
                "allowNetwork": true
            },
            "provider": {"type": "fake"},
            "agent": {"maxSteps": 4, "historyMessages": 20},
            "limits": {
                "loginPerMinute": 10000,
                "messagesPerMinute": 10000,
                "toolCallsPerMinute": 10000
            }
        })
    }

    fn valid_browser(&self) -> Value {
        json!({
            "enabled": true,
            "engine": "cdp",
            "maxTextBytes": 65536,
            "idleTTL": 60,
            "maxConcurrentPerUser": 1,
            "maxConcurrentGlobal": 4,
            "prewarm": true,
            "sandbox": {
                "enabled": true,
                "binary": self.binary,
                "socketDir": self.socket_dir,
                "idleTTL": 45,
                "maxMemory": 268435456,
                "maxProcesses": 16,
                "envAllowlist": ["TZ", "CUSTOM_SAFE"]
            }
        })
    }

    fn validate(&self, value: &Value) -> Result<Config, String> {
        validate_config(value, &self.config_path.to_string_lossy())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn browser_config_is_strict_and_wired_into_config() {
    let fixture = Fixture::new("config");
    let mut value = fixture.base_value();
    let config = fixture.validate(&value).unwrap();
    assert_eq!(config.browser, hans::config::BrowserConfig::default());
    assert!(!config.browser.enabled);
    assert_eq!(config.browser.engine, BrowserEngine::Cdp);
    assert_eq!(config.browser.max_text_bytes, 32_768);
    assert_eq!(config.browser.idle_ttl_seconds, 300);
    assert_eq!(config.browser.max_concurrent_per_user, 2);
    assert_eq!(config.browser.max_concurrent_global, 8);
    assert!(!config.browser.prewarm);
    assert!(config.browser.sandbox.enabled);
    assert!(config.browser.sandbox.binary.is_none());
    assert!(config.browser.sandbox.socket_dir.is_none());
    assert!(config.browser.sandbox.env_allowlist.is_empty());

    value["browser"] = fixture.valid_browser();
    let config = fixture.validate(&value).unwrap();
    assert!(config.browser.enabled);
    assert_eq!(config.browser.engine, BrowserEngine::Cdp);
    assert_eq!(config.browser.max_text_bytes, 65536);
    assert_eq!(config.browser.idle_ttl_seconds, 60);
    assert_eq!(config.browser.max_concurrent_per_user, 1);
    assert_eq!(config.browser.max_concurrent_global, 4);
    assert!(config.browser.prewarm);
    assert_eq!(config.browser.sandbox.idle_ttl_seconds, 45);
    assert_eq!(config.browser.sandbox.max_memory_bytes, 268_435_456);
    assert_eq!(config.browser.sandbox.max_processes, 16);
    assert_eq!(
        config.browser.sandbox.env_allowlist,
        vec!["TZ".to_string(), "CUSTOM_SAFE".to_string()]
    );

    // engine/server pairing; `engine: "mcp"` requires `server`, cdp forbids it.
    let mut mcp = fixture.valid_browser();
    mcp["engine"] = json!("mcp");
    mcp["server"] = json!("browser-mcp");
    value["browser"] = mcp;
    // #88: the referenced backend must be a configured HTTP MCP server with a
    // principal secret and permission; the shared #91 schema validates this at
    // startup. Keep the fixture valid instead of weakening the assertion.
    value["mcp"] = json!({
        "servers": [{
            "name": "browser-mcp",
            "url": "http://127.0.0.1:1/mcp",
            "principalSecret": "browser-principal-secret",
            "permission": "browser"
        }],
        "agents": {}
    });
    let config = fixture.validate(&value).unwrap();
    assert_eq!(config.browser.engine, BrowserEngine::Mcp);
    assert_eq!(config.browser.server.as_deref(), Some("browser-mcp"));

    let mut cdp_with_server = fixture.valid_browser();
    cdp_with_server["server"] = json!("browser-mcp");
    value["browser"] = cdp_with_server;
    assert!(fixture.validate(&value).unwrap_err().contains("browser"));

    let mut mcp_without_server = fixture.valid_browser();
    mcp_without_server["engine"] = json!("mcp");
    value["browser"] = mcp_without_server;
    assert!(fixture.validate(&value).unwrap_err().contains("browser"));

    // Strict unknown keys and types (even when browser is disabled).
    for bad in [
        json!(null),
        json!([]),
        json!("browser"),
        json!({"unknown": true}),
        json!({"enabled": "yes"}),
        json!({"enabled": null}),
        json!({"engine": "webkit"}),
        json!({"maxTextBytes": 0}),
        json!({"maxTextBytes": 255}),
        json!({"maxTextBytes": 262145}),
        json!({"maxTextBytes": "32768"}),
        json!({"idleTTL": 0}),
        json!({"idleTTL": 86401}),
        json!({"maxConcurrentPerUser": 0}),
        json!({"maxConcurrentPerUser": 65}),
        json!({"maxConcurrentGlobal": 0}),
        json!({"maxConcurrentGlobal": 513}),
        json!({"prewarm": "yes"}),
        json!({"sandbox": []}),
        json!({"sandbox": {"bogus": true}}),
        json!({"sandbox": {"enabled": "yes"}}),
        json!({"sandbox": {"idleTTL": 0}}),
        json!({"sandbox": {"maxMemory": 0}}),
        json!({"sandbox": {"maxProcesses": 0}}),
        json!({"sandbox": {"envAllowlist": "PATH"}}),
        json!({"sandbox": {"envAllowlist": [3]}}),
        json!({"sandbox": {"envAllowlist": ["PATH", "PATH"]}}),
        json!({"sandbox": {"envAllowlist": ["1BAD"]}}),
        json!({"sandbox": {"envAllowlist": ["BAD-NAME"]}}),
        json!({"sandbox": {"envAllowlist": ["HANS_SECRET"]}}),
        json!({"sandbox": {"envAllowlist": ["OPENAI_API_KEY"]}}),
        json!({"sandbox": {"envAllowlist": ["GITHUB_TOKEN"]}}),
        json!({"sandbox": {"envAllowlist": ["DB_PASSWORD"]}}),
        json!({"sandbox": {"envAllowlist": ["HTTP_PROXY"]}}),
        json!({"sandbox": {"envAllowlist": ["PROXY_URL"]}}),
        json!({"sandbox": {"envAllowlist": ["LD_PRELOAD"]}}),
        json!({"sandbox": {"envAllowlist": ["LD_LIBRARY_PATH"]}}),
        json!({"sandbox": {"envAllowlist": ["BASH_ENV"]}}),
        json!({"sandbox": {"envAllowlist": ["PYTHONSTARTUP"]}}),
        json!({"sandbox": {"envAllowlist": ["NODE_OPTIONS"]}}),
    ] {
        value["browser"] = bad.clone();
        let error = fixture.validate(&value).unwrap_err();
        assert!(
            error.contains("browser"),
            "unexpected error for {bad}: {error}"
        );
    }

    // Enabled browser requires the sandbox block with pinned binary/socketDir.
    for bad in [
        json!({"enabled": true}),
        json!({"enabled": true, "sandbox": {"enabled": true}}),
        json!({"enabled": true, "sandbox": {"enabled": false}}),
        json!({"enabled": true, "sandbox": {"binary": fixture.binary}}),
        json!({"enabled": true, "sandbox": {"socketDir": fixture.socket_dir}}),
    ] {
        value["browser"] = bad.clone();
        assert!(fixture.validate(&value).is_err(), "must reject {bad}");
    }

    // Binary path checks: absolute, canonical, existing, executable file.
    let symlink_binary = fixture.dir.join("link-browser");
    std::os::unix::fs::symlink(&fixture.binary, &symlink_binary).unwrap();
    let non_exec = fixture.dir.join("non-exec");
    std::fs::write(&non_exec, "x").unwrap();
    std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o644)).unwrap();
    for bad in [
        PathBuf::from("relative/browser"),
        fixture.dir.join("missing-binary"),
        symlink_binary,
        non_exec,
        fixture.dir.clone(),
    ] {
        value["browser"] = json!({"sandbox": {"binary": bad}});
        assert!(fixture.validate(&value).is_err(), "binary {bad:?}");
    }

    // socketDir checks: absolute, canonical, directory, not world-writable,
    // and never overlapping dataDir/db/config/sharedFolders/workspace.
    let link_socket = fixture.dir.join("run-link");
    std::os::unix::fs::symlink(&fixture.socket_dir, &link_socket).unwrap();
    let world = fixture.dir.join("world");
    std::fs::create_dir_all(&world).unwrap();
    std::fs::set_permissions(&world, std::fs::Permissions::from_mode(0o777)).unwrap();
    let not_dir = fixture.dir.join("not-dir");
    std::fs::write(&not_dir, "x").unwrap();
    for bad in [
        PathBuf::from("relative/run"),
        fixture.dir.join("missing-run"),
        link_socket,
        not_dir,
        world,
        fixture.data_dir.clone(),
    ] {
        value["browser"] = json!({"sandbox": {"socketDir": bad}});
        assert!(fixture.validate(&value).is_err(), "socketDir {bad:?}");
    }
    let mut db_overlap = fixture.base_value();
    db_overlap["db"] = json!(fixture.socket_dir.join("hans.db"));
    db_overlap["browser"] =
        json!({"sandbox": {"binary": fixture.binary, "socketDir": fixture.socket_dir}});
    assert!(fixture.validate(&db_overlap).is_err());
    let mut config_overlap = fixture.base_value();
    config_overlap["browser"] =
        json!({"sandbox": {"binary": fixture.binary, "socketDir": fixture.socket_dir}});
    assert!(validate_config(
        &config_overlap,
        &fixture.socket_dir.join("hans.json").to_string_lossy()
    )
    .is_err());
    let shared = fixture.dir.join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut shared_overlap = fixture.base_value();
    shared_overlap["sandbox"]["sharedFolders"] = json!([shared]);
    shared_overlap["browser"] = json!({"sandbox": {"binary": fixture.binary, "socketDir": shared}});
    assert!(fixture.validate(&shared_overlap).is_err());

    // Disabled browser still validates explicitly specified paths and fails
    // closed on malformed config, but allowNetwork=false is a runtime gate.
    value = fixture.base_value();
    value["browser"] = json!({"sandbox": {"binary": "/does/not/exist"}});
    assert!(fixture.validate(&value).is_err());
    value = fixture.base_value();
    value["sandbox"]["allowNetwork"] = json!(false);
    value["browser"] = fixture.valid_browser();
    let config = fixture.validate(&value).unwrap();
    assert!(config.browser.enabled);
    assert!(!config.sandbox.allow_network);
}

#[test]
fn browser_profile_gates_fail_closed_without_spawning() {
    let fixture = Fixture::new("gates");
    let mut value = fixture.base_value();
    value["sandbox"]["allowNetwork"] = json!(false);
    value["browser"] = fixture.valid_browser();
    let config = fixture.validate(&value).unwrap();
    let sandbox = Arc::new(Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap());
    let profiles = BrowserProfiles::new(Arc::new(config.clone()), sandbox.clone());
    let error = profiles.start("alice", "ses_network").unwrap_err();
    assert!(error.contains("allowNetwork"), "{error}");
    let snapshot = profiles.profile("alice").unwrap();
    assert_eq!(snapshot.state, BrowserProfileState::Unsupported);
    assert!(!snapshot.profile_dir.exists());
    assert_eq!(snapshot.uid, 0);
    assert_eq!(profiles.active_count(), 0);

    // Production path derivation is strict and never comes from tool args.
    assert!(valid_session_id("ses_abc-123"));
    assert!(!valid_session_id("a/b"));
    let profile = profiles.profile_dir("alice").unwrap();
    assert_eq!(
        profile,
        sandbox.paths("alice").base.join("browser").join("profile")
    );
    assert_eq!(
        profiles.socket_path("alice").unwrap(),
        profile.join("cdp.sock")
    );
    assert!(profiles.profile_dir("../escape").is_err());
    assert!(profiles.start("alice", "../escape").is_err());

    // Local runtime is never a fallback for browser processes.
    if unsafe { libc::geteuid() } != 0 {
        let mut value = fixture.base_value();
        value["sandbox"]["runtime"] = json!("local");
        value["sandbox"]["allowNetwork"] = json!(true);
        value["browser"] = fixture.valid_browser();
        let config = fixture.validate(&value).unwrap();
        let sandbox = Arc::new(Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap());
        let profiles = BrowserProfiles::new(Arc::new(config.clone()), sandbox);
        let error = profiles.start("alice", "ses_local").unwrap_err();
        assert!(error.contains("local"), "{error}");
        assert_eq!(
            profiles.profile("alice").unwrap().state,
            BrowserProfileState::Unsupported
        );
        assert!(!profiles.profile_dir("alice").unwrap().exists());
    }

    // A root supervisor without a UID resolver also refuses (when Landlock is
    // available to create the Landlock sandbox in the first place).
    let mut value = fixture.base_value();
    value["browser"] = fixture.valid_browser();
    let config = fixture.validate(&value).unwrap();
    if let Ok(sandbox) = Sandbox::create(config.sandbox.clone(), None, &mut |_| {}) {
        let sandbox = Arc::new(sandbox);
        if sandbox.kind_str() == "landlock" {
            let profiles = BrowserProfiles::new(Arc::new(config), sandbox);
            let error = profiles.start("alice", "ses_uid").unwrap_err();
            assert!(
                error.contains("root") || error.contains("Landlock"),
                "{error}"
            );
            assert_eq!(
                profiles.profile("alice").unwrap().state,
                BrowserProfileState::Unsupported
            );
        }
    }
}

fn basic(user: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{user}-password"))
    )
}

fn helper_command(args: &[&str], envs: &[(&str, &str)]) -> (i32, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_hans"));
    command.arg("sandbox-exec").arg("--browser").args(args);
    command
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (key, value) in envs {
        command.env(key, value);
    }
    let output = command.output().expect("run browser helper");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn helper_browser_mode_fails_closed_for_bad_paths_and_env() {
    let dir = temp_dir("helper");
    let profile = dir.join("profile");
    std::fs::create_dir_all(&profile).unwrap();
    std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = profile.join("cdp.sock");
    let marker = dir.join("executed-marker");
    // The binary's parent is granted read-only, so it must not contain the
    // profile; keep the binary in a sibling directory.
    let binary_dir = dir.join("bin");
    std::fs::create_dir_all(&binary_dir).unwrap();
    let binary = binary_dir.join("fake-browser");
    std::fs::write(
        &binary,
        format!("#!/bin/sh\nprintf ran > '{}'\nexit 0\n", marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    let profile_text = profile.to_string_lossy().into_owned();
    let socket_text = socket.to_string_lossy().into_owned();
    let binary_text = binary.to_string_lossy().into_owned();
    let uid = "20000";
    let gid = "20000";

    // uid/gid 0 is always refused, even as root.
    let (code, stderr) = helper_command(
        &[
            "--uid",
            "0",
            "--gid",
            gid,
            "--profile",
            &profile_text,
            "--socket",
            &socket_text,
            "--",
            &binary_text,
        ],
        &[],
    );
    assert_ne!(code, 0);
    assert!(stderr.contains("uid 0"), "{stderr}");

    // The reserved traversal GID is never a valid profile GID either.
    let (code, stderr) = helper_command(
        &[
            "--uid",
            uid,
            "--gid",
            "999",
            "--profile",
            &profile_text,
            "--socket",
            &socket_text,
            "--",
            &binary_text,
        ],
        &[],
    );
    assert_ne!(code, 0);
    assert!(stderr.contains("reserved traversal"), "{stderr}");

    // Low/system IDs below 1000 are refused as well (uidBase starts at 1000).
    for bad_id in ["1", "999"] {
        let (code, stderr) = helper_command(
            &[
                "--uid",
                bad_id,
                "--gid",
                uid,
                "--profile",
                &profile_text,
                "--socket",
                &socket_text,
                "--",
                &binary_text,
            ],
            &[],
        );
        assert_eq!(code, 125, "{stderr}");
        assert!(stderr.contains("dedicated UID >= 1000"), "{stderr}");
    }

    // A non-root supervisor cannot drop UIDs: refuse before running anything.
    if unsafe { libc::geteuid() } != 0 {
        let (code, stderr) = helper_command(
            &[
                "--uid",
                uid,
                "--gid",
                gid,
                "--profile",
                &profile_text,
                "--socket",
                &socket_text,
                "--",
                &binary_text,
            ],
            &[],
        );
        assert_eq!(code, 125, "{stderr}");
        assert!(stderr.contains("requires root"), "{stderr}");
        assert!(!marker.exists(), "helper must never exec without root");
    }

    // Socket path must be a direct, non-existing child of the profile.
    let outside_socket = dir.join("outside.sock");
    let (code, stderr) = helper_command(
        &[
            "--uid",
            uid,
            "--gid",
            gid,
            "--profile",
            &profile_text,
            "--socket",
            &outside_socket.to_string_lossy(),
            "--",
            &binary_text,
        ],
        &[],
    );
    assert_ne!(code, 0);
    assert!(stderr.contains("socket"), "{stderr}");

    let link_socket = profile.join("link.sock");
    std::os::unix::fs::symlink(&outside_socket, &link_socket).unwrap();
    let (code, stderr) = helper_command(
        &[
            "--uid",
            uid,
            "--gid",
            gid,
            "--profile",
            &profile_text,
            "--socket",
            &link_socket.to_string_lossy(),
            "--",
            &binary_text,
        ],
        &[],
    );
    assert_ne!(code, 0);
    assert!(
        stderr.contains("symlink") || stderr.contains("exists"),
        "{stderr}"
    );

    // Profile symlink is refused.
    let profile_link = dir.join("profile-link");
    std::os::unix::fs::symlink(&profile, &profile_link).unwrap();
    let (code, stderr) = helper_command(
        &[
            "--uid",
            uid,
            "--gid",
            gid,
            "--profile",
            &profile_link.to_string_lossy(),
            "--socket",
            &profile_link.join("cdp.sock").to_string_lossy(),
            "--",
            &binary_text,
        ],
        &[],
    );
    assert_ne!(code, 0);
    assert!(
        stderr.contains("symlink") || stderr.contains("canonical"),
        "{stderr}"
    );

    // Non-canonical/missing binary is refused before any spawn.
    for bad_binary in ["fake-browser", "/does/not/exist/browser"] {
        let (code, _) = helper_command(
            &[
                "--uid",
                uid,
                "--gid",
                gid,
                "--profile",
                &profile_text,
                "--socket",
                &socket_text,
                "--",
                bad_binary,
            ],
            &[],
        );
        assert_ne!(code, 0, "binary {bad_binary}");
    }

    // Secret/proxy/duplicate/invalid env names are refused even non-root.
    for bad_env in [
        "HANS_SECRET",
        "OPENAI_API_KEY",
        "HTTP_PROXY",
        "GITHUB_TOKEN",
        "LD_PRELOAD",
        "GCONV_PATH",
        "BASH_ENV",
        "PYTHONSTARTUP",
        "NODE_OPTIONS",
    ] {
        let (code, stderr) = helper_command(
            &[
                "--uid",
                uid,
                "--gid",
                gid,
                "--profile",
                &profile_text,
                "--socket",
                &socket_text,
                "--env",
                bad_env,
                "--",
                &binary_text,
            ],
            &[],
        );
        assert_ne!(code, 0, "env {bad_env}");
        assert!(
            stderr.contains("refusing --env") || stderr.contains("proxy"),
            "{bad_env}: {stderr}"
        );
    }
    let (code, _) = helper_command(
        &[
            "--uid",
            uid,
            "--gid",
            gid,
            "--profile",
            &profile_text,
            "--socket",
            &socket_text,
            "--env",
            "TZ",
            "--env",
            "TZ",
            "--",
            &binary_text,
        ],
        &[],
    );
    assert_ne!(code, 0);

    // Unknown/missing options and missing -- end before exec.
    let (code, _) = helper_command(&["--bogus", "x"], &[]);
    assert_ne!(code, 0);
    let (code, _) = helper_command(
        &[
            "--uid",
            uid,
            "--gid",
            gid,
            "--profile",
            &profile_text,
            "--socket",
            &socket_text,
        ],
        &[],
    );
    assert_ne!(code, 0);
    assert!(!marker.exists(), "no failure path may execute the binary");
    let _ = std::fs::remove_dir_all(dir);
}

fn http_request(
    port: u16,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let body = body.unwrap_or("");
    let mut text = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(auth) = auth {
        text.push_str(&format!("Authorization: {auth}\r\n"));
    }
    text.push_str("\r\n");
    text.push_str(body);
    stream.write_all(text.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or(("", &text));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (status, body.to_string())
}

#[test]
fn http_delete_session_keeps_persistent_browser_profile() {
    let fixture = Fixture::new("http-delete");
    let value = fixture.base_value();
    let config = fixture.validate(&value).unwrap();
    let app = App::create(config, &mut |_| {}).unwrap();
    let store = app.store.clone();
    let app_handle = app.clone();
    let sandbox = app.sandbox.clone();
    let parent = store.create_session("alice", "parent").unwrap();
    let child = store
        .create_agent_session_model("alice", "child", "general", Some(&parent.id), None)
        .unwrap();
    let sibling = store.create_session("alice", "sibling").unwrap();
    let base = sandbox.paths("alice").base;
    let profile = base.join("browser").join("profile");
    std::fs::create_dir_all(profile.join("tmp")).unwrap();
    std::fs::write(profile.join("Cookies"), "cookie").unwrap();
    // Legacy per-session directory from the old ephemeral layout: session
    // deletion no longer removes anything under browser/ either.
    let legacy = base.join("browser").join(&sibling.id);
    std::fs::create_dir_all(&legacy).unwrap();
    std::fs::write(legacy.join("secret-marker"), "cookie").unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let handle = std::thread::spawn(move || serve_listener(app, listener, flag));
    let (status, _) = http_request(
        port,
        "DELETE",
        &format!("/api/sessions/{}", parent.id),
        Some(&basic("alice")),
        None,
    );
    assert_eq!(status, 204);
    // Session deletion keeps the shared per-user browser data (#105).
    assert!(
        profile.exists(),
        "persistent profile survives session delete"
    );
    assert!(legacy.exists(), "session delete never touches browser data");
    assert!(store.get_session(&parent.id, "alice").unwrap().is_none());
    assert!(store.get_session(&child.id, "alice").unwrap().is_none());
    assert!(store.get_session(&sibling.id, "alice").unwrap().is_some());
    // Invalid usernames fail closed before either cleanup path runs.
    let marker = fixture.dir.join("wipe-traversal-marker.txt");
    std::fs::write(&marker, "keep").unwrap();
    assert!(app_handle.wipe_user_data("..").is_err());
    assert!(marker.exists(), "invalid username must not traverse/delete");
    // App-level owner-wipe hook stops/removes browser profiles and then the
    // user base tree; future user-removal routes must call this.
    app_handle.wipe_user_data("alice").unwrap();
    assert!(!base.join("browser").exists());
    assert!(!base.exists());
    shutdown.store(true, Ordering::Relaxed);
    handle.join().unwrap();
}

#[test]
fn http_owner_browser_profile_delete_is_owner_scoped_and_symlink_safe() {
    let fixture = Fixture::new("http-profile-delete");
    let value = fixture.base_value();
    let config = fixture.validate(&value).unwrap();
    let app = App::create(config, &mut |_| {}).unwrap();
    let store = app.store.clone();
    let app_handle = app.clone();
    let sandbox = app.sandbox.clone();
    let alice_session = store.create_session("alice", "alice-session").unwrap();
    let bob_session = store.create_session("bob", "bob-session").unwrap();
    let plan_session = store
        .create_agent_session_model("alice", "plan-session", "plan", None, None)
        .unwrap();
    let base = sandbox.paths("alice").base;
    let profile = base.join("browser").join("profile");
    std::fs::create_dir_all(profile.join("tmp")).unwrap();
    std::fs::write(profile.join("Cookies"), "alice-login").unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let handle = std::thread::spawn(move || serve_listener(app, listener, flag));

    // Foreign session (404, never 403) and unauthenticated caller (401):
    // data untouched in both cases.
    let (status, _) = http_request(
        port,
        "DELETE",
        &format!("/api/sessions/{}/browser/profile", bob_session.id),
        Some(&basic("alice")),
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = http_request(
        port,
        "DELETE",
        &format!("/api/sessions/{}/browser/profile", alice_session.id),
        None,
        None,
    );
    assert_eq!(status, 401);
    assert!(profile.exists());
    // `plan` sessions cannot mutate the browser surface, including deletion.
    let (status, body) = http_request(
        port,
        "DELETE",
        &format!("/api/sessions/{}/browser/profile", plan_session.id),
        Some(&basic("alice")),
        None,
    );
    assert_eq!(status, 403, "{body}");
    assert!(profile.exists());
    let (status, body) = http_request(
        port,
        "DELETE",
        &format!("/api/sessions/{}/browser/profile", alice_session.id),
        Some(&basic("alice")),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert!(!base.join("browser").exists());
    assert!(store
        .get_session(&alice_session.id, "alice")
        .unwrap()
        .is_some());

    // A planted symlink at browser/ is unlinked as a link, never followed.
    let outside = fixture.dir.join("outside-profile-delete");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("keep.txt"), "untouched").unwrap();
    std::os::unix::fs::symlink(&outside, base.join("browser")).unwrap();
    let (status, body) = http_request(
        port,
        "DELETE",
        &format!("/api/sessions/{}/browser/profile", alice_session.id),
        Some(&basic("alice")),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        std::fs::read_to_string(outside.join("keep.txt")).unwrap(),
        "untouched"
    );
    assert!(std::fs::symlink_metadata(base.join("browser")).is_err());

    let _ = app_handle.wipe_user_data("alice");
    shutdown.store(true, Ordering::Relaxed);
    handle.join().unwrap();
}

#[test]
fn helper_browser_mode_accepts_existing_valid_arguments_only_as_root() {
    // Adds an env allowlist sanity check without requiring root: invalid env
    // names are rejected before the root/UID check, while valid names proceed
    // to the root refusal on unprivileged test runs.
    let dir = temp_dir("helper-env");
    let profile = dir.join("profile");
    std::fs::create_dir_all(&profile).unwrap();
    let socket = profile.join("cdp.sock");
    // The binary's parent is granted read-only, so it must not contain the
    // profile; keep the binary in a sibling directory.
    let binary_dir = dir.join("bin");
    std::fs::create_dir_all(&binary_dir).unwrap();
    let binary = binary_dir.join("fake-browser");
    std::fs::write(
        &binary,
        "#!/bin/sh\nprintf ran > \"$HOME/helper-ran-marker\"\nexit 0\n",
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    let args = [
        "--uid",
        "20000",
        "--gid",
        "20000",
        "--profile",
        &profile.to_string_lossy(),
        "--socket",
        &socket.to_string_lossy(),
        "--env",
        "TZ",
        "--",
        &binary.to_string_lossy(),
    ];
    let (code, stderr) = helper_command(&args, &[("TZ", "UTC")]);
    if unsafe { libc::geteuid() } == 0 {
        assert_eq!(code, 0, "{stderr}");
        assert_eq!(
            std::fs::read_to_string(profile.join("helper-ran-marker")).unwrap(),
            "ran"
        );
        assert_eq!(std::fs::metadata(&profile).unwrap().uid(), 20000);
    } else {
        assert_eq!(code, 125, "{stderr}");
        assert!(stderr.contains("requires root"), "{stderr}");
    }
    let _ = std::fs::remove_dir_all(dir);
}
