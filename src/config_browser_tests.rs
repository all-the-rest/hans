use super::*;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn temp_base(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hans-browser-config-{name}-{}-{}-{}",
        std::process::id(),
        crate::db::now_ms(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    // See config/tests.rs: fixtures must use canonical paths (no /var symlink).
    std::fs::canonicalize(&dir).unwrap()
}

struct Fixture {
    dir: PathBuf,
    binary: PathBuf,
    socket_dir: PathBuf,
    data_dir: PathBuf,
    db: PathBuf,
    config: PathBuf,
    users: Vec<String>,
    shared_folders: Vec<PathBuf>,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let dir = temp_base(name);
        // The binary's whole directory is granted read-only, so it must not
        // contain dataDir/db/config/socketDir: keep it in its own subdir.
        let binary_dir = dir.join("bin");
        std::fs::create_dir_all(&binary_dir).unwrap();
        let binary = binary_dir.join("fake-browser");
        std::fs::write(&binary, "#!/bin/sh\nsleep 30\n").unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
        let socket_dir = dir.join("run");
        let data_dir = dir.join("sandboxes");
        for path in [&socket_dir, &data_dir] {
            std::fs::create_dir_all(path).unwrap();
        }
        std::fs::set_permissions(&socket_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let db = dir.join("hans.db");
        let config = dir.join("hans.json");
        Self {
            dir,
            binary,
            socket_dir,
            data_dir,
            db,
            config,
            users: vec!["alice".to_string(), "bob".to_string()],
            shared_folders: Vec::new(),
        }
    }

    fn context(&self) -> BrowserContext<'_> {
        BrowserContext {
            data_dir: &self.data_dir,
            db: &self.db,
            config_source: &self.config,
            users: &self.users,
            shared_folders: &self.shared_folders,
            uid_base: 20000,
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn absent_block_defaults_disabled_and_enabled_block_validates() {
    let fixture = Fixture::new("defaults");
    let config = parse_config(None, &fixture.context()).unwrap();
    assert_eq!(config, BrowserConfig::default());
    assert!(!config.enabled);
    assert_eq!(config.engine, BrowserEngine::Cdp);
    assert_eq!(config.max_text_bytes, 32_768);
    assert_eq!(config.idle_ttl_seconds, 300);
    assert_eq!(config.max_concurrent_per_user, 2);
    assert_eq!(config.max_concurrent_global, 8);
    assert!(!config.prewarm);
    assert!(config.sandbox.enabled);
    assert_eq!(config.sandbox.idle_ttl_seconds, 300);
    assert!(config.sandbox.binary.is_none());
    assert!(config.sandbox.socket_dir.is_none());
    assert!(config.sandbox.env_allowlist.is_empty());

    // Disabled browser accepts an empty object without requiring paths.
    let config = parse_config(Some(&json!({})), &fixture.context()).unwrap();
    assert!(!config.enabled);

    let value = json!({
        "enabled": true,
        "engine": "cdp",
        "maxTextBytes": 65536,
        "idleTTL": 60,
        "maxConcurrentPerUser": 1,
        "maxConcurrentGlobal": 4,
        "prewarm": true,
        "sandbox": {
            "enabled": true,
            "binary": fixture.binary,
            "socketDir": fixture.socket_dir,
            "idleTTL": 45,
            "maxMemory": 268435456,
            "maxProcesses": 16,
            "envAllowlist": ["LANG", "TZ", "CUSTOM_SAFE"]
        }
    });
    let config = parse_config(Some(&value), &fixture.context()).unwrap();
    assert!(config.enabled);
    assert_eq!(config.max_text_bytes, 65536);
    assert_eq!(config.idle_ttl_seconds, 60);
    assert_eq!(config.max_concurrent_per_user, 1);
    assert_eq!(config.max_concurrent_global, 4);
    assert!(config.prewarm);
    assert_eq!(config.sandbox.idle_ttl_seconds, 45);
    assert_eq!(config.sandbox.max_memory_bytes, 268_435_456);
    assert_eq!(config.sandbox.max_processes, 16);
    assert_eq!(
        config.sandbox.env_allowlist,
        vec![
            "LANG".to_string(),
            "TZ".to_string(),
            "CUSTOM_SAFE".to_string()
        ]
    );
}

#[test]
fn strict_unknown_keys_and_wrong_types_always_fail() {
    let fixture = Fixture::new("strict");
    for bad in [
        json!(null),
        json!([]),
        json!("browser"),
        json!({"unknown": true}),
        json!({"enabled": "yes"}),
        json!({"enabled": null}),
        json!({"engine": "webkit"}),
        json!({"engine": 1}),
        json!({"server": "mcp"}),
        json!({"server": 3}),
        json!({"engine": "mcp"}),
        json!({"engine": "mcp", "server": "bad name"}),
        json!({"maxTextBytes": 0}),
        json!({"maxTextBytes": 255}),
        json!({"maxTextBytes": 256 * 1024 + 1}),
        json!({"maxTextBytes": "32768"}),
        json!({"maxTextBytes": 32768.0}),
        json!({"idleTTL": 0}),
        json!({"idleTTL": 86401}),
        json!({"idleTTL": -1}),
        json!({"maxConcurrentPerUser": 0}),
        json!({"maxConcurrentPerUser": 65}),
        json!({"maxConcurrentGlobal": 0}),
        json!({"maxConcurrentGlobal": 513}),
        json!({"prewarm": "yes"}),
        json!({"frameTtlSeconds": 0}),
        json!({"frameTtlSeconds": 86401}),
        json!({"frameMaxBytes": 0}),
        json!({"frameMaxBytes": 262145}),
        json!({"frameMaxWidth": 1281}),
        json!({"frameFps": 0}),
        json!({"frameFps": 31}),
        json!({"frameMaxPerSession": 0}),
        json!({"frameMaxBytesPerSession": 1}),
        json!({"sandbox": []}),
        json!({"sandbox": {"bogus": true}}),
        json!({"sandbox": {"enabled": "yes"}}),
        json!({"sandbox": {"idleTTL": 0}}),
        json!({"sandbox": {"maxMemory": 0}}),
        json!({"sandbox": {"maxProcesses": 0}}),
        json!({"sandbox": {"maxProcesses": "64"}}),
        json!({"sandbox": {"binary": 3}}),
        json!({"sandbox": {"binary": ""}}),
        json!({"sandbox": {"socketDir": true}}),
        json!({"sandbox": {"envAllowlist": "PATH"}}),
        json!({"sandbox": {"envAllowlist": [3]}}),
        json!({"sandbox": {"envAllowlist": ["PATH", "PATH"]}}),
        json!({"sandbox": {"envAllowlist": ["1BAD"]}}),
        json!({"sandbox": {"envAllowlist": ["BAD-NAME"]}}),
        json!({"sandbox": {"envAllowlist": ["BAD NAME"]}}),
    ] {
        assert!(
            parse_config(Some(&bad), &fixture.context()).is_err(),
            "must reject {bad}"
        );
    }
}

#[test]
fn frame_limits_are_strict_and_bounded() {
    let fixture = Fixture::new("frame-limits");
    let value = json!({
        "frameTtlSeconds": 120,
        "frameMaxBytes": 65536,
        "frameMaxWidth": 640,
        "frameFps": 2,
        "frameMaxPerSession": 8,
        "frameMaxBytesPerSession": 1048576
    });
    let config = parse_config(Some(&value), &fixture.context()).unwrap();
    assert_eq!(config.frames.ttl_seconds, 120);
    assert_eq!(config.frames.max_bytes, 65536);
    assert_eq!(config.frames.max_width, 640);
    assert_eq!(config.frames.fps, 2);
    assert_eq!(config.frames.max_per_session, 8);
    assert_eq!(config.frames.max_bytes_per_session, 1_048_576);
}

#[test]
fn engine_server_pairing_is_strict() {
    let fixture = Fixture::new("engine");
    let context = fixture.context();
    let base = json!({
        "enabled": true,
        "sandbox": {
            "binary": fixture.binary,
            "socketDir": fixture.socket_dir
        }
    });
    let mut mcp = base.clone();
    mcp["engine"] = json!("mcp");
    mcp["server"] = json!("browser-mcp");
    let parsed = parse_config(Some(&mcp), &context).unwrap();
    assert_eq!(parsed.engine, BrowserEngine::Mcp);
    assert_eq!(parsed.server.as_deref(), Some("browser-mcp"));

    let mut cdp_with_server = base.clone();
    cdp_with_server["server"] = json!("x");
    assert!(parse_config(Some(&cdp_with_server), &context).is_err());

    let mut mcp_without_server = base;
    mcp_without_server["engine"] = json!("mcp");
    assert!(parse_config(Some(&mcp_without_server), &context).is_err());
}

#[test]
fn enabled_browser_requires_sandbox_binary_and_socket_dir() {
    let fixture = Fixture::new("required");
    let context = fixture.context();
    assert!(parse_config(Some(&json!({"enabled": true})), &context).is_err());
    assert!(parse_config(
        Some(&json!({"enabled": true, "sandbox": {"enabled": true}})),
        &context
    )
    .is_err());
    assert!(parse_config(
        Some(&json!({"enabled": true, "sandbox": {"enabled": false}})),
        &context
    )
    .is_err());
    assert!(parse_config(
        Some(&json!({
            "enabled": true,
            "sandbox": {"binary": fixture.binary}
        })),
        &context
    )
    .is_err());
    assert!(parse_config(
        Some(&json!({
            "enabled": true,
            "sandbox": {"socketDir": fixture.socket_dir}
        })),
        &context
    )
    .is_err());
    // Disabled browser still validates explicitly specified paths.
    assert!(parse_config(
        Some(&json!({"sandbox": {"binary": "/does/not/exist"}})),
        &context
    )
    .is_err());
}

#[test]
fn sandbox_transport_defaults_to_pipe_and_accepts_socket() {
    let fixture = Fixture::new("transport");
    let context = fixture.context();
    let base = json!({
        "enabled": true,
        "sandbox": {"binary": fixture.binary, "socketDir": fixture.socket_dir}
    });
    let parsed = parse_config(Some(&base), &context).unwrap();
    assert_eq!(parsed.sandbox.transport, BrowserTransport::Pipe);
    let mut socket = base.clone();
    socket["sandbox"]["transport"] = json!("socket");
    assert_eq!(
        parse_config(Some(&socket), &context)
            .unwrap()
            .sandbox
            .transport,
        BrowserTransport::Socket
    );
    for bad in [json!("websocket"), json!(1), json!(null)] {
        let mut value = base.clone();
        value["sandbox"]["transport"] = bad;
        assert!(parse_config(Some(&value), &context).is_err());
    }
}

#[test]
fn cdp_rejects_shared_and_operator_paths_under_readonly_system_roots() {
    let fixture = Fixture::new("readonly-roots");
    let value = json!({
        "enabled": true,
        "engine": "cdp",
        "sandbox": {
            "binary": fixture.binary.clone(),
            "socketDir": fixture.socket_dir.clone()
        }
    });
    let shared = vec![PathBuf::from("/usr/local/share")];
    let context = BrowserContext {
        data_dir: &fixture.data_dir,
        db: &fixture.db,
        config_source: &fixture.config,
        users: &fixture.users,
        shared_folders: &shared,
        uid_base: 20000,
    };
    let error = parse_config(Some(&value), &context).unwrap_err();
    assert!(error.contains("read-only system root"), "{error}");
    // Disabled or external-MCP browsers do not use the local Landlock
    // roots, so the same folder is accepted there.
    let disabled = json!({
        "enabled": false,
        "sandbox": {
            "binary": fixture.binary.clone(),
            "socketDir": fixture.socket_dir.clone()
        }
    });
    assert!(parse_config(Some(&disabled), &context).is_ok());

    for (data_dir, db, config_source) in [
        (
            PathBuf::from("/usr/local/hans-data"),
            fixture.db.clone(),
            fixture.config.clone(),
        ),
        (
            fixture.data_dir.clone(),
            PathBuf::from("/usr/local/hans.db"),
            fixture.config.clone(),
        ),
        (
            fixture.data_dir.clone(),
            fixture.db.clone(),
            PathBuf::from("/etc/fonts/hans.json"),
        ),
    ] {
        let context = BrowserContext {
            data_dir: &data_dir,
            db: &db,
            config_source: &config_source,
            users: &fixture.users,
            shared_folders: &[],
            uid_base: 20000,
        };
        let error = parse_config(Some(&value), &context).unwrap_err();
        assert!(error.contains("read-only system root"), "{error}");
    }
}

#[test]
fn binary_validation_rejects_relative_missing_symlink_directory_and_nonexec() {
    let fixture = Fixture::new("binary");
    let context = fixture.context();
    let link = fixture.dir.join("link-browser");
    std::os::unix::fs::symlink(&fixture.binary, &link).unwrap();
    let non_exec = fixture.dir.join("non-exec");
    std::fs::write(&non_exec, "x").unwrap();
    std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o644)).unwrap();
    let dir_as_binary = fixture.dir.join("dir-as-binary");
    std::fs::create_dir_all(&dir_as_binary).unwrap();
    for bad in [
        PathBuf::from("relative/browser"),
        fixture.dir.join("missing"),
        link,
        non_exec,
        dir_as_binary,
        fixture.dir.clone(),
    ] {
        let value = json!({"sandbox": {"binary": bad}});
        assert!(
            parse_config(Some(&value), &context).is_err(),
            "must reject binary {bad:?}"
        );
    }
    assert!(parse_config(
        Some(&json!({"sandbox": {"binary": fixture.binary}})),
        &context
    )
    .is_ok());
}

#[test]
fn binary_validation_rejects_writable_paths_and_sandbox_overlaps() {
    let mut fixture = Fixture::new("binary-writable");
    let value = json!({"sandbox": {"binary": fixture.binary}});
    assert!(parse_config(Some(&value), &fixture.context()).is_ok());

    std::fs::set_permissions(&fixture.binary, std::fs::Permissions::from_mode(0o775)).unwrap();
    let error = parse_config(Some(&value), &fixture.context()).unwrap_err();
    assert!(error.contains("group- or world-writable"), "{error}");
    std::fs::set_permissions(&fixture.binary, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(parse_config(Some(&value), &fixture.context()).is_err());
    std::fs::set_permissions(&fixture.binary, std::fs::Permissions::from_mode(0o755)).unwrap();

    let bin_dir = fixture.dir.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let nested = bin_dir.join("browser");
    std::fs::write(&nested, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o775)).unwrap();
    let nested_value = json!({"sandbox": {"binary": nested}});
    let error = parse_config(Some(&nested_value), &fixture.context()).unwrap_err();
    assert!(
        error.contains("ancestor must not be group-writable"),
        "{error}"
    );
    std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(parse_config(Some(&nested_value), &fixture.context()).is_ok());

    fixture.shared_folders = vec![fixture.dir.clone()];
    let error = parse_config(Some(&value), &fixture.context()).unwrap_err();
    assert!(error.contains("overlap sandbox.sharedFolders"), "{error}");
    fixture.shared_folders.clear();

    let original_data = fixture.data_dir.clone();
    fixture.data_dir = fixture.dir.clone();
    let error = parse_config(Some(&value), &fixture.context()).unwrap_err();
    assert!(error.contains("overlap sandbox.dataDir"), "{error}");
    fixture.data_dir = original_data;

    let original_binary = fixture.binary.clone();
    let run_binary = fixture.socket_dir.join("browser-in-run");
    std::fs::write(&run_binary, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&run_binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    fixture.binary = run_binary.clone();
    let run_value = json!({"sandbox": {"binary": run_binary, "socketDir": fixture.socket_dir}});
    let error = parse_config(Some(&run_value), &fixture.context()).unwrap_err();
    assert!(
        error.contains("overlap browser.sandbox.socketDir"),
        "{error}"
    );

    let workspace = fixture.data_dir.join("alice").join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let workspace_binary = workspace.join("browser-in-workspace");
    std::fs::write(&workspace_binary, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&workspace_binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    fixture.binary = workspace_binary.clone();
    let ws_value = json!({"sandbox": {"binary": workspace_binary}});
    let error = parse_config(Some(&ws_value), &fixture.context()).unwrap_err();
    assert!(error.contains("overlap"), "{error}");
    fixture.binary = original_binary;

    use std::os::unix::fs::MetadataExt;
    let owner = std::fs::metadata(&fixture.binary).unwrap().uid();
    if owner != 0 {
        let mut context = fixture.context();
        context.uid_base = owner;
        let error = parse_config(Some(&value), &context).unwrap_err();
        assert!(error.contains("potential sandbox UID"), "{error}");
    }
}

#[test]
fn binary_directory_must_not_contain_guarded_paths_and_never_root() {
    let mut fixture = Fixture::new("binary-dir");
    let root = fixture.dir.join("browser");
    let bin_dir = root.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let binary = bin_dir.join("fake-browser");
    std::fs::write(&binary, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    let value = json!({"sandbox": {"binary": binary.clone()}});

    // The whole binary directory is granted read-only, so it must not be an
    // ancestor of any protected path - even though the binary file itself is
    // outside all of them.
    fixture.data_dir = bin_dir.join("data");
    let error = parse_config(Some(&value), &fixture.context()).unwrap_err();
    assert!(
        error.contains("directory must not contain sandbox.dataDir"),
        "{error}"
    );
    assert!(
        !error.contains(bin_dir.to_str().unwrap()),
        "the error must not name the directory: {error}"
    );
    fixture.data_dir = fixture.dir.join("sandboxes");

    let run = bin_dir.join("run");
    std::fs::create_dir_all(&run).unwrap();
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
    fixture.socket_dir = run;
    let value_with_socket = json!({
        "sandbox": {"binary": binary, "socketDir": fixture.socket_dir}
    });
    let error = parse_config(Some(&value_with_socket), &fixture.context()).unwrap_err();
    assert!(
        error.contains("directory must not contain browser.sandbox.socketDir"),
        "{error}"
    );
    fixture.socket_dir = fixture.dir.join("run");

    fixture.db = bin_dir.join("hans.db");
    let error = parse_config(Some(&value), &fixture.context()).unwrap_err();
    assert!(error.contains("directory must not contain db"), "{error}");
    fixture.db = fixture.dir.join("hans.db");

    fixture.config = bin_dir.join("hans.json");
    let error = parse_config(Some(&value), &fixture.context()).unwrap_err();
    assert!(
        error.contains("directory must not contain config file"),
        "{error}"
    );
    fixture.config = fixture.dir.join("hans.json");

    fixture.shared_folders = vec![bin_dir.join("shared")];
    let error = parse_config(Some(&value), &fixture.context()).unwrap_err();
    assert!(
        error.contains("directory must not contain sandbox.sharedFolders"),
        "{error}"
    );
    fixture.shared_folders.clear();

    // A binary directly in / would grant the whole filesystem read-only.
    let error = reject_binary_overlap(Path::new("/chrome"), None, &fixture.context()).unwrap_err();
    assert!(error.contains("must not live directly in /"), "{error}");
}

#[test]
fn socket_dir_validation_rejects_relative_missing_symlink_file_world_writable_and_overlaps() {
    let mut fixture = Fixture::new("socket");
    let link = fixture.dir.join("run-link");
    std::os::unix::fs::symlink(&fixture.socket_dir, &link).unwrap();
    let world = fixture.dir.join("world");
    std::fs::create_dir_all(&world).unwrap();
    std::fs::set_permissions(&world, std::fs::Permissions::from_mode(0o777)).unwrap();
    let file = fixture.dir.join("not-a-dir");
    std::fs::write(&file, "x").unwrap();
    for bad in [
        PathBuf::from("relative/run"),
        fixture.dir.join("missing-run"),
        link,
        file,
        world,
        fixture.data_dir.clone(),
        fixture.dir.clone(),
    ] {
        let value = json!({"sandbox": {"socketDir": bad}});
        assert!(
            parse_config(Some(&value), &fixture.context()).is_err(),
            "must reject socketDir {bad:?}"
        );
    }

    // Overlap with db, config, shared folder, dataDir and a workspace.
    let value = json!({"sandbox": {"socketDir": fixture.socket_dir}});
    fixture.db = fixture.socket_dir.join("hans.db");
    assert!(
        parse_config(Some(&value), &fixture.context()).is_err(),
        "db"
    );
    fixture.db = fixture.dir.join("hans.db");

    fixture.config = fixture.socket_dir.join("hans.json");
    assert!(
        parse_config(Some(&value), &fixture.context()).is_err(),
        "config"
    );
    fixture.config = fixture.dir.join("hans.json");

    fixture.shared_folders = vec![fixture.socket_dir.clone()];
    assert!(
        parse_config(Some(&value), &fixture.context()).is_err(),
        "shared"
    );
    fixture.shared_folders.clear();

    fixture.data_dir = fixture.socket_dir.join("data");
    assert!(
        parse_config(Some(&value), &fixture.context()).is_err(),
        "dataDir"
    );
    fixture.data_dir = fixture.dir.join("sandboxes");

    // Workspace overlap without dataDir overlap is hard to construct with
    // the normal layout, so verify the helper directly.
    let workspace = fixture.socket_dir.join("workspace");
    assert!(paths_overlap(&fixture.socket_dir, &workspace));
}

#[test]
fn env_allowlist_rejects_secret_and_proxy_names() {
    let fixture = Fixture::new("env");
    let context = fixture.context();
    for bad in [
        "HANS_SECRET",
        "HANS_API_KEY",
        "HANS_ENCRYPTION_KEY",
        "HANS_PROVIDER",
        "OPENAI_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "MY_SECRET",
        "SERVICE_TOKEN",
        "DB_PASSWORD",
        "GITHUB_TOKEN",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "CUSTOM_PROXY",
        "PROXY_URL",
        "DB_PASS",
        "GITHUB_TOKEN",
        "APIKEY",
        "SSH_AUTH_SOCK",
        "XAUTHORITY",
        "GPG_AGENT_INFO",
        "DOCKER_AUTH_CONFIG",
        "SESSION_COOKIE",
        "AWS_ACCESS_KEY_ID",
        "LD_PRELOAD",
        "LD_AUDIT",
        "LD_LIBRARY_PATH",
        "GCONV_PATH",
        "GLIBC_TUNABLES",
        "BASH_ENV",
        "ENV",
        "PYTHONSTARTUP",
        "NODE_OPTIONS",
        "PERL5OPT",
        "RUBYOPT",
        "JAVA_TOOL_OPTIONS",
    ] {
        let value = json!({"sandbox": {"envAllowlist": [bad]}});
        assert!(
            parse_config(Some(&value), &context).is_err(),
            "must reject secret-like env {bad}"
        );
    }
    let value = json!({"sandbox": {"envAllowlist": ["TZ", "LANG", "NO_COLOR", "GIT_AUTHOR_NAME"]}});
    assert!(parse_config(Some(&value), &context).is_ok());
}

#[test]
fn binary_directory_granted_read_only_must_not_be_sticky_or_world_writable() {
    let fixture = Fixture::new("binary-sticky");
    let context = fixture.context();
    let sticky = fixture.dir.join("sticky");
    std::fs::create_dir_all(&sticky).unwrap();
    let binary = sticky.join("browser");
    std::fs::write(&binary, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Sticky alone does not make the directory writable, but the helper grants
    // it recursively read-only: sticky protects replacement, not reading.
    std::fs::set_permissions(&sticky, std::fs::Permissions::from_mode(0o1755)).unwrap();
    let value = json!({"sandbox": {"binary": binary}});
    let error = parse_config(Some(&value), &context).unwrap_err();
    assert!(error.contains("granted recursively read-only"), "{error}");
    std::fs::set_permissions(&sticky, std::fs::Permissions::from_mode(0o1777)).unwrap();
    assert!(parse_config(Some(&value), &context).is_err());
    // A dedicated directory is accepted.
    std::fs::set_permissions(&sticky, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(parse_config(Some(&value), &context).is_ok());
}
