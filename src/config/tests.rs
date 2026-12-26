use super::*;

fn base_config() -> Value {
    serde_json::json!({
        "secret": "0123456789abcdef",
        "db": "/srv/hans/hans.db",
        "users": [{"username": "admin", "passwordHash": "scrypt$16384$abc$def"}],
        "sandbox": {"dataDir": "/srv/hans/sandboxes"}
    })
}

#[test]
fn shared_browser_config_defaults_and_mcp_backend_validation() {
    let config = validate_config(&base_config(), "test").unwrap();
    assert!(!config.browser.enabled);
    assert_eq!(config.browser.engine, crate::config::BrowserEngine::Cdp);
    assert_eq!(config.browser.max_text_bytes, 32_768);
    assert_eq!(config.browser.idle_ttl_seconds, 300);
    assert_eq!(config.browser.max_concurrent_per_user, 2);
    assert_eq!(config.browser.max_concurrent_global, 8);
    assert!(!config.browser.prewarm);
    assert!(config.browser.server.is_none());

    let mut value = base_config();
    value["browser"] = serde_json::json!({"enabled": true, "engine": "mcp", "server": "browser"});
    value["mcp"] = serde_json::json!({
        "servers": [{"name": "browser", "url": "http://127.0.0.1:1/mcp",
                     "principalSecret": "secret", "permission": "browser"}],
        "agents": {"general": ["browser"]}
    });
    assert!(validate_config(&value, "test").is_ok());
    value["mcp"]["servers"][0]
        .as_object_mut()
        .unwrap()
        .remove("principalSecret");
    let error = validate_config(&value, "test").unwrap_err();
    assert!(error.contains("principalSecret"), "{error}");
}

#[test]
fn new_sections_have_safe_defaults() {
    let config = validate_config(&base_config(), "test").unwrap();
    assert_eq!(config.encryption.key, None);
    assert_eq!(config.limits.login_per_minute, 10);
    assert_eq!(config.limits.messages_per_minute, 60);
    assert_eq!(config.limits.tool_calls_per_minute, 240);
    assert_eq!(config.sso.mode, "off");
    assert!(!config.sso.allow_basic);
    assert_eq!(config.update.repository, "all-the-rest/hans");
    assert!(config.update.enabled);
    assert!(config.sandbox.cgroup_root.is_none());
    // Owner decision 2026-12-17: network is enabled by code default; both it
    // and per-user MCP self-service are explicit-opt-out switches now.
    assert!(config.sandbox.allow_network);
    assert!(config.mcp.servers.is_empty());
    assert!(config.mcp.agents.is_empty());
    assert!(config.mcp.user_servers_enabled);
    assert_eq!(config.mcp.timeout_ms, 30_000);
    assert_eq!(config.permissions["user"], Vec::<String>::new());
    assert_eq!(config.permissions["admin"], vec!["*".to_string()]);
    assert!(config
        .permissions_for_user("admin")
        .contains(&"*".to_string()));
    assert!(config.permissions_for_user("unknown").is_empty());
}

#[test]
fn roles_are_parsed_and_builtins_cannot_be_redefined() {
    let mut value = base_config();
    value["users"] = serde_json::json!([
        {"username": "admin", "passwordHash": "scrypt$1$a$b", "role": "admin"},
        {"username": "alice", "passwordHash": "scrypt$1$a$c", "role": "mcp-user"}
    ]);
    value["roles"] = serde_json::json!({"mcp-user": ["mcp:secret", "mcp:web-read"]});
    let config = validate_config(&value, "test").unwrap();
    assert_eq!(
        config.permissions["mcp-user"],
        vec!["mcp:secret".to_string(), "mcp:web-read".to_string()]
    );
    assert_eq!(
        config.permissions_for_user("alice"),
        vec!["mcp:secret".to_string(), "mcp:web-read".to_string()]
    );
    assert!(config
        .permissions_for_user("alice")
        .contains(&"mcp:secret".to_string()));
    assert!(config.permissions_for_user("ghost").is_empty());

    for builtin in ["user", "admin"] {
        value["roles"][builtin] = serde_json::json!([]);
        let error = validate_config(&value, "test").unwrap_err();
        assert!(error.contains("cannot be redefined"), "{error}");
    }
}

#[test]
fn roles_reject_unknown_roles_and_bad_permissions() {
    let mut value = base_config();
    value["users"][0]["role"] = serde_json::json!("ghost");
    let error = validate_config(&value, "test").unwrap_err();
    assert!(error.contains("must name a configured role"), "{error}");

    let mut value = base_config();
    for bad in [
        serde_json::json!(["MCP:SECRET"]),
        serde_json::json!(["mcp:secret", "mcp:secret"]),
        serde_json::json!(["*"]),
        serde_json::json!([""]),
        serde_json::json!([3]),
        serde_json::json!("mcp:secret"),
        serde_json::json!(null),
    ] {
        value["roles"] = serde_json::json!({"reader": bad});
        assert!(validate_config(&value, "test").is_err(), "{value}");
    }
    value["roles"] = serde_json::json!({"bad role": []});
    assert!(validate_config(&value, "test").is_err(), "role name");
    value["roles"] = serde_json::json!([]);
    assert!(
        validate_config(&value, "test").is_err(),
        "roles must be object"
    );
}

#[test]
fn mcp_server_permission_is_optional_and_validated() {
    let mut value = base_config();
    value["mcp"] = serde_json::json!({
        "servers": [{"name": "echo", "command": "hans", "permission": "mcp:web"}]
    });
    let config = validate_config(&value, "test").unwrap();
    assert_eq!(config.mcp.servers[0].permission.as_deref(), Some("mcp:web"));

    value["mcp"]["servers"][0]["permission"] = serde_json::json!("MCP:web");
    assert!(validate_config(&value, "test").is_err(), "uppercase");
    value["mcp"]["servers"][0]["permission"] = serde_json::json!("*");
    assert!(validate_config(&value, "test").is_err(), "wildcard");
    value["mcp"]["servers"][0]["permission"] = serde_json::json!("mcp web");
    assert!(validate_config(&value, "test").is_err(), "whitespace");
    value["mcp"]["servers"][0]
        .as_object_mut()
        .unwrap()
        .remove("permission");
    assert_eq!(
        validate_config(&value, "test").unwrap().mcp.servers[0].permission,
        None
    );
}

#[test]
fn sharing_defaults_and_gate_fail_closed() {
    let config = validate_config(&base_config(), "test").unwrap();
    assert!(!config.sharing.enabled);
    assert!(!config.sharing.allow_public);
    assert!(config.sharing.allowed_users.is_empty());
    let mut value = base_config();
    value["sharing"] = serde_json::json!({"allowPublic": true});
    assert!(validate_config(&value, "test").is_err());
    value["sharing"] = serde_json::json!({"enabled": true, "allowedUsers": ["bob"]});
    assert!(validate_config(&value, "test").is_err(), "unknown user");
    value["users"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "username": "bob", "passwordHash": "scrypt$16384$abc$def"
        }));
    let config = validate_config(&value, "test").unwrap();
    assert!(config.can_share_with("admin", "bob"));
    assert!(!config.can_share_with("bob", "admin"));
    assert!(!config.can_share_with("admin", "ghost"));
}

#[test]
fn sharing_rejects_bad_types_and_duplicate_targets() {
    let mut value = base_config();
    for key in ["enabled", "allowPublic", "allowedUsers"] {
        value["sharing"][key] = serde_json::json!("yes");
        assert!(validate_config(&value, "test").is_err(), "{key}");
    }
    value["sharing"] = serde_json::json!({"enabled": true, "allowedUsers": ["admin", "admin"]});
    assert!(validate_config(&value, "test").is_err(), "duplicate");
    value["sharing"]["allowedUsers"] = serde_json::json!([3]);
    assert!(validate_config(&value, "test").is_err(), "non-string");
    value["sharing"]["allowedUsers"] = serde_json::json!(null);
    assert!(validate_config(&value, "test").is_err(), "null");
}

#[test]
fn sandbox_allow_network_defaults_on_and_is_strict_opt_out() {
    let mut value = base_config();
    // Absent key = enabled (deliberate 2026-12-17 departure from fail-closed).
    assert!(
        validate_config(&value, "test")
            .unwrap()
            .sandbox
            .allow_network
    );
    value["sandbox"]["allowNetwork"] = serde_json::json!(false);
    assert!(
        !validate_config(&value, "test")
            .unwrap()
            .sandbox
            .allow_network
    );
    value["sandbox"]["allowNetwork"] = serde_json::json!(true);
    let config = validate_config(&value, "test").unwrap();
    assert!(config.sandbox.allow_network);

    value["sandbox"]["allowNetwork"] = serde_json::json!("yes");
    let error = validate_config(&value, "test").unwrap_err();
    assert!(
        error.contains("sandbox.allowNetwork must be a boolean"),
        "{error}"
    );

    value["sandbox"]["allowNetwork"] = serde_json::json!(null);
    assert!(validate_config(&value, "test").is_err());
}

#[test]
fn validates_mcp_servers_and_allowlists() {
    let mut value = base_config();
    value["mcp"] = serde_json::json!({
        "servers": [{"name": "echo", "command": "hans", "args": ["mcp-echo"]}],
        "agents": {"general": ["echo"]}
    });
    let config = validate_config(&value, "test").unwrap();
    assert_eq!(config.mcp.servers[0].name, "echo");
    assert_eq!(config.mcp.servers[0].args, vec!["mcp-echo".to_string()]);
    assert_eq!(config.mcp.agents["general"], vec!["echo".to_string()]);

    value["mcp"] = serde_json::json!({
        "servers": [{"name": "remote", "url": "http://127.0.0.1:9000/mcp"}]
    });
    let config = validate_config(&value, "test").unwrap();
    assert_eq!(
        config.mcp.servers[0].url.as_deref(),
        Some("http://127.0.0.1:9000/mcp")
    );

    value["mcp"] = serde_json::json!({
        "servers": [{"name": "both", "command": "x", "url": "http://x"}]
    });
    assert!(
        validate_config(&value, "test").is_err(),
        "one transport only"
    );

    value["mcp"] = serde_json::json!({
        "servers": [{"name": "bad name", "command": "x"}]
    });
    assert!(validate_config(&value, "test").is_err(), "invalid name");

    value["mcp"] = serde_json::json!({
        "servers": [{"name": "a__b", "command": "x"}]
    });
    assert!(
        validate_config(&value, "test").is_err(),
        "reserved separator"
    );

    value["mcp"] = serde_json::json!({
        "servers": [{"name": "echo", "command": " "}]
    });
    assert!(validate_config(&value, "test").is_err(), "empty command");

    value["mcp"] = serde_json::json!({
        "servers": [{"name": "echo", "command": "hans"}],
        "agents": {"plan": ["missing"]}
    });
    assert!(validate_config(&value, "test").is_err(), "unknown server");

    value["mcp"] = serde_json::json!({
        "servers": [{"name": "echo", "command": "hans"}],
        "agents": {"root": []}
    });
    assert!(validate_config(&value, "test").is_err(), "unknown agent");
}

#[test]
fn mcp_user_servers_switch_defaults_on_and_is_strict() {
    let config = validate_config(&base_config(), "test").unwrap();
    assert!(config.mcp.user_servers_enabled);

    let mut value = base_config();
    value["mcp"]["userServers"] = serde_json::json!({"enabled": false});
    let config = validate_config(&value, "test").unwrap();
    assert!(!config.mcp.user_servers_enabled);

    for bad in [
        serde_json::json!(true),
        serde_json::json!({"enabled": "no"}),
        serde_json::json!({"url": "https://example.com"}),
    ] {
        value["mcp"]["userServers"] = bad;
        assert!(validate_config(&value, "test").is_err());
    }
}

#[test]
fn sandboxed_mcp_config_is_strict_and_defaults_safely() {
    let mut value = base_config();
    value["mcp"] = serde_json::json!({
        "servers": [{
            "name": "sbx",
            "command": "python3",
            "env": {"A": "one", "B": "two", "_A1": "three"},
            "sandbox": true,
            "sandboxEnv": ["A", "_A1"]
        }]
    });
    let config = validate_config(&value, "test").unwrap();
    let server = &config.mcp.servers[0];
    assert!(server.sandbox);
    assert_eq!(server.sandbox_env, vec!["A".to_string(), "_A1".to_string()]);
    assert!(!server.sandbox_allow_network);
    // D77-5: sandboxed stdio entries default to one hour idle TTL.
    assert_eq!(server.idle_ttl_seconds, Some(3600));

    // Explicit TTL (including 0 = exempt) overrides the sandboxed default.
    value["mcp"]["servers"][0]["idleTtlSeconds"] = serde_json::json!(0);
    assert_eq!(
        validate_config(&value, "test").unwrap().mcp.servers[0].idle_ttl_seconds,
        Some(0)
    );
    value["mcp"]["servers"][0]["idleTtlSeconds"] = serde_json::json!(120);
    value["mcp"]["servers"][0]["sandboxAllowNetwork"] = serde_json::json!(true);
    let config = validate_config(&value, "test").unwrap();
    assert_eq!(config.mcp.servers[0].idle_ttl_seconds, Some(120));
    assert!(config.mcp.servers[0].sandbox_allow_network);

    // Trusted servers keep the legacy defaults and cannot carry sandbox keys.
    value["mcp"] = serde_json::json!({
        "servers": [{"name": "legacy", "command": "hans", "env": {"A": "1"}}]
    });
    let config = validate_config(&value, "test").unwrap();
    assert!(!config.mcp.servers[0].sandbox);
    assert!(config.mcp.servers[0].sandbox_env.is_empty());
    assert!(!config.mcp.servers[0].sandbox_allow_network);
    assert_eq!(config.mcp.servers[0].idle_ttl_seconds, None);
    value["mcp"] = serde_json::json!({
        "servers": [{"name": "explicit", "command": "hans", "sandbox": false}]
    });
    assert!(validate_config(&value, "test").is_ok());

    for bad_server in [
        serde_json::json!({"name": "r", "url": "https://example.test/mcp", "sandbox": true}),
        serde_json::json!({"name": "x", "command": "x", "sandbox": "yes"}),
        serde_json::json!({"name": "x", "command": "x", "bogus": true}),
        serde_json::json!({"name": "x", "command": "x", "sandboxEnv": []}),
        serde_json::json!({"name": "x", "command": "x", "sandboxEnv": ["A"], "env": {"A": "1"}}),
        serde_json::json!({"name": "x", "command": "x", "sandboxAllowNetwork": false}),
        serde_json::json!({"name": "x", "command": "x", "sandboxAllowNetwork": true}),
        serde_json::json!({"name": "x", "command": "x", "sandbox": true,
            "sandboxAllowNetwork": "yes"}),
        serde_json::json!({"name": "x", "command": "x", "sandbox": true,
            "env": {"A": "1"}, "sandboxEnv": "A"}),
        serde_json::json!({"name": "x", "command": "x", "sandbox": true,
            "env": {"A": "1"}, "sandboxEnv": [3]}),
        serde_json::json!({"name": "x", "command": "x", "sandbox": true,
            "env": {"A": "1"}, "sandboxEnv": ["A", "A"]}),
        serde_json::json!({"name": "x", "command": "x", "sandbox": true,
            "env": {"A": "1"}, "sandboxEnv": ["MISSING"]}),
        serde_json::json!({"name": "x", "command": "x", "sandbox": true,
            "env": {"A B": "1"}, "sandboxEnv": ["A B"]}),
        serde_json::json!({"name": "x", "command": "x", "sandbox": true,
            "env": {"1A": "1"}, "sandboxEnv": ["1A"]}),
        serde_json::json!({"name": "x", "command": "x", "sandbox": true,
            "env": {"-x": "1"}, "sandboxEnv": ["-x"]}),
    ] {
        value["mcp"] = serde_json::json!({"servers": [bad_server]});
        assert!(
            validate_config(&value, "test").is_err(),
            "sandbox config must reject {bad_server}"
        );
    }
    // A plain legacy server without sandbox keys still validates unchanged.
    value["mcp"] = serde_json::json!({
        "servers": [{"name": "web", "url": "http://127.0.0.1:9000/mcp"}]
    });
    assert!(validate_config(&value, "test").is_ok());
}

#[test]
fn validates_web_cors_origins() {
    let mut value = base_config();
    value["web"] = serde_json::json!({"corsOrigins": ["http://localhost:8790"]});
    let config = validate_config(&value, "test").unwrap();
    assert_eq!(config.web.cors_origins, vec!["http://localhost:8790"]);

    value["web"] = serde_json::json!({"corsOrigins": ["*"]});
    assert!(validate_config(&value, "test").is_err(), "no wildcard");
    value["web"] = serde_json::json!({"corsOrigins": ["http://x/y"]});
    assert!(validate_config(&value, "test").is_err(), "origin only");
}

#[test]
fn web_app_bundles_default_empty_and_fail_closed() {
    let config = validate_config(&base_config(), "test").unwrap();
    assert!(config.web.app_bundles.is_empty());
    assert!(config.agent.app_bundles.is_empty());

    let hash = "a".repeat(64);
    let mut value = base_config();
    value["web"] = serde_json::json!({"appBundles": [
        {"src": "https://example.test/app.js", "version": "v1.2.3", "sha256": hash}
    ]});
    let config = validate_config(&value, "test").unwrap();
    assert_eq!(config.web.app_bundles.len(), 1);
    assert_eq!(config.agent.app_bundles, config.web.app_bundles);

    for bad in [
        serde_json::json!([{"src": "http://example.test/app.js", "version": "v1", "sha256": hash}]),
        serde_json::json!([{"src": "ftp://example.test/app.js", "version": "v1", "sha256": hash}]),
        serde_json::json!([{"src": "https://example.test/app.js", "version": "", "sha256": hash}]),
        serde_json::json!([{"src": "https://example.test/app.js", "version": "v1", "sha256": "A".repeat(64)}]),
        serde_json::json!([{"src": "https://example.test/app.js", "version": "v1", "sha256": "xyz"}]),
        serde_json::json!([{"src": "https://example.test/app.js", "version": "v1"}]),
    ] {
        value["web"]["appBundles"] = bad;
        assert!(validate_config(&value, "test").is_err());
    }
}

#[test]
fn validates_new_sections() {
    let mut value = base_config();
    value["encryption"] = serde_json::json!({"key": "short"});
    assert!(validate_config(&value, "test").is_err());

    let mut value = base_config();
    value["limits"] = serde_json::json!({"loginPerMinute": -1});
    assert!(validate_config(&value, "test").is_err());

    let mut value = base_config();
    value["sso"] = serde_json::json!({"mode": "header"});
    assert!(
        validate_config(&value, "test").is_err(),
        "trustedProxies required"
    );
    value["sso"] = serde_json::json!({
        "mode": "header",
        "header": "X-Forwarded-User",
        "trustedProxies": ["127.0.0.1/32", "fd00::/8"]
    });
    let config = validate_config(&value, "test").unwrap();
    assert_eq!(config.sso.trusted_proxies.len(), 2);
    value["sso"] = serde_json::json!({"mode": "header", "trustedProxies": ["10.0.0.0/33"]});
    assert!(validate_config(&value, "test").is_err());

    let mut value = base_config();
    value["update"] = serde_json::json!({"repository": "not a repo"});
    assert!(validate_config(&value, "test").is_err());
    value["update"] = serde_json::json!({"apiBase": "ftp://example.com"});
    assert!(validate_config(&value, "test").is_err());

    let mut value = base_config();
    value["sandbox"] = serde_json::json!({"cgroupMemoryMaxBytes": 1024});
    assert!(
        validate_config(&value, "test").is_err(),
        "cgroupRoot is required"
    );
    value["sandbox"] = serde_json::json!({
        "cgroupRoot": "/sys/fs/cgroup/hans",
        "cgroupMemoryMaxBytes": 268435456,
        "cgroupPidsMax": 64
    });
    let config = validate_config(&value, "test").unwrap();
    assert_eq!(config.sandbox.cgroup_pids_max, Some(64));
}

#[test]
fn rejects_db_inside_data_dir() {
    let value = serde_json::json!({
        "secret": "0123456789abcdef",
        "db": "/srv/hans/sandboxes/hans.db",
        "users": [{"username": "admin", "passwordHash": "scrypt$1$x$y"}],
        "sandbox": {"dataDir": "/srv/hans/sandboxes"}
    });
    let error = validate_config(&value, "test").unwrap_err();
    assert!(error.contains("must not be inside"));
}

#[test]
fn config_file_must_not_be_inside_a_shared_folder_or_user_workspace() {
    use std::os::unix::fs::PermissionsExt;
    let shared = std::env::temp_dir().join(format!(
        "hans-shared-config-{}-{}",
        std::process::id(),
        crate::db::now_ms()
    ));
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut value = base_config();
    value["sandbox"]["sharedFolders"] = serde_json::json!([shared]);
    let source = shared.join("hans.json").to_string_lossy().into_owned();
    let error = validate_config(&value, &source).unwrap_err();
    assert!(error.contains("sharedFolders"), "{error}");
    std::fs::remove_dir_all(&shared).unwrap();

    let mut value = base_config();
    value["users"] = serde_json::json!([
        {"username": "alice", "passwordHash": "scrypt$1$a$b"}
    ]);
    let error =
        validate_config(&value, "/srv/hans/sandboxes/alice/workspace/hans.json").unwrap_err();
    assert!(error.contains("workspace"), "{error}");
}

#[cfg(unix)]
#[test]
fn load_config_requires_private_file_mode() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!(
        "hans-config-mode-{}-{}",
        std::process::id(),
        crate::db::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hans.json");
    std::fs::write(&path, serde_json::to_string(&base_config()).unwrap()).unwrap();

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let error = load_config(&path).unwrap_err();
    assert!(error.contains("chmod 600"), "{error}");

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let loaded = load_config(&path).unwrap();
    assert_eq!(loaded.config_path.as_deref(), Some(path.as_path()));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn queue_max_depth_defaults_and_validates() {
    let config = validate_config(&base_config(), "test").unwrap();
    assert_eq!(config.queue_max_depth, 10);
    assert_eq!(config.config_path, None);
    assert!(config.decision_provider.is_none());
    assert_eq!(config.model_entries.len(), 1);
    assert_eq!(config.model_entries[0].provider_name, "main");
    let mut value = base_config();
    value["queue"] = serde_json::json!({"maxDepthPerSession": 25, "futureKey": true});
    assert_eq!(validate_config(&value, "test").unwrap().queue_max_depth, 25);
    for bad in [
        serde_json::json!({"maxDepthPerSession": 0}),
        serde_json::json!({"maxDepthPerSession": 101}),
        serde_json::json!({"maxDepthPerSession": "10"}),
        serde_json::json!({"maxDepthPerSession": 1.5}),
        serde_json::json!([]),
    ] {
        value["queue"] = bad.clone();
        assert!(validate_config(&value, "test").is_err(), "{bad}");
    }
}

fn shared_tmp(name: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::temp_dir().join(format!(
        "hans-shared-{name}-{}-{}",
        std::process::id(),
        crate::db::now_ms()
    ));
    std::fs::create_dir_all(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Config paths must be canonical (no symlink components); macOS's
    // per-user temp under /var/... resolves through /private/var.
    std::fs::canonicalize(&path).unwrap()
}

#[test]
fn shared_folders_default_empty() {
    let config = validate_config(&base_config(), "test").unwrap();
    assert!(config.sandbox.shared_folders.is_empty());
}

#[test]
fn shared_folders_reject_bad_json_shapes() {
    let mut value = base_config();
    for bad in [
        serde_json::Value::Null,
        serde_json::json!("/tmp/shared"),
        serde_json::json!(42),
        serde_json::json!({}),
        serde_json::json!([1]),
        serde_json::json!([null]),
        serde_json::json!([["/tmp/shared"]]),
    ] {
        value["sandbox"]["sharedFolders"] = bad;
        assert!(
            validate_config(&value, "test").is_err(),
            "bad shape must be a hard error: {value}"
        );
    }
}

#[test]
fn shared_folders_accept_a_canonical_directory() {
    let dir = shared_tmp("ok");
    let mut value = base_config();
    value["sandbox"]["sharedFolders"] = serde_json::json!([dir.to_string_lossy()]);
    let config = validate_config(&value, "test").unwrap();
    assert_eq!(config.sandbox.shared_folders, vec![dir.clone()]);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn shared_folders_reject_unsafe_entries() {
    use std::os::unix::fs::PermissionsExt;
    let dir = shared_tmp("unsafe");
    let real = dir.join("real");
    std::fs::create_dir_all(&real).unwrap();
    let link = dir.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let file = dir.join("file.txt");
    std::fs::write(&file, "x").unwrap();
    let world = dir.join("world");
    std::fs::create_dir_all(&world).unwrap();
    std::fs::set_permissions(&world, std::fs::Permissions::from_mode(0o777)).unwrap();

    for bad in [
        "relative/path".to_string(),
        format!("{}/../etc", dir.display()),
        format!("{}/file*", dir.display()),
        format!("$HOME/{}", dir.display()),
        link.to_string_lossy().into_owned(),
        dir.join("missing").to_string_lossy().into_owned(),
        file.to_string_lossy().into_owned(),
        "/proc".to_string(),
        "/etc".to_string(),
        "/".to_string(),
        world.to_string_lossy().into_owned(),
    ] {
        let mut value = base_config();
        value["sandbox"]["sharedFolders"] = serde_json::json!([bad]);
        assert!(
            validate_config(&value, "test").is_err(),
            "must reject shared folder {bad}"
        );
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn data_dir_canonicalizes_symlinked_ancestors() {
    let dir = shared_tmp("data-dir-canonical");
    let real = dir.join("real");
    std::fs::create_dir_all(&real).unwrap();
    let link = dir.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let mut value = base_config();
    value["sandbox"]["dataDir"] = serde_json::json!(link.join("sandboxes").to_string_lossy());
    let config = validate_config(&value, "test").unwrap();
    assert_eq!(config.sandbox.data_dir, real.join("sandboxes"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn db_inside_symlinked_data_dir_is_rejected() {
    let dir = shared_tmp("db-in-data-symlink");
    let real = dir.join("real");
    std::fs::create_dir_all(&real).unwrap();
    let link = dir.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let mut value = base_config();
    value["sandbox"]["dataDir"] = serde_json::json!(link.join("sandboxes").to_string_lossy());
    value["db"] = serde_json::json!(link.join("sandboxes/hans.db").to_string_lossy());
    let error = validate_config(&value, "test").unwrap_err();
    assert!(
        error.contains("must not be inside sandbox.dataDir"),
        "{error}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn db_canonicalizes_symlinked_ancestors() {
    let dir = shared_tmp("db-canonical");
    let real = dir.join("real");
    std::fs::create_dir_all(&real).unwrap();
    let link = dir.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let mut value = base_config();
    value["db"] = serde_json::json!(link.join("hans.db").to_string_lossy());
    let config = validate_config(&value, "test").unwrap();
    assert_eq!(config.db, real.join("hans.db"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn shared_folders_reject_overlaps_and_duplicates() {
    use std::os::unix::fs::PermissionsExt;
    let dir = shared_tmp("overlap");
    let shared = dir.join("shared");
    let nested = shared.join("nested");
    let db_dir = dir.join("hans.db");
    let data_dir = dir.join("sandboxes");
    for path in [&shared, &nested, &db_dir, &data_dir] {
        std::fs::create_dir_all(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let mut value = base_config();
    value["db"] = serde_json::json!(db_dir.to_string_lossy());
    value["sandbox"]["dataDir"] = serde_json::json!(data_dir.to_string_lossy());

    for folders in [
        vec![shared.clone(), shared.clone()],
        vec![shared.clone(), nested.clone()],
        vec![nested.clone(), shared.clone()],
        vec![dir.clone()],
        vec![data_dir.clone()],
        vec![nested.clone(), data_dir.clone()],
        vec![db_dir.clone()],
    ] {
        value["sandbox"]["sharedFolders"] = serde_json::json!(folders);
        assert!(
            validate_config(&value, "test").is_err(),
            "must reject overlapping shared folders: {folders:?}"
        );
    }
    value["sandbox"]["sharedFolders"] = serde_json::json!([shared.to_string_lossy()]);
    assert!(validate_config(&value, "test").is_ok());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn user_provisioning_fields_are_strict_and_unique() {
    let mut value = base_config();
    value["users"] = serde_json::json!([
        {"username": "admin", "passwordHash": "scrypt$1$a$b", "role": "admin",
         "externalId": "bff-1"},
        {"username": "alice", "passwordHash": "scrypt$1$a$c", "disabled": true}
    ]);
    let config = validate_config(&value, "test").unwrap();
    assert_eq!(
        config.user("admin").unwrap().external_id.as_deref(),
        Some("bff-1")
    );
    assert!(config.user("alice").unwrap().disabled);
    assert!(config.active_user("alice").is_none());
    assert!(config.permissions_for_user("alice").is_empty());
    assert_eq!(
        config.user_by_external_id("bff-1").unwrap().username,
        "admin"
    );
    assert_eq!(config.user_list().len(), 2);

    // externalId is the idempotency key and therefore unique.
    value["users"][1]["externalId"] = serde_json::json!("bff-1");
    let error = validate_config(&value, "test").unwrap_err();
    assert!(error.contains("duplicate externalId"), "{error}");

    for bad in [
        serde_json::json!(""),
        serde_json::json!(" padded "),
        serde_json::json!(3),
    ] {
        value["users"][1]["externalId"] = bad;
        assert!(validate_config(&value, "test").is_err());
    }
    value["users"][1]["externalId"] = serde_json::json!("bff-2");
    value["users"][1]["disabled"] = serde_json::json!("yes");
    assert!(validate_config(&value, "test").is_err());
}

#[test]
fn sso_auto_create_defaults_off_and_all_disabled_users_fail_closed() {
    let config = validate_config(&base_config(), "test").unwrap();
    assert!(!config.sso.auto_create_users);

    let mut value = base_config();
    value["sso"] = serde_json::json!({"mode": "header", "trustedProxies": ["127.0.0.1/32"],
        "autoCreateUsers": true});
    assert!(
        validate_config(&value, "test")
            .unwrap()
            .sso
            .auto_create_users
    );
    value["sso"]["autoCreateUsers"] = serde_json::json!("yes");
    assert!(validate_config(&value, "test").is_err());

    let mut value = base_config();
    value["users"][0]["disabled"] = serde_json::json!(true);
    let error = validate_config(&value, "test").unwrap_err();
    assert!(error.contains("enabled admin"), "{error}");
}
