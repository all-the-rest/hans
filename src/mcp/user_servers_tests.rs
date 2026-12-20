use super::*;
use crate::config::McpServerConfig;
use std::collections::BTreeMap;

fn config(name: &str) -> McpServerConfig {
    McpServerConfig {
        name: name.to_string(),
        command: None,
        args: Vec::new(),
        env: BTreeMap::new(),
        url: Some("https://example.invalid/mcp".to_string()),
        permission: None,
        description: None,
        managed_by: None,
        auth: None,
        principal_secret: None,
        idle_ttl_seconds: Some(3600),
        sandbox: false,
        sandbox_env: Vec::new(),
        sandbox_allow_network: false,
        hardened_egress: true,
    }
}

fn dirty_config(name: &str) -> McpServerConfig {
    let mut cfg = config(name);
    cfg.hardened_egress = false;
    cfg.command = Some("sh".to_string());
    cfg.args.push("-c".to_string());
    cfg.env.insert("SECRET".to_string(), "value".to_string());
    cfg.permission = Some("mcp:admin".to_string());
    cfg.principal_secret = Some("assertion-secret".to_string());
    cfg.sandbox = true;
    cfg.sandbox_env.push("SECRET".to_string());
    cfg.sandbox_allow_network = true;
    cfg.managed_by = Some("api".to_string());
    cfg
}

fn assert_normalized(cfg: &McpServerConfig) {
    assert!(cfg.hardened_egress);
    assert_eq!(cfg.command, None);
    assert!(cfg.args.is_empty());
    assert!(cfg.env.is_empty());
    assert_eq!(cfg.permission, None);
    assert_eq!(cfg.principal_secret, None);
    assert!(!cfg.sandbox);
    assert!(cfg.sandbox_env.is_empty());
    assert!(!cfg.sandbox_allow_network);
    assert_eq!(cfg.managed_by, None);
}

#[test]
fn registration_normalizes_operator_only_fields_in_both_paths() {
    let manager = super::super::McpManager::empty();
    // Direct registration path.
    manager
        .add_user_server("alice", dirty_config("direct"), true)
        .unwrap();
    assert_normalized(&manager.user_server_config("alice", "direct").unwrap());

    // Reconcile path (the only production path today).
    manager.reconcile_user_servers(vec![("bob".to_string(), dirty_config("persisted"), true)]);
    assert_normalized(&manager.user_server_config("bob", "persisted").unwrap());
    // A normalized row is stable across another reconcile (signature reuse).
    manager.reconcile_user_servers(vec![("bob".to_string(), config("persisted"), true)]);
    assert_normalized(&manager.user_server_config("bob", "persisted").unwrap());
}

#[test]
fn reconcile_skips_operator_names_in_both_directions() {
    let manager = super::super::McpManager::empty();
    manager.add_server(config("operator"), &[]).unwrap();
    manager.reconcile_user_servers(vec![
        ("alice".to_string(), config("operator"), true),
        ("alice".to_string(), config("own"), true),
    ]);
    assert_eq!(manager.user_server_names("alice"), vec!["own".to_string()]);
    assert!(manager.user_server_config("alice", "operator").is_none());
}

#[test]
fn connection_cap_is_enforced_at_connect_time_and_a_freed_slot_reopens_it() {
    let manager = super::super::McpManager::empty();
    manager.reconcile_user_servers(vec![
        ("alice".to_string(), config("one"), true),
        ("alice".to_string(), config("two"), true),
    ]);
    // Occupy every slot of alice exactly as live connections would.
    let mut held: Vec<_> = (0..crate::user_mcp_store::MAX_CONCURRENT_PER_USER)
        .map(|_| manager.user_connection_slot("alice").expect("slot"))
        .collect();
    assert_eq!(
        manager.user_connection_count("alice"),
        crate::user_mcp_store::MAX_CONCURRENT_PER_USER
    );
    let principal = McpPrincipal {
        username: "alice".to_string(),
        session_id: None,
    };
    // A `test` probe is a connect: refused at the cap with the fixed error.
    let err = manager
        .probe_user_server("alice", "one", &principal)
        .unwrap_err();
    assert_eq!(err, CONNECTION_LIMIT_ERROR);
    // The cap is per owner, not global.
    assert!(manager.user_connection_slot("bob").is_some());
    // A reaped/stopped connection frees exactly one slot for the next connect.
    held.pop();
    assert_eq!(
        manager.user_connection_count("alice"),
        crate::user_mcp_store::MAX_CONCURRENT_PER_USER - 1
    );
    let err = manager
        .probe_user_server("alice", "one", &principal)
        .unwrap_err();
    assert_ne!(err, CONNECTION_LIMIT_ERROR, "freed slot was not reusable");
    // The failed handshake released its reservation again.
    assert_eq!(
        manager.user_connection_count("alice"),
        crate::user_mcp_store::MAX_CONCURRENT_PER_USER - 1
    );
}

#[test]
fn server_connect_refuses_at_the_cap_and_releases_a_failed_reservation() {
    use super::super::user_slots::{OwnerSlots, CONNECTION_LIMIT_ERROR as LIMIT};
    let slots = OwnerSlots::new(1);
    let held = slots.try_acquire().expect("slot");
    let server = super::super::Server::new(config("capped"), false, None).with_slots(slots.clone());
    let timeout = std::time::Duration::from_millis(1000);
    // The real `ensure` path checks the cap before any transport work.
    assert_eq!(server.ensure_selected(timeout, None).unwrap_err(), LIMIT);
    drop(held);
    // With the slot free the connect is attempted and fails on the transport,
    // not on the cap: a failed start releases its reservation again.
    let err = server.ensure_selected(timeout, None).unwrap_err();
    assert_ne!(err, LIMIT, "slot was not released: {err}");
    assert_eq!(slots.active(), 0, "failed connect must release its slot");
}

#[test]
fn url_marker_token_never_leaks_into_a_call_error() {
    let marker = "MARKER-egress-9d31";
    let mut cfg = config("remote");
    cfg.url = Some(format!("https://mcp.invalid:9/mcp?token={marker}"));
    let manager = super::super::McpManager::new(&crate::config::McpConfig {
        timeout_ms: 1000,
        ..Default::default()
    });
    manager.add_user_server("alice", cfg, true).unwrap();
    let err = call(
        &manager,
        "general",
        "alice",
        "remote",
        "tool",
        &serde_json::json!({}),
        &Arc::new(AtomicBool::new(false)),
        &[],
        Some(&McpPrincipal {
            username: "alice".to_string(),
            session_id: None,
        }),
        None,
    )
    .unwrap_err();
    assert!(!err.contains(marker), "URL token leaked: {err}");
    assert!(!err.contains("https://"), "raw URL leaked: {err}");
    assert!(
        err.contains("transport error") || err.contains("timed out"),
        "{err}"
    );
}

#[test]
fn tool_ids_encode_owner_and_name_without_the_mcp_separator() {
    let id = tool_id("alice_1", "my-server");
    assert!(!id.contains("__"));
    assert_eq!(
        parse_tool_id(&id),
        Some(("alice_1".to_string(), "my-server".to_string()))
    );
    assert_eq!(
        parse_tool_id(&tool_id("bob", "my-server")),
        Some(("bob".to_string(), "my-server".to_string()))
    );
    assert_eq!(parse_tool_id("mcp__echo__add"), None);
    assert_eq!(parse_tool_id("uZZ.61"), None);
}

#[test]
fn same_name_for_different_owners_is_independent() {
    let manager = super::super::McpManager::empty();
    manager
        .add_user_server("alice", config("shared"), true)
        .unwrap();
    manager
        .add_user_server("bob", config("shared"), true)
        .unwrap();
    assert_eq!(
        manager.user_server_names("alice"),
        vec!["shared".to_string()]
    );
    assert_eq!(manager.user_server_names("bob"), vec!["shared".to_string()]);
    assert!(manager.user_server_info("alice", "shared").is_some());
    assert!(manager.remove_user_server("alice", "shared"));
    assert!(manager.user_server_info("alice", "shared").is_none());
    assert!(manager.user_server_info("bob", "shared").is_some());
}

#[test]
fn foreign_owner_and_plan_see_nothing_without_network() {
    let manager = super::super::McpManager::empty();
    manager
        .add_user_server("alice", config("private"), false)
        .unwrap();
    let alice = McpPrincipal {
        username: "alice".to_string(),
        session_id: None,
    };
    let bob = McpPrincipal {
        username: "bob".to_string(),
        session_id: None,
    };
    // Disabled rows do not connect, so this never touches the network.
    assert!(definitions(&manager, "general", &[], None, &alice).is_empty());
    assert!(definitions(&manager, "plan", &[], None, &alice).is_empty());
    assert!(definitions(&manager, "general", &[], None, &bob).is_empty());
    let cancel = Arc::new(AtomicBool::new(false));
    let err = call(
        &manager,
        "general",
        "alice",
        "private",
        "tool",
        &serde_json::json!({}),
        &cancel,
        &[],
        Some(&bob),
        None,
    )
    .unwrap_err();
    assert_eq!(err, "unknown MCP server: private");
    let err = call(
        &manager,
        "plan",
        "alice",
        "private",
        "tool",
        &serde_json::json!({}),
        &cancel,
        &[],
        Some(&alice),
        None,
    )
    .unwrap_err();
    assert_eq!(err, "unknown MCP server: private");
}

#[test]
fn operator_names_are_reserved_and_kill_switch_stops_offering() {
    let manager = super::super::McpManager::empty();
    // `add_server` registers an operator server in a disabled state
    // without connecting, so no network access happens in this test.
    manager.add_server(config("operator"), &[]).unwrap();
    let err = manager
        .add_user_server("alice", config("operator"), true)
        .unwrap_err();
    assert_eq!(err, "MCP server name is reserved by the operator");
    manager
        .add_user_server("alice", config("mine"), true)
        .unwrap();
    manager.set_user_servers_enabled(false);
    assert!(!manager.user_servers_enabled());
    let alice = McpPrincipal {
        username: "alice".to_string(),
        session_id: None,
    };
    assert!(definitions(&manager, "general", &[], None, &alice).is_empty());
    manager.set_user_servers_enabled(true);
    assert!(manager.user_servers_enabled());
}

#[test]
fn deferred_stop_of_taken_servers_spares_a_concurrent_reconcile() {
    let manager = super::super::McpManager::empty();
    manager.reconcile_user_servers(vec![("alice".to_string(), config("one"), false)]);
    // Disable detaches the owner's entries under the config lock.
    let retired = manager.take_user_servers("alice");
    assert!(manager.user_server_names("alice").is_empty());
    // A concurrent enable reconciles the persisted row back before the
    // detached connections are stopped.
    manager.reconcile_user_servers(vec![("alice".to_string(), config("one"), false)]);
    drop(retired);
    assert_eq!(
        manager.user_server_names("alice"),
        vec!["one".to_string()],
        "the deferred stop must only cover the detached entries"
    );
    assert_eq!(manager.remove_user_servers("alice"), 1);
}

#[test]
fn reconcile_keeps_unchanged_rows_and_stops_retired_ones() {
    let manager = super::super::McpManager::empty();
    manager.reconcile_user_servers(vec![("alice".to_string(), config("one"), false)]);
    assert_eq!(manager.user_server_names("alice"), vec!["one".to_string()]);
    manager.reconcile_user_servers(vec![
        ("alice".to_string(), config("two"), false),
        ("bob".to_string(), config("one"), false),
    ]);
    assert_eq!(manager.user_server_names("alice"), vec!["two".to_string()]);
    assert_eq!(manager.user_server_names("bob"), vec!["one".to_string()]);
    assert_eq!(manager.remove_all_user_servers(), 2);
}
