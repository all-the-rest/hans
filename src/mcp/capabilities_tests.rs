use super::*;
use crate::config::McpServerConfig;
use crate::db::Store;

fn fixture(name: &str, description: &str, permission: Option<&str>) -> McpServerConfig {
    McpServerConfig {
        name: name.into(),
        command: None,
        args: Vec::new(),
        env: BTreeMap::new(),
        url: Some("https://example.invalid/synthetic-secret".into()),
        permission: permission.map(str::to_string),
        description: Some(description.into()),
        managed_by: None,
        auth: None,
        principal_secret: None,
        idle_ttl_seconds: None,
        sandbox: false,
        sandbox_env: Vec::new(),
        sandbox_allow_network: false,
        hardened_egress: false,
    }
}

#[test]
fn discovery_never_connects_and_filters_owner_role_agent_cap_and_disable() {
    let manager = McpManager::empty();
    let operator = Arc::new(Server::new(
        fixture(
            "build",
            "Build https://example.invalid/synthetic-secret",
            Some("build:run"),
        ),
        false,
        None,
    ));
    manager.servers.write().unwrap().push(operator.clone());
    manager
        .allow
        .write()
        .unwrap()
        .insert("general".into(), vec!["build".into()]);
    manager
        .add_user_server("alice", fixture("photo", "alice photo", None), true)
        .unwrap();
    manager
        .add_user_server("bob", fixture("photo", "bob photo", None), true)
        .unwrap();
    manager
        .add_user_server("alice", fixture("disabled", "hidden", None), false)
        .unwrap();
    let defaults = BTreeMap::from([(
        CapabilityId::parse("mcp:operator:build").unwrap(),
        Exposure::Active,
    )]);
    let permissions = vec!["build:run".into()];
    let items = manager.capability_catalog("general", "alice", &permissions, None, &defaults);
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].exposure, Exposure::Active);
    assert_eq!(items[0].id.as_str(), "mcp:operator:build");
    assert!(!items[0].description.contains("synthetic-secret"));
    assert_eq!(items[1].description, "alice photo");
    assert_eq!(items[1].exposure, Exposure::OnDemand);
    assert_eq!(
        items,
        manager.capability_catalog("general", "alice", &permissions, None, &defaults)
    );
    assert!(!operator.info().connected);
    assert!(
        !manager
            .user_server_for("alice", "photo")
            .unwrap()
            .info()
            .connected
    );

    let bob = manager.capability_catalog("general", "bob", &[], None, &defaults);
    assert_eq!(bob.len(), 1);
    assert_eq!(bob[0].description, "bob photo");
    assert_eq!(
        manager
            .capability_catalog("general", "alice", &[], None, &defaults)
            .len(),
        1
    );
    assert_eq!(
        manager
            .capability_catalog("build", "alice", &permissions, None, &defaults)
            .len(),
        1
    );
    assert!(manager
        .capability_catalog("plan", "alice", &permissions, None, &defaults)
        .is_empty());
    assert!(manager
        .capability_catalog("general", "alice", &permissions, Some(&[]), &defaults)
        .is_empty());
    manager.set_user_servers_enabled(false);
    assert_eq!(
        manager
            .capability_catalog("general", "alice", &permissions, None, &defaults)
            .len(),
        1
    );
}

#[test]
fn discovery_honors_approved_review_snapshot_without_connecting() {
    let dir = std::env::temp_dir().join(crate::db::random_id("hans-catalog-"));
    std::fs::create_dir(&dir).unwrap();
    let store = Arc::new(Store::open(&dir.join("state.db")).unwrap());
    let manager = McpManager::empty();
    let server = Arc::new(Server::new(fixture("build", "Build", None), false, None));
    manager.servers.write().unwrap().push(server.clone());
    manager
        .allow
        .write()
        .unwrap()
        .insert("general".into(), vec!["build".into()]);
    manager
        .allow
        .write()
        .unwrap()
        .insert("plan".into(), vec!["build".into()]);
    manager.set_tool_policy(store.clone(), "operator".into());
    let mut tool = crate::mcp_policy_store::LiveTool {
        name: "check".into(),
        description: "Read a build".into(),
        schema: serde_json::json!({"type":"object"}),
        classification: "read".into(),
    };
    crate::mcp_policy_store::sync_tools(
        &store,
        "build",
        "operator",
        &[],
        std::slice::from_ref(&tool),
    )
    .unwrap();
    let first = manager.capability_catalog("plan", "alice", &[], None, &BTreeMap::new());
    assert_eq!(first.len(), 1);
    tool.description = "Changed tool".into();
    crate::mcp_policy_store::sync_tools(
        &store,
        "build",
        "operator",
        &[],
        std::slice::from_ref(&tool),
    )
    .unwrap();
    assert!(manager
        .capability_catalog("general", "alice", &[], None, &BTreeMap::new())
        .is_empty());
    assert!(!server.info().connected);
    crate::mcp_policy_store::approve_tools(&store, "build", &["check".into()]).unwrap();
    let next = manager.capability_catalog("general", "alice", &[], None, &BTreeMap::new());
    assert_eq!(next.len(), 1);
    assert_ne!(first[0].revision, next[0].revision);
    crate::mcp_policy_store::patch_tool(&store, "build", "check", None, Some("ask".into()))
        .unwrap();
    let asking = manager.capability_catalog("general", "alice", &[], None, &BTreeMap::new());
    assert_eq!(asking.len(), 1);
    assert_ne!(next[0].revision, asking[0].revision);
    crate::mcp_policy_store::patch_tool(&store, "build", "check", None, Some("block".into()))
        .unwrap();
    assert!(manager
        .capability_catalog("general", "alice", &[], None, &BTreeMap::new())
        .is_empty());
    drop(manager);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}
