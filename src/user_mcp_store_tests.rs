use super::*;
use crate::crypto::{decode_key, Crypto};
use crate::db::Store;

fn store() -> Store {
    let dir = std::env::temp_dir().join(format!(
        "hans-user-mcp-store-{}-{}",
        std::process::id(),
        crate::db::random_id("t")
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let key = decode_key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
    Store::open_with_crypto(&dir.join("hans.db"), Crypto::new(key)).unwrap()
}

#[test]
fn operator_reservation_sees_a_name_from_any_owner_without_leaking_the_owner() {
    let store = store();
    assert!(!exists_any_owner(&store, "shared").unwrap());
    insert(
        &store,
        "bob",
        &NewUserServer {
            name: "shared",
            url: "https://example.com/mcp",
            description: None,
            enabled: true,
            auth: None,
        },
    )
    .unwrap();
    assert!(exists_any_owner(&store, "shared").unwrap());
    assert!(!exists_any_owner(&store, "other").unwrap());
    assert!(!exists(&store, "alice", "shared").unwrap());
    assert!(exists(&store, "bob", "shared").unwrap());
}

#[test]
fn owner_scoped_crud_and_quotas() {
    let store = store();
    let auth = McpAuthConfig {
        kind: "bearer".to_string(),
        name: None,
        value: Some("marker-secret-store".to_string()),
    };
    for index in 0..MAX_SERVERS_PER_USER {
        let name = format!("srv{index}");
        let url = format!("https://example.com/{name}");
        insert(
            &store,
            "alice",
            &NewUserServer {
                name: &name,
                url: &url,
                description: None,
                enabled: true,
                auth: Some(&auth),
            },
        )
        .unwrap();
    }
    assert_eq!(count_for(&store, "alice").unwrap(), MAX_SERVERS_PER_USER);
    let err = insert(
        &store,
        "alice",
        &NewUserServer {
            name: "overflow",
            url: "https://example.com/overflow",
            description: None,
            enabled: true,
            auth: None,
        },
    )
    .unwrap_err();
    assert_eq!(err, "user MCP server quota exceeded");
    // A crash retry of an already-created row at exactly the cap converges on
    // the existing row instead of looking like a quota error.
    let err = insert(
        &store,
        "alice",
        &NewUserServer {
            name: "srv0",
            url: "https://example.com/srv0",
            description: None,
            enabled: true,
            auth: None,
        },
    )
    .unwrap_err();
    assert_eq!(err, "user MCP server already exists");
    // Same name for a different owner is fine; foreign rows stay invisible.
    insert(
        &store,
        "bob",
        &NewUserServer {
            name: "srv0",
            url: "https://example.net/srv0",
            description: Some("bob's note"),
            enabled: false,
            auth: None,
        },
    )
    .unwrap();
    assert_eq!(list(&store, "bob").unwrap().len(), 1);
    assert!(list(&store, "alice")
        .unwrap()
        .iter()
        .all(|info| !info.name.contains("bob")));
    assert!(delete(&store, "bob", "srv0").unwrap());
    assert!(!delete(&store, "bob", "srv0").unwrap());

    let config = config_for(&store, "alice", "srv0").unwrap().unwrap();
    assert_eq!(
        config.auth.as_ref().and_then(|auth| auth.value.as_deref()),
        Some("marker-secret-store")
    );
}

#[test]
fn credential_is_write_only_and_sealed_at_rest() {
    let store = store();
    let auth = McpAuthConfig {
        kind: "header".to_string(),
        name: Some("X-Token".to_string()),
        value: Some("marker-secret-93c7".to_string()),
    };
    insert(
        &store,
        "alice",
        &NewUserServer {
            name: "secret",
            url: "https://example.com/mcp",
            description: None,
            enabled: true,
            auth: Some(&auth),
        },
    )
    .unwrap();
    let info = list(&store, "alice").unwrap().remove(0);
    assert!(!format!("{info:?}").contains("marker-secret-93c7"));
    assert!(config_for(&store, "bob", "secret").unwrap().is_none());
    let raw: String = store
        .lock()
        .query_row(
            "SELECT auth FROM user_mcp_servers WHERE username = 'alice'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!raw.contains("marker-secret-93c7"));
    assert!(raw.starts_with(crate::crypto::PREFIX));
    assert!(clear_credential(&store, "alice", "secret").unwrap());
    assert!(config_for(&store, "alice", "secret")
        .unwrap()
        .unwrap()
        .auth
        .is_none());
}

#[test]
fn invalid_shapes_and_urls_are_refused_before_writing() {
    let store = store();
    for url in [
        "http://example.com",
        "https://127.0.0.1",
        "https://user@example.com",
    ] {
        assert!(insert(
            &store,
            "alice",
            &NewUserServer {
                name: "bad",
                url,
                description: None,
                enabled: true,
                auth: None,
            },
        )
        .is_err());
    }
    assert!(insert(
        &store,
        "alice",
        &NewUserServer {
            name: "a__b",
            url: "https://example.com",
            description: None,
            enabled: true,
            auth: None,
        },
    )
    .is_err());
    assert_eq!(count_for(&store, "alice").unwrap(), 0);
}

#[test]
fn row_version_is_a_sequence_that_deletes_cannot_reset() {
    let store = store();
    {
        let conn = store.lock();
        // Deterministic, no wall clock: the same timestamp twice still yields
        // distinct, increasing versions.
        assert_eq!(bump_version(&conn, 5).unwrap(), 5);
        assert_eq!(bump_version(&conn, 5).unwrap(), 6);
        // The sequence never goes backwards when the clock does.
        assert_eq!(bump_version(&conn, 3).unwrap(), 7);
    }
    fn new(name: &str) -> NewUserServer<'_> {
        NewUserServer {
            name,
            url: "https://example.com/mcp",
            description: None,
            enabled: true,
            auth: None,
        }
    }
    let created = insert(&store, "alice", &new("srv")).unwrap();
    let updated = update(
        &store,
        "alice",
        "srv",
        &UserServerPatch {
            description: Some(Some("one")),
            ..Default::default()
        },
    )
    .unwrap()
    .unwrap();
    assert!(updated.updated_at > created.updated_at);
    // A physical delete is invisible to the sequence: the recreated row gets
    // a fresh version instead of the deleted row's one.
    assert!(delete(&store, "alice", "srv").unwrap());
    let recreated = insert(&store, "alice", &new("srv")).unwrap();
    assert!(recreated.updated_at > updated.updated_at);
    // Neither a user wipe nor a global delete resets it.
    wipe_user(&store, "alice").unwrap();
    let after_wipe = insert(&store, "alice", &new("srv")).unwrap();
    assert!(after_wipe.updated_at > recreated.updated_at);
    delete_all(&store).unwrap();
    let after_delete_all = insert(&store, "alice", &new("srv")).unwrap();
    assert!(after_delete_all.updated_at > after_wipe.updated_at);
}

#[test]
fn rekey_and_wipe_cover_all_sealed_fields() {
    let dir = std::env::temp_dir().join(format!(
        "hans-user-mcp-rekey-{}-{}",
        std::process::id(),
        crate::db::random_id("t")
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hans.db");
    let store = Store::open_with_crypto(&path, Crypto::new([0u8; 32])).unwrap();
    let old = Crypto::new([0u8; 32]);
    let new = Crypto::new([7u8; 32]);
    let auth = McpAuthConfig {
        kind: "bearer".to_string(),
        name: None,
        value: Some("marker-secret-rotation".to_string()),
    };
    insert(
        &store,
        "alice",
        &NewUserServer {
            name: "rotate",
            url: "https://example.com/mcp",
            description: None,
            enabled: true,
            auth: Some(&auth),
        },
    )
    .unwrap();
    {
        let conn = store.lock();
        let tx = conn.unchecked_transaction().unwrap();
        rekey(&tx, &old, &new).unwrap();
        tx.commit().unwrap();
    }
    drop(store);
    let rotated = Store::open_with_crypto(&path, new.clone()).unwrap();
    assert_eq!(
        config_for(&rotated, "alice", "rotate")
            .unwrap()
            .unwrap()
            .url
            .as_deref(),
        Some("https://example.com/mcp")
    );
    assert_eq!(
        config_for(&rotated, "alice", "rotate")
            .unwrap()
            .unwrap()
            .auth
            .and_then(|auth| auth.value),
        Some("marker-secret-rotation".to_string())
    );
    wipe_user(&rotated, "alice").unwrap();
    assert_eq!(count_for(&rotated, "alice").unwrap(), 0);
}
