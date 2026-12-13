//! Unit tests for persisted functions: config gate, owner-scoped AEAD store,
//! validation, migration and rekey. Mirrors `automation_tests.rs`.

use crate::config::validate_config;
use crate::crypto::Crypto;
use crate::db::{now_ms, Store};
use crate::functions::{parse_config, save_named};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static TEMP_DB_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_db(name: &str) -> PathBuf {
    // Counter, not just timestamp: parallel store() calls within one
    // millisecond must not share a database path ("database is locked").
    std::env::temp_dir().join(format!(
        "hans-function-unit-{name}-{}-{}-{}",
        std::process::id(),
        now_ms(),
        TEMP_DB_COUNTER.fetch_add(1, Ordering::Relaxed)
    ))
}

fn store() -> Store {
    Store::open(&temp_db("store")).unwrap()
}

fn minimal_config() -> Value {
    json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": "/tmp/hans-function-unit.sqlite",
        "users": [{"username": "alice", "passwordHash": "scrypt$test", "role": "admin"}],
        "provider": {"type": "none"},
    })
}

#[test]
fn config_is_fail_closed_and_validates_shapes() {
    let config = validate_config(&minimal_config(), "unit").unwrap();
    assert!(!config.functions.enabled);
    assert_eq!(config.functions.max_per_user, 20);

    let mut bad = minimal_config();
    bad["functions"] = json!({"enabled": "yes"});
    assert!(validate_config(&bad, "unit").is_err());
    bad["functions"] = json!({"maxPerUser": 0});
    assert!(validate_config(&bad, "unit").is_err());
    bad["functions"] = json!({"maxPerUser": 201});
    assert!(validate_config(&bad, "unit").is_err());
    let parsed = parse_config(&json!({"functions": {"enabled": true, "maxPerUser": 3}})).unwrap();
    assert!(parsed.enabled);
    assert_eq!(parsed.max_per_user, 3);
}

#[test]
fn upsert_get_by_name_and_update_preserves_identity() {
    let store = store();
    let item = store
        .upsert_function("alice", "", "greet", "return 'hi'")
        .unwrap();
    assert!(item.id.starts_with("fun_"), "{}", item.id);
    assert_eq!(item.source.as_deref(), Some("return 'hi'"));
    assert_eq!(item.call_count, 0);

    let same = store
        .get_function_by_name("alice", "", "greet")
        .unwrap()
        .unwrap();
    assert_eq!(same.id, item.id);
    assert!(store.note_function_call(&item.id).unwrap());

    let updated = store
        .upsert_function("alice", "", "greet", "return 'bye'")
        .unwrap();
    assert_eq!(updated.id, item.id, "update keeps the row id");
    assert_eq!(updated.source.as_deref(), Some("return 'bye'"));
    assert_eq!(updated.call_count, 1, "update keeps call counters");
    assert!(updated.last_called_at.is_some());
    assert_eq!(store.count_functions("alice").unwrap(), 1);

    // The same name under a project scope is a different function.
    let scoped = store
        .upsert_function("alice", "proj1", "greet", "return 'scoped'")
        .unwrap();
    assert_ne!(scoped.id, item.id);
    assert_eq!(store.count_functions("alice").unwrap(), 2);
}

#[test]
fn list_returns_metadata_without_source() {
    let store = store();
    store
        .upsert_function("alice", "", "greet", "return 'secret source'")
        .unwrap();
    let list = store.list_functions("alice").unwrap();
    assert_eq!(list.len(), 1);
    assert!(list[0].source.is_none());
    let value = serde_json::to_value(&list[0]).unwrap();
    assert!(value.get("source").is_none(), "list leaked source: {value}");
    let got = store.get_function(&list[0].id, "alice").unwrap().unwrap();
    assert_eq!(got.source.as_deref(), Some("return 'secret source'"));
}

#[test]
fn owner_scope_hides_foreign_rows() {
    let store = store();
    let item = store
        .upsert_function("alice", "", "greet", "return 1")
        .unwrap();
    assert!(store.get_function(&item.id, "bob").unwrap().is_none());
    assert!(store
        .get_function_by_name("bob", "", "greet")
        .unwrap()
        .is_none());
    assert!(!store.delete_function(&item.id, "bob").unwrap());
    assert_eq!(store.count_functions("bob").unwrap(), 0);
    assert!(store.list_functions("bob").unwrap().is_empty());
    assert!(store.get_function(&item.id, "alice").unwrap().is_some());
    assert!(store.delete_function(&item.id, "alice").unwrap());
    assert!(store.get_function(&item.id, "alice").unwrap().is_none());
}

#[test]
fn validation_rejects_bad_names_projects_and_sources() {
    let store = store();
    for bad in ["", "-lead", ".lead", "has space", "a/b", &"x".repeat(65)] {
        assert!(
            store.upsert_function("alice", "", bad, "return 1").is_err(),
            "name {bad:?}"
        );
    }
    for bad in ["-lead", "has space", &"x".repeat(101)] {
        assert!(
            store
                .upsert_function("alice", bad, "ok", "return 1")
                .is_err(),
            "project {bad:?}"
        );
    }
    assert!(store.upsert_function("alice", "", "ok", "   ").is_err());
    assert!(store
        .upsert_function("alice", "", "ok", &"x".repeat(64 * 1024 + 1))
        .is_err());
    assert!(store
        .upsert_function("alice", "", "ok.name-1_2", "return 1")
        .is_ok());
}

#[test]
fn save_named_enforces_the_per_user_budget_for_new_names_only() {
    let store = store();
    save_named(&store, "alice", "", "one", "return 1", 1).unwrap();
    // Updating the existing name is always allowed.
    save_named(&store, "alice", "", "one", "return 2", 1).unwrap();
    assert!(save_named(&store, "alice", "", "two", "return 2", 1).is_err());
    // Another user has a separate budget.
    save_named(&store, "bob", "", "two", "return 2", 1).unwrap();
}

#[test]
fn function_secrets_are_bound_to_the_owner_key() {
    let path = temp_db("encrypted");
    let crypto = Crypto::new([7u8; 32]);
    let store = Store::open_with_crypto(&path, crypto).unwrap();
    let item = store
        .upsert_function("alice", "", "greet", "return 'secret source'")
        .unwrap();
    let raw = rusqlite::Connection::open(&path).unwrap();
    let stored: String = raw
        .query_row(
            "SELECT source FROM user_functions WHERE id=?1",
            [&item.id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(stored.starts_with(crate::crypto::PREFIX));
    assert!(!stored.contains("secret source"));
    assert!(store.get_function(&item.id, "bob").unwrap().is_none());
    raw.execute(
        "UPDATE user_functions SET username='bob' WHERE id=?1",
        [&item.id],
    )
    .unwrap();
    // A copied row is bound to alice's key: reads error, never panic or leak.
    assert!(store.get_function(&item.id, "bob").is_err());
    assert!(store.get_function_by_name("bob", "", "greet").is_err());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn schema_is_created_on_a_legacy_database() {
    let path = temp_db("legacy");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE legacy_probe (id INTEGER); INSERT INTO legacy_probe VALUES (1);",
        )
        .unwrap();
    }
    let store = Store::open(&path).unwrap();
    let item = store
        .upsert_function("alice", "", "greet", "return 1")
        .unwrap();
    assert_eq!(item.name, "greet");
    assert_eq!(store.count_functions("alice").unwrap(), 1);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn rekey_roundtrip_keeps_sources_readable() {
    let path = temp_db("rekey");
    let old = Crypto::new([7u8; 32]);
    let store = Store::open_with_crypto(&path, old.clone()).unwrap();
    let item = store
        .upsert_function("alice", "", "greet", "return 'hi'")
        .unwrap();
    let new = Crypto::new([9u8; 32]);
    store.rekey(&old, &new).unwrap();
    assert!(
        store.get_function(&item.id, "alice").is_err(),
        "old key is dead"
    );
    let rotated = Store::open_with_crypto(&path, new).unwrap();
    let got = rotated.get_function(&item.id, "alice").unwrap().unwrap();
    assert_eq!(got.source.as_deref(), Some("return 'hi'"));
    let _ = std::fs::remove_file(&path);
}
