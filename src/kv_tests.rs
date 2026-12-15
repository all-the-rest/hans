//! Unit tests for persistent KV storage (issue #67): owner-scoped AEAD
//! store, validation, limits, config gate, rekey and dispatch rules.
//! Mirrors `function_tests.rs`; runtime/HTTP coverage lives in
//! `tests/kv_storage.rs`.

use crate::config::validate_config;
use crate::crypto::Crypto;
use crate::db::Store;
use crate::kv_store::{parse_config, StorageConfig, GLOBAL_NAMESPACE};
use crate::storage_host::dispatch;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const MARKER: &str = "MARKER-SECRET-VALUE-xyz";
const AUTO_A: &str = "aut_aaaaaaaaaaaaaaaaaaaaaaaa";
const AUTO_B: &str = "aut_bbbbbbbbbbbbbbbbbbbbbbbb";

fn enabled() -> StorageConfig {
    StorageConfig {
        enabled: true,
        ..StorageConfig::default()
    }
}

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hans-kv-unit-{tag}-{}-{}-{}",
        std::process::id(),
        crate::db::now_ms(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn store_at(path: &Path, key: u8) -> Store {
    Store::open_with_crypto(path, Crypto::new([key; 32])).unwrap()
}
#[test]
fn roundtrip_structured_values_and_restart_persistence() {
    let dir = temp_dir("roundtrip");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hans.db");
    {
        let store = store_at(&path, 7);
        let cfg = enabled();
        assert_eq!(store.kv_get("alice", AUTO_A, "k").unwrap(), None);
        store
            .kv_set("alice", AUTO_A, "k", &json!({"n": [1, 2], "s": "x"}), &cfg)
            .unwrap();
        store
            .kv_set("alice", AUTO_A, "plain", &json!(MARKER), &cfg)
            .unwrap();
        store
            .kv_set("alice", AUTO_A, "num", &json!(42), &cfg)
            .unwrap();
        store
            .kv_set("alice", AUTO_A, "nul", &Value::Null, &cfg)
            .unwrap();
        assert_eq!(
            store.kv_get("alice", AUTO_A, "k").unwrap(),
            Some(json!({"n": [1, 2], "s": "x"}))
        );
        assert_eq!(
            store.kv_get("alice", AUTO_A, "num").unwrap(),
            Some(json!(42))
        );
        assert_eq!(
            store.kv_get("alice", AUTO_A, "nul").unwrap(),
            Some(Value::Null)
        );
        assert_eq!(
            store.kv_keys("alice", AUTO_A).unwrap(),
            vec!["k", "nul", "num", "plain"]
        );
        assert!(store.kv_delete("alice", AUTO_A, "num").unwrap());
        assert!(!store.kv_delete("alice", AUTO_A, "num").unwrap());
        assert_eq!(store.kv_get("alice", AUTO_A, "num").unwrap(), None);
    }
    // Restart: a fresh Store on the same file sees the same values.
    let store = store_at(&path, 7);
    assert_eq!(
        store.kv_get("alice", AUTO_A, "k").unwrap(),
        Some(json!({"n": [1, 2], "s": "x"}))
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn namespaces_are_isolated_and_foreign_rows_invisible() {
    let dir = temp_dir("isolation");
    std::fs::create_dir_all(&dir).unwrap();
    let store = store_at(&dir.join("hans.db"), 7);
    let cfg = enabled();
    store
        .kv_set("alice", AUTO_A, "same", &json!("a-value"), &cfg)
        .unwrap();
    store
        .kv_set("alice", AUTO_B, "same", &json!("b-value"), &cfg)
        .unwrap();
    store
        .kv_set("alice", GLOBAL_NAMESPACE, "same", &json!("g-value"), &cfg)
        .unwrap();
    assert_eq!(
        store.kv_get("alice", AUTO_A, "same").unwrap(),
        Some(json!("a-value"))
    );
    assert_eq!(
        store.kv_get("alice", AUTO_B, "same").unwrap(),
        Some(json!("b-value"))
    );
    assert_eq!(
        store.kv_get("alice", GLOBAL_NAMESPACE, "same").unwrap(),
        Some(json!("g-value"))
    );
    // Another user sees nothing and cannot delete alice's rows.
    assert_eq!(store.kv_get("bob", AUTO_A, "same").unwrap(), None);
    assert_eq!(store.kv_get("bob", GLOBAL_NAMESPACE, "same").unwrap(), None);
    assert!(!store.kv_delete("bob", AUTO_A, "same").unwrap());
    assert!(store.kv_keys("bob", AUTO_A).unwrap().is_empty());
    assert_eq!(store.kv_purge("bob", GLOBAL_NAMESPACE).unwrap(), 0);
    assert_eq!(
        store.kv_get("alice", AUTO_A, "same").unwrap(),
        Some(json!("a-value"))
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn values_are_sealed_and_bound_to_owner_and_namespace() {
    let dir = temp_dir("sealed");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hans.db");
    let store = store_at(&path, 7);
    let cfg = enabled();
    store
        .kv_set("alice", AUTO_A, "k", &json!(MARKER), &cfg)
        .unwrap();
    let raw = rusqlite::Connection::open(&path).unwrap();
    let sealed: String = raw
        .query_row("SELECT value FROM kv_store WHERE key='k'", [], |r| r.get(0))
        .unwrap();
    assert!(sealed.starts_with(crate::crypto::PREFIX), "{sealed}");
    assert!(!sealed.contains(MARKER));
    // Renamed into another namespace: AEAD must fail, never leak.
    raw.execute("UPDATE kv_store SET namespace='global' WHERE key='k'", [])
        .unwrap();
    assert!(store.kv_get("alice", GLOBAL_NAMESPACE, "k").is_err());
    // Copied to another owner: AEAD must fail too.
    raw.execute(
        "UPDATE kv_store SET namespace=?1, username='bob' WHERE key='k'",
        [AUTO_A],
    )
    .unwrap();
    assert!(store.kv_get("bob", AUTO_A, "k").is_err());
    drop(raw);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rekey_rotates_kv_values() {
    let dir = temp_dir("rekey");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hans.db");
    let old = Crypto::new([7u8; 32]);
    let store = Store::open_with_crypto(&path, old.clone()).unwrap();
    let cfg = enabled();
    store
        .kv_set("alice", GLOBAL_NAMESPACE, "k", &json!(MARKER), &cfg)
        .unwrap();
    let new = Crypto::new([9u8; 32]);
    store.rekey(&old, &new).unwrap();
    assert!(
        store.kv_get("alice", GLOBAL_NAMESPACE, "k").is_err(),
        "old key is dead"
    );
    let rotated = Store::open_with_crypto(&path, new).unwrap();
    assert_eq!(
        rotated.kv_get("alice", GLOBAL_NAMESPACE, "k").unwrap(),
        Some(json!(MARKER))
    );
    let raw = rusqlite::Connection::open(&path).unwrap();
    let sealed: String = raw
        .query_row("SELECT value FROM kv_store WHERE key='k'", [], |r| r.get(0))
        .unwrap();
    assert!(!sealed.contains(MARKER));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn schema_is_created_on_a_legacy_database() {
    let dir = temp_dir("legacy");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hans.db");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE legacy_probe (id INTEGER); INSERT INTO legacy_probe VALUES (1);",
        )
        .unwrap();
    }
    let store = Store::open(&path).unwrap();
    store
        .kv_set("alice", GLOBAL_NAMESPACE, "k", &json!(1), &enabled())
        .unwrap();
    assert_eq!(
        store.kv_get("alice", GLOBAL_NAMESPACE, "k").unwrap(),
        Some(json!(1))
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn limits_and_validation_are_hard_errors() {
    let dir = temp_dir("limits");
    std::fs::create_dir_all(&dir).unwrap();
    let store = store_at(&dir.join("hans.db"), 7);
    let cfg = StorageConfig {
        enabled: true,
        max_value_bytes: 16,
        max_keys_per_namespace: 2,
        max_total_bytes_per_user: 20,
    };
    // Values: "\"ab\"" is 4 bytes serialized.
    store
        .kv_set("alice", AUTO_A, "k1", &json!("ab"), &cfg)
        .unwrap();
    store
        .kv_set("alice", AUTO_A, "k2", &json!("cd"), &cfg)
        .unwrap();
    // Namespace key cap: a third new key fails, updates still work.
    assert!(store
        .kv_set("alice", AUTO_A, "k3", &json!("ef"), &cfg)
        .is_err());
    store
        .kv_set("alice", AUTO_A, "k1", &json!("0123456789"), &cfg)
        .unwrap(); // 12 bytes, total 16
                   // Total-bytes cap accounting swaps the old size out:
                   // growing k2 from 4 to 15 bytes would make the total 27 > 20.
    let err = store
        .kv_set("alice", AUTO_A, "k2", &json!("0123456789abc"), &cfg)
        .unwrap_err();
    assert!(err.contains("exceed"), "{err}");
    assert!(
        !err.contains("0123456789abc"),
        "error must not carry the value: {err}"
    );
    assert_eq!(
        store.kv_get("alice", AUTO_A, "k2").unwrap(),
        Some(json!("cd")),
        "failed update leaves the old value in place"
    );
    assert_eq!(
        store.kv_get("alice", AUTO_A, "k1").unwrap(),
        Some(json!("0123456789"))
    );
    // Oversized single value rejected before storing.
    assert!(store
        .kv_set("alice", AUTO_B, "big", &json!("x".repeat(17)), &cfg)
        .is_err());
    assert_eq!(store.kv_get("alice", AUTO_B, "big").unwrap(), None);
    // Key / namespace validation.
    for bad in ["", "a/b", "a b", "a\u{1}b", &"x".repeat(129)] {
        assert!(
            store.kv_set("alice", AUTO_A, bad, &json!(1), &cfg).is_err(),
            "key {bad:?}"
        );
        assert!(store.kv_get("alice", AUTO_A, bad).is_err(), "key {bad:?}");
    }
    assert!(store
        .kv_set("alice", AUTO_A, &"x".repeat(128), &json!(1), &cfg)
        .is_err()); // key-cap, not charset
    for bad_ns in ["", "alice", "GLOBAL", "aut_", "aut_bad ns", "global "] {
        assert!(
            store.kv_set("alice", bad_ns, "k", &json!(1), &cfg).is_err(),
            "ns {bad_ns:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn config_is_fail_closed_strict_and_bounded() {
    let parsed = parse_config(&json!({})).unwrap();
    assert!(!parsed.enabled);
    assert_eq!(parsed.max_value_bytes, 64 * 1024);
    assert_eq!(parsed.max_keys_per_namespace, 200);
    assert_eq!(parsed.max_total_bytes_per_user, 1024 * 1024);
    let parsed = parse_config(&json!({"storage": {"enabled": true, "maxValueBytes": 1024, "maxKeysPerNamespace": 3, "maxTotalBytesPerUser": 2048}})).unwrap();
    assert!(parsed.enabled);
    assert_eq!(parsed.max_value_bytes, 1024);
    assert_eq!(parsed.max_keys_per_namespace, 3);
    for bad in [
        json!({"storage": {"enabled": "yes"}}),
        json!({"storage": {"ttlSecs": 60}}),
        json!({"storage": {"maxValueBytes": 0}}),
        json!({"storage": {"maxValueBytes": 1048577}}),
        json!({"storage": {"maxKeysPerNamespace": 10001}}),
        json!({"storage": {"maxTotalBytesPerUser": 0}}),
        json!({"storage": "on"}),
    ] {
        assert!(parse_config(&bad).is_err(), "{bad}");
    }
    // Through the full config validator: default off.
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": "/tmp/hans-kv-config.sqlite",
        "users": [{"username": "alice", "passwordHash": "scrypt$test", "role": "admin"}],
        "provider": {"type": "none"},
    });
    let config = validate_config(&input, "kv-config").unwrap();
    assert!(!config.storage.enabled);
}

#[test]
fn dispatch_rejects_bad_arity_types_and_disabled() {
    let dir = temp_dir("dispatch");
    std::fs::create_dir_all(&dir).unwrap();
    let store = store_at(&dir.join("hans.db"), 7);
    let cfg = enabled();
    // Automation-scoped names without an automation context fail closed.
    let err = dispatch(&store, &cfg, "alice", None, "storage_get", &[json!("k")]).unwrap_err();
    assert_eq!(err.kind, "ToolError");
    assert!(
        err.message.contains("automation context"),
        "{}",
        err.message
    );
    // Global names work with the session owner only (no username argument).
    assert_eq!(
        dispatch(
            &store,
            &cfg,
            "alice",
            None,
            "storage_global_set",
            &[json!("k"), json!(MARKER)]
        )
        .unwrap(),
        json!(true)
    );
    assert_eq!(
        dispatch(
            &store,
            &cfg,
            "alice",
            None,
            "storage_global_get",
            &[json!("k")]
        )
        .unwrap(),
        json!(MARKER)
    );
    assert_eq!(
        dispatch(
            &store,
            &cfg,
            "bob",
            None,
            "storage_global_get",
            &[json!("k")]
        )
        .unwrap(),
        Value::Null
    );
    assert_eq!(
        dispatch(&store, &cfg, "alice", None, "storage_global_keys", &[]).unwrap(),
        json!(["k"])
    );
    assert_eq!(
        dispatch(
            &store,
            &cfg,
            "alice",
            None,
            "storage_global_delete",
            &[json!("k")]
        )
        .unwrap(),
        json!(true)
    );
    assert_eq!(
        dispatch(
            &store,
            &cfg,
            "alice",
            None,
            "storage_global_delete",
            &[json!("k")]
        )
        .unwrap(),
        json!(false)
    );
    // Arity / types are TypeErrors and never write partially.
    for (name, args) in [
        ("storage_set", vec![json!("only")]),
        ("storage_global_set", vec![json!("k")]),
        ("storage_global_set", vec![json!("k"), json!(1), json!(2)]),
        ("storage_global_get", vec![]),
        ("storage_global_get", vec![json!(42)]),
        ("storage_global_get", vec![json!("k"), json!("extra")]),
        ("storage_global_keys", vec![json!("k")]),
        ("storage_global_delete", vec![json!("bad key")]),
    ] {
        let err = dispatch(&store, &cfg, "alice", Some(AUTO_A), name, &args).unwrap_err();
        assert_eq!(err.kind, "TypeError", "{name} {args:?}: {}", err.message);
    }
    assert!(store.kv_keys("alice", AUTO_A).unwrap().is_empty());
    assert!(store.kv_keys("alice", GLOBAL_NAMESPACE).unwrap().is_empty());
    // Disabled fails closed with the fixed message.
    let off = StorageConfig::default();
    let err = dispatch(
        &store,
        &off,
        "alice",
        Some(AUTO_A),
        "storage_set",
        &[json!("k"), json!(1)],
    )
    .unwrap_err();
    assert!(
        err.message.contains("storage is disabled"),
        "{}",
        err.message
    );
    let _ = std::fs::remove_dir_all(&dir);
}
