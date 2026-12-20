//! Unit tests for generic plugin state storage (`plugin_state.rs`).

use super::*;
use crate::crypto::Crypto;
use crate::db::{now_ms, Store};
use serde_json::json;

static TEMP_DB_COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn temp_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "hans-plugin-state-{name}-{}-{}-{}.sqlite",
        std::process::id(),
        now_ms(),
        TEMP_DB_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ))
}

fn store(name: &str) -> (Store, crate::db::Session) {
    let store = Store::open_with_crypto(&temp_path(name), Crypto::new([7u8; 32])).unwrap();
    let session = store.create_session("alice", "plugin test").unwrap();
    (store, session)
}

#[test]
fn round_trips_per_plugin_and_clear_deletes_only_that_row() {
    let (store, session) = store("roundtrip");
    assert_eq!(load(&store, "one", &session.id).unwrap(), None);
    save(&store, "one", &session.id, "alice", &json!({"count": 1})).unwrap();
    save(&store, "two", &session.id, "alice", &json!({"count": 2})).unwrap();
    assert_eq!(
        load(&store, "one", &session.id).unwrap(),
        Some(json!({"count": 1}))
    );
    clear(&store, "one", &session.id).unwrap();
    assert_eq!(load(&store, "one", &session.id).unwrap(), None);
    assert_eq!(
        load(&store, "two", &session.id).unwrap(),
        Some(json!({"count": 2}))
    );
}

#[test]
fn stamps_are_monotonic_and_oversized_state_is_rejected() {
    let (store, session) = store("bounded");
    let first = save(&store, "p", &session.id, "alice", &json!({"n": 1})).unwrap();
    let second = save(&store, "p", &session.id, "alice", &json!({"n": 2})).unwrap();
    assert!(second > first, "{second} must be later than {first}");
    let (value, stamp) = load_stamped(&store, "p", &session.id).unwrap().unwrap();
    assert_eq!(value, json!({"n": 2}));
    assert_eq!(stamp, second);

    let oversized = json!({ "blob": "x".repeat(MAX_PLUGIN_STATE_BYTES) });
    assert!(save(&store, "p", &session.id, "alice", &oversized).is_err());
    assert!(save_if_current(&store, "p", &session.id, "alice", &oversized, second).is_err());
    // A rejected write leaves the last valid state untouched.
    assert_eq!(
        load(&store, "p", &session.id).unwrap(),
        Some(json!({"n": 2}))
    );
}

#[test]
fn conditional_save_cannot_resurrect_a_cleared_or_newer_state() {
    let (store, session) = store("conditional");
    let expected = save(&store, "p", &session.id, "alice", &json!({"n": 1})).unwrap();
    clear(&store, "p", &session.id).unwrap();
    assert!(save_if_current(
        &store,
        "p",
        &session.id,
        "alice",
        &json!({"n": 9}),
        expected
    )
    .unwrap()
    .is_none());
    assert_eq!(load(&store, "p", &session.id).unwrap(), None);

    // A newer owner write also wins over a stale check result.
    let expected = save(&store, "p", &session.id, "alice", &json!({"n": 1})).unwrap();
    save(&store, "p", &session.id, "alice", &json!({"n": 2})).unwrap();
    assert!(save_if_current(
        &store,
        "p",
        &session.id,
        "alice",
        &json!({"n": 9}),
        expected
    )
    .unwrap()
    .is_none());
    assert_eq!(
        load(&store, "p", &session.id).unwrap(),
        Some(json!({"n": 2}))
    );
}

#[test]
fn clear_then_save_never_reuses_a_stamp() {
    let (store, session) = store("tombstone");
    let first = save(&store, "p", &session.id, "alice", &json!({"n": 1})).unwrap();
    clear(&store, "p", &session.id).unwrap();
    let second = save(&store, "p", &session.id, "alice", &json!({"n": 2})).unwrap();
    assert!(
        second > first,
        "the tombstone keeps the stamp monotonic across clear"
    );

    // A check result computed before the clear cannot resurrect the old row.
    clear(&store, "p", &session.id).unwrap();
    assert!(
        save_if_current(&store, "p", &session.id, "alice", &json!({"n": 9}), second)
            .unwrap()
            .is_none()
    );
    assert_eq!(load(&store, "p", &session.id).unwrap(), None);
}

#[test]
fn corrupt_or_foreign_owner_rows_are_hard_errors() {
    let (store, session) = store("corrupt");
    let sealed = store
        .crypto()
        .encrypt_ns("alice", &namespace(&session.id, "p"), "{not json")
        .unwrap();
    store
        .connection()
        .execute(
            "INSERT INTO session_plugin_state (session_id, plugin, owner, state, updated_at)
             VALUES (?1, 'p', 'alice', ?2, 1)",
            params![session.id, sealed],
        )
        .unwrap();
    assert!(load(&store, "p", &session.id).is_err());

    // A row copied to another owner no longer decrypts: the owner is AAD.
    let sealed = store
        .crypto()
        .encrypt_ns("alice", &namespace(&session.id, "q"), "{\"ok\":true}")
        .unwrap();
    store
        .connection()
        .execute(
            "INSERT INTO session_plugin_state (session_id, plugin, owner, state, updated_at)
             VALUES (?1, 'q', 'bob', ?2, 1)",
            params![session.id, sealed],
        )
        .unwrap();
    assert!(load(&store, "q", &session.id).is_err());

    // Writes and clears are owner-checked too, not only reads.
    assert!(save(&store, "r", &session.id, "bob", &json!({})).is_err());
    assert!(clear(&store, "q", &session.id).is_err());

    // A write never silently takes over a foreign-owner row (UPSERT).
    let foreign_stamp: i64 = store
        .connection()
        .query_row(
            "SELECT updated_at FROM session_plugin_state WHERE session_id = ?1 AND plugin = 'q'",
            params![session.id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(save(&store, "q", &session.id, "alice", &json!({"stolen": true})).is_err());
    assert!(save_if_current(
        &store,
        "q",
        &session.id,
        "alice",
        &json!({"stolen": true}),
        foreign_stamp
    )
    .is_err());
    let owner: String = store
        .connection()
        .query_row(
            "SELECT owner FROM session_plugin_state WHERE session_id = ?1 AND plugin = 'q'",
            params![session.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(owner, "bob", "the foreign row is unchanged");

    // The UPSERT must not take over the foreign row: save and CAS reject it
    // exactly like load and clear, and the row keeps its owner.
    assert!(save(&store, "q", &session.id, "alice", &json!({"ok": false})).is_err());
    assert!(save_if_current(&store, "q", &session.id, "alice", &json!({"ok": false}), 1).is_err());
    let owner: String = store
        .connection()
        .query_row(
            "SELECT owner FROM session_plugin_state WHERE session_id = ?1 AND plugin = 'q'",
            params![session.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(owner, "bob");
}

#[test]
fn plaintext_rows_are_rejected_when_encryption_is_enabled() {
    let (store, session) = store("plaintext");
    // A database writer could forge state (including a verification command)
    // by storing plaintext JSON in an encrypted database.
    store
        .connection()
        .execute(
            "INSERT INTO session_plugin_state (session_id, plugin, owner, state, updated_at)
             VALUES (?1, 'goal', 'alice', ?2, 1)",
            params![
                session.id,
                json!({"status": "verified", "verify": "true"}).to_string()
            ],
        )
        .unwrap();
    let error = load(&store, "goal", &session.id).unwrap_err();
    assert!(error.contains("not encrypted"), "{error}");

    // Rekey reads through the same helper: it must refuse, never reseal.
    let next = Crypto::new([9u8; 32]);
    let old = store.crypto().clone();
    assert!(store.rekey(&old, &next).is_err());
}

#[test]
fn rekey_rotates_every_plugin_row() {
    let path = temp_path("rekey");
    let old = Crypto::new([7u8; 32]);
    let new = Crypto::new([9u8; 32]);
    let store = Store::open_with_crypto(&path, old.clone()).unwrap();
    let session = store.create_session("alice", "plugin rekey").unwrap();
    save(&store, "p", &session.id, "alice", &json!({"kept": true})).unwrap();
    save(&store, "q", &session.id, "alice", &json!([1, 2, 3])).unwrap();
    store.rekey(&old, &new).unwrap();
    let reopened = Store::open_with_crypto(&path, new).unwrap();
    assert_eq!(
        load(&reopened, "p", &session.id).unwrap(),
        Some(json!({"kept": true}))
    );
    assert_eq!(
        load(&reopened, "q", &session.id).unwrap(),
        Some(json!([1, 2, 3]))
    );
    let _ = std::fs::remove_file(path);
}
