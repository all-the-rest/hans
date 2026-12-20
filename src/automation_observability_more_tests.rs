//! Follow-up unit tests for automation observability (#124): event age
//! retention, key rotation, the counter-name limit and the independent
//! emission rate-limit bucket. Split from `automation_observability_tests.rs`
//! to keep both files small.

use super::*;

#[test]
fn event_age_retention_prunes_old_rows_on_write() {
    let (_path, store) = store();
    let events = Arc::new(EventBus::new());
    let config = ObservabilityConfig {
        event_max_per_automation: 1000,
        event_retention_days: 1,
        ..ObservabilityConfig::default()
    };
    let context = context(&store, &events, config, 1000);
    // A row older than the retention window, as if emitted 40 days ago.
    store
        .lock()
        .execute(
            "INSERT INTO automation_events
               (username, automation_id, run_index, kind, name, level, message, fields, created_at)
             VALUES ('alice', 'aut_observability_test', 1, 'event', 'old', NULL, NULL, NULL, ?1)",
            rusqlite::params![now_ms() - 40 * DAY_MS],
        )
        .unwrap();
    assert!(recorded(emit(&context, "event", json!(["fresh"]))));
    let rows = store
        .list_automation_events("alice", "aut_observability_test", 10, None, None, None)
        .unwrap();
    assert_eq!(rows.len(), 1, "the aged row is pruned on the next write");
    assert_eq!(rows[0].name, "fresh");
}

#[test]
fn emissions_after_delete_are_dropped_without_rows_or_bus_events() {
    let (_path, store) = store();
    let events = Arc::new(EventBus::new());
    let sub = events.subscribe("alice", None);
    let context = context(&store, &events, ObservabilityConfig::default(), 1000);
    // A run claimed before the delete is still executing: its later emissions
    // must not resurrect unreadable rows or publish phantom bus events.
    assert!(store
        .delete_automation("aut_observability_test", "alice")
        .unwrap());
    assert!(!recorded(emit(&context, "event", json!(["late"]))));
    assert!(!recorded(emit(&context, "counter", json!(["late"]))));
    assert!(store
        .list_automation_events("alice", "aut_observability_test", 10, None, None, None)
        .unwrap()
        .is_empty());
    assert!(store
        .automation_counter_totals("alice", "aut_observability_test")
        .unwrap()
        .is_empty());
    assert!(
        sub.rx.try_recv().is_err(),
        "no bus event for a deleted automation"
    );
}

#[test]
fn rekey_reencrypts_event_text_for_the_new_key() {
    let (path, store) = store();
    let events = Arc::new(EventBus::new());
    let context = context(&store, &events, ObservabilityConfig::default(), 1000);
    assert!(recorded(emit(
        &context,
        "log",
        json!(["info", format!("classified {MARKER}"), {"note": FIELD_MARKER}])
    )));
    let old = store.crypto().clone();
    let new = crate::crypto::Crypto::new([9u8; 32]);
    {
        let mut conn = store.lock();
        let tx = conn.transaction().unwrap();
        crate::automation_observability_store::rekey(&tx, &old, &new).unwrap();
        tx.commit().unwrap();
    }
    // The new key opens the rows; the old one no longer does.
    let reopened = Store::open_with_crypto(&path, new).unwrap();
    let rows = reopened
        .list_automation_events("alice", "aut_observability_test", 10, None, None, None)
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].message.as_deref().unwrap().contains(MARKER));
    assert_eq!(rows[0].fields["note"], FIELD_MARKER);
    assert!(store
        .list_automation_events("alice", "aut_observability_test", 10, None, None, None)
        .is_err());
}

#[test]
fn counter_name_limit_rejects_new_names_but_keeps_existing() {
    let (_path, store) = store();
    let events = Arc::new(EventBus::new());
    let config = ObservabilityConfig {
        counter_max_names: 2,
        counter_retention_days: 0,
        ..ObservabilityConfig::default()
    };
    let context = context(&store, &events, config, 1000);
    assert!(recorded(emit(&context, "counter", json!(["one"]))));
    assert!(recorded(emit(&context, "counter", json!(["two"]))));
    assert!(
        !recorded(emit(&context, "counter", json!(["three"]))),
        "a new name beyond the cap is dropped, never truncated"
    );
    assert!(
        recorded(emit(&context, "counter", json!(["one", 5]))),
        "an existing name keeps working at the cap"
    );
    let totals = store
        .automation_counter_totals("alice", "aut_observability_test")
        .unwrap();
    assert_eq!(totals.len(), 2);
    assert_eq!(
        totals
            .iter()
            .find(|counter| counter.name == "one")
            .unwrap()
            .total,
        6
    );
}

#[test]
fn the_redundant_counter_owner_index_is_dropped_on_existing_databases() {
    let (path, store) = store();
    // An older database still carries the index the schema no longer
    // creates; opening it again must drop it, not only fresh databases.
    // The historical DDL included `name` as a third column.
    store
        .lock()
        .execute(
            "CREATE INDEX automation_counters_owner_idx \
               ON automation_counters(username, automation_id, name)",
            [],
        )
        .unwrap();
    drop(store);
    let reopened = Store::open_with_crypto(&path, crate::crypto::Crypto::new([7u8; 32])).unwrap();
    let remaining: i64 = reopened
        .lock()
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master \
              WHERE type='index' AND name='automation_counters_owner_idx'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(remaining, 0, "the obsolete index is dropped on open");
}

#[test]
fn read_snapshots_are_consistent_and_gone_after_delete() {
    let (_path, store) = store();
    let events = Arc::new(EventBus::new());
    let context = context(&store, &events, ObservabilityConfig::default(), 1000);
    assert!(recorded(emit(
        &context,
        "counter",
        json!(["mail.decision"])
    )));
    assert!(recorded(emit(
        &context,
        "event",
        json!(["mail.classified"])
    )));
    let snapshot = store
        .automation_stats("alice", "aut_observability_test", true)
        .unwrap()
        .expect("owner automation exists");
    assert_eq!(snapshot.counters.len(), 1);
    assert_eq!(snapshot.summary.total, 1);
    assert!(!snapshot.counter_days.is_empty());
    let (rows, has_more) = store
        .automation_events_page("alice", "aut_observability_test", 1, None, None, None)
        .unwrap()
        .expect("owner automation exists");
    assert_eq!(rows.len(), 1);
    assert!(!has_more);
    // Foreign owner and deleted automation answer the same `None`.
    assert!(store
        .automation_stats("bob", "aut_observability_test", false)
        .unwrap()
        .is_none());
    assert!(store
        .automation_events_page("bob", "aut_observability_test", 10, None, None, None)
        .unwrap()
        .is_none());
    assert!(store
        .delete_automation("aut_observability_test", "alice")
        .unwrap());
    assert!(store
        .automation_stats("alice", "aut_observability_test", false)
        .unwrap()
        .is_none());
    assert!(store
        .automation_events_page("alice", "aut_observability_test", 10, None, None, None)
        .unwrap()
        .is_none());
}

#[test]
fn emissions_use_their_own_bucket_and_never_starve_tools() {
    let (_path, store) = store();
    let events = Arc::new(EventBus::new());
    let limiter = Arc::new(RateLimiter::new());
    let mut context = context(&store, &events, ObservabilityConfig::default(), 1);
    context.limiter = limiter.clone();
    assert!(recorded(emit(&context, "counter", json!(["first"]))));
    assert!(!recorded(emit(&context, "counter", json!(["second"]))));
    assert!(!recorded(emit(&context, "event", json!(["dropped"]))));
    // The emissions above exhausted only their own bucket: the shared tools
    // bucket still has its full capacity for a later shell/invoke_function.
    assert!(limiter
        .check("tools:alice", 1, 60_000, now_ms().max(0) as u64)
        .is_ok());
}
