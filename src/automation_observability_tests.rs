//! Unit tests for automation observability (#120): host dispatch, sealing,
//! counter aggregation, pruning, rate limiting and bus payloads. HTTP and
//! runtime coverage lives in `tests/automations_http.rs`.

use crate::automation_observability::{
    observability_call, ObservabilityConfig, ObservabilityContext,
};
use crate::automation_observability_store::{CounterDay, WriteOutcome, DAY_MS};
use crate::automation_store::NewAutomation;
use crate::db::{now_ms, Store};
use crate::events::EventBus;
use crate::ratelimit::RateLimiter;
use psychoscript::HostValue;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

const MARKER: &str = "MARKER-SECRET-TEXT-xyz";
const FIELD_MARKER: &str = "FIELD-SECRET-MARKER-120";
static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn store() -> (PathBuf, Arc<Store>) {
    let path = std::env::temp_dir().join(format!(
        "hans-observability-unit-{}-{}-{}",
        std::process::id(),
        now_ms(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let store =
        Arc::new(Store::open_with_crypto(&path, crate::crypto::Crypto::new([7u8; 32])).unwrap());
    // Writes re-check the owner row inside their transaction (emit-after-delete
    // guard), so the fixtures these unit tests emit for must exist. Go through
    // the store API instead of raw SQL so the tests do not re-couple to the
    // automations table shape.
    for (id, owner) in [("aut_observability_test", "alice"), ("aut_other", "alice")] {
        store
            .insert_automation(NewAutomation {
                id: id.to_string(),
                username: owner,
                session_id: "ses_observability",
                name: "observability fixture",
                trigger: &json!({"type": "every", "seconds": 3600}),
                action: &json!({"type": "code", "source": "return {};"}),
                tz: "UTC",
                next_due_at: 0,
                expires_at: None,
                args: &json!({}),
            })
            .unwrap();
    }
    (path, store)
}

fn context(
    store: &Arc<Store>,
    events: &Arc<EventBus>,
    config: ObservabilityConfig,
    calls_per_minute: u32,
) -> ObservabilityContext {
    ObservabilityContext {
        store: store.clone(),
        events: events.clone(),
        username: "alice".to_string(),
        automation_id: "aut_observability_test".to_string(),
        run_index: 7,
        config,
        limiter: Arc::new(RateLimiter::new()),
        tool_calls_per_minute: calls_per_minute,
        cancel: Arc::new(AtomicBool::new(false)),
    }
}

fn args(values: Value) -> Vec<HostValue> {
    values
        .as_array()
        .expect("array literal")
        .iter()
        .map(HostValue::from_json)
        .collect()
}

fn emit(context: &ObservabilityContext, name: &str, values: Value) -> HostValue {
    observability_call(context, name, args(values)).expect("emission dispatch")
}

fn recorded(value: HostValue) -> bool {
    value
        .to_json()
        .and_then(|json| json.as_bool())
        .unwrap_or(false)
}

#[test]
fn emissions_are_sealed_aggregated_and_published() {
    let (path, store) = store();
    let events = Arc::new(EventBus::new());
    let sub = events.subscribe("alice", None);
    let context = context(&store, &events, ObservabilityConfig::default(), 1000);

    assert!(recorded(emit(
        &context,
        "counter",
        json!(["mail.decision"])
    )));
    assert!(recorded(emit(
        &context,
        "counter",
        json!(["mail.decision", 2])
    )));
    assert!(recorded(emit(
        &context,
        "event",
        json!(["mail.classified", {"decision": "spam", "score": 0.5, "note": FIELD_MARKER}])
    )));
    assert!(recorded(emit(
        &context,
        "log",
        json!(["info", format!("classified {MARKER}"), {"decision": "spam"}])
    )));

    let totals = store
        .automation_counter_totals("alice", "aut_observability_test")
        .unwrap();
    assert_eq!(totals.len(), 1);
    assert_eq!(totals[0].name, "mail.decision");
    assert_eq!(totals[0].total, 3);

    let summary = store
        .automation_event_summary("alice", "aut_observability_test", true)
        .unwrap();
    assert_eq!(summary.total, 2);
    assert_eq!(
        summary.by_name,
        vec![
            ("log".to_string(), "info".to_string(), 1),
            ("event".to_string(), "mail.classified".to_string(), 1),
        ]
    );
    assert_eq!(summary.by_day.len(), 1);

    let rows = store
        .list_automation_events("alice", "aut_observability_test", 10, None, None, None)
        .unwrap();
    assert_eq!(rows.len(), 2);
    let log = rows.iter().find(|row| row.kind == "log").unwrap();
    assert_eq!(log.level.as_deref(), Some("info"));
    assert!(log.message.as_deref().unwrap().contains(MARKER));
    assert_eq!(log.fields["decision"], "spam");
    assert_eq!(log.run_index, Some(7));
    let event = rows.iter().find(|row| row.kind == "event").unwrap();
    assert_eq!(event.fields["score"], 0.5);
    assert_eq!(event.fields["note"], FIELD_MARKER);

    // Free text never reaches the database file in plaintext (main file and
    // any journal/WAL sibling) - neither log messages nor field values.
    // Names are metadata and stay plaintext.
    for suffix in ["", "-wal", "-journal"] {
        let candidate = PathBuf::from(format!("{}{suffix}", path.display()));
        if let Ok(bytes) = std::fs::read(&candidate) {
            let text = String::from_utf8_lossy(&bytes);
            assert!(
                !text.contains(MARKER),
                "log plaintext leaked into {candidate:?}"
            );
            assert!(
                !text.contains(FIELD_MARKER),
                "field plaintext leaked into {candidate:?}"
            );
        }
    }

    // Owner-routed live updates: counters carry the aggregate, events carry
    // ids/names only, no free text.
    let mut kinds = Vec::new();
    while let Ok(bus_event) = sub.rx.try_recv() {
        kinds.push(bus_event["type"].as_str().unwrap_or("").to_string());
        assert!(!bus_event.to_string().contains(MARKER));
        if bus_event["type"] == "automation.counter" {
            assert_eq!(bus_event["data"]["automationId"], "aut_observability_test");
            assert_eq!(bus_event["data"]["name"], "mail.decision");
            assert_eq!(bus_event["data"]["run"], 7);
        }
    }
    assert_eq!(
        kinds,
        vec![
            "automation.counter".to_string(),
            "automation.counter".to_string(),
            "automation.event".to_string(),
        ]
    );
    let totals = store
        .automation_counter_totals("alice", "aut_observability_test")
        .unwrap();
    assert_eq!(totals[0].total, 3);
}

#[test]
fn event_pruning_and_counter_saturation_keep_counters() {
    let (_path, store) = store();
    let events = Arc::new(EventBus::new());
    let config = ObservabilityConfig {
        event_max_per_automation: 2,
        event_retention_days: 0,
        counter_retention_days: 0,
        ..ObservabilityConfig::default()
    };
    let context = context(&store, &events, config, 1000);
    assert!(recorded(emit(&context, "counter", json!(["kept", 5]))));
    for index in 0..3 {
        assert!(recorded(emit(
            &context,
            "event",
            json!([format!("e{index}")])
        )));
    }
    let rows = store
        .list_automation_events("alice", "aut_observability_test", 10, None, None, None)
        .unwrap();
    assert_eq!(rows.len(), 2, "hard cap prunes the oldest event");
    assert_eq!(rows[0].name, "e2");
    let totals = store
        .automation_counter_totals("alice", "aut_observability_test")
        .unwrap();
    assert_eq!(totals[0].total, 5, "event pruning never touches counters");

    // Counter day rows prune by their own retention window; an oversized
    // aggregate saturates instead of overflowing.
    let old_day = (now_ms().div_euclid(DAY_MS) - 400) * DAY_MS;
    store
        .lock()
        .execute(
            "INSERT INTO automation_counters \
               (username, automation_id, name, day_start, total, updated_at) \
             VALUES ('alice', 'aut_observability_test', 'kept', ?1, 9, ?2)",
            rusqlite::params![old_day, now_ms()],
        )
        .unwrap();
    let sub = events.subscribe("alice", None);
    let pruned = context_with_retention(&store, &events, 365);
    assert!(recorded(emit(&pruned, "counter", json!(["kept", 1]))));
    let days: Vec<CounterDay> = store
        .automation_counter_days("alice", "aut_observability_test")
        .unwrap();
    assert!(days.iter().all(|row| row.day_start > old_day));
    // The value published on the bus (and returned by the store) is summed
    // after the prune, so it matches `/stats` - the old day row's 9 is gone.
    let mut published = None;
    while let Ok(bus_event) = sub.rx.try_recv() {
        if bus_event["type"] == "automation.counter" {
            published = bus_event["data"]["total"].as_i64();
        }
    }
    assert_eq!(
        published,
        Some(6),
        "published counter total is computed after the retention prune"
    );

    // The aggregate saturates at MAX_COUNTER_TOTAL instead of overflowing.
    let kept = store
        .automation_counter_totals("alice", "aut_observability_test")
        .unwrap()[0]
        .total;
    let day_start = now_ms().div_euclid(DAY_MS) * DAY_MS;
    store
        .lock()
        .execute(
            "UPDATE automation_counters SET total=?1 \
              WHERE username='alice' AND automation_id='aut_observability_test' \
                AND name='kept' AND day_start=?2",
            rusqlite::params![
                crate::automation_observability_store::MAX_COUNTER_TOTAL - kept,
                day_start
            ],
        )
        .unwrap();
    let saturated = context_with_retention(&store, &events, 0);
    assert!(recorded(emit(
        &saturated,
        "counter",
        json!(["kept", 1_000_000])
    )));
    let total = store
        .automation_counter_totals("alice", "aut_observability_test")
        .unwrap()[0]
        .total;
    assert_eq!(
        total,
        crate::automation_observability_store::MAX_COUNTER_TOTAL,
        "aggregates saturate instead of overflowing"
    );
}

fn context_with_retention(
    store: &Arc<Store>,
    events: &Arc<EventBus>,
    counter_retention_days: u32,
) -> ObservabilityContext {
    context(
        store,
        events,
        ObservabilityConfig {
            counter_retention_days,
            ..ObservabilityConfig::default()
        },
        1000,
    )
}

#[test]
fn rate_limited_emissions_are_dropped_never_raised() {
    let (_path, store) = store();
    let events = Arc::new(EventBus::new());
    let context = context(&store, &events, ObservabilityConfig::default(), 1);
    assert!(recorded(emit(&context, "counter", json!(["limited"]))));
    assert!(!recorded(emit(&context, "counter", json!(["limited"]))));
    assert!(!recorded(emit(&context, "event", json!(["dropped"]))));
    let totals = store
        .automation_counter_totals("alice", "aut_observability_test")
        .unwrap();
    assert_eq!(totals[0].total, 1, "the dropped increment never applied");
    let rows = store
        .list_automation_events("alice", "aut_observability_test", 10, None, None, None)
        .unwrap();
    assert!(rows.is_empty());
}

#[test]
fn disabled_feature_and_invalid_arguments_are_clear_errors() {
    let (_path, store) = store();
    let events = Arc::new(EventBus::new());
    let disabled = context(
        &store,
        &events,
        ObservabilityConfig {
            enabled: false,
            ..ObservabilityConfig::default()
        },
        1000,
    );
    let failure = observability_call(&disabled, "counter", args(json!(["x"]))).unwrap_err();
    assert!(format!("{failure:?}").contains("observability is disabled"));

    let context = context(&store, &events, ObservabilityConfig::default(), 1000);
    for (name, values) in [
        ("counter", json!([])),
        ("counter", json!(["has space"])),
        ("counter", json!(["x", 0])),
        ("counter", json!(["x", "1"])),
        ("event", json!(["ok", {"nested": {"x": 1}}])),
        ("event", json!(["ok", {"none": null}])),
        ("log", json!(["loud", "message"])),
        ("log", json!(["info", ""])),
        ("log", json!(["info", "message", [1]])),
        ("nope", json!([])),
    ] {
        let error = observability_call(&context, name, args(values.clone())).unwrap_err();
        assert!(
            format!("{error:?}").contains("TypeError"),
            "{name} {values} must be a TypeError"
        );
    }
    let rows = store
        .list_automation_events("alice", "aut_observability_test", 10, None, None, None)
        .unwrap();
    assert!(rows.is_empty(), "invalid arguments persist nothing");
}

#[test]
fn owner_scope_and_filters_isolate_events() {
    let (_path, store) = store();
    let events = Arc::new(EventBus::new());
    let context = context(&store, &events, ObservabilityConfig::default(), 1000);
    assert!(recorded(emit(&context, "event", json!(["one", {"n": 1}]))));
    assert!(recorded(emit(&context, "event", json!(["two"]))));
    assert!(recorded(emit(&context, "log", json!(["warn", "careful"]))));
    let filtered = store
        .list_automation_events(
            "alice",
            "aut_observability_test",
            10,
            Some("event"),
            Some("one"),
            None,
        )
        .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].name, "one");
    let newest = store
        .list_automation_events("alice", "aut_observability_test", 10, None, None, None)
        .unwrap()[0]
        .id;
    let paged = store
        .list_automation_events(
            "alice",
            "aut_observability_test",
            10,
            None,
            None,
            Some(newest),
        )
        .unwrap();
    assert_eq!(paged.len(), 2, "before is an exclusive id cursor");
    // Another owner sees nothing.
    assert!(store
        .list_automation_events("bob", "aut_observability_test", 10, None, None, None)
        .unwrap()
        .is_empty());
    assert!(store
        .automation_counter_totals("bob", "aut_observability_test")
        .unwrap()
        .is_empty());
    // The same name in another automation is a separate counter.
    assert!(matches!(
        store
            .increment_automation_counter("alice", "aut_other", "one", 5, 200, 0)
            .unwrap(),
        WriteOutcome::Written(_)
    ));
    let other = store
        .automation_counter_totals("alice", "aut_other")
        .unwrap();
    assert_eq!(other.len(), 1);
    assert_eq!(other[0].total, 5);
    assert!(store
        .automation_counter_totals("alice", "aut_observability_test")
        .unwrap()
        .iter()
        .all(|counter| counter.name != "one"));
}

#[path = "automation_observability_more_tests.rs"]
mod more;
