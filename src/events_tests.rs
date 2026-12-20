//! Unit tests for the per-owner event bus: isolation and replay, resync
//! detection, subscription caps, oversized payloads and concurrent
//! publishing. HTTP coverage lives in `tests/events_http.rs`.

use super::*;

/// Generous upper bound for an in-process channel send: a `recv` that
/// never returns would hang the suite, a timeout fails it instead.
const WAIT: Duration = Duration::from_secs(5);

#[test]
fn owner_isolation_and_replay() {
    let bus = EventBus::new();
    let seq1 = bus.publish("alice", "session.created", json!({"sessionId": "ses_1"}));
    bus.publish("bob", "session.created", json!({"sessionId": "ses_2"}));
    let sub = bus.subscribe("alice", Some(0));
    let first = sub.rx.recv_timeout(WAIT).unwrap();
    assert_eq!(first["seq"], seq1);
    assert_eq!(first["id"], format!("evt_{seq1}"));
    assert_eq!(first["type"], "session.created");
    // Bob's event is not replayed to Alice.
    assert!(sub.rx.recv_timeout(Duration::from_millis(50)).is_err());
    bus.publish("alice", "message.added", json!({"sessionId": "ses_1"}));
    let live = sub.rx.recv_timeout(WAIT).unwrap();
    assert_eq!(live["type"], "message.added");
}

#[test]
fn resync_required_when_since_older_than_ring() {
    let bus = EventBus::new();
    for _ in 0..(RING_CAP + 5) {
        bus.publish("alice", "session.updated", json!({}));
    }
    let sub = bus.subscribe("alice", Some(0));
    let first = sub.rx.recv_timeout(WAIT).unwrap();
    assert_eq!(first["type"], "resync_required");
}

#[test]
fn remove_owner_drops_history_and_live_subscribers() {
    let bus = EventBus::new();
    bus.publish("alice", "session.created", json!({"sessionId": "ses_1"}));
    let live = bus.subscribe("alice", None);
    bus.remove_owner("alice");
    // The live sender is gone: the stream ends instead of receiving a
    // later identity's events.
    assert!(matches!(
        live.rx.recv_timeout(WAIT),
        Err(mpsc::RecvTimeoutError::Disconnected)
    ));
    // No replay for a re-created name, and the sequence starts fresh.
    let replayed = bus.subscribe("alice", Some(0));
    assert!(replayed.rx.recv_timeout(Duration::from_millis(50)).is_err());
    assert_eq!(bus.publish("alice", "session.created", json!({})), 1);
}

#[test]
fn live_only_without_since() {
    let bus = EventBus::new();
    bus.publish("alice", "session.created", json!({}));
    let sub = bus.subscribe("alice", None);
    assert!(sub.rx.recv_timeout(Duration::from_millis(50)).is_err());
}

#[test]
fn since_zero_on_an_empty_ring_is_not_a_gap() {
    // Nothing was ever published, so `since=0` is a valid cursor (the
    // first event will be seq 1): no resync, just an idle live stream.
    let bus = EventBus::new();
    let sub = bus.subscribe("alice", Some(0));
    assert!(sub.rx.recv_timeout(Duration::from_millis(50)).is_err());
    bus.publish("alice", "session.created", json!({}));
    assert_eq!(sub.rx.recv_timeout(WAIT).unwrap()["seq"], 1);
}

#[test]
fn stale_since_after_restart_requests_resync() {
    // A fresh bus models the restart: its per-owner sequence starts over,
    // so a `since` from the previous process can never be replayed.
    let bus = EventBus::new();
    let sub = bus.subscribe("alice", Some(42));
    let first = sub.rx.recv_timeout(WAIT).unwrap();
    assert_eq!(first["type"], "resync_required");
}

#[test]
fn stale_since_above_next_seq_resyncs_even_with_a_non_empty_ring() {
    // The after_restart heuristic is checked before replay: a `since`
    // beyond everything this bus issued is a restart even though the ring
    // has entries to offer.
    let bus = EventBus::new();
    let last = bus.publish("alice", "session.created", json!({}));
    let sub = bus.subscribe("alice", Some(last + 41));
    let first = sub.rx.recv_timeout(WAIT).unwrap();
    assert_eq!(first["type"], "resync_required");
    // The resync envelope consumes a seq of its own (the ring is still
    // intact behind it), so a client reconnecting at the new seq resumes:
    // it is not treated as a restart again, replays nothing and goes live.
    assert_eq!(first["seq"], last + 1);
    let resumed = bus.subscribe("alice", Some(last + 1));
    assert!(resumed.rx.recv_timeout(Duration::from_millis(50)).is_err());
    bus.publish("alice", "session.updated", json!({}));
    assert_eq!(
        resumed.rx.recv_timeout(WAIT).unwrap()["type"],
        "session.updated"
    );
}

#[test]
fn since_at_the_latest_seq_resumes_without_resync() {
    let bus = EventBus::new();
    let seq = bus.publish("alice", "session.created", json!({}));
    let sub = bus.subscribe("alice", Some(seq));
    assert!(sub.rx.recv_timeout(Duration::from_millis(50)).is_err());
    bus.publish("alice", "session.updated", json!({}));
    assert_eq!(
        sub.rx.recv_timeout(WAIT).unwrap()["type"],
        "session.updated"
    );
}

#[test]
fn per_owner_rings_do_not_evict_each_other() {
    let bus = EventBus::new();
    bus.publish("bob", "session.created", json!({"sessionId": "b1"}));
    for _ in 0..(RING_CAP + 5) {
        bus.publish("alice", "message.added", json!({}));
    }
    let bob = bus.subscribe("bob", Some(0));
    let replayed = bob.rx.recv_timeout(WAIT).unwrap();
    assert_eq!(replayed["type"], "session.created");
    assert_eq!(replayed["data"]["sessionId"], "b1");
}

#[test]
fn dropped_subscriptions_are_removed_and_capped() {
    let bus = EventBus::new();
    {
        let _sub = bus.subscribe("alice", None);
        assert_eq!(lock(&bus.inner).subs.len(), 1);
    }
    assert!(lock(&bus.inner).subs.is_empty(), "drop must unregister");
    let mut subs = Vec::new();
    for _ in 0..MAX_SUBS_PER_OWNER {
        subs.push(bus.try_subscribe("alice", None).unwrap());
    }
    assert!(bus.try_subscribe("alice", None).is_err());
    // Another owner still has room.
    assert!(bus.try_subscribe("bob", None).is_ok());
    drop(subs);
    assert!(bus.try_subscribe("alice", None).is_ok());
}

#[test]
fn concurrent_publishers_share_one_consistent_ring_and_fan_out() {
    // The bus is one mutex around seq allocation, ring insert and fan-out:
    // many publishers at once must neither lose nor duplicate a seq, and
    // each owner's subscriber must still see its own events exactly once -
    // per-owner isolation holds under concurrency too.
    let bus = Arc::new(EventBus::new());
    let owners = ["alice", "bob"];
    let alice = bus.subscribe("alice", None);
    let bob = bus.subscribe("bob", None);
    let threads = 8;
    let per_thread = 20;
    assert_eq!(
        threads % owners.len(),
        0,
        "every owner needs the same thread count for the ring assertion"
    );
    let per_owner = threads / owners.len() * per_thread;
    assert!(
        per_owner < CHANNEL_CAP,
        "each subscriber must never overflow"
    );
    let handles: Vec<_> = (0..threads)
        .map(|thread| {
            let bus = bus.clone();
            let owner = owners[thread % owners.len()];
            std::thread::spawn(move || {
                for index in 0..per_thread {
                    bus.publish(
                        owner,
                        "session.updated",
                        json!({"index": index, "owner": owner}),
                    );
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("publisher thread");
    }
    let inner = lock(&bus.inner);
    for owner in owners {
        let ring = &inner.rings[owner];
        let seqs: Vec<u64> = ring.iter().map(|(seq, _)| *seq).collect();
        assert_eq!(
            seqs,
            (1..=per_owner as u64).collect::<Vec<_>>(),
            "{owner} ring"
        );
        for (seq, event) in ring {
            assert_eq!(event["seq"].as_u64(), Some(*seq));
            assert_eq!(event["id"], format!("evt_{seq}"));
        }
        assert_eq!(
            inner.next_seq.get(owner).copied(),
            Some(per_owner as u64),
            "{owner} sequence"
        );
    }
    drop(inner);
    for (owner, sub) in [("alice", alice), ("bob", bob)] {
        for expected in 1..=per_owner as u64 {
            let event = sub.rx.recv_timeout(WAIT).unwrap();
            assert_eq!(event["seq"].as_u64(), Some(expected), "{owner}");
            // The payload names its publisher: a swapped owner would be
            // caught even though every subscriber sees the same seq range.
            assert_eq!(event["data"]["owner"], owner, "{owner} owner swap");
        }
        // The other owner's events never leaked into this subscriber.
        assert!(
            sub.rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "{owner} received a foreign event"
        );
    }
}

#[test]
fn oversized_payload_is_replaced() {
    let bus = EventBus::new();
    let big = "x".repeat(MAX_EVENT_DATA_BYTES + 1);
    bus.publish("alice", "message.added", json!({"text": big}));
    let sub = bus.subscribe("alice", Some(0));
    let event = sub.rx.recv_timeout(WAIT).unwrap();
    assert_eq!(event["data"]["truncated"], true);
    assert!(!event.to_string().contains("xxxx"));
}
