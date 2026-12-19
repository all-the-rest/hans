//! In-memory per-owner event bus backing `GET /api/events`.
//!
//! Payloads carry ids, roles and statuses only — never message content,
//! titles of foreign sessions, MCP config or secrets. Public/shared readers
//! receive nothing about sessions shared with them on this bus (their turn
//! SSE remains their channel); only the session owner is routed events.
//! Nothing persists across a restart: sequence numbers reset and clients
//! resync via `?since=`/`Last-Event-ID`.
//! Restart detection is partial by design: `since` above the new generation's
//! next seq is treated as a restart and answered with `resync_required`, but a
//! stale `since` at or below it (inside the retained ring) looks exactly like a
//! valid cursor and silently continues into the new epoch. Envelope ids are `evt_<seq>`, so they repeat
//! across restarts: clients must reset their id/seq dedupe state per connection
//! generation instead of deduplicating across reconnects.
//!
//! The bus is a single-process, single-lock structure: sequence allocation,
//! ring insert, replay snapshot and subscriber registration all happen under
//! one lock hold, so no event is lost between replay and live delivery.
//! Payloads larger than [`MAX_EVENT_DATA_BYTES`] are replaced by a bounded
//! placeholder so a stray content payload can never bloat the ring.
//!
//! Reserved event types for later waves: `session.created|updated|deleted`,
//! `message.added{sessionId,messageId,role}`,
//! `run.started|finished|failed|interrupted{sessionId,...}`,
//! `automation.delivered{sessionId,automationId}`, `automation.run.finished{automationId,run,outcome,trigger,action,durationMs}`, `automation.event{automationId,name,run}`, `automation.counter{automationId,name,delta,total,run}`, `permission.asked|replied`, `permission.rule_allowed{sessionId,tool,ruleId,server?}`,
//! `form.asked|replied`, `queue.enqueued|delivered|cancelled`,
//! `attachment.attached|detached|replaced|control` (ids/status only, never
//! command arguments, results, capabilities, URLs or credentials),
//! `resync_required`.

use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

/// Maximum retained replay envelopes per owner (`docs/events.md`).
pub const RING_CAP: usize = 2048;
const CHANNEL_CAP: usize = 256;
/// Maximum live SSE subscriptions one owner may hold at once.
pub const MAX_SUBS_PER_OWNER: usize = 8;
/// Maximum serialized size of an event payload; larger payloads are replaced
/// by a placeholder (the event contract is ids/status metadata only).
const MAX_EVENT_DATA_BYTES: usize = 8192;

type Subscriber = (u64, String, mpsc::SyncSender<Arc<Value>>);
type RingEntry = (u64, Arc<Value>);

struct BusInner {
    subs: Vec<Subscriber>,
    /// Per-owner replay ring: one noisy owner cannot evict another's history.
    rings: BTreeMap<String, VecDeque<RingEntry>>,
    next_sub: u64,
    /// Per-owner monotonic sequence (default 0): one user's seq reveals
    /// no other user's event volume.
    next_seq: BTreeMap<String, u64>,
}

pub struct Subscription {
    pub rx: mpsc::Receiver<Arc<Value>>,
    id: u64,
    inner: Arc<Mutex<BusInner>>,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut inner = lock(&self.inner);
        inner.subs.retain(|(id, _, _)| *id != self.id);
    }
}

pub struct EventBus {
    inner: Arc<Mutex<BusInner>>,
}

fn lock(inner: &Mutex<BusInner>) -> std::sync::MutexGuard<'_, BusInner> {
    inner.lock().unwrap_or_else(|e| e.into_inner())
}

fn envelope(seq: u64, ty: &str, data: Value) -> Value {
    json!({
        "id": format!("evt_{seq}"),
        "seq": seq,
        "created": crate::db::now_ms(),
        "type": ty,
        "data": data,
    })
}

impl EventBus {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(BusInner {
                subs: Vec::new(),
                rings: BTreeMap::new(),
                next_sub: 1,
                next_seq: BTreeMap::new(),
            })),
        }
    }

    pub fn publish(&self, owner: &str, ty: &str, data: Value) -> u64 {
        let data = if serde_json::to_vec(&data)
            .map(|bytes| bytes.len())
            .unwrap_or(usize::MAX)
            > MAX_EVENT_DATA_BYTES
        {
            json!({"truncated": true, "reason": "event payload too large"})
        } else {
            data
        };
        let mut inner = lock(&self.inner);
        let seq = {
            let entry = inner.next_seq.entry(owner.to_string()).or_insert(0);
            *entry += 1;
            *entry
        };
        let event = Arc::new(envelope(seq, ty, data));
        {
            let ring = inner.rings.entry(owner.to_string()).or_default();
            ring.push_back((seq, event.clone()));
            while ring.len() > RING_CAP {
                ring.pop_front();
            }
        }
        inner.subs.retain(|(_, sub_owner, tx)| {
            if sub_owner != owner {
                return true;
            }
            // Full or disconnected subscribers are dropped, never blocked on.
            tx.try_send(event.clone()).is_ok()
        });
        seq
    }

    /// Subscribe with the per-owner concurrency cap enforced. `500`-style
    /// failure returns `Err`; the HTTP layer maps it to a rate-limited reply.
    pub fn try_subscribe(&self, owner: &str, since: Option<u64>) -> Result<Subscription, String> {
        let mut inner = lock(&self.inner);
        let live = inner
            .subs
            .iter()
            .filter(|(_, sub_owner, _)| sub_owner == owner)
            .count();
        if live >= MAX_SUBS_PER_OWNER {
            return Err("too many event subscriptions".to_string());
        }
        let mut pending: Vec<Arc<Value>> = Vec::new();
        let mut gap = false;
        if let Some(since) = since {
            // A client can never legitimately know a seq above the last one
            // this bus issued; it comes from before a restart, when the
            // per-owner sequence reset. An empty ring is exactly that case.
            let after_restart = since > inner.next_seq.get(owner).copied().unwrap_or(0);
            if let Some(ring) = inner.rings.get(owner).filter(|ring| !ring.is_empty()) {
                let oldest = ring.front().map(|(seq, _)| *seq).unwrap_or(0);
                gap = after_restart || since.saturating_add(1) < oldest;
                if !gap {
                    for (seq, event) in ring {
                        if *seq > since {
                            pending.push(event.clone());
                        }
                    }
                }
            } else {
                gap = after_restart;
            }
        }
        if gap {
            let seq = {
                let entry = inner.next_seq.entry(owner.to_string()).or_insert(0);
                *entry += 1;
                *entry
            };
            pending.push(Arc::new(envelope(seq, "resync_required", json!({}))));
        }
        let cap = CHANNEL_CAP.max(pending.len());
        let (tx, rx) = mpsc::sync_channel::<Arc<Value>>(cap);
        for event in pending {
            let _ = tx.try_send(event);
        }
        let id = inner.next_sub;
        inner.next_sub += 1;
        inner.subs.push((id, owner.to_string(), tx));
        Ok(Subscription {
            rx,
            id,
            inner: self.inner.clone(),
        })
    }

    pub fn subscribe(&self, owner: &str, since: Option<u64>) -> Subscription {
        self.try_subscribe(owner, since)
            .expect("event subscription limit reached")
    }

    /// Forget one owner on delete: the replay ring, its sequence and every
    /// live subscriber (dropping the senders ends those streams). A later
    /// account with the same name starts empty and cannot replay the old
    /// identity's events with `since=0`.
    pub fn remove_owner(&self, owner: &str) {
        let mut inner = lock(&self.inner);
        inner.rings.remove(owner);
        inner.next_seq.remove(owner);
        inner.subs.retain(|(_, sub_owner, _)| sub_owner != owner);
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

/// Housekeeping helper so HTTP handlers can wait without busy polling.
pub fn recv_timeout(
    sub: &Subscription,
    timeout: Duration,
) -> Result<Arc<Value>, mpsc::RecvTimeoutError> {
    sub.rx.recv_timeout(timeout)
}

#[cfg(test)]
mod tests {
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
        // one subscriber must still see every event exactly once.
        let bus = Arc::new(EventBus::new());
        let sub = bus.subscribe("alice", None);
        let threads = 8;
        let per_thread = 20;
        let total = threads * per_thread;
        assert!(total < CHANNEL_CAP, "the subscriber must never overflow");
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                let bus = bus.clone();
                std::thread::spawn(move || {
                    for index in 0..per_thread {
                        bus.publish("alice", "session.updated", json!({"index": index}));
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("publisher thread");
        }
        let inner = lock(&bus.inner);
        let ring = &inner.rings["alice"];
        let seqs: Vec<u64> = ring.iter().map(|(seq, _)| *seq).collect();
        assert_eq!(seqs, (1..=total as u64).collect::<Vec<_>>());
        for (seq, event) in ring {
            assert_eq!(event["seq"].as_u64(), Some(*seq));
            assert_eq!(event["id"], format!("evt_{seq}"));
        }
        assert_eq!(inner.next_seq.get("alice").copied(), Some(total as u64));
        drop(inner);
        for expected in 1..=total as u64 {
            let event = sub.rx.recv_timeout(WAIT).unwrap();
            assert_eq!(event["seq"].as_u64(), Some(expected));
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
}
