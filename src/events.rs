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
//! Payloads larger than `MAX_EVENT_DATA_BYTES` are replaced by a bounded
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
/// Bounded live channel per subscription (`docs/events.md`): a slow consumer
/// is dropped instead of blocking the bus.
pub(crate) const CHANNEL_CAP: usize = 256;
/// Maximum live SSE subscriptions one owner may hold at once.
pub const MAX_SUBS_PER_OWNER: usize = 8;
/// Maximum serialized size of an event payload (`docs/events.md`); larger
/// payloads are replaced by a placeholder (the event contract is ids/status
/// metadata only).
pub(crate) const MAX_EVENT_DATA_BYTES: usize = 8192;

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
#[path = "events_tests.rs"]
mod tests;
