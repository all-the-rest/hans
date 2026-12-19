//! Owner-only exclusive browser control / takeover (#92).
//!
//! The lease lives only in memory: a restart resets every session to `agent`.
//! While `control == "owner"`, agent and subagent driving attempts fail
//! server-side with a fixed conflict. `release` is immediate. When the owning
//! attachment disconnects or is replaced, a documented 30 s grace begins and
//! the lazy check on the next access returns control to `agent` (no silent
//! immediate auto-return). Events carry ids/status only, never page data.

use crate::events::EventBus;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

pub const CONTROL_GRACE_MS: i64 = 30_000;
pub const BROWSER_CONTROL_CONFLICT: &str = "browser control conflict: the owner holds control";
pub const BROWSER_CONTROL_DENIED: &str = "browser control is owner-only";

type Key = (String, String);
type ActiveCheck = dyn Fn(&str, &str, &str) -> bool + Send + Sync;
/// `(owner, session) -> parent session id`, resolved from the store without
/// holding the control lock (no lock nesting with SQLite).
type ParentCheck = dyn Fn(&str, &str) -> Option<String> + Send + Sync;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlState {
    Agent,
    Owner,
}

impl ControlState {
    pub fn as_str(self) -> &'static str {
        match self {
            ControlState::Agent => "agent",
            ControlState::Owner => "owner",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlRole {
    Owner,
    Agent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlError {
    Conflict,
    Forbidden,
    Stale,
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ControlError::Conflict => write!(f, "{BROWSER_CONTROL_CONFLICT}"),
            ControlError::Forbidden => write!(f, "{BROWSER_CONTROL_DENIED}"),
            ControlError::Stale => write!(f, "browser attachment is no longer active"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlView {
    pub control: ControlState,
    pub lease_expires_at: Option<i64>,
    pub updated_at: i64,
}

impl ControlView {
    pub fn to_json(&self) -> Value {
        json!({
            "control": self.control.as_str(),
            "leaseExpiresAt": self.lease_expires_at,
            "updatedAt": self.updated_at,
        })
    }
}

#[derive(Clone, Debug)]
struct Record {
    state: ControlState,
    attachment_id: String,
    lease_expires_at: Option<i64>,
    updated_at: i64,
}

struct Inner {
    records: BTreeMap<Key, Record>,
}

pub struct BrowserControl {
    inner: Mutex<Inner>,
    events: Arc<EventBus>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    attachment_active: Arc<ActiveCheck>,
    parent: Arc<ParentCheck>,
}

impl BrowserControl {
    /// Production wiring: the active attachment check is the #89 registry,
    /// scoped to the authenticated owner/session and surface `browser`.
    pub fn new(
        events: Arc<EventBus>,
        attachments: Arc<crate::attachment::AttachmentRegistry>,
        store: Arc<crate::db::Store>,
    ) -> Self {
        Self::with_active(
            events,
            Arc::new(crate::db::now_ms),
            Arc::new(move |owner, session, attachment_id| {
                attachments
                    .require_attachment(owner, session, "browser")
                    .is_ok_and(|active| active.id == attachment_id && active.connected)
            }),
            Arc::new(move |owner, session| {
                store
                    .get_session(session, owner)
                    .ok()
                    .flatten()
                    .and_then(|entry| entry.parent_id)
            }),
        )
    }

    /// Test seam: injectable clock and attachment liveness, so the 30 s
    /// grace and replacement handling are deterministic without waiting.
    #[doc(hidden)]
    pub fn with_active(
        events: Arc<EventBus>,
        clock: Arc<dyn Fn() -> i64 + Send + Sync>,
        attachment_active: Arc<ActiveCheck>,
        parent: Arc<ParentCheck>,
    ) -> Self {
        Self {
            inner: Mutex::new(Inner {
                records: BTreeMap::new(),
            }),
            events,
            clock,
            attachment_active,
            parent,
        }
    }

    fn now(&self) -> i64 {
        (self.clock)()
    }

    fn publish(&self, owner: &str, session_id: &str, record: &Record, status: &str) {
        self.events.publish(
            owner,
            "browser.control",
            json!({
                "sessionId": session_id,
                "control": record.state.as_str(),
                "status": status,
                "attachmentId": record.attachment_id,
                "leaseExpiresAt": record.lease_expires_at,
            }),
        );
    }

    /// Owner-scoped for HTTP reads: a foreign session id has no record and
    /// the handler performs the owner check before calling this.
    pub fn view(&self, owner: &str, session_id: &str) -> ControlView {
        let now = self.now();
        let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        let key = (owner.to_string(), session_id.to_string());
        let Some(record) = inner.records.get_mut(&key) else {
            return ControlView {
                control: ControlState::Agent,
                lease_expires_at: None,
                updated_at: now,
            };
        };
        self.resolve_locked(&key, session_id, record, now);
        ControlView {
            control: record.state,
            lease_expires_at: record.lease_expires_at,
            updated_at: record.updated_at,
        }
    }

    /// Expire a started grace or detect a lost/replaced attachment. Called
    /// with `inner` held and no other component lock held in reverse order.
    fn resolve_locked(&self, key: &Key, session_id: &str, record: &mut Record, now: i64) {
        if record.state != ControlState::Owner {
            return;
        }
        if let Some(expires) = record.lease_expires_at {
            if now >= expires {
                record.state = ControlState::Agent;
                record.lease_expires_at = None;
                record.updated_at = now;
                let snapshot = record.clone();
                self.publish(&key.0, session_id, &snapshot, "released");
            }
        } else if !(self.attachment_active)(&key.0, &key.1, &record.attachment_id) {
            record.lease_expires_at = Some(now.saturating_add(CONTROL_GRACE_MS));
            record.updated_at = now;
            let snapshot = record.clone();
            self.publish(&key.0, session_id, &snapshot, "grace");
        }
    }

    /// Owner-only transition into exclusive control for one session. The
    /// lease (like the session's browser context) is per session, while the
    /// browser profile and process are shared per owner (#105): the per-owner
    /// drive lock serializes CDP use, so two sessions of the same owner can
    /// each hold an `Owner` lease without racing on the one browser. Agent
    /// gating is owner-wide ([`Self::authorize_agent`]): any active owner
    /// lease blocks agents in all of that owner's sessions. `plan` never gains
    /// a lease, and an inactive/replaced attachment cannot take over.
    pub fn takeover(
        &self,
        owner: &str,
        session_id: &str,
        attachment_id: &str,
        agent: &str,
    ) -> Result<ControlView, ControlError> {
        if agent == "plan" {
            return Err(ControlError::Forbidden);
        }
        if !(self.attachment_active)(owner, session_id, attachment_id) {
            return Err(ControlError::Forbidden);
        }
        let now = self.now();
        let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        inner.records.insert(
            (owner.to_string(), session_id.to_string()),
            Record {
                state: ControlState::Owner,
                attachment_id: attachment_id.to_string(),
                lease_expires_at: None,
                updated_at: now,
            },
        );
        let record = inner
            .records
            .get(&(owner.to_string(), session_id.to_string()))
            .unwrap();
        self.publish(owner, session_id, record, "taken-over");
        Ok(ControlView {
            control: ControlState::Owner,
            lease_expires_at: None,
            updated_at: now,
        })
    }

    /// Explicit return to agent, immediate and evented.
    pub fn release(&self, owner: &str, session_id: &str) -> ControlView {
        let now = self.now();
        let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        let key = (owner.to_string(), session_id.to_string());
        let record = inner.records.entry(key).or_insert(Record {
            state: ControlState::Agent,
            attachment_id: String::new(),
            lease_expires_at: None,
            updated_at: now,
        });
        record.state = ControlState::Agent;
        record.lease_expires_at = None;
        record.updated_at = now;
        let snapshot = record.clone();
        self.publish(owner, session_id, &snapshot, "released");
        ControlView {
            control: ControlState::Agent,
            lease_expires_at: None,
            updated_at: now,
        }
    }

    /// Agent/subagent driving gate. Every chat and Code Mode `browser_*`
    /// call passes this; the conflict is fixed and cannot be overridden by
    /// the model or by a client header. Since #105 there is one browser per
    /// owner, so an active takeover by the owner blocks agents in *all* of
    /// that owner's sessions, not only the leased one. Owner leases stay per
    /// session (contexts are per session and the drive lock serializes the
    /// shared browser); only this agent gate is owner-wide.
    pub fn authorize_agent(&self, owner: &str, session_id: &str) -> Result<(), ControlError> {
        self.authorize_agent_with(owner, session_id, None)
    }

    /// Frame-pump variant of [`Self::authorize_agent`]: a lease held by
    /// exactly this attachment does not freeze the owner's own live view,
    /// while every other active owner lease (sibling session or replaced
    /// attachment) still does. Headless agent calls use the strict variant.
    pub fn authorize_frame_pump(
        &self,
        owner: &str,
        session_id: &str,
        attachment_id: &str,
    ) -> Result<(), ControlError> {
        self.authorize_agent_with(owner, session_id, Some(attachment_id))
    }

    fn authorize_agent_with(
        &self,
        owner: &str,
        session_id: &str,
        lease_holder: Option<&str>,
    ) -> Result<(), ControlError> {
        // A subagent uses its own child session id, so resolve the ancestor
        // chain first. `parent` reads the store, which must never run under
        // the control lock (no lock nesting with SQLite).
        let mut chain = Vec::new();
        let mut current = session_id.to_string();
        let mut visited = std::collections::BTreeSet::new();
        while visited.insert(current.clone()) {
            chain.push(current.clone());
            let Some(parent) = (self.parent)(owner, &current) else {
                break;
            };
            current = parent;
        }
        // One lock hold decides the whole gate: the owner-wide set and the
        // ancestor chain are checked against the same state, so a takeover
        // can no longer slip in between a snapshot and a re-lock.
        let now = self.now();
        let own_lease = |key: &Key, record: &Record| {
            lease_holder.is_some_and(|attachment| {
                key.0 == owner && key.1 == session_id && record.attachment_id == attachment
            })
        };
        let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        let owner_keys: Vec<Key> = inner
            .records
            .keys()
            .filter(|(record_owner, _)| record_owner == owner)
            .cloned()
            .collect();
        for key in owner_keys {
            let session = key.1.clone();
            let Some(record) = inner.records.get_mut(&key) else {
                continue;
            };
            self.resolve_locked(&key, &session, record, now);
            if record.state == ControlState::Owner && !own_lease(&key, record) {
                return Err(ControlError::Conflict);
            }
        }
        for session in chain {
            let key = (owner.to_string(), session.clone());
            let Some(record) = inner.records.get_mut(&key) else {
                continue;
            };
            self.resolve_locked(&key, &session, record, now);
            if record.state == ControlState::Owner && !own_lease(&key, record) {
                return Err(ControlError::Conflict);
            }
        }
        Ok(())
    }

    /// Owner action gate: while the owner holds the lease, the attachment id
    /// must still be the one that took control (no stale/replaced token).
    pub fn authorize_owner(
        &self,
        owner: &str,
        session_id: &str,
        attachment_id: &str,
    ) -> Result<(), ControlError> {
        let now = self.now();
        let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        let key = (owner.to_string(), session_id.to_string());
        let Some(record) = inner.records.get_mut(&key) else {
            return Ok(());
        };
        self.resolve_locked(&key, session_id, record, now);
        if record.state == ControlState::Owner && record.attachment_id != attachment_id {
            return Err(ControlError::Stale);
        }
        Ok(())
    }

    /// Mark a known disconnect/replacement. The lease is not returned
    /// immediately; the documented 30 s grace starts here.
    pub fn note_lost(&self, owner: &str, session_id: &str, attachment_id: &str) {
        let now = self.now();
        let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        let key = (owner.to_string(), session_id.to_string());
        if let Some(record) = inner.records.get_mut(&key) {
            if record.state == ControlState::Owner
                && record.attachment_id == attachment_id
                && record.lease_expires_at.is_none()
            {
                record.lease_expires_at = Some(now.saturating_add(CONTROL_GRACE_MS));
                record.updated_at = now;
                let snapshot = record.clone();
                self.publish(&key.0, session_id, &snapshot, "grace");
            }
        }
    }

    /// Deterministic reaper used by the server loop and tests.
    pub fn reap(&self) -> usize {
        let now = self.now();
        let keys: Vec<Key> = {
            let inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
            inner
                .records
                .iter()
                .filter(|(_, record)| {
                    record.state == ControlState::Owner
                        && record
                            .lease_expires_at
                            .is_some_and(|expires| now >= expires)
                })
                .map(|(key, _)| key.clone())
                .collect()
        };
        let mut released = 0usize;
        for key in keys {
            if self.view(&key.0, &key.1).control == ControlState::Agent {
                released += 1;
            }
        }
        released
    }

    pub fn remove_session(&self, owner: &str, session_id: &str) {
        let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        inner
            .records
            .remove(&(owner.to_string(), session_id.to_string()));
    }

    pub fn remove_user(&self, owner: &str) {
        let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        inner.records.retain(|(username, _), _| username != owner);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

    fn fixture() -> (
        Arc<BrowserControl>,
        Arc<AtomicI64>,
        Arc<AtomicBool>,
        Arc<EventBus>,
    ) {
        let clock = Arc::new(AtomicI64::new(1_000_000));
        let tick = clock.clone();
        let active = Arc::new(AtomicBool::new(true));
        let flag = active.clone();
        let events = Arc::new(EventBus::new());
        let control = Arc::new(BrowserControl::with_active(
            events.clone(),
            Arc::new(move || tick.load(Ordering::Relaxed)),
            Arc::new(move |_, _, _| flag.load(Ordering::Relaxed)),
            Arc::new(|_, _| None),
        ));
        (control, clock, active, events)
    }

    #[test]
    fn takeover_is_owner_only_and_blocks_agents() {
        let (control, _, active, events) = fixture();
        assert_eq!(control.view("alice", "ses_1").control, ControlState::Agent);
        assert!(control.authorize_agent("alice", "ses_1").is_ok());
        assert_eq!(
            control
                .takeover("alice", "ses_1", "att_1", "plan")
                .unwrap_err(),
            ControlError::Forbidden
        );
        active.store(false, Ordering::Relaxed);
        assert_eq!(
            control
                .takeover("alice", "ses_1", "att_1", "general")
                .unwrap_err(),
            ControlError::Forbidden
        );
        active.store(true, Ordering::Relaxed);
        assert_eq!(
            control
                .takeover("alice", "ses_1", "att_1", "general")
                .unwrap()
                .control,
            ControlState::Owner
        );
        assert_eq!(
            control.authorize_agent("alice", "ses_1").unwrap_err(),
            ControlError::Conflict
        );
        // Subagents share the same session key, so they conflict too.
        assert!(control.authorize_agent("alice", "ses_1").is_err());
        assert!(control.authorize_owner("alice", "ses_1", "att_1").is_ok());
        assert!(control.authorize_owner("alice", "ses_1", "att_2").is_err());
        // Release is immediate.
        assert_eq!(
            control.release("alice", "ses_1").control,
            ControlState::Agent
        );
        assert!(control.authorize_agent("alice", "ses_1").is_ok());
        let sub = events.subscribe("alice", Some(0));
        let mut events: Vec<Value> = Vec::new();
        while let Ok(event) = sub.rx.try_recv() {
            events.push(event.as_ref().clone());
        }
        assert!(events
            .iter()
            .all(|event| event["type"] == "browser.control"));
        assert!(serde_json::to_string(&events).unwrap().contains("att_1"));
    }

    #[test]
    fn owner_leases_are_per_session_but_agent_gating_is_owner_wide() {
        let (control, _, _, _) = fixture();
        // Two attachments of the same owner in sibling sessions can both hold
        // `Owner`: leases are per session, and the one shared browser is
        // serialized by the per-owner drive lock.
        control
            .takeover("alice", "ses_1", "att_1", "general")
            .unwrap();
        control
            .takeover("alice", "ses_2", "att_2", "general")
            .unwrap();
        assert_eq!(control.view("alice", "ses_1").control, ControlState::Owner);
        assert_eq!(control.view("alice", "ses_2").control, ControlState::Owner);
        // ... but agents in both sessions are blocked while either lease is
        // held: the browser is per owner (#105).
        assert_eq!(
            control.authorize_agent("alice", "ses_1").unwrap_err(),
            ControlError::Conflict
        );
        assert_eq!(
            control.authorize_agent("alice", "ses_2").unwrap_err(),
            ControlError::Conflict
        );
        // Another owner is unaffected.
        assert!(control.authorize_agent("bob", "ses_2").is_ok());
        // Owner authorization stays per session/attachment.
        assert!(control.authorize_owner("alice", "ses_1", "att_1").is_ok());
        assert!(control.authorize_owner("alice", "ses_2", "att_2").is_ok());
        assert!(control.authorize_owner("alice", "ses_1", "att_2").is_err());
        // Releasing one lease leaves the sibling lease and the owner-wide gate.
        control.release("alice", "ses_1");
        assert_eq!(control.view("alice", "ses_2").control, ControlState::Owner);
        assert_eq!(
            control.authorize_agent("alice", "ses_1").unwrap_err(),
            ControlError::Conflict
        );
        control.release("alice", "ses_2");
        assert!(control.authorize_agent("alice", "ses_1").is_ok());
    }

    #[test]
    fn frame_pump_of_the_lease_holder_stays_authorized() {
        let (control, _, _, _) = fixture();
        control
            .takeover("alice", "ses_1", "att_1", "general")
            .unwrap();
        // Agents are blocked owner-wide ...
        assert_eq!(
            control.authorize_agent("alice", "ses_1").unwrap_err(),
            ControlError::Conflict
        );
        // ... but the owner's own attachment keeps producing its live view.
        assert!(control
            .authorize_frame_pump("alice", "ses_1", "att_1")
            .is_ok());
        // A replaced/stale attachment and a sibling session still conflict.
        assert_eq!(
            control
                .authorize_frame_pump("alice", "ses_1", "att_2")
                .unwrap_err(),
            ControlError::Conflict
        );
        assert_eq!(
            control
                .authorize_frame_pump("alice", "ses_2", "att_1")
                .unwrap_err(),
            ControlError::Conflict
        );
        // Releasing the lease returns the pump to the plain agent gate.
        control.release("alice", "ses_1");
        assert!(control
            .authorize_frame_pump("alice", "ses_1", "att_2")
            .is_ok());
    }

    #[test]
    fn takeover_during_ancestor_resolution_is_seen_by_the_agent_gate() {
        let events = Arc::new(EventBus::new());
        let slot: Arc<Mutex<Option<Arc<BrowserControl>>>> = Arc::new(Mutex::new(None));
        let parent_slot = slot.clone();
        let taken = Arc::new(AtomicBool::new(false));
        let parent_taken = taken.clone();
        let control = Arc::new(BrowserControl::with_active(
            events,
            Arc::new(|| 1_000_000),
            Arc::new(|_, _, _| true),
            Arc::new(move |_, session| {
                // The owner takes over the child exactly while the ancestor
                // chain is resolved: between the old snapshot and its re-lock.
                if session == "ses_child" && !parent_taken.swap(true, Ordering::Relaxed) {
                    if let Some(control) = parent_slot.lock().unwrap().as_ref() {
                        control
                            .takeover("alice", "ses_child", "att_1", "general")
                            .unwrap();
                    }
                }
                (session == "ses_child").then(|| "ses_parent".to_string())
            }),
        ));
        *slot.lock().unwrap() = Some(control.clone());
        assert_eq!(
            control.authorize_agent("alice", "ses_child").unwrap_err(),
            ControlError::Conflict
        );
    }

    #[test]
    fn disconnect_grace_expires_lazily_with_injected_clock() {
        let (control, clock, active, _) = fixture();
        control
            .takeover("alice", "ses_1", "att_1", "general")
            .unwrap();
        active.store(false, Ordering::Relaxed);
        assert_eq!(control.view("alice", "ses_1").control, ControlState::Owner);
        assert_eq!(
            control.view("alice", "ses_1").lease_expires_at,
            Some(1_000_000 + CONTROL_GRACE_MS)
        );
        clock.store(1_000_000 + CONTROL_GRACE_MS - 1, Ordering::Relaxed);
        assert_eq!(control.view("alice", "ses_1").control, ControlState::Owner);
        // A replacement before the grace ends keeps ownership until expiry.
        active.store(true, Ordering::Relaxed);
        assert_eq!(control.view("alice", "ses_1").control, ControlState::Owner);
        clock.store(1_000_000 + CONTROL_GRACE_MS, Ordering::Relaxed);
        assert_eq!(control.view("alice", "ses_1").control, ControlState::Agent);
        assert!(control.authorize_agent("alice", "ses_1").is_ok());
        assert_eq!(control.reap(), 0);
    }

    #[test]
    fn explicit_note_lost_starts_grace_and_reap_returns_to_agent() {
        let (control, clock, _, _) = fixture();
        control
            .takeover("alice", "ses_1", "att_1", "general")
            .unwrap();
        control.note_lost("alice", "ses_1", "att_1");
        assert_eq!(
            control.view("alice", "ses_1").lease_expires_at,
            Some(1_000_000 + CONTROL_GRACE_MS)
        );
        clock.store(1_000_000 + CONTROL_GRACE_MS, Ordering::Relaxed);
        assert_eq!(control.reap(), 1);
        assert_eq!(control.view("alice", "ses_1").control, ControlState::Agent);
        assert_eq!(control.reap(), 0);
        control.remove_user("alice");
        control.remove_session("alice", "ses_1");
    }
}
