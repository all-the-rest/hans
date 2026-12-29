//! Bounded frame capture pump (#92).
//!
//! Frames are produced by the #91 engine inside the #90 profile only while a
//! session-bound `browser` attachment is active. Before each still, a fixed
//! server-authored script masks form and password fields; the JPEG is capped
//! by the engine and again by the artifact store. The maintenance tick only schedules bounded,
//! owner-scoped short-lived capture workers; slow CDP never holds the tick.

use super::artifacts::{BrowserArtifacts, FrameMeta};
use super::control::BrowserControl;
use super::manager::BrowserManager;
use super::stream::StreamTickets;
use crate::attachment::AttachmentRegistry;
use crate::db::now_ms;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

mod worker;
pub use worker::FrameWorkers;

type Key = (String, String);
/// Resolves the real stored agent for `(owner, session)`. Never inferred from
/// the attachment or a client header, so a `plan` session cannot be mistaken
/// for a `general` one.
type AgentResolver = dyn Fn(&str, &str) -> Option<String> + Send + Sync;

pub struct FramePump {
    manager: Arc<BrowserManager>,
    artifacts: Arc<BrowserArtifacts>,
    attachments: Arc<AttachmentRegistry>,
    control: Arc<BrowserControl>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    agent_for: Arc<AgentResolver>,
    interval_ms: i64,
    last: Mutex<BTreeMap<Key, i64>>,
    /// Attachment ids that were active when the owner deleted its browser
    /// profile. While the manager holds implicit starts, these attachments
    /// must not restart the browser; a different (new) attachment is owner
    /// intent and lifts the hold (#158).
    restart_holds: RestartHolds,
    stream_tickets: StreamTickets,
}

impl FramePump {
    pub fn new(
        manager: Arc<BrowserManager>,
        artifacts: Arc<BrowserArtifacts>,
        attachments: Arc<AttachmentRegistry>,
        control: Arc<BrowserControl>,
        fps: u32,
        agent_for: Arc<AgentResolver>,
    ) -> Self {
        Self::with_clock(
            manager,
            artifacts,
            attachments,
            control,
            fps,
            Arc::new(now_ms),
            agent_for,
        )
    }

    #[doc(hidden)]
    pub fn with_clock(
        manager: Arc<BrowserManager>,
        artifacts: Arc<BrowserArtifacts>,
        attachments: Arc<AttachmentRegistry>,
        control: Arc<BrowserControl>,
        fps: u32,
        clock: Arc<dyn Fn() -> i64 + Send + Sync>,
        agent_for: Arc<AgentResolver>,
    ) -> Self {
        Self {
            manager,
            artifacts,
            attachments,
            control,
            stream_tickets: StreamTickets::new(clock.clone()),
            clock,
            agent_for,
            interval_ms: (1000u32 / fps.max(1)) as i64,
            last: Mutex::new(BTreeMap::new()),
            restart_holds: RestartHolds::default(),
        }
    }

    fn now(&self) -> i64 {
        (self.clock)()
    }

    /// One bounded capture for one owner/session. `Ok(None)` means the frame
    /// was rate-limited or no active attachment exists; errors are fixed and
    /// never carry page data.
    pub fn capture_once(
        &self,
        owner: &str,
        session_id: &str,
        attachment_id: &str,
    ) -> Result<Option<FrameMeta>, String> {
        self.capture_once_with_cancel(
            owner,
            session_id,
            attachment_id,
            &Arc::new(AtomicBool::new(false)),
        )
    }

    fn capture_once_with_cancel(
        &self,
        owner: &str,
        session_id: &str,
        attachment_id: &str,
        cancel: &Arc<AtomicBool>,
    ) -> Result<Option<FrameMeta>, String> {
        if cancel.load(Ordering::Relaxed) {
            return Ok(None);
        }
        // Resolve the real agent first: a `plan` session (or a session with no
        // stored agent) is skipped entirely, without reserving a rate-limit
        // slot or reaching the engine.
        let Some(agent) = (self.agent_for)(owner, session_id) else {
            return Ok(None);
        };
        if agent == "plan" {
            return Ok(None);
        }
        let now = self.now();
        {
            let mut guard = self.last.lock().unwrap_or_else(|error| error.into_inner());
            let key = (owner.to_string(), session_id.to_string());
            if guard
                .get(&key)
                .is_some_and(|last| now.saturating_sub(*last) < self.interval_ms)
            {
                return Ok(None);
            }
            guard.insert(key, now);
        }
        let active = self
            .attachments
            .require_view_attachment(owner, session_id, "browser")?;
        if active.id != attachment_id {
            return Ok(None);
        }
        if !self.restart_allowed(owner, &active.id) {
            return Ok(None);
        }
        // Read the artifact generation before the capture: a profile delete
        // that runs meanwhile bumps it and the insert below is rejected.
        let generation = self.artifacts.owner_generation(owner);
        let captured = self
            .manager
            .capture_frame(owner, session_id, &agent, &active.id, cancel)?;
        // A scheduled capture can outlive its attachment or shutdown. Do not
        // publish a late artifact for a disconnected/replaced attachment or
        // a now-revoked owner/agent permission. This remains a final snapshot
        // check, not an atomic authorization-to-artifact transaction.
        if cancel.load(Ordering::Relaxed)
            || !self
                .attachments
                .require_view_attachment(owner, session_id, "browser")
                .is_ok_and(|current| current.id == active.id)
            || (self.agent_for)(owner, session_id).as_deref() != Some(agent.as_str())
            || !self.manager.available(owner, &agent)
        {
            return Ok(None);
        }
        let meta = self.artifacts.insert_frame(
            owner,
            session_id,
            &captured.tab_id,
            &active.id,
            &captured.jpeg,
            captured.width.unwrap_or(0),
            captured.height.unwrap_or(0),
            generation,
        )?;
        Ok(Some(meta))
    }

    /// Synchronous fixture helper. Production uses FrameWorkers::tick.
    #[doc(hidden)]
    pub fn pump(&self) -> usize {
        let mut captured = 0usize;
        for (owner, session_id, attachment_id) in self.attachments.active_browser() {
            if self
                .capture_once(&owner, &session_id, &attachment_id)
                .is_ok_and(|frame| frame.is_some())
            {
                captured += 1;
            }
        }
        captured
    }

    fn due(&self, owner: &str, session_id: &str) -> bool {
        let guard = self.last.lock().unwrap_or_else(|error| error.into_inner());
        !guard
            .get(&(owner.to_string(), session_id.to_string()))
            .is_some_and(|last| self.now().saturating_sub(*last) < self.interval_ms)
    }

    /// The owning attachment went away: start (do not skip) the documented
    /// 30 s grace before control returns to the agent.
    pub fn note_lost(&self, owner: &str, session_id: &str, attachment_id: &str) {
        self.control.note_lost(owner, session_id, attachment_id);
    }

    pub fn remove_session(&self, owner: &str, session_id: &str) {
        let mut guard = self.last.lock().unwrap_or_else(|error| error.into_inner());
        guard.remove(&(owner.to_string(), session_id.to_string()));
    }

    pub fn remove_user(&self, owner: &str) {
        // Remember which attachments were active at deletion time. The same
        // attachment must not restart the deleted profile; a later, different
        // attachment is a new explicit start (#158).
        let active: BTreeSet<String> = self
            .attachments
            .active_browser()
            .into_iter()
            .filter(|(username, _, _)| username == owner)
            .map(|(_, _, attachment_id)| attachment_id)
            .collect();
        self.restart_holds.note_deleted(owner, active);
        let mut guard = self.last.lock().unwrap_or_else(|error| error.into_inner());
        guard.retain(|(username, _), _| username != owner);
        self.stream_tickets.remove_user(owner);
    }

    /// Whether this attachment may start the browser again after an owner
    /// profile deletion. The hold is owner-wide: an explicit start
    /// (`browser_open`) has already lifted it in the manager, and a different
    /// attachment counts as a new start and lifts it here (#158).
    fn restart_allowed(&self, owner: &str, attachment_id: &str) -> bool {
        let starts_held = self.manager.starts_held(owner);
        self.restart_holds
            .allowed(owner, attachment_id, starts_held, || {
                self.manager.lift_start_hold(owner)
            })
    }

    pub fn stream_tickets(&self) -> &StreamTickets {
        &self.stream_tickets
    }
}

/// Attachment snapshot behind a profile-deletion restart hold. Kept separate
/// from the manager-wide hold so a pump tick can decide without ever
/// discarding a snapshot it did not explicitly lift.
#[derive(Default)]
struct RestartHolds {
    held: Mutex<BTreeMap<String, BTreeSet<String>>>,
}

impl RestartHolds {
    fn note_deleted(&self, owner: &str, attachment_ids: BTreeSet<String>) {
        self.held
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(owner.to_string(), attachment_ids);
    }

    /// Whether `attachment_id` may start the browser while the manager holds
    /// implicit starts. A snapshot is only dropped when a *different*
    /// attachment lifts the hold: a tick that races a fresh deletion (it read
    /// `starts_held == false` just before the hold appeared) must not discard
    /// it, or the hold would become unreachable and even a new attachment
    /// could never lift it. Returning `true` without a snapshot while the
    /// manager hold is gone is safe: the next deletion replaces it.
    fn allowed(
        &self,
        owner: &str,
        attachment_id: &str,
        starts_held: bool,
        lift: impl FnOnce(),
    ) -> bool {
        if !starts_held {
            return true;
        }
        let mut held = self.held.lock().unwrap_or_else(|error| error.into_inner());
        match held.get(owner) {
            Some(ids) if ids.contains(attachment_id) => false,
            Some(_) => {
                held.remove(owner);
                drop(held);
                lift();
                true
            }
            // No pump snapshot of the deleted attachments: stay conservative
            // and require an explicit `browser_open`.
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn ids(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn the_attachment_active_during_a_profile_delete_never_restarts_it() {
        let holds = RestartHolds::default();
        holds.note_deleted("alice", ids(&["att_1"]));
        assert!(!holds.allowed("alice", "att_1", true, || panic!(
            "the held attachment must not lift the hold"
        )));
    }

    #[test]
    fn a_new_attachment_lifts_the_hold_through_the_manager() {
        let holds = RestartHolds::default();
        holds.note_deleted("alice", ids(&["att_1"]));
        let lifted = Cell::new(false);
        assert!(holds.allowed("alice", "att_2", true, || lifted.set(true)));
        assert!(lifted.get(), "the manager hold must be lifted");
        // The snapshot was consumed: a second decision cannot lift again.
        assert!(!holds.allowed("alice", "att_2", true, || panic!("already lifted")));
    }

    #[test]
    fn a_racing_tick_never_discards_the_hold_snapshot() {
        // Regression for the #158 race: a pump tick reads `starts_held` as
        // false just before a concurrent profile deletion sets it. It must
        // not drop the snapshot; otherwise the hold would be permanently
        // unreachable and even a new attachment could not lift it.
        let holds = RestartHolds::default();
        holds.note_deleted("alice", ids(&["att_1"]));
        assert!(holds.allowed("alice", "att_1", false, || panic!(
            "nothing to lift while the manager hold is absent"
        )));
        // The hold is visible again on the next tick; a new attachment is
        // still owner intent and lifts it.
        let lifted = Cell::new(false);
        assert!(holds.allowed("alice", "att_2", true, || lifted.set(true)));
        assert!(
            lifted.get(),
            "a new attachment must lift a hold that survived the race"
        );
    }
}
