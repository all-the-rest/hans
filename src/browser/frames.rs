//! Bounded frame capture pump (#92).
//!
//! Frames are produced by the #91 engine inside the #90 profile only while a
//! session-bound `browser` attachment is active. Before each still, a fixed
//! server-authored script masks form and password fields; the JPEG is capped
//! by the engine and again by the artifact store. The pump reuses the server
//! reaper thread, so no extra long-lived component is introduced.

use super::artifacts::{BrowserArtifacts, FrameMeta};
use super::control::BrowserControl;
use super::manager::BrowserManager;
use super::stream::StreamTickets;
use crate::attachment::AttachmentRegistry;
use crate::db::now_ms;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// Mask form controls before a still is taken. The script is fixed and never
/// contains page data or a secret; it is sent by the server alone. Per-element
/// CSSOM masking (rather than an injected inline `<style>`) is not defeated by
/// a page's `Content-Security-Policy: style-src 'self'`.
pub const SCRUB_SCRIPT: &str = "(() => { const root = document.documentElement; if (root && root.hasAttribute('data-hans-scrub')) return true; for (const el of document.querySelectorAll('input,textarea,select,[type=password]')) { el.setAttribute('data-hans-scrub','1'); el.style.setProperty('visibility','hidden','important'); el.style.setProperty('-webkit-text-fill-color','transparent','important'); } if (root) root.setAttribute('data-hans-scrub','1'); return true; })()";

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
        // Read the artifact generation before the capture: a profile delete
        // that runs meanwhile bumps it and the insert below is rejected.
        let generation = self.artifacts.owner_generation(owner);
        let captured = self
            .manager
            .capture_frame(owner, session_id, &agent, &active.id)?;
        let meta = self.artifacts.insert_frame(
            owner,
            session_id,
            &captured.tab_id,
            &active.id,
            &captured.jpeg,
            captured.width,
            captured.height,
            generation,
        )?;
        Ok(Some(meta))
    }

    /// Lazy capture for every active browser attachment. Called from the
    /// existing 200 ms server reaper; rate limiting keeps each session at or
    /// below `browser.frameFps` regardless of the reaper tick rate.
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
        let mut guard = self.last.lock().unwrap_or_else(|error| error.into_inner());
        guard.retain(|(username, _), _| username != owner);
        self.stream_tickets.remove_user(owner);
    }

    pub fn stream_tickets(&self) -> &StreamTickets {
        &self.stream_tickets
    }
}
