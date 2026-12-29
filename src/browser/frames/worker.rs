//! Bounded lazy workers for the frame pump. No queued backlog or per-owner
//! permanent thread. Dropped ticks are intentional: previews are best-effort.

use super::FramePump;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

const MAX_FRAME_WORKERS: usize = 4;

struct ActiveCapture {
    owner: String,
    handle: JoinHandle<()>,
}

/// Owned by the existing reaper thread: never waits for a live capture on a
/// tick. Only the server shutdown path drains the bounded outstanding work.
pub struct FrameWorkers {
    pump: Arc<FramePump>,
    shutdown: Arc<AtomicBool>,
    active: Vec<ActiveCapture>,
    owner_cursor: Option<String>,
    session_cursors: BTreeMap<String, String>,
}

impl FrameWorkers {
    pub fn new(pump: Arc<FramePump>, shutdown: Arc<AtomicBool>) -> Self {
        Self {
            pump,
            shutdown,
            active: Vec::new(),
            owner_cursor: None,
            session_cursors: BTreeMap::new(),
        }
    }

    fn reap_finished(&mut self) {
        let mut i = 0;
        while i < self.active.len() {
            if self.active[i].handle.is_finished() {
                let _ = self.active.swap_remove(i).handle.join();
            } else {
                i += 1;
            }
        }
    }

    /// Scan the current active attachments, rotating the start position so
    /// lexically later owners and sessions also get a chance under load. A
    /// contended owner or full pool waits for another tick, not in a queue.
    pub fn tick(&mut self) -> usize {
        self.reap_finished();
        if self.shutdown.load(Ordering::Relaxed) {
            return 0;
        }
        let mut sessions_by_owner: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        for (owner, session, attachment) in self.pump.attachments.active_browser() {
            sessions_by_owner
                .entry(owner)
                .or_default()
                .push((session, attachment));
        }
        // Keep only cursors for currently active owners. A reconnect starts
        // afresh, and a long-running process does not accumulate old owners.
        self.session_cursors
            .retain(|owner, _| sessions_by_owner.contains_key(owner));
        let mut owners: Vec<String> = sessions_by_owner.keys().cloned().collect();
        if let Some(cursor) = &self.owner_cursor {
            let rotate = owners.partition_point(|owner| owner <= cursor);
            let len = owners.len();
            if len > 0 {
                owners.rotate_left(rotate % len);
            }
        }
        let mut started = 0;
        for owner in owners {
            if self.active.len() >= MAX_FRAME_WORKERS || self.shutdown.load(Ordering::Relaxed) {
                break;
            }
            if self.active.iter().any(|capture| capture.owner == owner) {
                continue;
            }
            let mut sessions = sessions_by_owner.remove(&owner).unwrap_or_default();
            sessions.sort_unstable();
            if let Some(cursor) = self.session_cursors.get(&owner) {
                let rotate = sessions.partition_point(|(session, _)| session <= cursor);
                let len = sessions.len();
                if len > 0 {
                    sessions.rotate_left(rotate % len);
                }
            }
            // Advance each owner's independent cursor even if a scheduled
            // worker finds a plan/deleted session or a contended drive lock.
            // Global rotation alone starves later sessions of fast owners.
            let Some((session, attachment)) = sessions
                .into_iter()
                .find(|(session, _)| self.pump.due(&owner, session))
            else {
                continue;
            };
            let pump = self.pump.clone();
            let cancel = self.shutdown.clone();
            let active_owner = owner.clone();
            let active_session = session.clone();
            let Ok(handle) = std::thread::Builder::new()
                .name("hans-frame-capture".into())
                .spawn(move || {
                    let _ = pump.capture_once_with_cancel(&owner, &session, &attachment, &cancel);
                })
            else {
                break;
            };
            self.session_cursors
                .insert(active_owner.clone(), active_session);
            self.owner_cursor = Some(active_owner.clone());
            self.active.push(ActiveCapture {
                owner: active_owner,
                handle,
            });
            started += 1;
        }
        started
    }

    /// Cancel in-flight CDP waits and drain before stopping shared browser
    /// profiles; a late worker must not recreate a stopped profile.
    pub fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        for capture in self.active.drain(..) {
            let _ = capture.handle.join();
        }
    }
}
