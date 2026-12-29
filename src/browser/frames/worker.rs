//! Bounded lazy workers for the frame pump. No queued backlog or per-owner
//! permanent thread. Dropped ticks are intentional: previews are best-effort.

use super::FramePump;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

const MAX_FRAME_WORKERS: usize = 4;
type Candidate = (String, String, String);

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
    cursor: Option<Candidate>,
}

impl FrameWorkers {
    pub fn new(pump: Arc<FramePump>, shutdown: Arc<AtomicBool>) -> Self {
        Self {
            pump,
            shutdown,
            active: Vec::new(),
            cursor: None,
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
        let mut candidates = self.pump.attachments.active_browser();
        candidates.sort_unstable();
        if let Some(cursor) = &self.cursor {
            let rotate = candidates.partition_point(|entry| entry <= cursor);
            let len = candidates.len();
            if len > 0 {
                candidates.rotate_left(rotate % len);
            }
        }
        let mut started = 0;
        for candidate in candidates {
            if self.active.len() >= MAX_FRAME_WORKERS || self.shutdown.load(Ordering::Relaxed) {
                break;
            }
            let (owner, session, attachment) = &candidate;
            if self.active.iter().any(|capture| capture.owner == *owner)
                || !self.pump.due(owner, session)
            {
                continue;
            }
            let pump = self.pump.clone();
            let cancel = self.shutdown.clone();
            let (owner, session, attachment) = (owner.clone(), session.clone(), attachment.clone());
            let active_owner = owner.clone();
            let Ok(handle) = std::thread::Builder::new()
                .name("hans-frame-capture".into())
                .spawn(move || {
                    let _ = pump.capture_once_with_cancel(&owner, &session, &attachment, &cancel);
                })
            else {
                break;
            };
            self.active.push(ActiveCapture {
                owner: active_owner,
                handle,
            });
            self.cursor = Some(candidate);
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
