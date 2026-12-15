//! Scheduler thread and doorbell impl, extracted from `automations.rs`
//! (ratchet). Child module of `automations`, so it reaches the doorbell's
//! private fields exactly like the code it replaced.

use super::{AutomationRuntime, Doorbell, MAX_SLEEP_SECS};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

impl Doorbell {
    pub fn new() -> Self {
        Self {
            pending: std::sync::Mutex::new(false),
            wake: std::sync::Condvar::new(),
        }
    }

    pub fn notify(&self) {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        *pending = true;
        self.wake.notify_one();
    }

    fn wait(&self, max: Duration) {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if *pending {
            *pending = false;
            return;
        }
        let (mut guard, _) = self
            .wake
            .wait_timeout(pending, max)
            .unwrap_or_else(|e| e.into_inner());
        *guard = false;
    }
}

impl Default for Doorbell {
    fn default() -> Self {
        Self::new()
    }
}

/// Start one scheduler thread. Disabled configs start no thread at all.
pub fn spawn_scheduler(app: &crate::http::App, shutdown: Arc<AtomicBool>) {
    if !app.config.automations.enabled {
        return;
    }
    let runtime = Arc::new(AutomationRuntime::from_app(app));
    let bell = runtime.doorbell.clone();
    let tick = Duration::from_secs(app.config.automations.tick_secs.min(MAX_SLEEP_SECS));
    if let Err(error) = std::thread::Builder::new()
        .name("hans-automations".to_string())
        .spawn(move || {
            while !shutdown.load(Ordering::Relaxed) {
                if let Err(error) = runtime.tick() {
                    eprintln!("hans: automation tick failed: {error}");
                }
                bell.wait(tick);
            }
            runtime.stop_event_listeners();
        })
    {
        eprintln!("hans: cannot start automation scheduler: {error}");
    }
}
