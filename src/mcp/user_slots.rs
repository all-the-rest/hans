//! Per-owner live-connection accounting for user-owned MCP servers (#103).
//!
//! Each user server holds at most one live HTTP connection (the trusted
//! singleton entry). Every user `Server` is attached to a shared per-owner
//! [`OwnerSlots`], and a live connection owns one [`ConnectionSlot`] for its
//! whole lifetime: the slot is acquired before the transport starts and
//! released by `Drop` when the connection is invalidated, stopped, reaped or
//! replaced. The cap therefore holds for concurrent connects too (a plain
//! "count connected entries" check would race), and a reaped connection frees
//! its slot for the next server.
//!
//! Throwaway `test` probes hold a slot for the duration of the handshake as
//! well, so probing cannot exceed the same per-owner budget.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Fixed, content-free refusal when a new connection would exceed the cap.
pub(crate) const CONNECTION_LIMIT_ERROR: &str =
    "user MCP server connection limit reached; stop an idle server and retry";

/// Shared counter for one owner. Kept alive by the manager map and by every
/// slot/connection that references it, so a re-created map entry can never
/// hand out a fresh budget while old connections are still live.
pub(crate) struct OwnerSlots {
    limit: usize,
    active: AtomicUsize,
}

impl OwnerSlots {
    pub(crate) fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            active: AtomicUsize::new(0),
        })
    }

    /// Reserve one connection slot, or `None` when the owner is at the cap.
    pub(crate) fn try_acquire(self: &Arc<Self>) -> Option<ConnectionSlot> {
        let mut active = self.active.load(Ordering::Acquire);
        loop {
            if active >= self.limit {
                return None;
            }
            match self.active.compare_exchange_weak(
                active,
                active + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(ConnectionSlot {
                        owner: self.clone(),
                    })
                }
                Err(current) => active = current,
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
}

/// One reserved connection slot; releases its count on drop.
pub(crate) struct ConnectionSlot {
    owner: Arc<OwnerSlots>,
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.owner.active.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cap_is_exact_and_a_drop_frees_one_slot() {
        let slots = OwnerSlots::new(8);
        let mut held: Vec<ConnectionSlot> = (0..8).filter_map(|_| slots.try_acquire()).collect();
        assert_eq!(held.len(), 8);
        assert_eq!(slots.active(), 8);
        assert!(slots.try_acquire().is_none(), "9th must be refused");
        drop(held.pop());
        assert_eq!(slots.active(), 7);
        let again = slots.try_acquire().expect("a freed slot is reusable");
        assert!(slots.try_acquire().is_none(), "cap holds again");
        drop(again);
    }

    #[test]
    fn concurrent_acquires_never_exceed_the_cap() {
        let slots = OwnerSlots::new(8);
        let mut threads = Vec::new();
        for _ in 0..16 {
            let slots = slots.clone();
            threads.push(std::thread::spawn(move || slots.try_acquire()));
        }
        let granted: Vec<ConnectionSlot> = threads
            .into_iter()
            .filter_map(|thread| thread.join().unwrap())
            .collect();
        assert_eq!(
            granted.len(),
            8,
            "exactly the cap is granted across threads"
        );
        assert_eq!(slots.active(), 8);
    }
}
