//! Bounded owner-fair admission for the two retained-original global slots
//! (HTTP data-plane transfers and in-process image-turn preparation).
//!
//! The hard resource ceiling stays one active operation at a time across all
//! owners. Waiting is explicit and bounded: at most `MAX_WAITERS` total queued
//! tickets and `MAX_WAITERS_PER_OWNER` per owner, each with its own 2s deadline
//! and ticket so expiry never removes another request's entry. When the slot
//! frees, distinct waiting owners take turns, FIFO within each owner.
//! There is no unbounded per-owner map and no additional decoded-image memory.

use std::collections::VecDeque;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

const MAX_WAITERS: usize = 8;
const MAX_WAITERS_PER_OWNER: usize = 2;
const MAX_WAIT_MS: u64 = 2_000;

struct State {
    active: Option<String>,
    rotation: VecDeque<String>,
    waiters: VecDeque<(u64, String)>,
    next_ticket: u64,
}

pub(crate) struct OwnerFairGate {
    state: Mutex<State>,
    changed: Condvar,
    max_waiters: usize,
    max_waiters_per_owner: usize,
    max_wait: Duration,
}

pub(crate) struct Admission<'a> {
    gate: &'a OwnerFairGate,
    owner: String,
    #[allow(dead_code)]
    ticket: u64,
}

impl Drop for Admission<'_> {
    fn drop(&mut self) {
        self.gate.release(&self.owner);
    }
}

impl OwnerFairGate {
    pub(crate) const fn new() -> Self {
        Self::with_limits(MAX_WAITERS, MAX_WAIT_MS)
    }

    const fn with_limits(max_waiters: usize, max_wait_ms: u64) -> Self {
        Self {
            state: Mutex::new(State {
                active: None,
                rotation: VecDeque::new(),
                waiters: VecDeque::new(),
                next_ticket: 0,
            }),
            changed: Condvar::new(),
            max_waiters,
            max_waiters_per_owner: MAX_WAITERS_PER_OWNER,
            max_wait: Duration::from_millis(max_wait_ms),
        }
    }

    fn rotate(state: &mut State, owner: &str) {
        state.rotation.retain(|o| o != owner);
        if state.waiters.iter().any(|(_, o)| o == owner) {
            state.rotation.push_back(owner.to_string());
        }
    }

    /// Acquire the single global slot for `owner` or return `None` when the
    /// total or per-owner waiter cap is full or the bounded wait expires. A
    /// free slot goes to the owner-fair waiter first; only an empty waiter
    /// queue permits immediate admission without enqueuing.
    pub(crate) fn acquire(&'static self, owner: &str) -> Option<Admission<'static>> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let ticket = state.next_ticket;
        state.next_ticket = state.next_ticket.wrapping_add(1);
        let deadline = Instant::now() + self.max_wait;
        loop {
            if state.active.is_none() {
                let first = state.waiters.iter().position(|(_, o)| o == owner);
                let my_turn = state.rotation.front().is_some_and(|o| o == owner)
                    && first.is_some_and(|pos| state.waiters[pos].0 == ticket);
                if state.waiters.is_empty() || my_turn {
                    if let Some(pos) = first {
                        state.waiters.remove(pos);
                        Self::rotate(&mut state, owner);
                    }
                    state.active = Some(owner.to_string());
                    return Some(Admission {
                        gate: self,
                        owner: owner.to_string(),
                        ticket,
                    });
                }
            }
            if !state
                .waiters
                .iter()
                .any(|(waiting_ticket, _)| *waiting_ticket == ticket)
            {
                if state.waiters.len() >= self.max_waiters
                    || state
                        .waiters
                        .iter()
                        .filter(|(_, waiting_owner)| waiting_owner.as_str() == owner)
                        .count()
                        >= self.max_waiters_per_owner
                {
                    return None;
                }
                if !state.rotation.iter().any(|o| o == owner) {
                    state.rotation.push_back(owner.to_string());
                }
                state.waiters.push_back((ticket, owner.to_string()));
                self.changed.notify_all();
            }
            let now = Instant::now();
            if now >= deadline {
                self.remove_waiter(&mut state, ticket);
                return None;
            }
            let (guard, result) = self
                .changed
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            state = guard;
            if result.timed_out() && Instant::now() >= deadline {
                self.remove_waiter(&mut state, ticket);
                return None;
            }
        }
    }

    fn remove_waiter(&self, state: &mut State, ticket: u64) {
        if let Some(pos) = state
            .waiters
            .iter()
            .position(|(waiting_ticket, _)| *waiting_ticket == ticket)
        {
            let (_, owner) = state.waiters.remove(pos).unwrap();
            if !state.waiters.iter().any(|(_, o)| o == &owner) {
                state.rotation.retain(|o| o != &owner);
            }
        }
        self.changed.notify_all();
    }

    fn release(&self, owner: &str) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.active.as_deref() == Some(owner) {
            state.active = None;
            Self::rotate(&mut state, owner);
            self.changed.notify_all();
        }
    }
}

// One active HTTP transfer and one active image-bearing prepared turn globally.
pub(crate) static ASSET_TRANSFER: OwnerFairGate = OwnerFairGate::new();
pub(crate) static IMAGE_TURN: OwnerFairGate = OwnerFairGate::new();

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn wait_for_owner_queued(gate: &OwnerFairGate, owner: &str, expected: usize) {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let state = gate.state.lock().unwrap_or_else(|e| e.into_inner());
            if state
                .waiters
                .iter()
                .filter(|(_, waiting_owner)| waiting_owner.as_str() == owner)
                .count()
                >= expected
            {
                return;
            }
            drop(state);
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {owner} to enqueue"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn repeated_owner_work_cannot_starve_another_owner() {
        let gate: &'static OwnerFairGate =
            Box::leak(Box::new(OwnerFairGate::with_limits(2, 1_500)));
        let held = gate.acquire("alice").expect("first owner admitted");
        let contender = std::thread::spawn(move || gate.acquire("bob"));
        // Let bob enqueue while alice still holds the single slot.
        std::thread::sleep(Duration::from_millis(30));
        drop(held);
        let admission = contender.join().unwrap().expect("bob admitted");
        assert_eq!(admission.owner, "bob");
        // Alice's next request cannot re-enter while bob is active; it queues
        // and is admitted once bob releases, within the bounded wait.
        let again = std::thread::spawn(move || gate.acquire("alice"));
        std::thread::sleep(Duration::from_millis(30));
        drop(admission);
        assert!(again.join().unwrap().is_some());
    }

    #[test]
    fn queued_other_owner_wins_over_queued_active_owner() {
        let gate: &'static OwnerFairGate =
            Box::leak(Box::new(OwnerFairGate::with_limits(8, 2_000)));
        let alice_active = gate.acquire("alice").expect("alice admitted first");

        let alice_queued = std::thread::spawn(move || gate.acquire("alice"));
        wait_for_owner_queued(gate, "alice", 1);
        let bob_queued = std::thread::spawn(move || gate.acquire("bob"));
        wait_for_owner_queued(gate, "bob", 1);
        assert_eq!(gate.state.lock().unwrap().waiters.len(), 2);

        drop(alice_active);

        let bob = bob_queued.join().unwrap().expect("bob admitted next");
        assert_eq!(bob.owner, "bob");
        assert!(
            !alice_queued.is_finished(),
            "alice stays queued while bob is active"
        );
        assert_eq!(gate.state.lock().unwrap().active.as_deref(), Some("bob"));
        drop(bob);
        let alice = alice_queued
            .join()
            .unwrap()
            .expect("alice admitted after bob");
        assert_eq!(alice.owner, "alice");
    }

    #[test]
    fn flooding_owner_is_rejected_while_other_owner_is_admitted() {
        let gate: &'static OwnerFairGate =
            Box::leak(Box::new(OwnerFairGate::with_limits(8, 2_000)));
        let alice_active = gate.acquire("alice").expect("alice admitted first");

        let alice_first = std::thread::spawn(move || gate.acquire("alice"));
        wait_for_owner_queued(gate, "alice", 1);
        let alice_second = std::thread::spawn(move || gate.acquire("alice"));
        wait_for_owner_queued(gate, "alice", 2);

        assert!(
            gate.acquire("alice").is_none(),
            "alice flood beyond per-owner cap is rejected"
        );
        assert_eq!(gate.state.lock().unwrap().waiters.len(), 2);

        let bob = std::thread::spawn(move || gate.acquire("bob"));
        wait_for_owner_queued(gate, "bob", 1);

        drop(alice_active);

        let bob = bob
            .join()
            .unwrap()
            .expect("bob admitted next despite alice flood");
        assert_eq!(bob.owner, "bob");
        drop(bob);

        let first = alice_first.join().unwrap().expect("first alice admitted");
        let first_ticket = first.ticket;
        drop(first);
        let second = alice_second
            .join()
            .unwrap()
            .expect("second alice waiter admitted");
        assert!(first_ticket < second.ticket, "FIFO within owner");
    }

    #[test]
    fn distinct_owners_take_turns_before_bob_repeats() {
        let gate: &'static OwnerFairGate = Box::leak(Box::new(OwnerFairGate::new()));
        let active = gate.acquire("alice").unwrap();
        let enqueue = |owner: &'static str, count| {
            let worker = std::thread::spawn(move || gate.acquire(owner));
            wait_for_owner_queued(gate, owner, count);
            worker
        };
        let alice = enqueue("alice", 1);
        let bob = enqueue("bob", 1);
        let bob_again = enqueue("bob", 2);
        let carol = enqueue("carol", 1);
        drop(active);
        for worker in [bob, carol, alice, bob_again] {
            drop(worker.join().unwrap().expect("admitted in rotation order"));
        }
    }

    #[test]
    fn bounded_wait_expiry_removes_only_own_ticket() {
        let gate: &'static OwnerFairGate = Box::leak(Box::new(OwnerFairGate::with_limits(8, 500)));
        let active = gate.acquire("alice").expect("alice active");

        let carol = std::thread::spawn(move || gate.acquire("carol"));
        wait_for_owner_queued(gate, "carol", 1);
        let carol_ticket = gate.state.lock().unwrap().waiters.front().unwrap().0;
        // Carol queues first and therefore times out first; bob keeps waiting.
        std::thread::sleep(Duration::from_millis(200));
        let bob = std::thread::spawn(move || gate.acquire("bob"));
        wait_for_owner_queued(gate, "bob", 1);
        let bob_ticket = gate
            .state
            .lock()
            .unwrap()
            .waiters
            .iter()
            .find(|(_, owner)| owner.as_str() == "bob")
            .unwrap()
            .0;
        assert_ne!(carol_ticket, bob_ticket);

        assert!(
            carol.join().unwrap().is_none(),
            "carol bounded wait expires"
        );
        {
            let state = gate.state.lock().unwrap();
            assert!(
                !state.waiters.iter().any(|(t, _)| *t == carol_ticket),
                "expired ticket removed"
            );
            assert_eq!(
                state.waiters.front(),
                Some(&(bob_ticket, "bob".to_string()))
            );
        }
        drop(active);
        let bob = bob
            .join()
            .unwrap()
            .expect("bob ticket survives carol timeout");
        assert_eq!(bob.ticket, bob_ticket);
    }

    #[test]
    fn waiters_are_bounded_and_wait_is_explicit() {
        let tight: &'static OwnerFairGate = Box::leak(Box::new(OwnerFairGate::with_limits(1, 40)));
        let held = tight.acquire("alice").unwrap();
        assert!(tight.acquire("bob").is_none(), "bounded wait expires");
        assert!(
            tight.state.lock().unwrap().waiters.is_empty(),
            "expired ticket removed"
        );
        assert!(tight.acquire("bob").is_none(), "bounded wait expires again");
        drop(held);
        assert!(tight.acquire("bob").is_some());
    }

    #[test]
    fn total_waiter_cap_rejects_further_owners_without_evicting_queued() {
        let gate: &'static OwnerFairGate =
            Box::leak(Box::new(OwnerFairGate::with_limits(3, 2_000)));
        let active = gate.acquire("alice").expect("alice active");
        let bob = std::thread::spawn(move || gate.acquire("bob"));
        wait_for_owner_queued(gate, "bob", 1);
        let carol = std::thread::spawn(move || gate.acquire("carol"));
        wait_for_owner_queued(gate, "carol", 1);
        let dave = std::thread::spawn(move || gate.acquire("dave"));
        wait_for_owner_queued(gate, "dave", 1);
        assert_eq!(gate.state.lock().unwrap().waiters.len(), 3);

        assert!(
            gate.acquire("eve").is_none(),
            "total waiter cap rejects eve"
        );
        assert_eq!(gate.state.lock().unwrap().waiters.len(), 3);

        drop(active);
        let bob = bob.join().unwrap().expect("bob admitted");
        assert_eq!(bob.owner, "bob");
        drop(bob);
        let carol = carol.join().unwrap().expect("carol admitted");
        assert_eq!(carol.owner, "carol");
        drop(carol);
        let dave = dave.join().unwrap().expect("dave admitted");
        assert_eq!(dave.owner, "dave");
    }

    #[test]
    fn only_one_owner_is_active_at_a_time() {
        let gate: &'static OwnerFairGate =
            Box::leak(Box::new(OwnerFairGate::with_limits(8, 2_000)));
        let first = gate.acquire("alice").unwrap();
        let second = Arc::new(std::sync::Mutex::new(None));
        let thread_second = second.clone();
        let worker = std::thread::spawn(move || {
            let admission = gate.acquire("bob").unwrap();
            *thread_second.lock().unwrap() = Some(admission);
            // Bob keeps the single slot until the test releases it.
            std::thread::sleep(Duration::from_millis(80));
        });
        std::thread::sleep(Duration::from_millis(30));
        assert!(
            second.lock().unwrap().is_none(),
            "single global slot stays exclusive"
        );
        assert_eq!(gate.state.lock().unwrap().active.as_deref(), Some("alice"));
        drop(first);
        worker.join().unwrap();
        assert!(second.lock().unwrap().is_some());
        assert_eq!(gate.state.lock().unwrap().active.as_deref(), Some("bob"));
    }
}
