//! The in-memory proposal registry state machine (#93), split from
//! `mcp_proposals.rs` to keep both files reviewable.
//!
//! Entries are keyed by the unguessable id and every operation re-checks the
//! owner. Expiry is handled lazily: every access reaps entries whose TTL and
//! grace window are over, and `claim`/`deny` also do it themselves so a
//! confirmation never depends on whether an unrelated list/get ran first.

use super::{
    McpProposal, ProposalState, ProposalTarget, APPLY_STUCK_MS, MAX_ENTRIES_PER_OWNER,
    MAX_TOMBSTONES_PER_OWNER, PROPOSAL_GRACE_MS,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Mutex;

/// Outcome of [`McpProposalRegistry::claim`].
pub(crate) enum Claim {
    /// The caller now owns the apply; it must call `finish`.
    Pending(Box<McpProposal>),
    /// Already applied (idempotent repeat); carries the sanitized view.
    Applied(Value),
    HashMismatch,
    /// Another confirmation is applying right now.
    Busy,
    /// Expired, but still retained as a tombstone; carries the server name
    /// for the audit detail.
    Expired(String),
    NotFound,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Deny {
    /// The proposal was dropped; carries its target and name for the
    /// metadata event and audit.
    Denied(ProposalTarget, String),
    /// Already applied: deny is a no-op, the application stays.
    Applied,
    Busy,
    /// Expired, but still retained as a tombstone; carries the server name.
    Expired(String),
    NotFound,
}

/// What `finish` records after an apply attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Finish {
    Applied,
    /// The apply did not happen; the proposal stays pending for a retry.
    Retry,
}

#[derive(Default)]
struct Inner {
    entries: BTreeMap<String, McpProposal>,
    /// Monotonic claim fence. 0 is never handed out, so an unclaimed entry
    /// can never match a claim token.
    next_fence: u64,
}

pub(crate) struct McpProposalRegistry {
    inner: Mutex<Inner>,
}

impl McpProposalRegistry {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A panic elsewhere must not wedge the registry: the guard is
        // recovered and a stuck `Applying` entry is reset by timeout.
        self.inner.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Forget one owner's proposals on delete. A re-created name must not
    /// confirm or inherit the old identity's pending proposals.
    pub fn remove_owner(&self, owner: &str) {
        self.lock().entries.retain(|_, entry| entry.owner != owner);
    }

    /// Remove entries whose grace window is over. Called on each access, so
    /// expiry needs no background task; expired entries inside the grace
    /// window stay as tombstones so `410` remains observable. An in-flight
    /// apply is never reaped here (even past TTL + grace): its confirmation is
    /// still running, and a stuck one is recovered owner-scoped on the next
    /// claim/deny and dropped by the reap after that. A late finish past
    /// recovery is fenced off anyway.
    fn reap(inner: &mut Inner, now: i64) {
        inner.entries.retain(|_, entry| {
            entry.state == ProposalState::Applying || entry.expires_at + PROPOSAL_GRACE_MS > now
        });
        Self::bound_tombstones(inner, now);
    }

    /// Applied and expired entries are tombstones: they no longer count
    /// against the proposal cap, so without a separate ceiling a propose loop
    /// could retain them for TTL + grace without limit. Keep the newest
    /// [`MAX_TOMBSTONES_PER_OWNER`] per owner; an evicted one answers `404`
    /// early, exactly like a reaped one. In-flight applies are never evicted.
    fn bound_tombstones(inner: &mut Inner, now: i64) {
        // (expiry, creation, id): the id only breaks exact ties, so "oldest
        // first" stays true when timestamps collide instead of depending on
        // the random id order.
        let mut tombstones: BTreeMap<String, Vec<(i64, i64, String)>> = BTreeMap::new();
        for (id, entry) in &inner.entries {
            let is_tombstone = entry.state == ProposalState::Applied
                || (entry.state != ProposalState::Applying && !Self::active(entry, now));
            if is_tombstone {
                tombstones.entry(entry.owner.clone()).or_default().push((
                    entry.expires_at,
                    entry.created_at,
                    id.clone(),
                ));
            }
        }
        for (_, mut entries) in tombstones {
            let excess = entries.len().saturating_sub(MAX_TOMBSTONES_PER_OWNER);
            if excess == 0 {
                continue;
            }
            entries.sort_unstable();
            for (_, _, id) in entries.into_iter().take(excess) {
                inner.entries.remove(&id);
            }
        }
    }

    /// A confirmation that panicked mid-apply never called `finish`; after
    /// [`APPLY_STUCK_MS`] the entry is claimable again instead of blocking
    /// approve/deny until the TTL. Only the requesting owner's entries are
    /// recovered: another owner's in-flight apply is never reset by a
    /// foreign confirmation. Recovery hands out a fresh fence, so the
    /// recovered claim's late `finish` is a no-op. A completed apply is
    /// unaffected.
    fn recover_stuck(inner: &mut Inner, owner: &str, now: i64) {
        let Inner {
            entries,
            next_fence,
        } = inner;
        for entry in entries.values_mut() {
            if entry.owner == owner
                && entry.state == ProposalState::Applying
                && entry
                    .applying_at
                    .is_some_and(|claimed_at| now - claimed_at >= APPLY_STUCK_MS)
            {
                *next_fence += 1;
                entry.state = ProposalState::Pending;
                entry.applying_at = None;
                entry.fence = *next_fence;
            }
        }
    }

    fn active(entry: &McpProposal, now: i64) -> bool {
        entry.expires_at > now
    }

    /// Register a fresh proposal. The id is random; a duplicate is
    /// practically impossible but still fails closed. The per-owner cap only
    /// counts entries that could still be worked on: applied repeats and
    /// expired tombstones inside the grace window must not block new ones
    /// (a full tombstone slate would otherwise lock the owner out for up to
    /// TTL + grace).
    pub fn propose(&self, proposal: McpProposal, now: i64) -> Result<(), &'static str> {
        let mut inner = self.lock();
        Self::reap(&mut inner, now);
        let own = inner
            .entries
            .values()
            .filter(|entry| {
                entry.owner == proposal.owner
                    && Self::active(entry, now)
                    && entry.state != ProposalState::Applied
            })
            .count();
        if own >= MAX_ENTRIES_PER_OWNER {
            return Err("too many pending MCP configuration proposals");
        }
        if inner.entries.contains_key(&proposal.id) {
            return Err("MCP configuration proposal could not be created");
        }
        inner.entries.insert(proposal.id.clone(), proposal);
        Ok(())
    }

    /// The owner's active proposals, newest first. Foreign entries never
    /// appear; expired tombstones are hidden but not reaped.
    pub fn list(&self, owner: &str, now: i64) -> Vec<Value> {
        let mut inner = self.lock();
        Self::reap(&mut inner, now);
        let mut views: Vec<(i64, Value)> = inner
            .entries
            .values()
            .filter(|entry| entry.owner == owner && Self::active(entry, now))
            .map(|entry| (entry.created_at, entry.view()))
            .collect();
        views.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1["id"].as_str().cmp(&a.1["id"].as_str()))
        });
        views.into_iter().map(|(_, view)| view).collect()
    }

    /// One own active proposal; a foreign, unknown or expired id is `None`.
    pub fn get(&self, owner: &str, id: &str, now: i64) -> Option<Value> {
        let mut inner = self.lock();
        Self::reap(&mut inner, now);
        inner
            .entries
            .get(id)
            .filter(|entry| entry.owner == owner && Self::active(entry, now))
            .map(McpProposal::view)
    }

    /// Atomically move a pending proposal into `Applying`. Exactly one caller
    /// can win, so an approved change applies at most once.
    ///
    /// Precedence: owner -> state -> expiry -> hash. An applied repeat stays
    /// idempotent until the tombstone is reaped at TTL + grace (a differing
    /// hash is still a mismatch), an in-flight apply is never answered
    /// `Expired` while its entry is retained (past TTL + grace the tombstone
    /// is reaped and a late `finish` is fenced off), and only a pending entry
    /// can answer `Expired`.
    pub fn claim(&self, owner: &str, id: &str, hash: &str, now: i64) -> Claim {
        let mut inner = self.lock();
        // Deterministic regardless of earlier accesses: reap and recover here.
        Self::reap(&mut inner, now);
        Self::recover_stuck(&mut inner, owner, now);
        // Owner first: a foreign id must look unknown even when it expired.
        let Some(entry) = inner.entries.get(id) else {
            return Claim::NotFound;
        };
        if entry.owner != owner {
            return Claim::NotFound;
        }
        match entry.state {
            ProposalState::Applied => {
                return if entry.hash == hash {
                    Claim::Applied(entry.view())
                } else {
                    Claim::HashMismatch
                };
            }
            ProposalState::Applying => return Claim::Busy,
            ProposalState::Pending => {}
        }
        let expires_at = entry.expires_at;
        if expires_at <= now {
            if expires_at + PROPOSAL_GRACE_MS <= now {
                inner.entries.remove(id);
                return Claim::NotFound;
            }
            return Claim::Expired(entry.name.clone());
        }
        if entry.hash != hash {
            return Claim::HashMismatch;
        }
        inner.next_fence += 1;
        let fence = inner.next_fence;
        let entry = inner.entries.get_mut(id).expect("checked above");
        entry.state = ProposalState::Applying;
        entry.applying_at = Some(now);
        entry.fence = fence;
        Claim::Pending(Box::new(entry.clone()))
    }

    /// Record the outcome of a [`Claim::Pending`]. The claim's fencing token
    /// must still be current: a late finish after stuck recovery (or after a
    /// newer claim) is ignored instead of overwriting the recovered state.
    /// Unknown ids are ignored too (expiry may have reaped the entry).
    pub fn finish(&self, claimed: &McpProposal, outcome: Finish) {
        let mut inner = self.lock();
        let Inner {
            entries,
            next_fence,
        } = &mut *inner;
        let Some(entry) = entries.get_mut(&claimed.id) else {
            return;
        };
        if entry.state != ProposalState::Applying || entry.fence != claimed.fence {
            return;
        }
        entry.state = match outcome {
            Finish::Applied => ProposalState::Applied,
            Finish::Retry => ProposalState::Pending,
        };
        entry.applying_at = None;
        // One token per claim: a repeated finish with the same claim is a
        // no-op as well.
        *next_fence += 1;
        entry.fence = *next_fence;
    }

    /// Drop a proposal that can no longer apply (state drifted since it was
    /// created). Fenced like `finish`: a late `Gone` from a recovered claim
    /// must not remove a newer claim's state.
    pub fn discard(&self, claimed: &McpProposal) {
        let mut inner = self.lock();
        let current = inner.entries.get(&claimed.id).is_some_and(|entry| {
            entry.state == ProposalState::Applying && entry.fence == claimed.fence
        });
        if current {
            inner.entries.remove(&claimed.id);
        }
    }

    /// Explicit no-op: the proposal is removed, no configuration changes.
    pub fn deny(&self, owner: &str, id: &str, now: i64) -> Deny {
        let mut inner = self.lock();
        Self::reap(&mut inner, now);
        Self::recover_stuck(&mut inner, owner, now);
        // Owner first: a foreign id must look unknown even when it expired.
        let Some(entry) = inner.entries.get(id) else {
            return Deny::NotFound;
        };
        if entry.owner != owner {
            return Deny::NotFound;
        }
        match entry.state {
            ProposalState::Applied => return Deny::Applied,
            ProposalState::Applying => return Deny::Busy,
            ProposalState::Pending => {}
        }
        let expires_at = entry.expires_at;
        if expires_at <= now {
            if expires_at + PROPOSAL_GRACE_MS <= now {
                inner.entries.remove(id);
                return Deny::NotFound;
            }
            return Deny::Expired(entry.name.clone());
        }
        let target = entry.target;
        let name = entry.name.clone();
        inner.entries.remove(id);
        Deny::Denied(target, name)
    }

    /// Target of one own entry, expired or not. Lets the confirmation surface
    /// decide whether a route is allowed before it consumes the entry; a
    /// foreign id is exactly an unknown id.
    pub fn target(&self, owner: &str, id: &str) -> Option<ProposalTarget> {
        let inner = self.lock();
        inner
            .entries
            .get(id)
            .filter(|entry| entry.owner == owner)
            .map(|entry| entry.target)
    }

    #[cfg(test)]
    pub fn entry_count(&self) -> usize {
        self.lock().entries.len()
    }

    #[cfg(test)]
    pub fn force_expire(&self, id: &str) {
        self.force_expire_at(id, 0);
    }

    #[cfg(test)]
    pub fn force_expire_at(&self, id: &str, expires_at: i64) {
        if let Some(entry) = self.lock().entries.get_mut(id) {
            entry.expires_at = expires_at;
        }
    }
}

impl Default for McpProposalRegistry {
    fn default() -> Self {
        Self::new()
    }
}
