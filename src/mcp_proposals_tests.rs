//! Unit tests for the in-memory MCP proposal registry.

use super::*;

fn proposal(id: &str, owner: &str, now: i64) -> McpProposal {
    McpProposal::new(
        id.to_string(),
        owner.to_string(),
        "ses_test".to_string(),
        ProposalTarget::User,
        ProposalAction::Create,
        "search".to_string(),
        Some("https://mcp.example.com/mcp".to_string()),
        Some("private endpoint".to_string()),
        None,
        vec!["server.url".to_string()],
        None,
        content_hash(
            owner,
            "ses_test",
            ProposalTarget::User,
            ProposalAction::Create,
            "search",
            Some("https://mcp.example.com/mcp"),
            Some("private endpoint"),
            None,
        ),
        now,
    )
}

#[test]
fn content_hash_is_stable_and_binds_every_field() {
    let base = content_hash(
        "alice",
        "ses_1",
        ProposalTarget::User,
        ProposalAction::Create,
        "search",
        Some("https://a.example/mcp"),
        None,
        None,
    );
    assert_eq!(base.len(), 64);
    assert!(base.chars().all(|c| c.is_ascii_hexdigit()));
    let same = content_hash(
        "alice",
        "ses_1",
        ProposalTarget::User,
        ProposalAction::Create,
        "search",
        Some("https://a.example/mcp"),
        None,
        None,
    );
    assert_eq!(base, same);
    for changed in [
        content_hash(
            "bob",
            "ses_1",
            ProposalTarget::User,
            ProposalAction::Create,
            "search",
            Some("https://a.example/mcp"),
            None,
            None,
        ),
        content_hash(
            "alice",
            "ses_2",
            ProposalTarget::User,
            ProposalAction::Create,
            "search",
            Some("https://a.example/mcp"),
            None,
            None,
        ),
        content_hash(
            "alice",
            "ses_1",
            ProposalTarget::Operator,
            ProposalAction::Create,
            "search",
            Some("https://a.example/mcp"),
            None,
            None,
        ),
        content_hash(
            "alice",
            "ses_1",
            ProposalTarget::User,
            ProposalAction::Create,
            "search",
            Some("https://b.example/mcp"),
            None,
            None,
        ),
        content_hash(
            "alice",
            "ses_1",
            ProposalTarget::User,
            ProposalAction::Create,
            "search",
            Some("https://a.example/mcp"),
            Some("desc"),
            None,
        ),
        content_hash(
            "alice",
            "ses_1",
            ProposalTarget::User,
            ProposalAction::Create,
            "search",
            Some("https://a.example/mcp"),
            None,
            Some(true),
        ),
    ] {
        assert_ne!(base, changed);
    }
}

#[test]
fn debug_never_prints_url_or_description() {
    let entry = proposal("prop_a", "alice", 1_000);
    let text = format!("{entry:?}");
    assert!(!text.contains("mcp.example.com"), "{text}");
    assert!(!text.contains("private endpoint"), "{text}");
    assert!(text.contains("prop_a"), "{text}");
}

#[test]
fn view_shows_sanitized_values_to_the_owner() {
    let entry = proposal("prop_a", "alice", 1_000);
    let view = entry.view();
    assert_eq!(view["values"]["url"], "https://mcp.example.com/mcp");
    assert_eq!(view["values"]["description"], "private endpoint");
    // The hash is a non-secret integrity fingerprint: approval repeats it.
    assert_eq!(view["hash"], entry.hash);
    assert!(view.get("auth").is_none());
}

#[test]
fn registry_is_owner_scoped() {
    let registry = McpProposalRegistry::new();
    let now = 1_000;
    registry
        .propose(proposal("prop_a", "alice", now), now)
        .unwrap();
    registry
        .propose(proposal("prop_b", "bob", now), now)
        .unwrap();
    let alice = registry.list("alice", now);
    assert_eq!(alice.len(), 1);
    assert_eq!(alice[0]["id"], "prop_a");
    // A foreign id is exactly an unknown id.
    assert!(registry.get("bob", "prop_a", now).is_none());
    assert!(registry.get("alice", "prop_b", now).is_none());
    assert!(matches!(
        registry.claim("bob", "prop_a", &proposal("prop_a", "alice", now).hash, now),
        Claim::NotFound
    ));
    assert_eq!(registry.deny("bob", "prop_a", now), Deny::NotFound);
}

#[test]
fn claim_applies_once_and_repeats_are_idempotent() {
    let registry = McpProposalRegistry::new();
    let now = 1_000;
    let entry = proposal("prop_a", "alice", now);
    let hash = entry.hash.clone();
    registry.propose(entry, now).unwrap();
    let claimed = registry.claim("alice", "prop_a", &hash, now);
    assert!(matches!(claimed, Claim::Pending(_)));
    // A concurrent confirmation loses.
    assert!(matches!(
        registry.claim("alice", "prop_a", &hash, now),
        Claim::Busy
    ));
    registry.finish("prop_a", Finish::Applied);
    assert!(matches!(
        registry.claim("alice", "prop_a", &hash, now),
        Claim::Applied(_)
    ));
    // Wrong hash never claims, even for a pending entry.
    let other = proposal("prop_b", "alice", now);
    let other_hash = other.hash.clone();
    registry.propose(other, now).unwrap();
    assert!(matches!(
        registry.claim("alice", "prop_b", "deadbeef", now),
        Claim::HashMismatch
    ));
    assert!(matches!(
        registry.claim("alice", "prop_b", &other_hash, now),
        Claim::Pending(_)
    ));
    registry.finish("prop_b", Finish::Retry);
    assert!(matches!(
        registry.claim("alice", "prop_b", &other_hash, now),
        Claim::Pending(_)
    ));
}

#[test]
fn stuck_applying_entry_recovers_after_the_timeout() {
    let registry = McpProposalRegistry::new();
    let now = 1_000;
    let entry = proposal("prop_a", "alice", now);
    let hash = entry.hash.clone();
    registry.propose(entry, now).unwrap();
    assert!(matches!(
        registry.claim("alice", "prop_a", &hash, now),
        Claim::Pending(_)
    ));
    // A panic during apply never calls finish: still busy right after ...
    assert!(matches!(
        registry.claim("alice", "prop_a", &hash, now + APPLY_STUCK_MS - 1),
        Claim::Busy
    ));
    // ... but deterministically claimable again after the timeout.
    assert!(matches!(
        registry.claim("alice", "prop_a", &hash, now + APPLY_STUCK_MS),
        Claim::Pending(_)
    ));
}

#[test]
fn deny_is_a_no_op_and_expiry_is_reported() {
    let registry = McpProposalRegistry::new();
    let now = 1_000;
    registry
        .propose(proposal("prop_a", "alice", now), now)
        .unwrap();
    assert_eq!(registry.deny("bob", "prop_a", now), Deny::NotFound);
    assert_eq!(
        registry.deny("alice", "prop_a", now),
        Deny::Denied(ProposalTarget::User, "search".to_string())
    );
    assert!(registry.get("alice", "prop_a", now).is_none());
    // Deny after apply does not undo it.
    registry
        .propose(proposal("prop_b", "alice", now), now)
        .unwrap();
    let hash = proposal("prop_b", "alice", now).hash;
    assert!(matches!(
        registry.claim("alice", "prop_b", &hash, now),
        Claim::Pending(_)
    ));
    registry.finish("prop_b", Finish::Applied);
    assert_eq!(registry.deny("alice", "prop_b", now), Deny::Applied);
    // Expiry is 410-equivalent: the entry stays as a tombstone inside the
    // grace window, so a second confirmation still sees the promise.
    registry
        .propose(proposal("prop_c", "alice", now), now)
        .unwrap();
    let hash = proposal("prop_c", "alice", now).hash;
    assert!(matches!(
        registry.claim("alice", "prop_c", &hash, now + PROPOSAL_TTL_MS),
        Claim::Expired(_)
    ));
    assert!(matches!(
        registry.claim("alice", "prop_c", &hash, now + PROPOSAL_TTL_MS + 1),
        Claim::Expired(_)
    ));
    // Beyond the grace window it is reaped and answers like an unknown id.
    let beyond = now + PROPOSAL_TTL_MS + PROPOSAL_GRACE_MS;
    assert!(matches!(
        registry.claim("alice", "prop_c", &hash, beyond),
        Claim::NotFound
    ));
    // A foreign id stays indistinguishable from unknown even when expired:
    // the owner check comes before expiry, so nothing is reaped for a stranger.
    let later = now + PROPOSAL_TTL_MS;
    let foreign = proposal("prop_d", "bob", now);
    let foreign_hash = foreign.hash.clone();
    registry.propose(foreign, now).unwrap();
    assert!(matches!(
        registry.claim("alice", "prop_d", &foreign_hash, later),
        Claim::NotFound
    ));
    assert_eq!(registry.deny("alice", "prop_d", later), Deny::NotFound);
    assert!(registry.get("bob", "prop_d", now).is_some());
}

#[test]
fn expiry_precedes_hash_and_deny_reaps_after_grace() {
    let registry = McpProposalRegistry::new();
    let now = 1_000;
    registry
        .propose(proposal("prop_a", "alice", now), now)
        .unwrap();
    // Expired wins over a wrong hash (the promise is the 410).
    registry.force_expire_at("prop_a", now - 1_000);
    assert!(matches!(
        registry.claim("alice", "prop_a", "deadbeef", now),
        Claim::Expired(_)
    ));
    assert!(matches!(
        registry.deny("alice", "prop_a", now),
        Deny::Expired(_)
    ));
    // Past the grace window both reap deterministically, in the same call.
    let beyond = now + PROPOSAL_GRACE_MS;
    assert!(matches!(
        registry.deny("alice", "prop_a", beyond),
        Deny::NotFound
    ));
}

#[test]
fn claim_reaps_deterministically_without_a_prior_access() {
    let registry = McpProposalRegistry::new();
    let now = 1_000;
    let entry = proposal("prop_a", "alice", now);
    let hash = entry.hash.clone();
    registry.propose(entry, now).unwrap();
    assert!(matches!(
        registry.claim("alice", "prop_a", &hash, now),
        Claim::Pending(_)
    ));
    registry.finish("prop_a", Finish::Applied);
    // An applied repeat is idempotent inside TTL + grace ...
    let beyond_ttl = now + PROPOSAL_TTL_MS + 1;
    assert!(matches!(
        registry.claim("alice", "prop_a", &hash, beyond_ttl),
        Claim::Applied(_)
    ));
    // ... and reaped by the claim itself once the window is over - no
    // unrelated list/get is needed to make the answer deterministic.
    let beyond = now + PROPOSAL_TTL_MS + PROPOSAL_GRACE_MS;
    assert!(matches!(
        registry.claim("alice", "prop_a", &hash, beyond),
        Claim::NotFound
    ));
}

#[test]
fn per_owner_cap_bounds_memory() {
    let registry = McpProposalRegistry::new();
    let now = 1_000;
    for index in 0..MAX_ENTRIES_PER_OWNER {
        registry
            .propose(proposal(&format!("prop_{index}"), "alice", now), now)
            .unwrap();
    }
    assert!(registry
        .propose(proposal("prop_more", "alice", now), now)
        .is_err());
    // Another owner is unaffected.
    registry
        .propose(proposal("prop_bob", "bob", now), now)
        .unwrap();
    // Expired entries free the budget once their grace window is over.
    let later = now + PROPOSAL_TTL_MS + PROPOSAL_GRACE_MS;
    for index in 0..MAX_ENTRIES_PER_OWNER {
        registry.force_expire(&format!("prop_{index}"));
    }
    registry
        .propose(proposal("prop_after", "alice", later), later)
        .unwrap();
}
