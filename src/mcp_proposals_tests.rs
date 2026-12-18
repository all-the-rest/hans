//! Unit tests for the in-memory MCP proposal registry and the field diff.

use super::*;

fn proposal(id: &str, owner: &str, now: i64) -> McpProposal {
    McpProposal {
        id: id.to_string(),
        owner: owner.to_string(),
        session_id: "ses_test".to_string(),
        target: ProposalTarget::User,
        action: ProposalAction::Create,
        name: "search".to_string(),
        url: Some("https://mcp.example.com/mcp".to_string()),
        description: Some("private endpoint".to_string()),
        enabled: None,
        fields: vec!["server.url".to_string()],
        hash: content_hash(
            owner,
            "ses_test",
            ProposalTarget::User,
            ProposalAction::Create,
            "search",
            Some("https://mcp.example.com/mcp"),
            Some("private endpoint"),
            None,
        ),
        created_at: now,
        expires_at: now + PROPOSAL_TTL_MS,
        state: ProposalState::Pending,
    }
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
fn diff_paths_lists_keys_and_indexes_never_values() {
    let before = json!({"mcp": {"servers": [{"name": "a", "url": "https://old.example"}],
        "agents": {"general": ["a"]}}});
    let after = json!({"mcp": {"servers": [{"name": "a", "url": "https://new.example"},
        {"name": "b", "url": "https://b.example"}],
        "agents": {"general": ["a", "b"]}}});
    let paths = diff_paths(&before, &after, 32);
    assert!(
        paths.iter().any(|path| path == "mcp.servers[0].url"),
        "{paths:?}"
    );
    assert!(
        paths.iter().any(|path| path == "mcp.servers[1]"),
        "{paths:?}"
    );
    assert!(
        paths.iter().any(|path| path == "mcp.agents.general[1]"),
        "{paths:?}"
    );
    let joined = paths.join(",");
    assert!(
        !joined.contains("https://"),
        "values must never appear: {joined}"
    );
    assert!(!joined.contains("old.example"), "{joined}");
    // A removal is reported at the removed key.
    let removed = diff_paths(&after, &before, 32);
    assert!(
        removed.iter().any(|path| path == "mcp.servers[1]"),
        "{removed:?}"
    );
}

#[test]
fn registry_is_owner_scoped_and_hides_values() {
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
    let text = alice[0].to_string();
    assert!(!text.contains("mcp.example.com"), "{text}");
    assert!(!text.contains("private endpoint"), "{text}");
    // A foreign id is exactly an unknown id.
    assert!(registry.get("bob", "prop_a", now).is_none());
    assert!(registry.get("alice", "prop_b", now).is_none());
    assert!(matches!(
        registry.claim("bob", "prop_a", &proposal("prop_a", "alice", now).hash, now),
        Claim::NotFound
    ));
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
