use super::*;
use crate::runtime_capability::{active_ids, discover, CapabilityKind};
use crate::session_store::{PatchOutcome, SessionPatch};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

const SKILL: &str = "---\nname: release\ndescription: Release preparation\n---\nOwner-approved release instructions.\n";
const UPDATED: &str = "---\nname: release\ndescription: Release preparation\n---\nNew owner-approved release instructions.\n";

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(random_id("hans-capabilities-"));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn store(&self, crypto: Crypto) -> Store {
        Store::open_with_crypto(&self.0.join("state.db"), crypto).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn selection(ids: &[CapabilityId]) -> SessionSelection {
    SessionSelection {
        workspace_root: ".".to_string(),
        initial_active: ids.iter().cloned().collect::<BTreeSet<_>>(),
        initial_advertised: BTreeSet::new(),
        overrides: BTreeMap::new(),
    }
}

#[test]
fn approved_skill_identity_revisions_and_owner_scope() {
    let dir = Fixture::new();
    let store = dir.store(Crypto::new([1; 32]));
    let alice = store
        .save_runtime_skill("alice", None, SKILL, Exposure::OnDemand)
        .unwrap()
        .unwrap();
    let bob = store
        .save_runtime_skill("bob", None, SKILL, Exposure::Active)
        .unwrap()
        .unwrap();
    assert_ne!(alice.id, bob.id);
    assert_eq!(
        store.runtime_skill_catalog("alice").unwrap(),
        vec![alice.clone()]
    );
    assert_eq!(store.runtime_skill_catalog("bob").unwrap(), vec![bob]);
    assert!(store
        .runtime_skill_body("bob", &alice.id, alice.revision)
        .unwrap()
        .is_none());
    assert!(store
        .save_runtime_skill(
            "bob",
            Some((&alice.id, alice.revision)),
            UPDATED,
            Exposure::Active
        )
        .unwrap()
        .is_none());
    assert!(!store
        .remove_runtime_skill("bob", &alice.id, alice.revision)
        .unwrap());
    assert_eq!(
        store
            .save_runtime_skill(
                "alice",
                Some((&alice.id, alice.revision)),
                SKILL,
                Exposure::OnDemand
            )
            .unwrap(),
        Some(alice.clone())
    );
    let new = store
        .save_runtime_skill(
            "alice",
            Some((&alice.id, alice.revision)),
            UPDATED,
            Exposure::Active,
        )
        .unwrap()
        .unwrap();
    assert_eq!(new.id, alice.id);
    assert_eq!(new.revision, alice.revision + 1);
    assert!(store
        .runtime_skill_body("alice", &alice.id, alice.revision)
        .unwrap()
        .is_none());
    assert!(store
        .runtime_skill_body("alice", &new.id, new.revision)
        .unwrap()
        .unwrap()
        .contains("New owner"));
    assert!(!store
        .remove_runtime_skill("alice", &new.id, alice.revision)
        .unwrap());
    assert!(store
        .remove_runtime_skill("alice", &new.id, new.revision)
        .unwrap());
    let recreated = store
        .save_runtime_skill("alice", None, SKILL, Exposure::Active)
        .unwrap()
        .unwrap();
    assert_ne!(recreated.id, new.id);
}

#[test]
fn legacy_selection_atomic_create_cas_restart_and_delete() {
    let dir = Fixture::new();
    let crypto = Crypto::new([2; 32]);
    let store = dir.store(crypto.clone());
    let legacy = store.create_session("alice", "legacy").unwrap();
    assert!(store
        .session_capability_state(&legacy.id, "alice")
        .unwrap()
        .is_none());
    let cap = CapabilityId::parse("mcp:operator:build").unwrap();
    let state = selection(std::slice::from_ref(&cap));
    let owned = store
        .create_agent_session_with_selection(
            "alice",
            "start",
            "general",
            None,
            None,
            Some(&["build".into()]),
            None,
            Some(&state),
        )
        .unwrap();
    let initial = store
        .session_capability_state(&owned.id, "alice")
        .unwrap()
        .unwrap();
    assert_eq!(initial.revision, 1);
    assert_eq!(initial.selection, state);
    assert!(store
        .session_capability_state(&owned.id, "bob")
        .unwrap()
        .is_none());
    assert_eq!(
        store
            .patch_session_with_selection(
                &owned.id,
                "bob",
                SessionPatch {
                    title: Some("foreign"),
                    ..Default::default()
                },
                Some((Some(1), &state))
            )
            .unwrap(),
        PatchOutcome::Missing
    );
    let mut disabled = state.clone();
    disabled.overrides.insert(cap.clone(), false);
    assert_eq!(
        store
            .patch_session_with_selection(
                &owned.id,
                "alice",
                SessionPatch {
                    title: Some("new"),
                    ..Default::default()
                },
                Some((Some(1), &disabled))
            )
            .unwrap(),
        PatchOutcome::Updated
    );
    assert_eq!(
        store
            .patch_session_with_selection(
                &owned.id,
                "alice",
                SessionPatch {
                    title: Some("lost"),
                    ..Default::default()
                },
                Some((Some(1), &state))
            )
            .unwrap(),
        PatchOutcome::McpConflict
    );
    assert_eq!(
        store
            .get_session(&owned.id, "alice")
            .unwrap()
            .unwrap()
            .title,
        "new"
    );
    assert_eq!(
        store
            .patch_session_with_selection(
                &owned.id,
                "alice",
                SessionPatch::default(),
                Some((Some(2), &disabled))
            )
            .unwrap(),
        PatchOutcome::Updated
    );
    assert_eq!(
        store
            .patch_session_with_selection(
                &owned.id,
                "alice",
                SessionPatch {
                    mcp_servers: Some((Some(&["other".into()]), &[])),
                    ..Default::default()
                },
                Some((Some(2), &state)),
            )
            .unwrap(),
        PatchOutcome::McpConflict
    );
    assert_eq!(
        store
            .session_capability_state(&owned.id, "alice")
            .unwrap()
            .unwrap()
            .selection,
        disabled
    );
    let mut invalid = disabled.clone();
    invalid.workspace_root = "../bob".to_string();
    let before = store.list_sessions("alice").unwrap().len();
    assert!(store
        .create_agent_session_with_selection(
            "alice",
            "bad",
            "general",
            None,
            None,
            None,
            None,
            Some(&invalid)
        )
        .is_err());
    assert_eq!(store.list_sessions("alice").unwrap().len(), before);
    drop(store);
    let store = dir.store(crypto);
    let after = store
        .session_capability_state(&owned.id, "alice")
        .unwrap()
        .unwrap();
    assert_eq!(after.revision, 2);
    assert!(!after.selection.active(&cap));
    assert!(store.delete_session(&owned.id, "alice").unwrap());
    assert!(store
        .session_capability_state(&owned.id, "alice")
        .unwrap()
        .is_none());
    let count: i64 = store
        .lock()
        .query_row("SELECT count(*) FROM session_capabilities", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn encrypted_records_rotate_and_are_wiped_by_owner() {
    let dir = Fixture::new();
    let old = Crypto::new([3; 32]);
    let new = Crypto::new([4; 32]);
    let store = dir.store(old.clone());
    let skill = store
        .save_runtime_skill("alice", None, SKILL, Exposure::Active)
        .unwrap()
        .unwrap();
    let bob = store
        .save_runtime_skill("bob", None, SKILL, Exposure::Active)
        .unwrap()
        .unwrap();
    let state = selection(std::slice::from_ref(&skill.id));
    let session = store
        .create_agent_session_with_selection(
            "alice",
            "one",
            "general",
            None,
            None,
            None,
            None,
            Some(&state),
        )
        .unwrap();
    let (meta, instructions): (String, String) = store
        .lock()
        .query_row(
            "SELECT metadata,instructions FROM runtime_skills WHERE username='alice'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert!(!meta.contains("Release preparation") && !instructions.contains("Owner-approved"));
    store.rekey(&old, &new).unwrap();
    drop(store);
    let store = dir.store(new);
    assert_eq!(
        store.runtime_skill_catalog("alice").unwrap(),
        vec![skill.clone()]
    );
    assert_eq!(
        store
            .session_capability_state(&session.id, "alice")
            .unwrap()
            .unwrap()
            .selection,
        state
    );
    assert!(store
        .runtime_skill_body("alice", &skill.id, skill.revision)
        .unwrap()
        .unwrap()
        .contains("Owner-approved"));
    crate::user_wipe::wipe_store(&store, "alice").unwrap();
    assert!(store.runtime_skill_catalog("alice").unwrap().is_empty());
    assert!(store
        .session_capability_state(&session.id, "alice")
        .unwrap()
        .is_none());
    assert_eq!(store.runtime_skill_catalog("bob").unwrap(), vec![bob]);
}

#[test]
fn authorized_catalog_resolves_intent_not_grants_and_search_is_bounded() {
    let build = CapabilityMetadata {
        id: CapabilityId::parse("mcp:operator:build").unwrap(),
        name: "Build".into(),
        description: "Build the release".into(),
        exposure: Exposure::Active,
        revision: 1,
    };
    let skill = CapabilityMetadata {
        id: CapabilityId::parse("skill:release").unwrap(),
        name: "Release".into(),
        description: "Release notes".into(),
        exposure: Exposure::OnDemand,
        revision: 1,
    };
    let catalog = vec![build.clone(), skill.clone()];
    let mut selected = SessionSelection::from_catalog(&catalog, ".").unwrap();
    assert_eq!(active_ids(&catalog, &selected), vec![build.id.clone()]);
    assert_eq!(discover(&catalog, &selected, "release", None).len(), 2);
    assert_eq!(
        discover(&catalog, &selected, "", Some(CapabilityKind::Mcp)).len(),
        1
    );
    selected.overrides.insert(build.id.clone(), false);
    selected.overrides.insert(skill.id.clone(), true);
    assert_eq!(active_ids(&catalog, &selected), vec![skill.id.clone()]);
    assert!(active_ids(&[build], &selected).is_empty());
    assert!(discover(&[], &selected, "", None).is_empty());
    let many: Vec<CapabilityMetadata> = (0..100)
        .map(|index| CapabilityMetadata {
            id: CapabilityId::parse(&format!("skill:test{index}")).unwrap(),
            ..skill.clone()
        })
        .collect();
    assert_eq!(discover(&many, &selection(&[]), "", None).len(), 20);
    assert!(
        SkillDocument::parse("---\nname: demo\ndescription: a\ncommand: shell\n---\nbody").is_err()
    );
    assert!(SkillDocument::parse("---\nname: demo\ndescription: x\n---\n").is_err());
    let advertised = CapabilityMetadata {
        exposure: Exposure::Advertised,
        ..skill.clone()
    };
    let initial = SessionSelection::from_catalog(std::slice::from_ref(&advertised), ".").unwrap();
    assert!(initial.advertised(&advertised.id));
    assert!(!initial.active(&advertised.id));
    let changed = CapabilityMetadata {
        exposure: Exposure::Active,
        ..advertised
    };
    assert!(!initial.active(&changed.id));
    assert!(SessionSelection::from_catalog(&catalog, "/etc").is_err());
}
