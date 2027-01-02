use super::*;
use crate::virtual_model::{FundingScope, ModelNode, ModelPurpose};

fn node(id: &str) -> ModelNode {
    ModelNode {
        provider_id: "synthetic-provider".into(),
        model_id: id.into(),
        connection_id: "synthetic-connection".into(),
    }
}
fn eligible(node: ModelNode, purpose: ModelPurpose, space: Option<&str>) -> EligibleModel {
    EligibleModel {
        node,
        purpose,
        funding: FundingScope::Personal,
        embedding_space: space.map(str::to_owned),
    }
}
fn definition(id: &str, nodes: Vec<ModelNode>, purpose: ModelPurpose) -> VirtualModel {
    VirtualModel {
        id: id.into(),
        name: "synthetic title".into(),
        revision: 1,
        nodes,
        purpose,
    }
}
fn database() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    ensure_schema(&conn).unwrap();
    ensure_schema(&conn).unwrap();
    conn
}

#[test]
fn owner_local_create_list_encrypted_revision_and_stale_cas() {
    let mut db = database();
    let crypto = Crypto::new([7; 32]);
    let a = node("one");
    let cat = [eligible(a.clone(), ModelPurpose::Chat, None)];
    let d = definition("chain-synthetic", vec![a.clone()], ModelPurpose::Chat);
    assert_eq!(
        create(&mut db, &crypto, "alice", d.clone(), &cat),
        Ok(d.clone())
    );
    assert_eq!(
        create(&mut db, &crypto, "alice", d.clone(), &cat),
        Err(Error::AlreadyExists)
    );
    assert_eq!(get(&db, &crypto, "bob", &d.id), Err(Error::NotFound));
    assert!(list(&db, &crypto, "bob").unwrap().is_empty());
    assert_eq!(
        create(&mut db, &crypto, "bob", d.clone(), &cat),
        Ok(d.clone())
    );
    let sealed: String = db
        .query_row(
            "SELECT sealed FROM virtual_model_definitions WHERE owner='alice'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(sealed.starts_with(PREFIX));
    assert!(!sealed.contains("synthetic title") && !sealed.contains("synthetic-connection"));
    let updated = revise(
        &mut db,
        &crypto,
        "alice",
        &d.id,
        RevisionEdit {
            expected_revision: 1,
            name: "updated title".into(),
            nodes: vec![a.clone()],
        },
        &cat,
    )
    .unwrap();
    assert_eq!(updated.id, d.id);
    assert_eq!(updated.revision, 2);
    assert_eq!(
        revise(
            &mut db,
            &crypto,
            "alice",
            &d.id,
            RevisionEdit {
                expected_revision: 1,
                name: "stale".into(),
                nodes: vec![a]
            },
            &cat
        ),
        Err(Error::Revision(RevisionError::StaleRevision))
    );
    assert_eq!(list(&db, &crypto, "alice"), Ok(vec![updated]));
    assert_eq!(get(&db, &crypto, "bob", &d.id), Ok(d));
}

#[test]
fn stored_embedding_pin_allows_verified_same_space_replacement_and_rejects_drift() {
    let mut db = database();
    let crypto = Crypto::new([9; 32]);
    let a = node("one");
    let b = node("two");
    let c = node("three");
    let cat = [
        eligible(a.clone(), ModelPurpose::Embeddings, Some("space-a")),
        eligible(b.clone(), ModelPurpose::Embeddings, Some("space-a")),
        eligible(c.clone(), ModelPurpose::Embeddings, Some("space-b")),
    ];
    let d = definition("chain-embeddings", vec![a], ModelPurpose::Embeddings);
    create(&mut db, &crypto, "alice", d.clone(), &cat).unwrap();
    let next = revise(
        &mut db,
        &crypto,
        "alice",
        &d.id,
        RevisionEdit {
            expected_revision: 1,
            name: "same space".into(),
            nodes: vec![b.clone()],
        },
        &cat,
    )
    .unwrap();
    assert_eq!(next.revision, 2);
    assert_eq!(
        revise(
            &mut db,
            &crypto,
            "alice",
            &d.id,
            RevisionEdit {
                expected_revision: 2,
                name: "different".into(),
                nodes: vec![c]
            },
            &cat
        ),
        Err(Error::Revision(RevisionError::Definition(
            DefinitionError::IncompatibleEmbeddings
        )))
    );
    let drifted = [eligible(
        b.clone(),
        ModelPurpose::Embeddings,
        Some("space-b"),
    )];
    assert_eq!(
        revise(
            &mut db,
            &crypto,
            "alice",
            &d.id,
            RevisionEdit {
                expected_revision: 2,
                name: "renamed".into(),
                nodes: vec![b]
            },
            &drifted
        ),
        Err(Error::Revision(RevisionError::Definition(
            DefinitionError::IncompatibleEmbeddings
        )))
    );
    assert_eq!(get(&db, &crypto, "alice", &d.id), Ok(next));
}

#[test]
fn refuses_plaintext_disabled_crypto_and_copied_ciphertext() {
    let mut db = database();
    let crypto = Crypto::new([3; 32]);
    let a = node("one");
    let cat = [eligible(a.clone(), ModelPurpose::Chat, None)];
    let d = definition("chain-synthetic", vec![a], ModelPurpose::Chat);
    assert_eq!(
        create(&mut db, &Crypto::disabled(), "alice", d.clone(), &cat),
        Err(Error::EncryptionRequired)
    );
    create(&mut db, &crypto, "alice", d.clone(), &cat).unwrap();
    db.execute("INSERT INTO virtual_model_definitions SELECT 'bob',id,revision,sealed FROM virtual_model_definitions WHERE owner='alice'", []).unwrap();
    assert_eq!(
        get(&db, &crypto, "bob", &d.id),
        Err(Error::InvalidStoredData)
    );
    db.execute(
        "UPDATE virtual_model_definitions SET revision=2 WHERE owner='alice'",
        [],
    )
    .unwrap();
    assert_eq!(
        get(&db, &crypto, "alice", &d.id),
        Err(Error::InvalidStoredData)
    );
    db.execute(
        "UPDATE virtual_model_definitions SET sealed='plaintext' WHERE owner='alice'",
        [],
    )
    .unwrap();
    assert_eq!(list(&db, &crypto, "alice"), Err(Error::InvalidStoredData));
}

#[test]
fn quota_and_initial_revision_are_enforced_before_any_change() {
    let mut db = database();
    let crypto = Crypto::new([5; 32]);
    let a = node("one");
    let cat = [eligible(a.clone(), ModelPurpose::Chat, None)];
    let mut invalid = definition("chain-invalid", vec![a.clone()], ModelPurpose::Chat);
    invalid.revision = 2;
    assert_eq!(
        create(&mut db, &crypto, "alice", invalid, &cat),
        Err(Error::InvalidRevision)
    );
    for n in 0..MAX_DEFINITIONS_PER_OWNER {
        let d = definition(&format!("chain-{n}"), vec![a.clone()], ModelPurpose::Chat);
        create(&mut db, &crypto, "alice", d, &cat).unwrap();
    }
    let overflow = definition("chain-overflow", vec![a], ModelPurpose::Chat);
    assert_eq!(
        create(&mut db, &crypto, "alice", overflow, &cat),
        Err(Error::Limit)
    );
    assert_eq!(
        list(&db, &crypto, "alice").unwrap().len(),
        MAX_DEFINITIONS_PER_OWNER as usize
    );
    assert!(list(&db, &crypto, "bob").unwrap().is_empty());
}

#[test]
fn encrypted_definition_survives_reopen_and_concurrent_edit_has_one_winner() {
    struct TempDirectory(std::path::PathBuf);
    impl Drop for TempDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).unwrap();
    let temp = TempDirectory(std::env::temp_dir().join(format!(
        "hans-virtual-fixture-{}-{:x}",
        std::process::id(),
        u64::from_ne_bytes(random)
    )));
    std::fs::create_dir(&temp.0).unwrap();
    let path = temp.0.join("fixture.sqlite");
    let crypto = Crypto::new([11; 32]);
    let a = node("one");
    let cat = [eligible(a.clone(), ModelPurpose::Chat, None)];
    let d = definition("chain-reopen", vec![a.clone()], ModelPurpose::Chat);
    {
        let mut db = Connection::open(&path).unwrap();
        ensure_schema(&db).unwrap();
        create(&mut db, &crypto, "alice", d.clone(), &cat).unwrap();
    }
    let barrier = std::sync::Barrier::new(2);
    let outcomes = std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            let mut db = Connection::open(&path).unwrap();
            db.busy_timeout(std::time::Duration::from_secs(3)).unwrap();
            barrier.wait();
            revise(
                &mut db,
                &crypto,
                "alice",
                &d.id,
                RevisionEdit {
                    expected_revision: 1,
                    name: "first".into(),
                    nodes: vec![a.clone()],
                },
                &cat,
            )
        });
        let second = scope.spawn(|| {
            let mut db = Connection::open(&path).unwrap();
            db.busy_timeout(std::time::Duration::from_secs(3)).unwrap();
            barrier.wait();
            revise(
                &mut db,
                &crypto,
                "alice",
                &d.id,
                RevisionEdit {
                    expected_revision: 1,
                    name: "second".into(),
                    nodes: vec![a.clone()],
                },
                &cat,
            )
        });
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        outcomes
            .iter()
            .filter(|result| **result == Err(Error::Revision(RevisionError::StaleRevision)))
            .count(),
        1
    );
    let db = Connection::open(&path).unwrap();
    let actual = get(&db, &crypto, "alice", &d.id).unwrap();
    assert_eq!(actual.revision, 2);
    assert_eq!(outcomes.into_iter().find_map(Result::ok), Some(actual));
}

#[test]
fn lifecycle_rekey_is_owner_scoped_and_preserves_metadata() {
    let mut db = database();
    let old = Crypto::new([12; 32]);
    let new = Crypto::new([13; 32]);
    let a = node("one");
    let cat = [eligible(
        a.clone(),
        ModelPurpose::Embeddings,
        Some("space-a"),
    )];
    let d = definition("chain-lifecycle", vec![a], ModelPurpose::Embeddings);
    for owner in ["alice", "bob"] {
        create(&mut db, &old, owner, d.clone(), &cat).unwrap();
    }
    let mut tx = db.transaction().unwrap();
    assert_eq!(rekey_owner(&mut tx, "alice", &old, &new), Ok(1));
    tx.commit().unwrap();
    assert_eq!(get(&db, &new, "alice", &d.id), Ok(d.clone()));
    assert_eq!(
        get(&db, &old, "alice", &d.id),
        Err(Error::InvalidStoredData)
    );
    assert_eq!(
        read(&db, "alice", &d.id, &new)
            .unwrap()
            .embedding_space
            .as_deref(),
        Some("space-a")
    );
    assert_eq!(get(&db, &old, "bob", &d.id), Ok(d.clone()));
    let tx = db.transaction().unwrap();
    assert_eq!(wipe_owner(&tx, "alice"), Ok(1));
    tx.rollback().unwrap();
    assert_eq!(get(&db, &new, "alice", &d.id), Ok(d.clone()));
    let tx = db.transaction().unwrap();
    assert_eq!(wipe_owner(&tx, "alice"), Ok(1));
    assert_eq!(wipe_owner(&tx, "alice"), Ok(0));
    tx.commit().unwrap();
    assert_eq!(get(&db, &new, "alice", &d.id), Err(Error::NotFound));
    assert_eq!(get(&db, &old, "bob", &d.id), Ok(d));
}

#[test]
fn lifecycle_rekey_failure_cannot_partially_commit() {
    let mut db = database();
    let old = Crypto::new([14; 32]);
    let new = Crypto::new([15; 32]);
    let a = node("one");
    let cat = [eligible(a.clone(), ModelPurpose::Chat, None)];
    let first = definition("chain-a", vec![a.clone()], ModelPurpose::Chat);
    let second = definition("chain-z", vec![a], ModelPurpose::Chat);
    for d in [first.clone(), second] {
        create(&mut db, &old, "alice", d, &cat).unwrap();
    }
    db.execute(
        "UPDATE virtual_model_definitions SET sealed='corrupted' WHERE id='chain-z'",
        [],
    )
    .unwrap();
    let mut tx = db.transaction().unwrap();
    assert_eq!(
        rekey_owner(&mut tx, "alice", &old, &Crypto::disabled()),
        Err(Error::EncryptionRequired)
    );
    assert_eq!(
        rekey_owner(&mut tx, "alice", &old, &new),
        Err(Error::InvalidStoredData)
    );
    tx.commit().unwrap();
    assert_eq!(get(&db, &old, "alice", &first.id), Ok(first.clone()));
    assert_eq!(
        get(&db, &new, "alice", &first.id),
        Err(Error::InvalidStoredData)
    );
    let tx = db.transaction().unwrap();
    assert_eq!(wipe_owner(&tx, ""), Err(Error::InvalidOwner));
    assert_eq!(wipe_owner(&tx, "alice"), Ok(2));
    tx.commit().unwrap();
}
