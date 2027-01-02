//! Actual Store lifecycle regression tests using disposable synthetic databases.
use super::*;
use crate::db::Store;
use crate::virtual_model::FundingScope;

struct Fixture(std::path::PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(crate::db::random_id("hans-virtual-lifecycle-"));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn db(&self) -> std::path::PathBuf {
        self.0.join("fixture.db")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn definition() -> (VirtualModel, Vec<EligibleModel>) {
    let node = ModelNode {
        provider_id: "synthetic-provider".into(),
        model_id: "synthetic-model".into(),
        connection_id: "synthetic-connection".into(),
    };
    (
        VirtualModel {
            id: "chain-fixture".into(),
            name: "synthetic chain".into(),
            revision: 1,
            nodes: vec![node.clone()],
            purpose: ModelPurpose::Chat,
        },
        vec![EligibleModel {
            node,
            purpose: ModelPurpose::Chat,
            funding: FundingScope::Personal,
            embedding_space: None,
        }],
    )
}
#[test]
fn actual_store_rotation_and_generic_owner_wipe_cover_definitions() {
    let fixture = Fixture::new();
    let old = Crypto::new([12; 32]);
    let new = Crypto::new([13; 32]);
    let store = Store::open_with_crypto(&fixture.db(), old.clone()).unwrap();
    let (definition, catalogue) = definition();
    for owner in ["alice", "bob"] {
        create(
            &mut store.connection(),
            store.crypto(),
            owner,
            definition.clone(),
            &catalogue,
        )
        .unwrap();
    }
    assert!(crate::user_wipe::residual_state(&store, "alice", &fixture.0).unwrap());
    store.rekey(&old, &new).unwrap();
    drop(store);
    let store = Store::open_with_crypto(&fixture.db(), new.clone()).unwrap();
    for owner in ["alice", "bob"] {
        assert_eq!(
            get(&store.connection(), &new, owner, &definition.id),
            Ok(definition.clone())
        );
        assert_eq!(
            get(&store.connection(), &old, owner, &definition.id),
            Err(Error::InvalidStoredData)
        );
    }
    crate::user_wipe::wipe_store(&store, "alice").unwrap();
    assert!(!crate::user_wipe::residual_state(&store, "alice", &fixture.0).unwrap());
    assert_eq!(
        get(&store.connection(), &new, "alice", &definition.id),
        Err(Error::NotFound)
    );
    assert_eq!(
        get(&store.connection(), &new, "bob", &definition.id),
        Ok(definition)
    );
}
#[test]
fn actual_store_rotation_rolls_back_earlier_owners_and_sessions_on_corruption() {
    let fixture = Fixture::new();
    let old = Crypto::new([22; 32]);
    let new = Crypto::new([23; 32]);
    let store = Store::open_with_crypto(&fixture.db(), old.clone()).unwrap();
    let session = store.create_session("alice", "synthetic title").unwrap();
    let (definition, catalogue) = definition();
    for owner in ["alice", "bob"] {
        create(
            &mut store.connection(),
            store.crypto(),
            owner,
            definition.clone(),
            &catalogue,
        )
        .unwrap();
    }
    store
        .connection()
        .execute(
            "UPDATE virtual_model_definitions SET sealed='corrupted' WHERE owner='bob'",
            [],
        )
        .unwrap();
    assert!(store.rekey(&old, &new).is_err());
    assert_eq!(
        get(&store.connection(), &old, "alice", &definition.id),
        Ok(definition.clone())
    );
    assert_eq!(
        get(&store.connection(), &new, "alice", &definition.id),
        Err(Error::InvalidStoredData)
    );
    assert_eq!(
        store
            .get_session(&session.id, "alice")
            .unwrap()
            .unwrap()
            .title,
        "synthetic title"
    );
    crate::user_wipe::wipe_store(&store, "bob").unwrap();
    store.rekey(&old, &new).unwrap();
    drop(store);
    let store = Store::open_with_crypto(&fixture.db(), new.clone()).unwrap();
    assert_eq!(
        get(&store.connection(), &new, "alice", &definition.id),
        Ok(definition)
    );
    assert_eq!(
        store
            .get_session(&session.id, "alice")
            .unwrap()
            .unwrap()
            .title,
        "synthetic title"
    );
}
