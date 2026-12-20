//! Tests for the owner-scoped store (kept out of `db.rs` for ratchet).
use super::*;

fn store() -> Store {
    let path = std::env::temp_dir().join(format!("hans-db-{}.sqlite", random_id("t")));
    Store::open(&path).unwrap()
}

#[test]
fn sessions_and_messages_are_owner_scoped() {
    let store = store();
    let alice = store.create_session("alice", "hello").unwrap();
    assert!(store.get_session(&alice.id, "bob").unwrap().is_none());
    assert!(store
        .add_message(
            &alice.id,
            "bob",
            NewMessage {
                role: "user",
                content: "stolen",
                ..Default::default()
            }
        )
        .is_err());
    assert!(store
        .list_messages(&alice.id, "bob", 100)
        .unwrap()
        .is_empty());
    let message = store
        .add_message(
            &alice.id,
            "alice",
            NewMessage {
                role: "user",
                content: "hi",
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(message.role, "user");
    assert_eq!(
        store.list_messages(&alice.id, "alice", 100).unwrap().len(),
        1
    );
    assert!(!store.delete_session(&alice.id, "bob").unwrap());
    assert!(store.delete_session(&alice.id, "alice").unwrap());
}

#[test]
fn messages_carry_typed_blocks() {
    let store = store();
    let session = store.create_session("alice", "widgets").unwrap();
    let call = ToolCall {
        id: "c1".into(),
        name: "read_file".into(),
        arguments: serde_json::json!({"path": "a.rs"}),
    };
    let assistant = store
        .add_message(
            &session.id,
            "alice",
            NewMessage {
                role: "assistant",
                content: "see [docs](https://example.test)",
                tool_calls: Some(std::slice::from_ref(&call)),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(assistant.blocks.as_ref().unwrap().len(), 2);
    store
        .add_message(
            &session.id,
            "alice",
            NewMessage {
                role: "tool",
                content: "file body",
                tool_call_id: Some("c1"),
                name: Some("read_file"),
                tool_ok: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
    let ui = r#"[{"kind":"actions","id":"a1","prompt":"Next?","options":[{"id":"go","label":"Go","value":"go"}]}]"#;
    store
        .add_message(
            &session.id,
            "alice",
            NewMessage {
                role: "ui",
                content: ui,
                ..Default::default()
            },
        )
        .unwrap();
    let messages = store.list_messages(&session.id, "alice", 100).unwrap();
    // #74: the persisted ok flag round-trips and serializes as `ok`.
    assert_eq!(messages[1].tool_ok, Some(true));
    let tool_json = serde_json::to_value(&messages[1]).unwrap();
    assert_eq!(tool_json["ok"], true);
    let user_json = serde_json::to_value(&messages[0]).unwrap();
    assert!(user_json.get("ok").is_none(), "{user_json}");
    assert!(matches!(
        messages[1].blocks.as_ref().unwrap()[0],
        Block::Tool {
            status: ui_blocks::Status::Done,
            ..
        }
    ));
    assert!(matches!(
        messages[2].blocks.as_ref().unwrap()[0],
        Block::Actions { .. }
    ));
    let json = serde_json::to_value(&messages[2]).unwrap();
    assert_eq!(json["blocks"][0]["kind"], "actions");
}

fn encrypted_store() -> (Store, std::path::PathBuf, Crypto) {
    let path = std::env::temp_dir().join(format!("hans-db-enc-{}.sqlite", random_id("t")));
    let crypto = Crypto::new([7u8; 32]);
    let store = Store::open_with_crypto(&path, crypto.clone()).unwrap();
    (store, path, crypto)
}

#[test]
fn content_is_encrypted_at_rest_and_bound_to_the_owner() {
    let (store, path, crypto) = encrypted_store();
    let session = store.create_session("alice", "Top secret title").unwrap();
    store
        .add_message(
            &session.id,
            "alice",
            NewMessage {
                role: "user",
                content: "very secret message body",
                ..Default::default()
            },
        )
        .unwrap();

    let raw = Connection::open(&path).unwrap();
    let title: String = raw
        .query_row(
            "SELECT title FROM sessions WHERE id = ?1",
            params![session.id],
            |row| row.get(0),
        )
        .unwrap();
    let content: String = raw
        .query_row(
            "SELECT content FROM messages WHERE session_id = ?1",
            params![session.id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(title.starts_with(crate::crypto::PREFIX));
    assert!(content.starts_with(crate::crypto::PREFIX));
    assert!(!title.contains("Top secret"));
    assert!(!content.contains("very secret"));

    assert_eq!(
        store
            .get_session(&session.id, "alice")
            .unwrap()
            .unwrap()
            .title,
        "Top secret title"
    );
    assert_eq!(
        store.list_messages(&session.id, "alice", 10).unwrap()[0].content,
        "very secret message body"
    );

    // A different master key cannot read the row.
    assert!(Store::open_with_crypto(&path, Crypto::new([8u8; 32]))
        .unwrap()
        .get_session(&session.id, "alice")
        .is_err());

    // A row copied to another user cannot be decrypted with that user's key.
    raw.execute(
        "UPDATE sessions SET username = 'bob' WHERE id = ?1",
        params![session.id],
    )
    .unwrap();
    assert!(store.get_session(&session.id, "bob").is_err());
    assert!(store.get_session(&session.id, "alice").unwrap().is_none());

    drop(raw);
    let _ = crypto;
    let _ = std::fs::remove_file(&path);
}

#[test]
fn rekey_migrates_every_row_in_one_transaction() {
    let (store, path, _) = encrypted_store();
    let session = store.create_session("alice", "title").unwrap();
    store
        .add_message(
            &session.id,
            "alice",
            NewMessage {
                role: "assistant",
                content: "answer",
                ..Default::default()
            },
        )
        .unwrap();
    let new = Crypto::new([9u8; 32]);
    assert!(store.rekey(&Crypto::disabled(), &new).is_err());
    // The wrong old key fails before changing anything.
    assert_eq!(
        store.list_messages(&session.id, "alice", 10).unwrap()[0].content,
        "answer"
    );

    let old = Crypto::new([7u8; 32]);
    assert_eq!(store.rekey(&old, &new).unwrap(), (1, 1));
    assert!(store.get_session(&session.id, "alice").is_err());
    let with_new = Store::open_with_crypto(&path, new).unwrap();
    assert_eq!(
        with_new
            .get_session(&session.id, "alice")
            .unwrap()
            .unwrap()
            .title,
        "title"
    );
    assert_eq!(
        with_new.list_messages(&session.id, "alice", 10).unwrap()[0].content,
        "answer"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn rekey_migrates_plugin_state() {
    let (store, path, _) = encrypted_store();
    let session = store.create_session("alice", "title").unwrap();
    crate::plugin_state::save(
        &store,
        "goal",
        &session.id,
        "alice",
        &serde_json::json!({"text": "ship it", "status": "active"}),
    )
    .unwrap();
    let old = Crypto::new([7u8; 32]);
    let new = Crypto::new([9u8; 32]);
    store.rekey(&old, &new).unwrap();
    let with_new = Store::open_with_crypto(&path, new).unwrap();
    let goal = crate::plugin_state::load(&with_new, "goal", &session.id)
        .unwrap()
        .unwrap();
    assert_eq!(goal["text"], "ship it");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn audit_entries_are_ordered_and_admin_readable() {
    let path = std::env::temp_dir().join(format!("hans-db-audit-{}.sqlite", random_id("t")));
    let store = Store::open(&path).unwrap();
    store
        .audit("alice", "login", "password", Some("127.0.0.1"))
        .unwrap();
    store
        .audit("bob", "tool", "shell ok=true 3ms", None)
        .unwrap();
    let entries = store.list_audit(10).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].action, "tool");
    assert_eq!(entries[0].ip, None);
    assert_eq!(entries[1].username, "alice");
    assert_eq!(entries[1].ip.as_deref(), Some("127.0.0.1"));
    assert_eq!(store.list_audit(1).unwrap().len(), 1);

    // The audit log is append-only at the database level, not just by
    // application convention.
    let raw = rusqlite::Connection::open(&path).unwrap();
    assert!(raw
        .execute("UPDATE audit_log SET action = 'tampered' WHERE id = 1", [])
        .is_err());
    assert!(raw
        .execute("DELETE FROM audit_log WHERE id = 1", [])
        .is_err());
    assert_eq!(store.list_audit(10).unwrap().len(), 2);
}

#[test]
fn workspace_bindings_reject_uid_and_inode_changes() {
    let store = store();
    store
        .check_workspace_binding("alice", 20000, 10, 20)
        .unwrap();
    store
        .check_workspace_binding("alice", 20000, 10, 20)
        .unwrap();
    assert!(store
        .check_workspace_binding("alice", 20001, 10, 20)
        .is_err());
    assert!(store
        .check_workspace_binding("alice", 20000, 10, 21)
        .is_err());
    // A UID cannot be shared with a second username.
    assert!(store.check_workspace_binding("bob", 20000, 10, 20).is_err());
    store.check_workspace_binding("bob", 20001, 10, 20).unwrap();
    assert_eq!(
        store.workspace_binding("alice").unwrap(),
        Some((20000, 10, 20))
    );
    store.clear_binding("alice").unwrap();
    assert_eq!(store.workspace_binding("alice").unwrap(), None);
}

#[test]
fn uids_are_stable_and_unique() {
    let store = store();
    let alice = store.allocate_uid("alice", 20000).unwrap();
    let bob = store.allocate_uid("bob", 20000).unwrap();
    assert_eq!(alice, 20000);
    assert_eq!(bob, 20001);
    assert_eq!(store.allocate_uid("alice", 20000).unwrap(), alice);
}

#[test]
fn sessions_carry_agent_and_parent() {
    let store = store();
    let parent = store.create_session("alice", "root").unwrap();
    assert_eq!(parent.agent, "general");
    assert_eq!(parent.parent_id, None);

    let child = store
        .create_agent_session("alice", "search", "build", Some(&parent.id))
        .unwrap();
    assert_eq!(child.agent, "build");
    assert_eq!(child.parent_id.as_deref(), Some(parent.id.as_str()));

    let listed = store.list_sessions("alice").unwrap();
    let child_row = listed.iter().find(|row| row.id == child.id).unwrap();
    assert_eq!(child_row.agent, "build");
    assert_eq!(child_row.parent_id.as_deref(), Some(parent.id.as_str()));

    let children = store.child_sessions(&parent.id, "alice").unwrap();
    assert_eq!(children.len(), 1);
    assert_eq!(children[0].id, child.id);
    assert!(store.child_sessions(&parent.id, "bob").unwrap().is_empty());

    assert!(store
        .create_agent_session("alice", "nope", "root", None)
        .is_err());
    assert!(store
        .create_agent_session("alice", "nope", "general", Some("ses_missing"))
        .is_err());
    assert!(store
        .create_agent_session("bob", "nope", "general", Some(&parent.id))
        .is_err());
}

#[test]
fn deleting_a_parent_removes_its_subagents() {
    let store = store();
    let parent = store.create_session("alice", "root").unwrap();
    let child = store
        .create_agent_session("alice", "child", "general", Some(&parent.id))
        .unwrap();
    let grandchild = store
        .create_agent_session("alice", "grandchild", "plan", Some(&child.id))
        .unwrap();
    store
        .add_message(
            &child.id,
            "alice",
            NewMessage {
                role: "user",
                content: "hello",
                ..Default::default()
            },
        )
        .unwrap();

    assert!(store.delete_session(&parent.id, "alice").unwrap());
    assert!(store.get_session(&parent.id, "alice").unwrap().is_none());
    assert!(store.get_session(&child.id, "alice").unwrap().is_none());
    assert!(store
        .get_session(&grandchild.id, "alice")
        .unwrap()
        .is_none());
    assert!(store
        .list_messages(&child.id, "alice", 10)
        .unwrap()
        .is_empty());
}

#[test]
    #[rustfmt::skip]
    fn shared_sessions_are_readable_by_grantees_and_public_viewers() {
        let store = store();
        let session = store.create_session("alice", "shared title").unwrap();
        store.add_message(&session.id, "alice", NewMessage { role: "user", content: "shared text", ..Default::default() }).unwrap();
        let child = store.create_agent_session("alice", "child", "build", Some(&session.id)).unwrap();
        assert!(store.get_readable_session(&session.id, "bob", true, true).unwrap().is_none());
        assert!(store.grant_share(&session.id, "alice", "bob").unwrap());
        let viewed = store.get_readable_session(&session.id, "bob", true, true).unwrap().unwrap();
        assert_eq!(viewed.username, "alice");
        assert_eq!(viewed.title, "shared title");
        let readable = store.list_readable_messages(&session.id, "bob", true, true, 10).unwrap();
        assert_eq!(readable[0].content, "shared text");
        assert_eq!(store.list_readable_sessions("bob", true, true).unwrap().len(), 2, "parent and inherited child");
        assert_eq!(store.readable_child_sessions(&session.id, "bob", true, true).unwrap()[0].id, child.id);
        // Legacy owner-only methods are untouched by a grant.
        assert!(store.get_session(&session.id, "bob").unwrap().is_none());
        assert!(store.list_sessions("bob").unwrap().is_empty());
        assert!(store.list_messages(&session.id, "bob", 10).unwrap().is_empty());
        assert!(store.shares(&session.id, "bob").unwrap().is_none());
        assert_eq!(store.shares(&session.id, "alice").unwrap().unwrap().0, vec!["bob"]);
        // Switching the runtime flags off makes stored rows inert, not gone.
        assert!(store.get_readable_session(&session.id, "bob", false, false).unwrap().is_none());
        assert!(store.list_readable_sessions("bob", false, false).unwrap().is_empty());
        assert!(!store.grant_share(&session.id, "bob", "carol").unwrap());
        assert!(store.set_shared_public(&session.id, "alice", true).unwrap());
        assert!(store.revoke_share(&session.id, "alice", "bob").unwrap());
        assert!(store.get_readable_session(&session.id, "carol", true, true).unwrap().is_some());
        assert!(store.get_readable_session(&session.id, "carol", false, true).unwrap().is_none());
        let (users, public) = store.shares(&session.id, "alice").unwrap().unwrap();
        assert!(users.is_empty());
        assert!(public);
    }

#[test]
    #[rustfmt::skip]
    fn deleting_a_session_cascades_its_shares() {
        let store = store();
        let session = store.create_session("alice", "gone").unwrap();
        store.grant_share(&session.id, "alice", "bob").unwrap();
        assert!(store.delete_session(&session.id, "alice").unwrap());
        let count: i64 = store.lock().query_row("SELECT COUNT(*) FROM session_shares", [], |row| row.get(0)).unwrap();
        assert_eq!(count, 0);
    }

#[test]
fn wave0_columns_migrate_idempotently_and_finalise_is_owner_scoped() {
    let path = std::env::temp_dir().join(format!("hans-db-{}.sqlite", random_id("t")));
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE sessions (
                   id TEXT PRIMARY KEY,
                   username TEXT NOT NULL,
                   title TEXT NOT NULL DEFAULT '',
                   created_at INTEGER NOT NULL,
                   updated_at INTEGER NOT NULL
                 );
                 INSERT INTO sessions VALUES ('ses_legacy', 'alice', 'old', 1, 1);",
        )
        .unwrap();
    }
    // Opening adds the Wave 0 columns without losing the row; reopening is a no-op.
    let store = Store::open(&path).unwrap();
    let session = store.get_session("ses_legacy", "alice").unwrap().unwrap();
    assert_eq!(session.model, None);
    assert!(!session.pinned);
    assert!(!session.archived);
    let with_model = store
        .create_agent_session_model("alice", "m", "general", None, Some("gpt-x"))
        .unwrap();
    assert_eq!(with_model.model.as_deref(), Some("gpt-x"));
    let message = store
        .add_message(
            &with_model.id,
            "alice",
            NewMessage {
                role: "assistant",
                content: "placeholder",
                ..Default::default()
            },
        )
        .unwrap();
    let usage = serde_json::json!({"inputTokens": 3});
    let done = store
        .finalise_message(
            &message.id.to_string(),
            "alice",
            "final",
            None,
            Some(&usage),
            Some("gpt-x"),
        )
        .unwrap()
        .unwrap();
    assert_eq!(done.content, "final");
    assert_eq!(done.model.as_deref(), Some("gpt-x"));
    assert_eq!(done.usage, Some(usage));
    // Foreign finalise/delete see nothing.
    assert!(store
        .finalise_message(&message.id.to_string(), "bob", "x", None, None, None)
        .unwrap()
        .is_none());
    assert!(!store
        .delete_message(&message.id.to_string(), "bob")
        .unwrap());
    assert!(store
        .delete_message(&message.id.to_string(), "alice")
        .unwrap());
    assert!(store
        .list_messages(&with_model.id, "alice", 10)
        .unwrap()
        .is_empty());
    let reopened = Store::open(&path).unwrap();
    assert!(reopened
        .get_session("ses_legacy", "alice")
        .unwrap()
        .is_some());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn v03_sessions_are_migrated_to_general() {
    let path = std::env::temp_dir().join(format!("hans-db-{}.sqlite", random_id("t")));
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE sessions (
                   id TEXT PRIMARY KEY,
                   username TEXT NOT NULL,
                   title TEXT NOT NULL DEFAULT '',
                   created_at INTEGER NOT NULL,
                   updated_at INTEGER NOT NULL
                 );
                 INSERT INTO sessions VALUES ('ses_legacy', 'alice', 'old', 1, 1);",
        )
        .unwrap();
    }
    let store = Store::open(&path).unwrap();
    let session = store.get_session("ses_legacy", "alice").unwrap().unwrap();
    assert_eq!(session.agent, "general");
    assert_eq!(session.parent_id, None);
    assert!(!session.shared_public);
    assert_eq!(
        store
            .list_readable_sessions("bob", true, true)
            .unwrap()
            .len(),
        0
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn delete_session_tree_if_unchanged_rejects_changed_tree() {
    let path = std::env::temp_dir().join(format!("hans-db-{}.sqlite", random_id("treecmp")));
    let store = Store::open(&path).unwrap();
    let parent = store.create_session("alice", "parent").unwrap();
    let child = store
        .create_agent_session("alice", "child", "general", Some(&parent.id))
        .unwrap();
    let first = store.session_tree_ids(&parent.id, "alice").unwrap();
    assert_eq!(first.len(), 2);
    let grandchild = store
        .create_agent_session("alice", "grandchild", "general", Some(&child.id))
        .unwrap();
    assert!(store
        .delete_session_tree_if_unchanged(&parent.id, "alice", &first)
        .unwrap()
        .is_none());
    assert!(store.get_session(&parent.id, "alice").unwrap().is_some());
    assert!(store.get_session(&child.id, "alice").unwrap().is_some());
    assert!(store
        .get_session(&grandchild.id, "alice")
        .unwrap()
        .is_some());
    let second = store.session_tree_ids(&parent.id, "alice").unwrap();
    assert_eq!(second.len(), 3);
    let deleted = store
        .delete_session_tree_if_unchanged(&parent.id, "alice", &second)
        .unwrap()
        .unwrap();
    assert_eq!(deleted, second);
    assert!(store.get_session(&parent.id, "alice").unwrap().is_none());
    assert!(store
        .get_session(&grandchild.id, "alice")
        .unwrap()
        .is_none());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn child_creation_cannot_race_parent_tree_delete_into_orphan() {
    let path = std::env::temp_dir().join(format!("hans-db-{}.sqlite", random_id("parentrace")));
    let store = std::sync::Arc::new(Store::open(&path).unwrap());
    for _ in 0..12 {
        let parent = store.create_session("alice", "root").unwrap();
        let parent_id = parent.id.clone();
        let creator = store.clone();
        let deleter = store.clone();
        let create_parent = parent_id.clone();
        let create_handle = std::thread::spawn(move || {
            creator.create_agent_session("alice", "child", "general", Some(&create_parent))
        });
        let delete_parent = parent_id.clone();
        let delete_handle =
            std::thread::spawn(move || deleter.delete_session_tree(&delete_parent, "alice"));
        let created = create_handle.join().unwrap();
        delete_handle.join().unwrap().unwrap();
        if let Ok(child) = created {
            // If creation won the race, the delete must have removed the child
            // too (both rows gone), never leaving a child without its parent.
            if store.get_session(&child.id, "alice").unwrap().is_some() {
                assert!(
                    store.get_session(&parent_id, "alice").unwrap().is_some(),
                    "child survived without its parent"
                );
            }
        }
        for session in store.list_sessions("alice").unwrap() {
            if let Some(parent_id) = session.parent_id {
                assert!(
                    store.get_session(&parent_id, "alice").unwrap().is_some(),
                    "orphan child row left behind"
                );
            }
        }
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn patch_session_guards_the_subset_and_reports_missing_or_conflict() {
    use crate::session_store::{PatchOutcome, SessionPatch};
    let path = std::env::temp_dir().join(format!("hans-db-{}.sqlite", random_id("patch")));
    let store = Store::open(&path).unwrap();
    let session = store.create_session("alice", "patch").unwrap();
    let names = |items: &[&str]| {
        items
            .iter()
            .map(|item| item.to_string())
            .collect::<Vec<_>>()
    };
    // First narrowing from "no stored subset" succeeds.
    let requested = names(&["a", "b"]);
    let outcome = store
        .patch_session(
            &session.id,
            "alice",
            SessionPatch {
                mcp_servers: Some((None, &requested)),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(outcome, PatchOutcome::Updated);
    // The store's own narrowing guard rejects a name outside the expected
    // value before any write (the HTTP layer checked first, this repeats it).
    let expected = names(&["a", "b"]);
    let widened = names(&["c"]);
    let error = store
        .patch_session(
            &session.id,
            "alice",
            SessionPatch {
                mcp_servers: Some((Some(&expected), &widened)),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(error.contains("can only narrow"), "{error}");
    // A lost compare-and-swap is its own outcome, and it rolled back.
    let stale = names(&["a"]);
    let narrowed = names(&[]);
    let outcome = store
        .patch_session(
            &session.id,
            "alice",
            SessionPatch {
                mcp_servers: Some((Some(&stale), &narrowed)),
                title: Some("must roll back"),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(outcome, PatchOutcome::McpConflict);
    let stored = store.get_session(&session.id, "alice").unwrap().unwrap();
    assert_eq!(stored.mcp_servers, Some(names(&["a", "b"])));
    assert_eq!(
        stored.title, "patch",
        "the CAS failure rolled the title back"
    );
    // The in-transaction Missing branch: unknown id and foreign owner.
    for (id, username) in [("ses_does_not_exist", "alice"), (&session.id[..], "bob")] {
        let outcome = store
            .patch_session(
                id,
                username,
                SessionPatch {
                    title: Some("x"),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(outcome, PatchOutcome::Missing, "{id} as {username}");
    }
    let _ = std::fs::remove_file(&path);
}
