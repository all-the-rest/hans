//! User-directory reload tests split from `config_reload.rs` (line budget).

use super::*;

#[test]
fn users_are_hot_and_update_the_live_directory() {
    let s = start("users");
    let mut changed = s.value.clone();
    changed["users"].as_array_mut().unwrap().push(json!({
        "username": "dave",
        "passwordHash": hash_password("dave-password").unwrap(),
        "role": "user"
    }));
    write(&s, &changed);
    let (status, body) = reload(&s, "alice", "alice-password");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["changedKeys"], json!(["users"]));
    let (status, body) = request(
        s.port,
        "GET",
        "/api/me",
        &basic("dave", "dave-password"),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["username"], "dave");
    assert_eq!(body["role"], "user");
}

#[test]
fn users_reload_refuses_new_names_with_residual_data() {
    let s = start("users-residual");
    // A previous identity left a conversation behind under "ghost". The DEK
    // is derived from the name, so re-adding it would decrypt the leftovers.
    let conn = rusqlite::Connection::open(s.value["db"].as_str().unwrap()).unwrap();
    conn.busy_timeout(Duration::from_secs(10)).unwrap();
    conn.execute(
        "INSERT INTO sessions (id, username, title, created_at, updated_at)
         VALUES ('ses_ghost', 'ghost', '', 1, 1)",
        [],
    )
    .unwrap();
    drop(conn);
    let mut changed = s.value.clone();
    changed["users"].as_array_mut().unwrap().push(json!({
        "username": "ghost",
        "passwordHash": hash_password("ghost-password").unwrap(),
        "role": "user"
    }));
    write(&s, &changed);
    let (status, body) = reload(&s, "alice", "alice-password");
    assert_eq!(status, 400, "{body}");
    // Nothing was published: the residual name still cannot authenticate.
    let (status, body) = request(
        s.port,
        "GET",
        "/api/me",
        &basic("ghost", "ghost-password"),
        None,
    );
    assert_eq!(status, 401, "{body}");
}

#[test]
fn users_reload_purges_removed_owner_runtime_state() {
    let s = start("users-purge");
    s.app.events.publish("bob", "session.created", json!({}));
    // Subscribed after the publish: no queued frame masks the disconnect.
    let live = s.app.events.subscribe("bob", None);
    let mut changed = s.value.clone();
    changed["users"]
        .as_array_mut()
        .unwrap()
        .retain(|user| user["username"] != "bob");
    write(&s, &changed);
    let (status, body) = reload(&s, "alice", "alice-password");
    assert_eq!(status, 200, "{body}");
    assert!(matches!(
        live.rx.recv_timeout(Duration::from_millis(200)),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
    ));
    let replay = s.app.events.subscribe("bob", Some(0));
    assert!(
        replay.rx.recv_timeout(Duration::from_millis(50)).is_err(),
        "a removed name must not replay old events after a reload"
    );
}

#[test]
fn users_reload_purges_newly_added_owner_runtime_state() {
    let s = start("users-purge-added");
    // Leftover in-memory state of an earlier identity that is not live. A
    // name added by the reload must not inherit it.
    s.app
        .events
        .publish("dave", "session.created", json!({"sessionId": "ses_ghost"}));
    let mut changed = s.value.clone();
    changed["users"].as_array_mut().unwrap().push(json!({
        "username": "dave",
        "passwordHash": hash_password("dave-password").unwrap(),
        "role": "user"
    }));
    write(&s, &changed);
    let (status, body) = reload(&s, "alice", "alice-password");
    assert_eq!(status, 200, "{body}");
    let replay = s.app.events.subscribe("dave", Some(0));
    assert!(
        replay.rx.recv_timeout(Duration::from_millis(50)).is_err(),
        "a newly added name must not replay a previous identity's events"
    );
}
