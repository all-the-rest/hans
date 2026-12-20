//! Browser cleanup error paths (#123 follow-ups): artifact-cleanup failures
//! on `DELETE /api/sessions/:id/browser/profile` and on session deletion.
//! Kept in their own file because `tests/browser_streaming.rs` is already at
//! the ratchet ceiling.

use base64::Engine;
use hans::browser::control::ControlState;
use hans::http::{bind, serve_listener, App};
use serde_json::json;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const ALICE_HASH: &str = "scrypt$16$test-salt-alice$PD5g5MXSF24JN7QKJ19OriT_q48tuOyOVOYeaCgJSPU";

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    app: App,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn start_server(name: &str) -> TestServer {
    let dir =
        std::env::temp_dir().join(format!("hans-profile-delete-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": ALICE_HASH, "role": "browser-role"}],
        "roles": {"browser-role": ["browser"]},
        "sandbox": {
            "runtime": "local",
            "dataDir": dir.join("sandboxes"),
            "allowNetwork": true,
            "uidBase": 23000
        },
        "provider": {"type": "fake"},
        "browser": {}
    });
    let config = hans::config::validate_config(&value, "profile-delete-test").unwrap();
    let app = App::create(config, &mut |_| {}).unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let server_app = app.clone();
    std::thread::spawn(move || serve_listener(server_app, listener, flag));
    TestServer {
        port,
        shutdown,
        app,
    }
}

fn basic(user: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{user}-password"))
    )
}

fn request(port: u16, method: &str, path: &str, auth: &str) -> u16 {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let text = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\nAuthorization: {auth}\r\n\r\n"
    );
    stream.write_all(text.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response);
    text.lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0)
}

#[test]
fn profile_delete_reports_500_when_artifact_cleanup_fails() {
    let server = start_server("artifact-failure");
    let session = server.app.store.create_session("alice", "browser").unwrap();
    server
        .app
        .browser_artifacts
        .insert_frame(
            "alice",
            &session.id,
            "tab-1",
            "att_1",
            b"\xff\xd8\xff\xe0JFIF-profile-artifact-failure\xff\xd9",
            640,
            360,
            server.app.browser_artifacts.owner_generation("alice"),
        )
        .unwrap();
    // A trigger makes only the owner-scoped artifact DELETE fail, so this
    // exercises the artifacts-error branch deterministically (the streaming
    // suite's 500 test forces the tree-removal error instead).
    let connection = rusqlite::Connection::open(&server.app.config.db).unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER force_artifact_delete_failure
               BEFORE DELETE ON browser_artifacts
               BEGIN SELECT RAISE(ABORT, 'forced artifact delete failure'); END;",
        )
        .unwrap();
    let status = request(
        server.port,
        "DELETE",
        &format!("/api/sessions/{}/browser/profile", session.id),
        &basic("alice"),
    );
    assert_eq!(status, 500, "artifact cleanup failure is reported");
    // The failed DELETE left the row in place instead of reporting zero rows.
    assert_eq!(
        server
            .app
            .browser_artifacts
            .count_for_session("alice", &session.id),
        1
    );
    connection
        .execute_batch("DROP TRIGGER force_artifact_delete_failure")
        .unwrap();
    let _ = server.app.wipe_user_data("alice");
}

#[test]
fn session_delete_skips_browser_state_of_a_recreated_id() {
    let server = start_server("recreated-skip");
    let session = server.app.store.create_session("alice", "browser").unwrap();
    let attach = server
        .app
        .attachments
        .attach("alice", &session.id, "browser", 4, json!({}))
        .unwrap();
    server
        .app
        .browser_control
        .takeover("alice", &session.id, &attach.attachment_id, "general")
        .unwrap();
    let jpeg = b"\xff\xd8\xff\xe0JFIF-recreated-skip\xff\xd9";
    for _ in 0..2 {
        server
            .app
            .browser_artifacts
            .insert_frame(
                "alice",
                &session.id,
                "tab-1",
                &attach.attachment_id,
                jpeg,
                640,
                360,
                server.app.browser_artifacts.owner_generation("alice"),
            )
            .unwrap();
    }
    // Recreate the row inside the delete transaction: this models a
    // concurrent recreate deterministically instead of racing threads.
    let connection = rusqlite::Connection::open(&server.app.config.db).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE recreate_once (flag INTEGER);
             INSERT INTO recreate_once VALUES (1);
             CREATE TRIGGER recreate_session_after_delete
               AFTER DELETE ON sessions
               WHEN EXISTS (SELECT 1 FROM recreate_once)
             BEGIN
               DELETE FROM recreate_once;
               INSERT INTO sessions
                 (id, username, title, agent, parent_id, shared_public,
                  created_at, updated_at, archived_at)
               VALUES
                 (OLD.id, OLD.username, OLD.title, OLD.agent, OLD.parent_id,
                  OLD.shared_public, OLD.created_at, OLD.updated_at,
                  OLD.archived_at);
             END;",
        )
        .unwrap();
    assert_eq!(
        request(
            server.port,
            "DELETE",
            &format!("/api/sessions/{}", session.id),
            &basic("alice"),
        ),
        204
    );
    // The recreated session is a new owner of the id: its control lease and
    // the frame sequence survive the delete of the old incarnation.
    assert!(server
        .app
        .store
        .get_session(&session.id, "alice")
        .unwrap()
        .is_some());
    assert_eq!(
        server
            .app
            .browser_control
            .view("alice", &session.id)
            .control,
        ControlState::Owner
    );
    let third = server
        .app
        .browser_artifacts
        .insert_frame(
            "alice",
            &session.id,
            "tab-1",
            "att_new",
            jpeg,
            640,
            360,
            server.app.browser_artifacts.owner_generation("alice"),
        )
        .unwrap();
    assert_eq!(third.seq, 3, "the recreated session kept the sequence");
    connection
        .execute_batch("DROP TRIGGER recreate_session_after_delete; DROP TABLE recreate_once")
        .unwrap();
    let _ = server.app.wipe_user_data("alice");
}

#[test]
fn session_delete_reports_500_when_artifact_cleanup_fails() {
    let server = start_server("session-artifact-failure");
    let session = server.app.store.create_session("alice", "browser").unwrap();
    server
        .app
        .browser_artifacts
        .insert_frame(
            "alice",
            &session.id,
            "tab-1",
            "att_1",
            b"\xff\xd8\xff\xe0JFIF-session-artifact-failure\xff\xd9",
            640,
            360,
            server.app.browser_artifacts.owner_generation("alice"),
        )
        .unwrap();
    // Dropping the table makes the post-delete `remove_session` fail while the
    // session-tree deletion itself (sessions/messages) still succeeds. The
    // route must report the cleanup error instead of a silent 204.
    let connection = rusqlite::Connection::open(&server.app.config.db).unwrap();
    connection
        .execute_batch("DROP TABLE browser_artifacts")
        .unwrap();
    let events = server.app.events.subscribe("alice", Some(0));
    let status = request(
        server.port,
        "DELETE",
        &format!("/api/sessions/{}", session.id),
        &basic("alice"),
    );
    assert_eq!(status, 500, "artifact cleanup failure is reported");
    // The session delete itself committed: the row is gone.
    assert!(server
        .app
        .store
        .get_session(&session.id, "alice")
        .unwrap()
        .is_none());
    // A cleanup failure is not a delete failure: the committed delete is
    // still audited and announced.
    let audit = server.app.store.list_audit(100).unwrap();
    assert!(
        audit
            .iter()
            .any(|entry| entry.action == "session.delete" && entry.detail == session.id),
        "the committed session delete is audited"
    );
    let mut announced = false;
    while let Ok(event) = events.rx.try_recv() {
        let event = event.as_ref().clone();
        if event["type"] == "session.deleted" && event["data"]["sessionId"] == json!(session.id) {
            announced = true;
        }
    }
    assert!(announced, "the committed session delete is announced");
    drop(connection);
}
