//! Wave 3 / #55: fork-from-message (copy older rows only, re-encrypted,
//! original untouched, subagent children stay with the source), pin and
//! archive via PATCH, and the `?archived=` list filter.

use base64::Engine;
use hans::config::{validate_config, Config};
use hans::crypto::Crypto;
use hans::db::{now_ms, NewMessage, Store};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

struct Fixture {
    port: u16,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
    store: Arc<Store>,
    events: Arc<hans::events::EventBus>,
    limiter: Arc<hans::ratelimit::RateLimiter>,
    secret: String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn config(dir: &std::path::Path) -> Config {
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hans::auth::hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hans::auth::hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 29700},
        "providers": {"main": {"type": "fake", "model": "m1"}},
        "models": [{"id": "m1", "provider": "main", "default": true}],
        "agent": {"maxSteps": 4, "historyMessages": 20},
        "limits": {"loginPerMinute": 10000, "messagesPerMinute": 10000, "toolCallsPerMinute": 10000},
        "sharing": {"enabled": true, "allowPublic": false, "allowedUsers": ["bob"]}
    });
    validate_config(&input, "fork-pin-test").unwrap()
}

fn fixture() -> Fixture {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!(
        "hans-fork-pin-{}-{}-{suffix}",
        std::process::id(),
        now_ms()
    ));
    let cfg = config(&dir);
    let secret = cfg.secret.clone();
    let app = hans::http::App::create(cfg, &mut |_| {}).unwrap();
    let store = app.store.clone();
    let events = app.events.clone();
    let limiter = app.limiter.clone();
    let (listener, port) = hans::http::bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || hans::http::serve_listener(app, listener, flag));
    Fixture {
        port,
        shutdown,
        dir,
        store,
        events,
        limiter,
        secret,
    }
}

fn basic(user: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{user}-password"))
    )
}

fn request(port: u16, method: &str, path: &str, auth: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let raw = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    stream.write_all(raw.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let payload = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or_default();
    (status, payload)
}

fn rj(f: &Fixture, method: &str, path: &str, auth: &str, body: &str) -> (u16, Value) {
    let (status, text) = request(f.port, method, path, auth, body);
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

fn add(f: &Fixture, session_id: &str, role: &str, content: &str) -> i64 {
    f.store
        .add_message(
            session_id,
            "alice",
            NewMessage {
                role,
                content,
                ..Default::default()
            },
        )
        .unwrap()
        .id
}

fn messages_of(f: &Fixture, id: &str, auth: &str) -> Vec<Value> {
    let (status, body) = rj(f, "GET", &format!("/api/sessions/{id}"), auth, "");
    assert_eq!(status, 200, "{body}");
    body["messages"].as_array().unwrap().clone()
}

fn contents(messages: &[Value]) -> Vec<String> {
    messages
        .iter()
        .map(|m| m["content"].as_str().unwrap_or("").to_string())
        .collect()
}

fn collect_events(sub: &hans::events::Subscription) -> Vec<Value> {
    let mut out = Vec::new();
    while let Ok(event) = sub.rx.recv_timeout(Duration::from_millis(200)) {
        out.push(event.as_ref().clone());
    }
    out
}

#[test]
#[rustfmt::skip]
fn fork_copies_older_only_reencrypts_and_keeps_children_with_source() {
    let f = fixture();
    let alice = basic("alice");
    let bob = basic("bob");
    let sub = f.events.subscribe("alice", Some(0));
    let source = f.store.create_session("alice", "Original title").unwrap();
    f.store.set_session_model(&source.id, "alice", "m1").unwrap();
    let m1 = add(&f, &source.id, "user", "first question");
    let m2 = add(&f, &source.id, "assistant", "second answer");
    let m3 = add(&f, &source.id, "user", "third question");
    let m4 = add(&f, &source.id, "assistant", "fourth answer");
    let child = f.store.create_agent_session("alice", "kid", "general", Some(&source.id)).unwrap();

    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{}/fork", source.id), &alice, &json!({"beforeMessageId": m3}).to_string());
    assert_eq!(status, 201, "{body}");
    let fork_id = body["id"].as_str().unwrap().to_string();
    assert_eq!(body["forkOf"], source.id);
    assert_eq!(body["branchOf"], source.id, "OpenChat branch marker");
    assert_eq!(body["branchBefore"], m3);
    assert_eq!(body["forkBeforeMessageId"], m3);
    assert_eq!(body["parentId"], Value::Null);
    assert!(body["title"].as_str().unwrap().contains("(fork)"), "{body}");
    assert_eq!(body["model"], "m1");

    let fork_messages = messages_of(&f, &fork_id, &alice);
    assert_eq!(contents(&fork_messages), ["first question", "second answer"]);
    assert_ne!(fork_messages[0]["id"], m1);
    assert_ne!(fork_messages[1]["id"], m2);
    assert_eq!(fork_messages[0]["role"], "user");
    assert_eq!(fork_messages[1]["role"], "assistant");

    // Original untouched.
    let source_messages = messages_of(&f, &source.id, &alice);
    assert_eq!(source_messages.len(), 4);
    assert_eq!(contents(&source_messages), ["first question", "second answer", "third question", "fourth answer"]);

    // Fork before the first message: empty, markers still set.
    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{}/fork", source.id), &alice, &json!({"beforeMessageId": m1}).to_string());
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["forkBeforeMessageId"], m1);
    assert!(messages_of(&f, body["id"].as_str().unwrap(), &alice).is_empty());

    // Fork of a fork: fork_of points at the immediate source (the fork).
    let fork_first = fork_messages[0]["id"].as_i64().unwrap();
    let fork_second = fork_messages[1]["id"].as_i64().unwrap();
    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{fork_id}/fork"), &alice, &json!({"beforeMessageId": fork_second}).to_string());
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["forkOf"], fork_id);
    assert_eq!(body["branchOf"], fork_id);
    assert_eq!(body["forkBeforeMessageId"], fork_second);
    assert_eq!(contents(&messages_of(&f, body["id"].as_str().unwrap(), &alice)), ["first question"]);
    let _ = fork_first;

    // Unknown boundary and a boundary from another session both 400.
    let (status, _) = rj(&f, "POST", &format!("/api/sessions/{}/fork", source.id), &alice, "{\"beforeMessageId\":999999999}");
    assert_eq!(status, 400);
    let other = f.store.create_session("alice", "other").unwrap();
    let other_msg = add(&f, &other.id, "user", "foreign boundary");
    let (status, _) = rj(&f, "POST", &format!("/api/sessions/{}/fork", source.id), &alice, &json!({"beforeMessageId": other_msg}).to_string());
    assert_eq!(status, 400, "boundary must belong to the source session");

    // Strict body shape.
    let (status, body) = rj(&f, "POST", &format!("/api/sessions/{}/fork", source.id), &alice, &json!({"beforeMessageId": m2.to_string()}).to_string());
    assert_eq!(status, 201, "string boundary id accepted: {body}");
    assert_eq!(body["branchBefore"], m2);
    for bad in ["{}", "{\"beforeMessageId\":\"abc\"}", "{\"beforeMessageId\":3,\"extra\":1}", "{\"beforeMessageId\":1.5}"] {
        let (status, _) = rj(&f, "POST", &format!("/api/sessions/{}/fork", source.id), &alice, bad);
        assert_eq!(status, 400, "{bad}");
    }

    // Foreign 404; shared reader 403.
    let (status, _) = rj(&f, "POST", &format!("/api/sessions/{}/fork", source.id), &bob, &json!({"beforeMessageId": m2}).to_string());
    assert_eq!(status, 404);
    let (status, _) = rj(&f, "POST", &format!("/api/sessions/{}/shares", source.id), &alice, "{\"username\":\"bob\"}");
    assert_eq!(status, 200);
    let (status, _) = rj(&f, "POST", &format!("/api/sessions/{}/fork", source.id), &bob, &json!({"beforeMessageId": m2}).to_string());
    assert_eq!(status, 403);

    // Subagent child is not re-parented to any fork.
    assert_eq!(f.store.get_session(&child.id, "alice").unwrap().unwrap().parent_id.as_deref(), Some(source.id.as_str()));
    let (status, body) = rj(&f, "GET", &format!("/api/sessions/{fork_id}/children"), &alice, "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"].as_array().unwrap().len(), 0);
    let _ = m4;

    // Copied content decrypts after reopen and after key rotation.
    drop(f.store.clone());
    let reopened = Store::open_with_crypto(&f.dir.join("hans.db"), Crypto::from_config(None, &f.secret, false).unwrap()).unwrap();
    assert_eq!(reopened.list_messages(&fork_id, "alice", 10).unwrap()[1].content, "second answer");
    let old = Crypto::from_config(None, &f.secret, false).unwrap();
    reopened.rekey(&old, &Crypto::new([9u8; 32])).unwrap();
    let rotated = Store::open_with_crypto(&f.dir.join("hans.db"), Crypto::new([9u8; 32])).unwrap();
    assert_eq!(rotated.list_messages(&fork_id, "alice", 10).unwrap()[0].content, "first question");

    // session.created was published for the fork, content-free.
    let events = collect_events(&sub);
    assert!(events.iter().any(|e| e["type"] == "session.created" && e["data"]["sessionId"] == fork_id), "{events:?}");
    let joined = events.iter().map(Value::to_string).collect::<Vec<_>>().join("\n");
    assert!(!joined.contains("first question") && !joined.contains("Original title"), "events carry no content");
}

#[test]
#[rustfmt::skip]
fn pin_archive_patch_list_filter_and_scoping() {
    let f = fixture();
    let alice = basic("alice");
    let bob = basic("bob");
    let sub = f.events.subscribe("alice", Some(0));
    let a = f.store.create_session("alice", "Alpha").unwrap();
    let b = f.store.create_session("alice", "Beta").unwrap();
    let c = f.store.create_session("bob", "Bob session").unwrap();
    let a_msg = add(&f, &a.id, "user", "alpha message");

    // Boolean-only PATCH works; empty body keeps the title-required contract.
    let (status, body) = rj(&f, "PATCH", &format!("/api/sessions/{}", a.id), &alice, "{\"pinned\":true}");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["pinned"], true);
    let (status, body) = rj(&f, "PATCH", &format!("/api/sessions/{}", a.id), &alice, "{}");
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["message"], "title is required");
    let (status, body) = rj(&f, "PATCH", &format!("/api/sessions/{}", a.id), &alice, "{\"title\":\"Renamed\",\"archived\":true}");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["title"], "Renamed");
    assert_eq!(body["archived"], true);

    // Strict types and unknown keys.
    for bad in ["{\"pinned\":\"yes\"}", "{\"archived\":1}", "{\"nope\":true}", "{\"title\":\"  \"}", "{\"pinned\":null}", "{\"title\":null}"] {
        let (status, _) = rj(&f, "PATCH", &format!("/api/sessions/{}", a.id), &alice, bad);
        assert_eq!(status, 400, "{bad}");
    }

    // Model + pin combination keeps W1 behavior.
    let (status, body) = rj(&f, "PATCH", &format!("/api/sessions/{}", a.id), &alice, "{\"model\":\"m1\",\"pinned\":false}");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["model"], "m1");
    assert_eq!(body["pinned"], false);

    // Archived filter: true / false / absent / invalid, owner-isolated.
    let ids = |path: &str, auth: &str| {
        let (status, body) = rj(&f, "GET", path, auth, "");
        assert_eq!(status, 200, "{body}");
        body["data"].as_array().unwrap().iter().map(|s| s["id"].as_str().unwrap().to_string()).collect::<Vec<_>>()
    };
    assert_eq!(ids("/api/sessions?archived=true", &alice), [a.id.as_str()]);
    assert!(ids("/api/sessions?archived=false", &alice).contains(&b.id));
    assert!(!ids("/api/sessions?archived=false", &alice).contains(&a.id));
    assert!(ids("/api/sessions", &alice).contains(&a.id));
    assert!(ids("/api/sessions?archived=true", &bob).is_empty(), "bob sees none of alice's archived");
    assert_eq!(ids("/api/sessions?archived=true", &bob).len(), 0);
    let _ = c.id.clone();
    let (status, _) = rj(&f, "GET", "/api/sessions?archived=maybe", &alice, "");
    assert_eq!(status, 400);

    // Archived sessions stay addressable by id; unarchive works.
    let (status, body) = rj(&f, "GET", &format!("/api/sessions/{}", a.id), &alice, "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["archived"], true);
    let (status, body) = rj(&f, "PATCH", &format!("/api/sessions/{}", a.id), &alice, "{\"archived\":false}");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["archived"], false);
    assert!(ids("/api/sessions?archived=true", &alice).is_empty());

    // Owner-only writes: foreign 404 everywhere; shared reader 403 on
    // writes but still reads archived metadata.
    let (status, _) = rj(&f, "PATCH", &format!("/api/sessions/{}", a.id), &bob, "{\"pinned\":true}");
    assert_eq!(status, 404);
    let (status, _) = rj(&f, "POST", &format!("/api/sessions/{}/shares", a.id), &alice, "{\"username\":\"bob\"}");
    assert_eq!(status, 200);
    let _ = a_msg;
    let (status, _) = rj(&f, "PATCH", &format!("/api/sessions/{}", a.id), &bob, "{\"pinned\":true}");
    assert_eq!(status, 403);
    let (status, body) = rj(&f, "GET", &format!("/api/sessions/{}", a.id), &bob, "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["archived"], false);

    // Final pin, then persistence across reopen.
    let (status, _) = rj(&f, "PATCH", &format!("/api/sessions/{}", a.id), &alice, "{\"pinned\":true}");
    assert_eq!(status, 200);
    let reopened = Store::open_with_crypto(&f.dir.join("hans.db"), Crypto::from_config(None, &f.secret, false).unwrap()).unwrap();
    let stored = reopened.get_session(&a.id, "alice").unwrap().unwrap();
    assert!(stored.pinned && !stored.archived);
    assert_eq!(stored.title, "Renamed");

    // Bus events carry changed field names only, in deterministic order.
    let events = collect_events(&sub);
    let field_sets: Vec<Value> = events.iter().filter(|e| e["type"] == "session.updated").map(|e| e["data"]["fields"].clone()).collect();
    assert!(field_sets.contains(&json!(["pinned"])), "{field_sets:?}");
    assert!(field_sets.contains(&json!(["title", "archived"])), "{field_sets:?}");
    assert!(field_sets.contains(&json!(["model", "pinned"])), "{field_sets:?}");
    assert!(field_sets.contains(&json!(["archived"])), "{field_sets:?}");
    // #71: the null-title PATCH above must not have published a rename.
    assert!(!field_sets.contains(&json!(["title"])), "{field_sets:?}");
    // #73: changed values ride along on the owner-only bus (title is
    // the owner's own session data), but message contents never do.
    let joined = events.iter().map(Value::to_string).collect::<Vec<_>>().join("\n");
    assert!(joined.contains("Renamed"), "changed title value on the bus: {joined}");
    assert!(!joined.contains("alpha message"), "message contents never on the bus");
}

#[test]
fn foreign_fork_404_does_not_consume_fork_quota() {
    let f = fixture();
    let alice = basic("alice");
    let bob = basic("bob");
    let private = f.store.create_session("alice", "Private").unwrap();
    let own = f.store.create_session("bob", "Bob's own").unwrap();
    let fork = |session: &str, auth: &str, body: &str| {
        rj(
            &f,
            "POST",
            &format!("/api/sessions/{session}/fork"),
            auth,
            body,
        )
    };

    // Drain bob's fork bucket directly on the shared limiter instead of
    // paying one scrypt password verification per HTTP request. The bucket
    // refills continuously, so consume until it rejects.
    let mut attempts = 0;
    while f
        .limiter
        .check(
            "session_fork:bob",
            hans::session_http::FORK_PER_MINUTE,
            60_000,
            now_ms().max(0) as u64,
        )
        .is_ok()
    {
        attempts += 1;
        assert!(attempts < 200, "fork bucket never drained");
    }
    assert!(attempts >= hans::session_http::FORK_PER_MINUTE);

    // Scope is checked before the limiter: an invisible id stays a 404 (not
    // a 429) even with an exhausted bucket, and takes no token itself.
    assert_eq!(fork(&private.id, &bob, "{\"beforeMessageId\":1}").0, 404);
    // A malformed body is a cheap 400 before the limiter, so it is never a
    // 429 either.
    assert_eq!(fork(&own.id, &bob, "{}").0, 400);
    // The bucket is per user: bob's drain does not touch alice's quota.
    assert_eq!(
        fork(&private.id, &alice, "{\"beforeMessageId\":999999}").0,
        400,
        "alice's bucket is independent"
    );
}
