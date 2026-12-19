//! Route-level test for the #93 confirmation surface through the real TCP
//! server (the other proposal tests call `handle` directly).

use super::test_support::*;
use super::*;
use base64::Engine;
use serde_json::json;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

fn request(port: u16, method: &str, path: &str, auth: &str, body: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(20)))
        .unwrap();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nAuthorization: {auth}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or(("", &text));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

/// Stops the served listener when the test ends (also on panic).
struct ServerGuard {
    shutdown: Arc<AtomicBool>,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

#[test]
fn confirmation_surface_works_over_tcp() {
    let (app, path) = fixture("tcp");
    let (id, view) = propose(
        &app,
        "alice",
        json!({"target": "operator", "action": "create", "name": "tcpsearch",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    let (deny_id, _) = propose(
        &app,
        "alice",
        json!({"target": "operator", "action": "create", "name": "tcpother",
               "url": "https://mcp.example.com/mcp"}),
    )
    .unwrap();
    let hash = hash_of(&view);
    let (listener, port) = crate::http::bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let _server = ServerGuard {
        shutdown: shutdown.clone(),
    };
    let flag = shutdown.clone();
    std::thread::spawn(move || crate::http::serve_listener(app, listener, flag));

    let alice = basic("alice", "pw");
    let (status, body) = request(port, "GET", BASE, &alice, "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"].as_array().unwrap().len(), 2);

    // Owner read works; a foreign user gets the uniform 404.
    let (status, body) = request(port, "GET", &format!("{BASE}/{id}"), &alice, "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["id"], id.as_str());
    let (status, _) = request(
        port,
        "GET",
        &format!("{BASE}/{id}"),
        &basic("bob", "pw"),
        "",
    );
    assert_eq!(status, 404);

    let (status, body) = request(
        port,
        "POST",
        &format!("{BASE}/{id}/approve"),
        &alice,
        &json!({"hash": hash}).to_string(),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "applied");
    // Idempotent repeat over the wire.
    let (status, body) = request(
        port,
        "POST",
        &format!("{BASE}/{id}/approve"),
        &alice,
        &json!({"hash": hash}).to_string(),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "applied");

    // Deny on the applied tombstone is the documented no-op ...
    let (status, body) = request(port, "POST", &format!("{BASE}/{id}/deny"), &alice, "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "applied");
    // ... while denying a pending proposal removes it.
    let (status, body) = request(port, "POST", &format!("{BASE}/{deny_id}/deny"), &alice, "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "denied");
    let (status, _) = request(port, "GET", &format!("{BASE}/{deny_id}"), &alice, "");
    assert_eq!(status, 404);

    let root: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(root["mcp"]["servers"][0]["name"], "tcpsearch");
}
