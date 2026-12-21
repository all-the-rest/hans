//! Issue #149: attachment-bound live browser WebSocket.
//!
//! Protocol-level test without a real browser: one viewer attachment, a
//! single-use ticket, the ready/ping round-trip and the controller-only action
//! rejection. Frame delivery is covered by the fake-CDP streaming tests.

use base64::Engine;
use hans::browser::cdp::{encode_ws_frame, parse_ws_frame, WsFrame};
use hans::config::{validate_config, Config};
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const ALICE_HASH: &str = "scrypt$16$test-salt-alice$PD5g5MXSF24JN7QKJ19OriT_q48tuOyOVOYeaCgJSPU";
const BOB_HASH: &str = "scrypt$16$test-salt-bob$7MCNcKUH6fd9hirS3dcnN7BLQKuDS0_Fol-aTFHalqQ";

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hans-stream-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ))
}

fn config(dir: &Path) -> Config {
    validate_config(
        &json!({
            "secret": "0123456789abcdef0123456789abcdef",
            "host": "127.0.0.1",
            "port": 8787,
            "db": dir.join("hans.db"),
            "users": [
                {"username": "alice", "passwordHash": ALICE_HASH, "role": "admin"},
                {"username": "bob", "passwordHash": BOB_HASH, "role": "user"}
            ],
            "sandbox": {
                "runtime": "local",
                "dataDir": dir.join("sandboxes"),
                "uidBase": 24000,
                "commandTimeoutMs": 10000,
                "maxOutputBytes": 65536,
                "codeTimeoutMs": 5000,
                "codeMaxOutputBytes": 65536,
                "codeMaxHeapBytes": 33554432
            },
            "provider": {"type": "fake"},
            "limits": {
                "loginPerMinute": 10000,
                "messagesPerMinute": 10000,
                "toolCallsPerMinute": 10000
            }
        }),
        "test",
    )
    .unwrap()
}

fn start(name: &str) -> TestServer {
    let dir = temp_dir(name);
    let app = App::create(config(&dir), &mut |_| {}).unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || serve_listener(app, listener, flag));
    TestServer {
        port,
        shutdown,
        dir,
    }
}

fn basic(user: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{user}-password"))
    )
}

fn request(
    port: u16,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let body = body.unwrap_or("");
    let mut text = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(auth) = auth {
        text.push_str(&format!("Authorization: {auth}\r\n"));
    }
    text.push_str("\r\n");
    text.push_str(body);
    stream.write_all(text.as_bytes()).unwrap();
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
    (status, body.to_string())
}

fn create_session(port: u16, auth: &str) -> String {
    let (status, body) = request(
        port,
        "POST",
        "/api/sessions",
        Some(auth),
        Some(&json!({"title": "stream"}).to_string()),
    );
    assert_eq!(status, 201);
    serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string()
}

fn attach(port: u16, auth: &str, session_id: &str, role: &str) -> String {
    let (status, body) = request(
        port,
        "POST",
        &format!("/api/sessions/{session_id}/attachments"),
        Some(auth),
        Some(
            &json!({"surface": "browser", "version": 1, "capabilities": {},
                    "role": role})
            .to_string(),
        ),
    );
    assert_eq!(status, 200, "{body}");
    serde_json::from_str::<Value>(&body).unwrap()["attachmentID"]
        .as_str()
        .unwrap()
        .to_string()
}

fn ticket(port: u16, auth: &str, session_id: &str, attachment_id: &str) -> String {
    let (status, body) = request(
        port,
        "POST",
        &format!("/api/sessions/{session_id}/browser/stream-ticket"),
        Some(auth),
        Some(&json!({"attachmentID": attachment_id}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    serde_json::from_str::<Value>(&body).unwrap()["ticket"]
        .as_str()
        .unwrap()
        .to_string()
}

/// Upgrade a raw TCP connection and return the leftover buffer after the 101.
fn handshake(port: u16, auth: &str, session_id: &str) -> (TcpStream, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let request = format!(
        "GET /api/sessions/{session_id}/browser/stream HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nAuthorization: {auth}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = stream.read(&mut chunk).unwrap();
        assert!(read > 0, "server closed before the handshake response");
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(index) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buffer[..index]).into_owned();
            assert!(head.starts_with("HTTP/1.1 101"), "{head}");
            buffer.drain(..index + 4);
            return (stream, buffer);
        }
    }
}

fn send_text(stream: &mut TcpStream, text: &str) {
    let frame = WsFrame {
        fin: true,
        opcode: 0x1,
        payload: text.as_bytes().to_vec(),
    };
    let bytes = encode_ws_frame(&frame, Some([7, 7, 7, 7])).unwrap();
    stream.write_all(&bytes).unwrap();
}

fn read_message(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> Option<WsFrame> {
    let mut chunk = [0u8; 4096];
    loop {
        if let Some((frame, used)) = parse_ws_frame(buffer, true).unwrap() {
            buffer.drain(..used);
            return Some(frame);
        }
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

fn read_json(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> Value {
    let frame = read_message(stream, buffer).expect("server message");
    assert_eq!(frame.opcode, 0x1);
    serde_json::from_slice(&frame.payload).unwrap()
}

#[test]
fn ticket_upgrades_to_a_viewer_stream_and_actions_stay_controller_only() {
    let server = start("viewer");
    let alice = basic("alice");
    let session = create_session(server.port, &alice);
    let attachment = attach(server.port, &alice, &session, "viewer");
    let first_ticket = ticket(server.port, &alice, &session, &attachment);

    let (mut stream, mut buffer) = handshake(server.port, &alice, &session);
    send_text(&mut stream, &json!({"ticket": first_ticket}).to_string());
    let ready = read_json(&mut stream, &mut buffer);
    assert_eq!(ready["type"], "ready");
    assert_eq!(ready["protocol"], 1);
    assert_eq!(ready["role"], "viewer");
    assert_eq!(ready["attachmentID"], attachment);

    // The connection is authenticated but the ticket is single-use.
    let (mut replay, mut replay_buffer) = handshake(server.port, &alice, &session);
    send_text(&mut replay, &json!({"ticket": first_ticket}).to_string());
    let closed = read_message(&mut replay, &mut replay_buffer);
    assert!(closed.is_none() || closed.unwrap().opcode == 0x8);

    // A controller and a second viewer coexist, each with its own stream:
    // the primary-attachment fallback must not block the other attachments.
    let controller = attach(server.port, &alice, &session, "controller");
    let second_viewer = attach(server.port, &alice, &session, "viewer");
    let controller_ticket = ticket(server.port, &alice, &session, &controller);
    let (mut controller_stream, mut controller_buffer) = handshake(server.port, &alice, &session);
    send_text(
        &mut controller_stream,
        &json!({"ticket": controller_ticket}).to_string(),
    );
    assert_eq!(
        read_json(&mut controller_stream, &mut controller_buffer)["role"],
        "controller"
    );
    let viewer_ticket = ticket(server.port, &alice, &session, &second_viewer);
    let (mut viewer_two, mut viewer_two_buffer) = handshake(server.port, &alice, &session);
    send_text(
        &mut viewer_two,
        &json!({"ticket": viewer_ticket}).to_string(),
    );
    assert_eq!(
        read_json(&mut viewer_two, &mut viewer_two_buffer)["role"],
        "viewer"
    );

    send_text(&mut stream, &json!({"type": "ping"}).to_string());
    assert_eq!(read_json(&mut stream, &mut buffer)["type"], "pong");

    // A viewer never drives the browser.
    send_text(
        &mut stream,
        &json!({"action": "click", "tabID": "tab_1", "args": {"x": 1, "y": 2}}).to_string(),
    );
    let error = read_json(&mut stream, &mut buffer);
    assert_eq!(error["type"], "error");
    assert_eq!(error["message"], "browser attachment unavailable");

    // A foreign owner cannot mint a ticket for alice's attachment.
    let bob = basic("bob");
    let (status, _) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{session}/browser/stream-ticket"),
        Some(&bob),
        Some(&json!({"attachmentID": attachment}).to_string()),
    );
    assert_eq!(status, 404);
}
