//! Ordinary synthetic upload-to-selected-turn flow through the actual HTTP service.
//! Local fixture provider only; no real user files or external inference.
#![cfg(target_os = "linux")]
use base64::Engine;
use hans::config::{load_config, Config};
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

struct TestServer {
    port: u16,
    dir: PathBuf,
    shutdown: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl TestServer {
    fn reopen(mut self) -> Self {
        self.shutdown.store(true, Ordering::Relaxed);
        self.handle.take().unwrap().join().unwrap();
        start_existing(self.dir.clone())
    }

    fn stop(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        self.handle.take().unwrap().join().unwrap();
        std::fs::remove_dir_all(&self.dir).unwrap();
    }
}
impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

fn start(provider_url: &str) -> TestServer {
    // Same synthetic low-cost test identity as the existing HTTP fixtures.
    let dir = std::env::temp_dir().join(format!(
        "hans-assets-http-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ));
    std::fs::create_dir(&dir).unwrap();
    let value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1", "port": 8787,
        "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": "scrypt$16$hans-events-alice$Hl251NZzYViXFJcTKfdiLUndGBv_-jA7OZ1Abj8eQ6c", "role": "admin"}],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 32000, "allowNetwork": false},
        "providers": {"fixture":{"type":"openai","baseUrl":provider_url,"apiKey":"fixture-only","model":"fixture","timeoutMs":3000}},
        "models":[{"id":"vision","provider":"fixture","inputModalities":["text","image"]}],
        "agent": {"maxSteps": 2, "historyMessages": 20},
        "limits": {"messagesPerMinute": 1000, "loginPerMinute": 1000, "toolCallsPerMinute": 1000}
    });
    let path = dir.join("hans.json");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(&path)
        .unwrap()
        .write_all(serde_json::to_string_pretty(&value).unwrap().as_bytes())
        .unwrap();
    start_existing(dir)
}

fn start_existing(dir: PathBuf) -> TestServer {
    let config: Config = load_config(&dir.join("hans.json")).unwrap();
    let app = App::create(config, &mut |_| {}).unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let handle = std::thread::spawn(move || serve_listener(app, listener, flag));
    TestServer {
        port,
        dir,
        shutdown,
        handle: Some(handle),
    }
}

fn raw_request(
    port: u16,
    auth: &str,
    method: &str,
    path: &str,
    media: &str,
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let head = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: {auth}\r\nContent-Type: {media}\r\nContent-Length: {}\r\n\r\n", body.len());
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let split = response
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .unwrap();
    let headers = String::from_utf8_lossy(&response[..split]).into_owned();
    let status = headers
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, headers, response[split + 4..].to_vec())
}

fn json_request(
    port: u16,
    auth: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    expected: u16,
) -> Value {
    let (status, _, bytes) = raw_request(
        port,
        auth,
        method,
        path,
        "application/json",
        body.unwrap_or("").as_bytes(),
    );
    assert_eq!(
        status,
        expected,
        "ordinary asset response: {}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).unwrap()
}

fn retain(
    server: &TestServer,
    auth: &str,
    session: &str,
    name: &str,
    nonce: &str,
    bytes: &[u8],
) -> String {
    let uploads = format!("/api/sessions/{session}/assets/uploads");
    let intent=json!({"operationRef":nonce,"issuedAt":hans::db::now_ms(),"displayName":name,"byteLength":bytes.len()}).to_string();
    let begun = json_request(server.port, auth, "POST", &uploads, Some(&intent), 200);
    let receipt = begun["id"].as_str().unwrap();
    let (status, _, body) = raw_request(
        server.port,
        auth,
        "POST",
        &format!("{uploads}/{receipt}/content"),
        "application/octet-stream",
        bytes,
    );
    assert_eq!(status, 200);
    let summary: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(summary["byteLength"], bytes.len());
    assert_eq!(summary["sha256"], format!("{:x}", Sha256::digest(bytes)));
    summary["id"].as_str().unwrap().to_owned()
}

fn fixture_provider() -> (
    String,
    Arc<std::sync::Mutex<Vec<Value>>>,
    std::thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let captures = Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = captures.clone();
    let handle = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        for _ in 0..4 {
            let mut socket = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(error) => panic!("fixture listener: {error}"),
                }
            };
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut data = Vec::new();
            let mut buf = [0; 4096];
            let end = loop {
                let n = socket.read(&mut buf).unwrap();
                assert_ne!(n, 0);
                data.extend_from_slice(&buf[..n]);
                if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    break at + 4;
                }
            };
            let length = String::from_utf8_lossy(&data[..end])
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                })
                .unwrap();
            while data.len() < end + length {
                let n = socket.read(&mut buf).unwrap();
                assert_ne!(n, 0);
                data.extend_from_slice(&buf[..n]);
            }
            captured
                .lock()
                .unwrap()
                .push(serde_json::from_slice(&data[end..end + length]).unwrap());
            let body = format!(
                "data: {}\n\ndata: [DONE]\n\n",
                json!({"choices":[{"delta":{"content":"fixture answer"},"finish_reason":"stop"}]})
            );
            let response=format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
            socket.write_all(response.as_bytes()).unwrap();
        }
    });
    (url, captures, handle)
}

#[test]
fn ordinary_http_uploaded_originals_default_file_only_and_explicit_current_vision() {
    use image::{codecs::png::PngEncoder, ExtendedColorType, ImageEncoder};
    let (url, captured, provider) = fixture_provider();
    let server = start(&url);
    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("alice:alice-password")
    );
    let created = json_request(
        server.port,
        &auth,
        "POST",
        "/api/sessions",
        Some(&json!({"title":"Asset turn fixture"}).to_string()),
        201,
    );
    let session = created["id"].as_str().unwrap();
    let catalog = format!("/api/sessions/{session}/assets");
    let path = format!("/api/sessions/{session}/messages");
    let notes = retain(
        &server,
        &auth,
        session,
        "notes.txt",
        "11111111111111111111111111111111",
        b"ordinary retained document",
    );
    let mut png = Vec::new();
    PngEncoder::new(&mut png)
        .write_image(&[50; 16], 2, 2, ExtendedColorType::Rgba8)
        .unwrap();
    let image = retain(
        &server,
        &auth,
        session,
        "photo.png",
        "22222222222222222222222222222222",
        &png,
    );
    assert_eq!(
        json_request(server.port, &auth, "GET", &catalog, None, 200)["data"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    // Unsupported mixed delivery must be refused, not silently lose selected refs.
    let queued = json!({"content":"queued", "queue":true,"assets":[{"id":notes}]}).to_string();
    json_request(server.port, &auth, "POST", &path, Some(&queued), 400);
    let durable=json!({"delivery":"durable","operationId":format!("run-{}-asset",hans::db::now_ms()),"content":"durable","assets":[{"id":notes}]}).to_string();
    json_request(server.port, &auth, "POST", &path, Some(&durable), 400);
    for selection in [
        json!({"content":"same text"}),
        json!({"content":"same text","assets":[{"id":notes},{"id":image}]}),
        json!({"content":"same text","assets":[{"id":notes},{"id":image,"mode":"vision"}]}),
        json!({"content":"same text"}),
    ] {
        let (status, headers, bytes) = raw_request(
            server.port,
            &auth,
            "POST",
            &path,
            "application/json",
            selection.to_string().as_bytes(),
        );
        assert_eq!(status, 200);
        assert!(headers.contains("text/event-stream"));
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            text.contains("fixture answer"),
            "ordinary stream did not complete: {text}"
        );
        assert!(text.contains("\"type\":\"done\""));
    }
    provider.join().unwrap();
    let captured = captured.lock().unwrap();
    assert_eq!(captured.len(), 4);
    let marker = "data:image/png;base64,";
    assert!(!captured[0].to_string().contains(marker));
    assert!(!captured[1].to_string().contains(marker));
    assert_eq!(captured[2].to_string().matches(marker).count(), 1);
    assert!(!captured[3].to_string().contains(marker));
    assert!(!captured[2]
        .to_string()
        .contains("ordinary retained document"));
    let users = captured[2]["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["role"] == "user")
        .collect::<Vec<_>>();
    assert_eq!(users.len(), 3);
    assert!(!users[0].to_string().contains(marker));
    assert!(!users[1].to_string().contains(marker));
    assert!(users[2].to_string().contains(marker));
    let detail = json_request(
        server.port,
        &auth,
        "GET",
        &format!("/api/sessions/{session}"),
        None,
        200,
    );
    let user_rows = detail["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["role"] == "user")
        .collect::<Vec<_>>();
    assert_eq!(user_rows.len(), 4);
    assert_eq!(user_rows[1]["metadata"]["assets"][1]["mode"], "file");
    assert_eq!(user_rows[2]["metadata"]["assets"][1]["mode"], "vision");
    assert!(!detail.to_string().contains(marker));
    let (status, _, downloaded) = raw_request(
        server.port,
        &auth,
        "GET",
        &format!("{catalog}/{image}/content"),
        "application/octet-stream",
        b"",
    );
    assert_eq!(status, 200);
    assert_eq!(downloaded, png);
    drop(captured);
    // Close the actual HTTP service/store, reopen its persisted configuration,
    // and retrieve the original through the same public client contract.
    let server = server.reopen();
    let retained = json_request(
        server.port,
        &auth,
        "GET",
        &format!("{catalog}/{image}"),
        None,
        200,
    );
    assert_eq!(retained["sha256"], format!("{:x}", Sha256::digest(&png)));
    let (status, _, downloaded) = raw_request(
        server.port,
        &auth,
        "GET",
        &format!("{catalog}/{image}/content"),
        "application/octet-stream",
        b"",
    );
    assert_eq!(status, 200);
    assert_eq!(downloaded, png);
    server.stop();
}
