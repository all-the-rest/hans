//! Ordinary synthetic retained-original flow through the actual authenticated
//! HTTP service and existing native confinement. No real user files/provider.
#![cfg(target_os = "linux")]
use base64::Engine;
use hans::config::{load_config, Config};
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

// This integration binary runs multiple real test servers in one process;
// the product data-plane permit is deliberately process-wide.
static FIXTURE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[path = "support/assets_http_lifecycle_cases.rs"]
mod lifecycle_cases;

struct TestServer {
    port: u16,
    dir: PathBuf,
    shutdown: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl TestServer {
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

fn start(runtime: &str) -> TestServer {
    // Same synthetic low-cost test identity as the existing HTTP fixtures.
    // Catalog-only tests use local runtime but never invoke materialization;
    // the native materialization test requires actual Landlock, no fallback.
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
        "sandbox": {"runtime": runtime, "dataDir": dir.join("sandboxes"), "uidBase": 32000, "allowNetwork": false},
        "provider": {"type": "fake", "script": []},
        "agent": {"maxSteps": 2, "historyMessages": 5},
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
    let config: Config = load_config(&path).unwrap();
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

#[test]
fn ordinary_owned_asset_upload_download_and_remove() {
    let _fixture = FIXTURE_LOCK.lock().unwrap();
    let server = start("local");
    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("alice:alice-password")
    );
    let created = json_request(
        server.port,
        &auth,
        "POST",
        "/api/sessions",
        Some(&json!({"title": "Asset fixture"}).to_string()),
        201,
    );
    let session = created["id"].as_str().unwrap();
    let catalog = format!("/api/sessions/{session}/assets");
    let uploads = format!("{catalog}/uploads");
    // Deliberately larger than the unchanged legacy 1 MiB request budget,
    // but comfortably within the dedicated ordinary original size limit.
    let mut original = vec![0x80; 1024 * 1024 + 17];
    original[0] = 0;
    original[1] = 0xff;
    let intent = json!({"operationRef": "11111111111111111111111111111111",
        "issuedAt": hans::db::now_ms(), "displayName": "synthetic.bin", "byteLength": original.len()}).to_string();
    let begun = json_request(server.port, &auth, "POST", &uploads, Some(&intent), 200);
    let receipt = begun["id"].as_str().unwrap();
    let recovered = json_request(server.port, &auth, "POST", &uploads, Some(&intent), 200);
    assert_eq!(recovered["id"], receipt);
    let pending = json_request(server.port, &auth, "GET", &uploads, None, 200);
    assert_eq!(pending["data"].as_array().unwrap().len(), 1);
    let content = format!("{uploads}/{receipt}/content");
    let (status, _, body) = raw_request(
        server.port,
        &auth,
        "POST",
        &content,
        "application/octet-stream",
        &original,
    );
    assert_eq!(status, 200);
    let summary: Value = serde_json::from_slice(&body).unwrap();
    let id = summary["id"].as_str().unwrap();
    assert_eq!(summary["displayName"], "synthetic.bin");
    assert_eq!(summary["byteLength"], original.len());
    assert_eq!(
        summary["sha256"],
        format!("{:x}", Sha256::digest(&original))
    );
    // Ordinary same-receipt retry returns the same immutable reference.
    let (status, _, body) = raw_request(
        server.port,
        &auth,
        "POST",
        &content,
        "application/octet-stream",
        &original,
    );
    assert_eq!(status, 200);
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["id"], id);
    let list = json_request(server.port, &auth, "GET", &catalog, None, 200);
    assert_eq!(list["data"].as_array().unwrap().len(), 1);
    assert_eq!(list["data"][0]["id"], id);
    let item = format!("{catalog}/{id}");
    assert_eq!(
        json_request(server.port, &auth, "GET", &item, None, 200),
        summary
    );
    let (status, response_headers, downloaded) = raw_request(
        server.port,
        &auth,
        "GET",
        &format!("{item}/content"),
        "application/octet-stream",
        b"",
    );
    assert_eq!(status, 200);
    assert!(response_headers.contains("content-type: application/octet-stream"));
    assert!(response_headers.contains("cache-control: no-store"));
    assert!(response_headers.contains("content-disposition: attachment"));
    assert_eq!(downloaded, original);

    assert_eq!(
        json_request(server.port, &auth, "DELETE", &item, None, 200)["removed"],
        true
    );
    assert!(
        json_request(server.port, &auth, "GET", &catalog, None, 200)["data"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let abandoned = json!({"operationRef": "22222222222222222222222222222222",
        "issuedAt": hans::db::now_ms(), "displayName": "cancelled.bin", "byteLength": 1})
    .to_string();
    let pending = json_request(server.port, &auth, "POST", &uploads, Some(&abandoned), 200);
    let cancel = format!("{uploads}/{}", pending["id"].as_str().unwrap());
    assert_eq!(
        json_request(server.port, &auth, "DELETE", &cancel, None, 200)["cancelled"],
        true
    );
    assert!(
        json_request(server.port, &auth, "GET", &uploads, None, 200)["data"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    server.stop();
}

#[test]
fn native_owned_asset_http_materializes_retained_original() {
    let _fixture = FIXTURE_LOCK.lock().unwrap();
    let server = start("landlock");
    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("alice:alice-password")
    );
    let created = json_request(
        server.port,
        &auth,
        "POST",
        "/api/sessions",
        Some(&json!({"title": "Native asset fixture"}).to_string()),
        201,
    );
    let session = created["id"].as_str().unwrap();
    let catalog = format!("/api/sessions/{session}/assets");
    let uploads = format!("{catalog}/uploads");
    let original = b"\x00\xffnative fixture";
    let intent = json!({"operationRef": "33333333333333333333333333333333",
        "issuedAt": hans::db::now_ms(), "displayName": "synthetic.bin", "byteLength": original.len()}).to_string();
    let begun = json_request(server.port, &auth, "POST", &uploads, Some(&intent), 200);
    let receipt = begun["id"].as_str().unwrap();
    let (status, _, body) = raw_request(
        server.port,
        &auth,
        "POST",
        &format!("{uploads}/{receipt}/content"),
        "application/octet-stream",
        original,
    );
    assert_eq!(status, 200);
    let summary: Value = serde_json::from_slice(&body).unwrap();
    let id = summary["id"].as_str().unwrap();
    let item = format!("{catalog}/{id}");
    let materialized = json_request(
        server.port,
        &auth,
        "POST",
        &format!("{item}/materialize"),
        Some("{}"),
        200,
    );
    let relative = materialized["relativeReference"].as_str().unwrap();
    assert_eq!(relative, format!(".hans-assets/{id}.bin"));
    let copy = server
        .dir
        .join("sandboxes")
        .join("alice")
        .join("workspace")
        .join(relative);
    assert_eq!(std::fs::read(&copy).unwrap(), original);
    let repeated = json_request(
        server.port,
        &auth,
        "POST",
        &format!("{item}/materialize"),
        Some("{}"),
        200,
    );
    assert_eq!(repeated["relativeReference"], relative);
    assert_eq!(
        json_request(server.port, &auth, "DELETE", &item, None, 200)["removed"],
        true
    );
    assert!(
        json_request(server.port, &auth, "GET", &catalog, None, 200)["data"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    // The ordinary workspace copy has its independent user-workspace lifetime.
    assert_eq!(std::fs::read(&copy).unwrap(), original);
    server.stop();
}
