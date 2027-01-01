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
    limiter: Arc<hans::ratelimit::RateLimiter>,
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
    start_with_script(runtime, json!([]), 2)
}

fn start_with_script(runtime: &str, script: Value, max_steps: u32) -> TestServer {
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
        "users": [
            {"username": "alice", "passwordHash": "scrypt$16$hans-events-alice$Hl251NZzYViXFJcTKfdiLUndGBv_-jA7OZ1Abj8eQ6c", "role": "admin"},
            {"username": "bob", "passwordHash": hans::auth::hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": runtime, "dataDir": dir.join("sandboxes"), "uidBase": 32000, "allowNetwork": false},
        "provider": {"type": "fake", "script": script},
        "agent": {"maxSteps": max_steps, "historyMessages": 5},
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
    let limiter = app.limiter.clone();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let handle = std::thread::spawn(move || serve_listener(app, listener, flag));
    TestServer {
        port,
        dir,
        limiter,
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

fn basic(user: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{user}-password"))
    )
}

fn create_session(port: u16, auth: &str) -> String {
    json_request(
        port,
        auth,
        "POST",
        "/api/sessions",
        Some(&json!({"title": "Audit fixture"}).to_string()),
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_string()
}

fn retain_original(
    port: u16,
    auth: &str,
    session: &str,
    op_ref: &str,
    name: &str,
    bytes: &[u8],
) -> String {
    let uploads = format!("/api/sessions/{session}/assets/uploads");
    let intent = json!({"operationRef": op_ref, "issuedAt": hans::db::now_ms(),
        "displayName": name, "byteLength": bytes.len()})
    .to_string();
    let receipt = json_request(port, auth, "POST", &uploads, Some(&intent), 200)["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _, body) = raw_request(
        port,
        auth,
        "POST",
        &format!("{uploads}/{receipt}/content"),
        "application/octet-stream",
        bytes,
    );
    assert_eq!(status, 200);
    serde_json::from_slice::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn asset_routes_audit_content_free_and_limit_per_owner() {
    let _fixture = FIXTURE_LOCK.lock().unwrap();
    let server = start("landlock");
    let alice = basic("alice");
    let bob = basic("bob");
    let session = create_session(server.port, &alice);
    let bob_session = create_session(server.port, &bob);
    let catalog = format!("/api/sessions/{session}/assets");
    let original = b"sensitive-secret-content-bytes";
    let id = retain_original(
        server.port,
        &alice,
        &session,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "sensitive-secret-name.bin",
        original,
    );
    let item = format!("{catalog}/{id}");
    let (status, _, downloaded) = raw_request(
        server.port,
        &alice,
        "GET",
        &format!("{item}/content"),
        "application/octet-stream",
        b"",
    );
    assert_eq!(status, 200);
    assert_eq!(downloaded, original);
    assert_eq!(
        json_request(
            server.port,
            &alice,
            "POST",
            &format!("{item}/materialize"),
            Some("{}"),
            200
        )["relativeReference"],
        format!(".hans-assets/{id}.bin")
    );
    assert_eq!(
        json_request(server.port, &alice, "DELETE", &item, None, 200)["removed"],
        true
    );
    let intent = json!({"operationRef": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "issuedAt": hans::db::now_ms(), "displayName": "cancelled-secret.bin", "byteLength": 1})
    .to_string();
    let pending = json_request(
        server.port,
        &alice,
        "POST",
        &format!("{catalog}/uploads"),
        Some(&intent),
        200,
    );
    assert_eq!(
        json_request(
            server.port,
            &alice,
            "DELETE",
            &format!("{catalog}/uploads/{}", pending["id"].as_str().unwrap()),
            None,
            200
        )["cancelled"],
        true
    );

    let (status, _, audit_bytes) = raw_request(
        server.port,
        &alice,
        "GET",
        "/api/audit",
        "application/json",
        b"",
    );
    assert_eq!(status, 200);
    let audit = String::from_utf8(audit_bytes).unwrap();
    let rows: Vec<Value> = serde_json::from_str::<Value>(&audit).unwrap()["data"]
        .as_array()
        .unwrap()
        .clone();
    for action in [
        "asset.upload.commit",
        "asset.download",
        "asset.materialize",
        "asset.remove",
        "asset.upload.cancel",
    ] {
        let matches: Vec<&Value> = rows.iter().filter(|row| row["action"] == action).collect();
        assert_eq!(
            matches.len(),
            1,
            "expected one content-free {action} audit row"
        );
        assert_eq!(matches[0]["username"], "alice");
        assert_eq!(matches[0]["ip"], "127.0.0.1");
        let detail = matches[0]["detail"].as_str().unwrap();
        assert!(detail.starts_with(&format!("{session}:")) || detail.contains(&session));
        assert!(!detail.contains("sensitive"), "{action}: {detail}");
        assert!(!detail.contains("secret"), "{action}: {detail}");
    }
    assert!(!audit.contains("sensitive-secret-name.bin"));
    assert!(!audit.contains("cancelled-secret.bin"));
    assert!(!audit.contains(&format!("{:x}", Sha256::digest(original))));
    assert!(!audit.contains("sensitive-secret-content-bytes"));

    // Per-user limiter: exhaust alice's bucket, verify 429 and bob's isolation.
    let now = hans::db::now_ms().max(0) as u64;
    let mut exhausted = false;
    for _ in 0..400 {
        if server
            .limiter
            .check("assets:alice", 300, 60_000, now)
            .is_err()
        {
            exhausted = true;
            break;
        }
    }
    assert!(exhausted, "alice's per-user bucket should be exhaustible");
    let (status, headers, body) = raw_request(
        server.port,
        &alice,
        "GET",
        &catalog,
        "application/json",
        b"",
    );
    assert_eq!(status, 429, "{}", String::from_utf8_lossy(&body));
    assert!(headers.contains("retry-after:"));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["_tag"],
        "RateLimited"
    );
    assert_eq!(
        json_request(
            server.port,
            &bob,
            "GET",
            &format!("/api/sessions/{bob_session}/assets"),
            None,
            200
        )["data"],
        json!([])
    );
    server.stop();
}

#[test]
fn two_owners_make_progress_under_repeated_asset_transfer() {
    let _fixture = FIXTURE_LOCK.lock().unwrap();
    let server = start("local");
    let alice = basic("alice");
    let bob = basic("bob");
    let a_session = create_session(server.port, &alice);
    let b_session = create_session(server.port, &bob);
    let alice_bytes = vec![0x41; 1024 * 1024];
    let bob_bytes = b"bob-owner-transfer";
    let a_id = retain_original(
        server.port,
        &alice,
        &a_session,
        "cccccccccccccccccccccccccccccccc",
        "alice.bin",
        &alice_bytes,
    );
    let b_id = retain_original(
        server.port,
        &bob,
        &b_session,
        "dddddddddddddddddddddddddddddddd",
        "bob.bin",
        bob_bytes,
    );
    let alice_url = format!("/api/sessions/{a_session}/assets/{a_id}/content");
    let bob_url = format!("/api/sessions/{b_session}/assets/{b_id}/content");
    // Alice repeatedly holds the single global transfer slot while bob asks
    // once; owner-fair FIFO admission must let bob through, not starve him.
    let alice_port = server.port;
    let alice_thread = std::thread::spawn(move || {
        let mut ok = 0;
        for _ in 0..6 {
            let (status, _, bytes) = raw_request(
                alice_port,
                &alice,
                "GET",
                &alice_url,
                "application/octet-stream",
                b"",
            );
            assert_eq!(status, 200);
            assert_eq!(bytes, alice_bytes);
            ok += 1;
        }
        ok
    });
    std::thread::sleep(Duration::from_millis(60));
    let (status, _, bytes) = raw_request(
        server.port,
        &bob,
        "GET",
        &bob_url,
        "application/octet-stream",
        b"",
    );
    assert_eq!(status, 200);
    assert_eq!(bytes, bob_bytes);
    assert_eq!(alice_thread.join().unwrap(), 6);
    server.stop();
}

#[test]
fn native_explicit_code_publication_persists_binary_downloads_and_image_preview() {
    use image::{codecs::png::PngEncoder, ExtendedColorType, ImageEncoder};
    let _fixture = FIXTURE_LOCK.lock().unwrap();
    let mut png = Vec::new();
    PngEncoder::new(&mut png)
        .write_image(&[255, 0, 0, 255], 1, 1, ExtendedColorType::Rgba8)
        .unwrap();
    // A genuine one-page A4 PDF, including the binary marker and xref table.
    let pdf = base64::engine::general_purpose::STANDARD.decode("JVBERi0xLjQKJeLjz9MKMSAwIG9iago8PCAvVHlwZSAvQ2F0YWxvZyAvUGFnZXMgMiAwIFIgPj4KZW5kb2JqCjIgMCBvYmoKPDwgL1R5cGUgL1BhZ2VzIC9LaWRzIFszIDAgUl0gL0NvdW50IDEgPj4KZW5kb2JqCjMgMCBvYmoKPDwgL1R5cGUgL1BhZ2UgL1BhcmVudCAyIDAgUiAvTWVkaWFCb3ggWzAgMCA1OTUgODQyXSAvUmVzb3VyY2VzIDw8ID4+ID4+CmVuZG9iagp4cmVmCjAgNAowMDAwMDAwMDAwIDY1NTM1IGYgCjAwMDAwMDAwMTUgMDAwMDAgbiAKMDAwMDAwMDA2NCAwMDAwMCBuIAowMDAwMDAwMTIxIDAwMDAwIG4gCnRyYWlsZXIKPDwgL1NpemUgNCAvUm9vdCAxIDAgUiA+PgpzdGFydHhyZWYKMjA5CiUlRU9GCg==").unwrap();
    // Synthetic fixture bytes; download preserves even non-UTF-8 data.
    let fixtures: [(&str, &[u8], &str); 3] = [
        ("report.pdf", &pdf, "application/pdf"),
        ("photo.png", &png, "image/png"),
        (
            "result.bin",
            b"\x00\xff\x01\x02",
            "application/octet-stream",
        ),
    ];
    let command = fixtures
        .iter()
        .map(|(name, bytes, _)| {
            format!(
                "printf '%s' '{}' | base64 -d > '{}'",
                base64::engine::general_purpose::STANDARD.encode(bytes),
                name
            )
        })
        .collect::<Vec<_>>()
        .join(" && ");
    let script = json!([
        {"tool":"shell", "args":{"command":command}},
        {"tool":"code", "args":{"source":"publish_file({path: 'report.pdf'});"}},
        {"tool":"code", "args":{"source":"publish_file({path: 'photo.png'});"}},
        {"tool":"code", "args":{"source":"publish_file({path: 'result.bin'});"}},
        {"content":"done"}
    ]);
    let server = start_with_script("landlock", script, 8);
    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("alice:alice-password")
    );
    let created = json_request(
        server.port,
        &auth,
        "POST",
        "/api/sessions",
        Some(&json!({"title":"Generated fixture"}).to_string()),
        201,
    );
    let session = created["id"].as_str().unwrap();
    let base = format!("/api/sessions/{session}");
    let (status, _, body) = raw_request(
        server.port,
        &auth,
        "POST",
        &format!("{base}/messages"),
        "application/json",
        json!({"content":"Create and explicitly publish fixture outputs"})
            .to_string()
            .as_bytes(),
    );
    assert_eq!(status, 200);
    let body = String::from_utf8(body).unwrap();
    let results: Vec<Value> = body
        .lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| event["type"] == "tool_result")
        .collect();
    assert_eq!(results.len(), 4, "{body}");
    assert!(results[0]["message"]["metadata"]["generatedOutput"].is_null());
    let reopened = json_request(server.port, &auth, "GET", &base, None, 200);
    for (result, (name, bytes, mime)) in results[1..].iter().zip(fixtures) {
        assert_eq!(result["ok"], true, "{result}");
        let published = &result["message"]["metadata"]["generatedOutput"];
        assert_eq!(published["displayName"], name);
        assert_eq!(published["mime"], mime);
        assert_eq!(published["byteLength"], bytes.len());
        assert_eq!(published["sha256"], format!("{:x}", Sha256::digest(bytes)));
        let id = published["id"].as_str().unwrap();
        let (status, headers, downloaded) = raw_request(
            server.port,
            &auth,
            "GET",
            &format!("{base}/assets/{id}/content"),
            "application/json",
            b"",
        );
        assert_eq!(status, 200);
        assert!(headers.contains("content-type: application/octet-stream"));
        assert_eq!(downloaded, bytes);
        let (status, headers, preview) = raw_request(
            server.port,
            &auth,
            "GET",
            &format!("{base}/assets/{id}/preview"),
            "application/json",
            b"",
        );
        if mime == "image/png" {
            assert_eq!(status, 200);
            assert!(headers.contains("content-type: image/png"));
            assert_eq!(
                image::load_from_memory(&preview)
                    .unwrap()
                    .to_rgba8()
                    .get_pixel(0, 0)
                    .0,
                [255, 0, 0, 255]
            );
        } else {
            assert_eq!(status, 404);
        }
        assert!(reopened["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|message| message["metadata"]["generatedOutput"] == *published));
    }
    let listed = json_request(
        server.port,
        &auth,
        "GET",
        &format!("{base}/assets"),
        None,
        200,
    );
    assert_eq!(listed["data"], json!([]));
    server.stop();
}
