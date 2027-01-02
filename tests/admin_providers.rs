//! Issue #60: sanitized provider status + admin runtime credential config.
//! Marker-secret discipline: the marker key must never appear in any HTTP
//! response, audit row, error body, or status payload.

use base64::Engine;
use hans::auth::hash_password;
use hans::config::{load_config, validate_config, Config};
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MARKER1: &str = "MARKER-KEY-ONE-aaaa1111";
const MARKER2: &str = "MARKER-KEY-TWO-bbbb2222";

#[derive(Clone, Debug)]
struct Seen {
    path: String,
    headers: BTreeMap<String, String>,
}

/// Minimal fake OpenAI streaming stub: records Authorization, replies SSE.
fn openai_stub() -> (String, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let sink = sink.clone();
            std::thread::spawn(move || {
                let (mut data, mut buffer) = (Vec::new(), [0u8; 4096]);
                let header_end = loop {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => data.extend_from_slice(&buffer[..n]),
                    }
                    if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at + 4;
                    }
                };
                let header = String::from_utf8_lossy(&data[..header_end]).into_owned();
                let mut lines = header.lines();
                let mut start = lines.next().unwrap_or("").split_whitespace();
                let _method = start.next().unwrap_or("");
                let path = start.next().unwrap_or("").to_string();
                let mut headers = BTreeMap::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let length = headers
                    .get("content-length")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                while data.len() < header_end + length {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => data.extend_from_slice(&buffer[..n]),
                    }
                }
                sink.lock().unwrap().push(Seen { path, headers });
                let frames = "data: {\"choices\":[{\"delta\":{\"content\":\"from-stub\"}}]}\n\ndata: [DONE]\n\n";
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{frames}",
                    frames.len()
                );
                let _ = stream.write_all(response.as_bytes());
            });
        }
    });
    (url, seen)
}

/// Minimal fake `opencode serve`: version + session + message.
fn opencode_stub() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let (mut data, mut buffer) = (Vec::new(), [0u8; 4096]);
                let header_end = loop {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => data.extend_from_slice(&buffer[..n]),
                    }
                    if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at + 4;
                    }
                };
                let header = String::from_utf8_lossy(&data[..header_end]).into_owned();
                let mut lines = header.lines();
                let mut start = lines.next().unwrap_or("").split_whitespace();
                let method = start.next().unwrap_or("").to_string();
                let path = start.next().unwrap_or("").to_string();
                let length = header
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                    })
                    .unwrap_or(0);
                while data.len() < header_end + length {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => data.extend_from_slice(&buffer[..n]),
                    }
                }
                let body = if method == "GET" && path == "/version" {
                    json!({"version": "9.9.9-fake"}).to_string()
                } else if path == "/session" {
                    json!({"id": "oc-1"}).to_string()
                } else {
                    json!({"parts": [{"type": "text", "text": "oc reply"}]}).to_string()
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes());
            });
        }
    });
    url
}

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
    config_file: PathBuf,
    bearer: Arc<Mutex<Vec<String>>>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hans-adminprov-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ))
}

/// One hash per process so a signed cookie can be built for the same
/// account state the server was started with.
fn alice_hash() -> &'static str {
    static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HASH.get_or_init(|| hash_password("alice-password").unwrap())
}

fn config_value(dir: &Path, openai_url: &str, oc_url: &str) -> Value {
    json!({
        "secret": "0123456789abcdef0123456789abcdef9",
        "host": "127.0.0.1",
        "port": 8787,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": alice_hash(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {
            "runtime": "local",
            "dataDir": dir.join("sandboxes"),
            "uidBase": 20000,
            "commandTimeoutMs": 10000,
            "maxOutputBytes": 65536,
            "codeTimeoutMs": 5000,
            "codeMaxOutputBytes": 65536,
            "codeMaxHeapBytes": 33554432
        },
        "operatorNote": "keep-me",
        "providers": {
            "remote": {"type": "openai", "baseUrl": openai_url, "apiKey": "", "model": "stub-model", "extraKept": true},
            "oc": {"type": "opencode", "baseUrl": oc_url, "model": "oc-model"}
        },
        "models": [
            {"id": "m1", "provider": "remote", "default": true},
            {"id": "oc1", "provider": "oc"}
        ],
        "limits": {"loginPerMinute": 10000, "messagesPerMinute": 10000, "toolCallsPerMinute": 100000},
        "agent": {"maxSteps": 4, "historyMessages": 20}
    })
}

fn start(name: &str, with_file: bool) -> TestServer {
    let dir = temp_dir(name);
    std::fs::create_dir_all(&dir).unwrap();
    let (openai_url, seen) = openai_stub();
    let oc_url = opencode_stub();
    let value = config_value(&dir, &openai_url, &oc_url);
    let config_file = dir.join("hans.json");
    let config: Config = if with_file {
        let text = serde_json::to_string_pretty(&value).unwrap();
        std::fs::write(&config_file, &text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&config_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        load_config(&config_file).unwrap()
    } else {
        validate_config(&value, &config_file.display().to_string()).unwrap()
    };
    assert_eq!(config.config_path.is_some(), with_file);
    let bearer = {
        let seen = seen.clone();
        let out = Arc::new(Mutex::new(Vec::new()));
        let sink = out.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(10));
            let snapshot: Vec<String> = seen
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.path.contains("/chat/completions"))
                .filter_map(|r| r.headers.get("authorization").cloned())
                .collect();
            *sink.lock().unwrap() = snapshot;
        });
        out
    };
    let app = App::create(config, &mut |_| {}).unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || serve_listener(app, listener, flag));
    TestServer {
        port,
        shutdown,
        dir,
        config_file,
        bearer,
    }
}

fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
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
        if auth.starts_with("Cookie: ") {
            text.push_str(&format!("{auth}\r\n"));
        } else {
            text.push_str(&format!("Authorization: {auth}\r\n"));
        }
    }
    text.push_str("\r\n");
    text.push_str(body);
    stream.write_all(text.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or(("", &text));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (status, body.to_string())
}

fn json_body(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or(Value::Null)
}

fn wait_bearer(server: &TestServer, marker: &str) {
    let wanted = format!("Bearer {marker}");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let seen = server.bearer.lock().unwrap().clone();
        if seen.iter().any(|b| b == &wanted) {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "bearer {wanted} never used; saw {seen:?}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn alice() -> String {
    basic("alice", "alice-password")
}
fn bob() -> String {
    basic("bob", "bob-password")
}

/// Signed session cookie for the admin rate-limit tests. Basic auth runs
/// scrypt on every request, which can outlast the token-bucket refill period
/// under parallel test load and make the timing-based rate-limit assertions
/// nondeterministic; cookie auth still exercises the same HTTP route and
/// limiter key without the per-request hashing cost.
fn alice_cookie() -> String {
    let now = hans::db::now_ms();
    let expires = now / 1000 + 3600;
    let fingerprint = hans::auth::user_fingerprint(alice_hash());
    let token = hans::auth::sign_cookie(
        "0123456789abcdef0123456789abcdef9",
        "alice",
        &fingerprint,
        expires,
        now,
    )
    .unwrap();
    format!("Cookie: hans_session={token}")
}

fn assert_no_secret(texts: &[String]) {
    for text in texts {
        assert!(!text.contains(MARKER1), "marker1 leaked: {text}");
        assert!(!text.contains(MARKER2), "marker2 leaked: {text}");
        assert!(!text.contains("127.0.0.1:"), "base URL leaked: {text}");
    }
}

fn turn(port: u16, auth: &str, session_id: &str) -> String {
    let (status, body) = request(
        port,
        "POST",
        &format!("/api/sessions/{session_id}/messages"),
        Some(auth),
        Some(&json!({"content": "hello"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    body
}

#[test]
fn lifecycle_persists_applies_live_and_revokes() {
    let server = start("lifecycle", true);
    let admin = alice();
    let user = bob();
    let mut bodies: Vec<String> = Vec::new();

    // Non-admin gets 403 on every configuration route.
    for (method, path, body) in [
        ("GET", "/api/admin/providers/status", None),
        (
            "PUT",
            "/api/admin/providers/m1/key",
            Some(json!({"apiKey": MARKER1}).to_string()),
        ),
        ("DELETE", "/api/admin/providers/m1/key", None),
    ] {
        let (status, text) = request(server.port, method, path, Some(&user), body.as_deref());
        bodies.push(text.clone());
        assert_eq!(status, 403, "{method} {path}: {text}");
    }

    // Sanitized status before any key: configured=false, no secrets/URLs.
    let (status, text) = request(server.port, "GET", "/api/me", Some(&user), None);
    assert_eq!(status, 200);
    bodies.push(text.clone());
    let me = json_body(&text);
    let m1 = me["providers"]["models"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "m1")
        .expect("m1 in /api/me");
    assert_eq!(m1["hasApiKey"], false);
    assert_eq!(m1["configured"], false);
    assert_eq!(m1["kind"], "openai");

    // Session turn before configuration yields the NoProvider guidance.
    let (status, text) = request(
        server.port,
        "POST",
        "/api/sessions",
        Some(&admin),
        Some(&json!({"model": "m1"}).to_string()),
    );
    assert_eq!(status, 201, "{text}");
    let session_id = json_body(&text)["id"].as_str().unwrap().to_string();
    let sse = turn(server.port, &admin, &session_id);
    bodies.push(sse.clone());
    assert!(sse.contains("No model provider is configured"), "{sse}");

    // Invalid key bodies are 400 with a fixed message.
    for bad in [
        json!({}).to_string(),
        json!({"apiKey": ""}).to_string(),
        json!({"apiKey": "a\nb"}).to_string(),
        json!({"apiKey": 42}).to_string(),
        json!({"apiKey": MARKER1, "extra": 1}).to_string(),
    ] {
        let (status, text) = request(
            server.port,
            "PUT",
            "/api/admin/providers/m1/key",
            Some(&admin),
            Some(&bad),
        );
        bodies.push(text.clone());
        assert_eq!(status, 400, "{bad}: {text}");
    }

    // Unknown model is 404 (fixed body).
    let (status, text) = request(
        server.port,
        "PUT",
        "/api/admin/providers/nope/key",
        Some(&admin),
        Some(&json!({"apiKey": MARKER1}).to_string()),
    );
    bodies.push(text.clone());
    assert_eq!(status, 404, "{text}");

    // Set the key: persisted 0600, unknown fields preserved, live-applied.
    let (status, text) = request(
        server.port,
        "PUT",
        "/api/admin/providers/m1/key",
        Some(&admin),
        Some(&json!({"apiKey": MARKER1}).to_string()),
    );
    bodies.push(text.clone());
    assert_eq!(status, 200, "{text}");
    assert_eq!(json_body(&text)["hasApiKey"], true);
    assert_eq!(json_body(&text)["configured"], true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&server.config_file)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "config must stay 0600");
    }
    let on_disk: Value =
        serde_json::from_str(&std::fs::read_to_string(&server.config_file).unwrap()).unwrap();
    assert_eq!(on_disk["providers"]["remote"]["apiKey"], MARKER1);
    assert_eq!(on_disk["operatorNote"], "keep-me");
    assert_eq!(on_disk["providers"]["remote"]["extraKept"], true);

    // Next turn uses the new bearer without a restart.
    let sse = turn(server.port, &admin, &session_id);
    bodies.push(sse.clone());
    assert!(sse.contains("from-stub"), "{sse}");
    wait_bearer(&server, MARKER1);

    // Rotate: a second PUT swaps the live key immediately.
    let (status, text) = request(
        server.port,
        "PUT",
        "/api/admin/providers/m1/key",
        Some(&admin),
        Some(&json!({"apiKey": MARKER2}).to_string()),
    );
    bodies.push(text.clone());
    assert_eq!(status, 200, "{text}");
    let _ = turn(server.port, &admin, &session_id);
    wait_bearer(&server, MARKER2);

    // Revoke: back to unconfigured; file carries explicit empty key; reload works.
    let (status, text) = request(
        server.port,
        "DELETE",
        "/api/admin/providers/m1/key",
        Some(&admin),
        None,
    );
    bodies.push(text.clone());
    assert_eq!(status, 200, "{text}");
    assert_eq!(json_body(&text)["configured"], false);
    let on_disk: Value =
        serde_json::from_str(&std::fs::read_to_string(&server.config_file).unwrap()).unwrap();
    assert_eq!(on_disk["providers"]["remote"]["apiKey"], "");
    let reloaded = load_config(&server.config_file).unwrap();
    let registry = hans::models::ModelRegistry::from_config(&reloaded).unwrap();
    let status_value = registry.provider_status();
    let entry = status_value["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "m1")
        .unwrap();
    assert_eq!(entry["configured"], false);
    let (_, provider) = registry.resolve(Some("m1")).unwrap();
    let guidance = provider
        .chat(
            &[json!({"role": "user", "content": "hi"})],
            &[],
            &AtomicBool::new(false),
        )
        .unwrap();
    assert!(guidance.content.contains("No model provider is configured"));

    let sse = turn(server.port, &admin, &session_id);
    bodies.push(sse.clone());
    assert!(sse.contains("No model provider is configured"), "{sse}");

    // Audit rows name the action + model, never the key.
    let (status, text) = request(
        server.port,
        "GET",
        "/api/audit?limit=200",
        Some(&admin),
        None,
    );
    assert_eq!(status, 200);
    bodies.push(text.clone());
    assert!(text.contains("provider.key_set"), "{text}");
    assert!(text.contains("provider.key_clear"), "{text}");

    // /api/models stays sanitized too.
    let (status, text) = request(server.port, "GET", "/api/models", Some(&admin), None);
    assert_eq!(status, 200, "{text}");
    bodies.push(text);

    assert_no_secret(&bodies);
    let _ = &server.dir;
}

#[test]
fn admin_status_probes_opencode_and_missing_config_path_conflicts() {
    let server = start("status", true);
    let (status, text) = request(
        server.port,
        "GET",
        "/api/admin/providers/status",
        Some(&alice()),
        None,
    );
    assert_eq!(status, 200, "{text}");
    let body = json_body(&text);
    assert_eq!(body["opencode"]["reachable"], true, "{text}");
    assert_eq!(body["opencode"]["version"], "9.9.9-fake", "{text}");
    assert_eq!(body["opencode"]["configured"], true);
    let m1 = body["models"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "m1")
        .unwrap();
    assert_eq!(m1["configured"], false);
    assert!(!text.contains("127.0.0.1"), "{text}");

    // No config file on disk (validate_config path): runtime config unavailable.
    let server = start("nopath", false);
    let (status, text) = request(
        server.port,
        "PUT",
        "/api/admin/providers/m1/key",
        Some(&alice()),
        Some(&json!({"apiKey": MARKER1}).to_string()),
    );
    assert_eq!(status, 409, "{text}");
    assert!(
        text.contains("runtime configuration is unavailable"),
        "{text}"
    );
    assert!(!text.contains(MARKER1), "{text}");
}

#[test]
fn env_managed_detection_is_pure_and_legacy_only() {
    let legacy = json!({"provider": {"type": "openai"}});
    assert!(hans::admin_providers::env_managed_root(&legacy, |n| n == "HANS_API_KEY"));
    assert!(hans::admin_providers::env_managed_root(&legacy, |n| n == "HANS_PROVIDER_MODEL"));
    assert!(!hans::admin_providers::env_managed_root(&legacy, |_| false));
    let providers = json!({"providers": {"p": {"type": "openai"}}});
    assert!(!hans::admin_providers::env_managed_root(&providers, |_| {
        true
    }));
}

#[test]
fn key_attempts_are_rate_limited() {
    let server = start("ratelimit", true);
    let cookie = alice_cookie();
    let mut saw_429 = false;
    for _ in 0..40 {
        let (status, _) = request(
            server.port,
            "PUT",
            "/api/admin/providers/m1/key",
            Some(&cookie),
            Some(&json!({"apiKey": MARKER1}).to_string()),
        );
        if status == 429 {
            saw_429 = true;
            break;
        }
        assert_eq!(status, 200);
    }
    assert!(saw_429, "repeated key attempts must be rate limited");
}

#[test]
fn admin_status_probe_is_rate_limited() {
    // #70 F4: status actively probes every OpenCode base URL, so it
    // shares the 10/min provider bucket instead of being exempt.
    let server = start("statusrl", true);
    let cookie = alice_cookie();
    let mut saw_429 = false;
    for _ in 0..15 {
        let (status, _) = request(
            server.port,
            "GET",
            "/api/admin/providers/status",
            Some(&cookie),
            None,
        );
        if status == 429 {
            saw_429 = true;
            break;
        }
        assert_eq!(status, 200);
    }
    assert!(saw_429, "repeated status probes must be rate limited");
}

#[test]
fn installation_default_updates_persist_and_keep_existing_sessions() {
    let server = start("model-default", true);
    let admin = alice_cookie();
    let user = bob();
    let path = "/api/admin/models/default";
    let original = std::fs::read_to_string(&server.config_file).unwrap();
    assert_eq!(request(server.port, "GET", path, Some(&user), None).0, 403);
    let (status, body) = request(server.port, "GET", path, Some(&admin), None);
    assert_eq!(status, 200);
    assert_eq!(json_body(&body), json!({"modelId":"m1"}));
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        Some(&user),
        Some("{}"),
    );
    assert_eq!(status, 201, "{body}");
    let session = json_body(&body);
    let session_id = session["id"].as_str().unwrap();
    assert_eq!(session["model"], "m1");
    for (auth, candidate, expected) in [
        (&user, "oc1", 403),
        (&admin, "missing", 400),
        (&admin, "m1", 400),
    ] {
        let (status, body) = request(
            server.port,
            "PUT",
            path,
            Some(auth),
            Some(&json!({"modelId":candidate}).to_string()),
        );
        assert_eq!(status, expected, "{body}");
        assert_no_secret(&[body]);
    }
    assert_eq!(
        std::fs::read_to_string(&server.config_file).unwrap(),
        original
    );
    let (status, body) = request(
        server.port,
        "PUT",
        path,
        Some(&admin),
        Some(r#"{"modelId":"oc1"}"#),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body), json!({"modelId":"oc1"}));
    let (status, body) = request(server.port, "GET", "/api/models", Some(&user), None);
    assert_eq!(status, 200);
    assert_eq!(json_body(&body)["default"], "oc1");
    let (status, body) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{session_id}"),
        Some(&user),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["model"], "m1");
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        Some(&user),
        Some("{}"),
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(json_body(&body)["model"], "oc1");
    let persisted = hans::config::load_config(&server.config_file).unwrap();
    let registry = hans::models::ModelRegistry::from_config(&persisted).unwrap();
    assert_eq!(registry.default_id_for_user("bob"), "oc1");
    let mut external = hans::config::read_config_value(&server.config_file).unwrap();
    external["operatorNote"] = json!("external edit");
    hans::admin_providers::write_config_atomic(&server.config_file, &external).unwrap();
    let (status, body) = request(
        server.port,
        "PUT",
        path,
        Some(&admin),
        Some(r#"{"modelId":"oc1"}"#),
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(
        hans::config::read_config_value(&server.config_file).unwrap(),
        external
    );
}
