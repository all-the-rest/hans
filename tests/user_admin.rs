//! HTTP-level tests for the explicit user provisioning API (issue #131):
//! idempotent create, rename, disable (live credential revocation), cascade
//! delete, admin scoping and the default-off implicit SSO creation.

use base64::Engine;
use hans::auth::hash_password;
use hans::config::{validate_config, Config};
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

fn request_with(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> (u16, String, Vec<(String, String)>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(20)))
        .unwrap();
    let body = body.unwrap_or("");
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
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
    let headers = head
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_string()))
        .collect();
    (status, body.to_string(), headers)
}

fn request(
    port: u16,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: Option<&str>,
) -> (u16, String, Vec<(String, String)>) {
    let headers: Vec<(String, String)> = auth
        .map(|auth| vec![("Authorization".to_string(), auth.to_string())])
        .unwrap_or_default();
    request_with(port, method, path, &headers, body)
}

fn admin_request(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> (u16, String, Vec<(String, String)>) {
    request(
        port,
        method,
        path,
        Some(&basic("alice", "alice-password")),
        body,
    )
}

fn json_body(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

fn cookie_from(headers: &[(String, String)]) -> String {
    headers
        .iter()
        .find(|(name, _)| name == "set-cookie")
        .and_then(|(_, value)| value.split(';').next())
        .unwrap_or_default()
        .to_string()
}

fn config_value(dir: &Path, sso: Value) -> Value {
    json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "port": 8787,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 20000,
                    "commandTimeoutMs": 10000, "maxOutputBytes": 65536,
                    "codeTimeoutMs": 5000, "codeMaxOutputBytes": 65536, "codeMaxHeapBytes": 33554432},
        "provider": {"type": "fake"},
        "agent": {"maxSteps": 4, "historyMessages": 20},
        "limits": {"loginPerMinute": 100},
        "sso": sso
    })
}

fn start(name: &str, sso: Value) -> TestServer {
    let dir = std::env::temp_dir().join(format!(
        "hans-user-admin-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hans.json");
    let value = config_value(&dir, sso);
    std::fs::write(&path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut config: Config = validate_config(&value, "test").unwrap();
    config.config_path = Some(path);
    let app = App::create(config, &mut |_| {}).unwrap();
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

#[test]
fn provisioning_sync_lifecycle_is_idempotent_and_revokes_live_credentials() {
    let server = start("lifecycle", json!({}));
    // Create with an external id.
    let (status, body, _) = admin_request(
        server.port,
        "POST",
        "/api/admin/users",
        Some(
            &json!({"username": "carol", "externalId": "bff-9", "password": "carol-pw"})
                .to_string(),
        ),
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(json_body(&body)["user"]["username"], "carol");
    assert_eq!(json_body(&body)["created"], true);
    assert!(json_body(&body)["user"].get("passwordHash").is_none());

    // Retry with the same external id (even a different username) is a no-op.
    let (status, body, _) = admin_request(
        server.port,
        "POST",
        "/api/admin/users",
        Some(&json!({"username": "carol-retry", "externalId": "bff-9"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["user"]["username"], "carol");
    assert_eq!(json_body(&body)["created"], false);
    let (status, body, _) = admin_request(server.port, "GET", "/api/admin/users", None);
    assert_eq!(status, 200, "{body}");
    let carols = json_body(&body)["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|user| user["externalId"] == "bff-9")
        .count();
    assert_eq!(carols, 1, "a retried create must not duplicate the user");

    // A duplicate username under another external id is a conflict.
    let (status, _, _) = admin_request(
        server.port,
        "POST",
        "/api/admin/users",
        Some(&json!({"username": "carol", "externalId": "bff-10"}).to_string()),
    );
    assert_eq!(status, 409);

    // Log in as carol, keep the cookie, then rename the account.
    let (status, _, headers) = request(
        server.port,
        "GET",
        "/api/me",
        Some(&basic("carol", "carol-pw")),
        None,
    );
    assert_eq!(status, 200);
    let old_cookie = cookie_from(&headers);
    let (status, body, _) = admin_request(
        server.port,
        "PATCH",
        "/api/admin/users/carol",
        Some(&json!({"username": "carol2"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["user"]["username"], "carol2");
    let (status, _, _) = request_with(
        server.port,
        "GET",
        "/api/me",
        &[("Cookie".to_string(), old_cookie)],
        None,
    );
    assert_eq!(
        status, 401,
        "a renamed principal's old cookie must not resolve"
    );

    // A fresh login, then disable: both Basic and the live cookie fail.
    let (status, _, headers) = request(
        server.port,
        "GET",
        "/api/me",
        Some(&basic("carol2", "carol-pw")),
        None,
    );
    assert_eq!(status, 200);
    let live_cookie = cookie_from(&headers);
    let (status, body, _) = admin_request(
        server.port,
        "POST",
        "/api/admin/users/carol2/disable",
        Some("{}"),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["user"]["disabled"], true);
    let (status, _, _) = request(
        server.port,
        "GET",
        "/api/me",
        Some(&basic("carol2", "carol-pw")),
        None,
    );
    assert_eq!(status, 401, "disabled users must not authenticate");
    let (status, _, _) = request_with(
        server.port,
        "GET",
        "/api/me",
        &[("Cookie".to_string(), live_cookie)],
        None,
    );
    assert_eq!(status, 401, "disable must revoke an already issued cookie");

    // Enable again, create data, then delete: the account and its rows go.
    let (status, _, _) = admin_request(
        server.port,
        "POST",
        "/api/admin/users/carol2/enable",
        Some("{}"),
    );
    assert_eq!(status, 200);
    let (status, body, _) = request(
        server.port,
        "POST",
        "/api/sessions",
        Some(&basic("carol2", "carol-pw")),
        Some("{}"),
    );
    assert_eq!(status, 201, "{body}");
    let (status, body, _) = admin_request(server.port, "DELETE", "/api/admin/users/carol2", None);
    assert_eq!(status, 200, "{body}");
    let (status, _, _) = admin_request(server.port, "GET", "/api/admin/users/carol2", None);
    assert_eq!(status, 404);
    let raw = rusqlite::Connection::open(server.dir.join("hans.db")).unwrap();
    let sessions: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM sessions WHERE username = 'carol2'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(sessions, 0, "delete must wipe the user's sessions");

    // Unknown targets are hidden, non-admins never reach the surface, and the
    // last enabled admin cannot delete themselves.
    let (status, _, _) = admin_request(server.port, "DELETE", "/api/admin/users/ghost", None);
    assert_eq!(status, 404);
    let (status, _, _) = request(
        server.port,
        "GET",
        "/api/admin/users",
        Some(&basic("bob", "bob-password")),
        None,
    );
    assert_eq!(status, 403);
    let (status, _, _) = admin_request(
        server.port,
        "POST",
        "/api/admin/users/alice/disable",
        Some("{}"),
    );
    assert_eq!(status, 409, "the last enabled admin cannot be disabled");
    let (status, _, _) = admin_request(server.port, "DELETE", "/api/admin/users/alice", None);
    assert_eq!(status, 409);
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn implicit_sso_creation_is_off_unless_configured() {
    let off = start(
        "sso-off",
        json!({"mode": "header", "trustedProxies": ["127.0.0.1/32"], "allowBasicAuth": true}),
    );
    let mallory = vec![("X-Forwarded-User".to_string(), "mallory".to_string())];
    let (status, _, _) = request_with(off.port, "GET", "/api/me", &mallory, None);
    assert_eq!(status, 401, "unknown principals are rejected by default");
    let (status, body, _) = request(
        off.port,
        "GET",
        "/api/admin/users",
        Some(&basic("alice", "alice-password")),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("mallory"));
    let _ = std::fs::remove_dir_all(&off.dir);

    let on = start(
        "sso-on",
        json!({"mode": "header", "trustedProxies": ["127.0.0.1/32"],
               "allowBasicAuth": true, "autoCreateUsers": true}),
    );
    let (status, body, _) = request_with(on.port, "GET", "/api/me", &mallory, None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["username"], "mallory");
    assert_eq!(json_body(&body)["auth"], "sso");
    let (status, body, _) = request(
        on.port,
        "GET",
        "/api/admin/users",
        Some(&basic("alice", "alice-password")),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let users = json_body(&body)["data"].as_array().unwrap().clone();
    assert!(users.iter().any(|user| user["username"] == "mallory"));
    // The second request reuses the provisioned account instead of failing.
    let (status, _, _) = request_with(on.port, "GET", "/api/me", &mallory, None);
    assert_eq!(status, 200);
    let _ = std::fs::remove_dir_all(&on.dir);
}
