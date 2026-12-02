//! CLI tests for the new administrative commands (`keys`, `sandbox rebind`)
//! and the extended `doctor` report.

use hans::auth::hash_password;
use hans::crypto::{decode_key, encode_key, Crypto};
use hans::db::{NewMessage, Store};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread::JoinHandle;

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hans-cli-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ))
}

fn write_config(dir: &Path, key: Option<&str>) -> PathBuf {
    let hash = hash_password("alice-password").unwrap();
    let mut encryption = json!({"required": key.is_some()});
    if let Some(key) = key {
        encryption["key"] = json!(key);
    }
    let value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "port": 8787,
        "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": hash, "role": "admin"}],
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
        "provider": {"type": "fake"},
        "agent": {"maxSteps": 4, "historyMessages": 20},
        "encryption": encryption
    });
    let path = dir.join("hans.json");
    std::fs::write(&path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
    // load_config now fails closed on group/other-readable config files.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn hans() -> Command {
    Command::new(env!("CARGO_BIN_EXE_hans"))
}

#[test]
fn keys_generate_prints_a_32_byte_key() {
    let output = hans().args(["keys", "generate"]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    let key = decode_key(text.trim()).expect("generated key must decode");
    assert_eq!(key.len(), 32);
}

#[test]
fn keys_rotate_reencrypts_the_database_and_updates_the_config() {
    let dir = temp_dir("rotate");
    std::fs::create_dir_all(&dir).unwrap();
    let old = [31u8; 32];
    let new = [32u8; 32];
    let config = write_config(&dir, Some(&encode_key(&old)));

    let store = Store::open_with_crypto(&dir.join("hans.db"), Crypto::new(old)).unwrap();
    let session = store.create_session("alice", "rotated title").unwrap();
    store
        .add_message(
            &session.id,
            "alice",
            NewMessage {
                role: "user",
                content: "rotated body",
                ..Default::default()
            },
        )
        .unwrap();
    drop(store);

    // A pre-existing temp file must not receive the key: use a symlink to a
    // victim file to prove it is removed rather than followed.
    let stale = dir.join("hans.json.tmp");
    let victim = dir.join("victim.txt");
    std::fs::write(&victim, "untouched").unwrap();
    std::os::unix::fs::symlink(&victim, &stale).unwrap();

    let output = hans()
        .args(["keys", "rotate", "--new-key", &encode_key(&new)])
        .env("HANS_CONFIG", &config)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("re-encrypted 1 sessions and 1 messages"),
        "{stdout}"
    );
    // The key lives in the config (0600); it must not leak into shell history.
    assert!(!stdout.contains(&encode_key(&new)), "{stdout}");
    let mode = std::fs::metadata(&config).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(!stale.exists(), "stale temp file/symlink must be replaced");
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");

    let updated: Value = serde_json::from_str(&std::fs::read_to_string(&config).unwrap()).unwrap();
    assert_eq!(updated["encryption"]["key"], json!(encode_key(&new)));

    let reopened = Store::open_with_crypto(&dir.join("hans.db"), Crypto::new(new)).unwrap();
    assert_eq!(
        reopened
            .get_session(&session.id, "alice")
            .unwrap()
            .unwrap()
            .title,
        "rotated title"
    );
    assert_eq!(
        reopened.list_messages(&session.id, "alice", 10).unwrap()[0].content,
        "rotated body"
    );
    let old_store = Store::open_with_crypto(&dir.join("hans.db"), Crypto::new(old)).unwrap();
    assert!(old_store.get_session(&session.id, "alice").is_err());

    let backup = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .find(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("hans.json.bak-")
        })
        .expect("config backup");
    assert!(backup.path().exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sandbox_rebind_clears_a_workspace_binding() {
    let dir = temp_dir("rebind");
    std::fs::create_dir_all(&dir).unwrap();
    let config = write_config(&dir, None);
    let store = Store::open(&dir.join("hans.db")).unwrap();
    store
        .check_workspace_binding("alice", 20000, 123, 456)
        .unwrap();
    assert!(store.workspace_binding("alice").unwrap().is_some());
    drop(store);

    let output = hans()
        .args(["sandbox", "rebind", "alice"])
        .env("HANS_CONFIG", &config)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("cleared workspace binding"));

    let store = Store::open(&dir.join("hans.db")).unwrap();
    assert_eq!(store.workspace_binding("alice").unwrap(), None);
    drop(store);

    let output = hans()
        .args(["sandbox", "rebind", "alice"])
        .env("HANS_CONFIG", &config)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("no workspace binding"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn doctor_reports_the_new_security_settings() {
    let dir = temp_dir("doctor");
    std::fs::create_dir_all(&dir).unwrap();
    let config = write_config(&dir, Some(&encode_key(&[33u8; 32])));
    let output = hans()
        .args(["doctor"])
        .env("HANS_CONFIG", &config)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["encryption"]["ok"], true);
    assert_eq!(report["encryption"]["source"], "key");
    assert_eq!(report["sso"]["mode"], "off");
    assert_eq!(report["limits"]["loginPerMinute"], 10);
    assert_eq!(report["update"]["repository"], "all-the-rest/hans");
    assert_eq!(report["cgroup"]["configured"], false);
    assert!(report["codeMode"]["hostFunctions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|value| value == "shell"));
    let _ = std::fs::remove_dir_all(dir);
}

fn serve_routes(routes: Vec<(String, Vec<u8>)>) -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    (port, serve_routes_on(listener, routes))
}

fn serve_routes_on(listener: TcpListener, routes: Vec<(String, Vec<u8>)>) -> JoinHandle<()> {
    let requests = routes.len();
    std::thread::spawn(move || {
        for _ in 0..requests {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
            let mut request = Vec::new();
            let mut chunk = [0u8; 2048];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        request.extend_from_slice(&chunk[..read]);
                        if request.windows(4).any(|window| window == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            let text = String::from_utf8_lossy(&request);
            let path = text
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/");
            match routes.iter().find(|(route, _)| route == path) {
                Some((_, body)) => {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(body);
                }
                None => {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                    );
                }
            }
        }
    })
}

fn set_update_config(config: &Path, port: u16, public_key: Option<&str>) {
    let mut value: Value = serde_json::from_str(&std::fs::read_to_string(config).unwrap()).unwrap();
    value["update"] = json!({
        "enabled": true,
        "repository": "all-the-rest/hans",
        "apiBase": format!("http://127.0.0.1:{port}"),
        "publicKey": public_key,
    });
    std::fs::write(config, serde_json::to_string_pretty(&value).unwrap()).unwrap();
}

#[test]
fn keys_rotate_refuses_a_conflicting_environment_key() {
    let dir = temp_dir("rotate-env");
    std::fs::create_dir_all(&dir).unwrap();
    let old = [41u8; 32];
    let new = [42u8; 32];
    let config = write_config(&dir, Some(&encode_key(&old)));
    let store = Store::open_with_crypto(&dir.join("hans.db"), Crypto::new(old)).unwrap();
    let session = store.create_session("alice", "env title").unwrap();
    drop(store);

    let output = hans()
        .args(["keys", "rotate", "--new-key", &encode_key(&new)])
        .env("HANS_CONFIG", &config)
        .env("HANS_ENCRYPTION_KEY", encode_key(&old))
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("HANS_ENCRYPTION_KEY"), "{stderr}");

    // Neither the database nor the config changed.
    let store = Store::open_with_crypto(&dir.join("hans.db"), Crypto::new(old)).unwrap();
    assert_eq!(
        store
            .get_session(&session.id, "alice")
            .unwrap()
            .unwrap()
            .title,
        "env title"
    );
    let value: Value = serde_json::from_str(&std::fs::read_to_string(&config).unwrap()).unwrap();
    assert_eq!(value["encryption"]["key"], json!(encode_key(&old)));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn update_check_json_reads_the_configured_feed() {
    let dir = temp_dir("update-check");
    std::fs::create_dir_all(&dir).unwrap();
    let config = write_config(&dir, None);
    let arch = hans::update::platform();
    let asset = format!("hans-9.9.9-linux-{arch}.tar.gz");
    let feed = json!({
        "tag_name": "v9.9.9",
        "html_url": "https://example.invalid/release",
        "assets": [{
            "name": asset,
            "browser_download_url": "http://127.0.0.1/download"
        }]
    });
    let (port, server) = serve_routes(vec![(
        "/repos/all-the-rest/hans/releases/latest".to_string(),
        feed.to_string().into_bytes(),
    )]);
    set_update_config(&config, port, None);

    let output = hans()
        .args(["update", "check", "--json"])
        .env("HANS_CONFIG", &config)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["current"], hans::VERSION);
    assert_eq!(report["latest"], "9.9.9");
    assert_eq!(report["updateAvailable"], true);
    assert!(report["asset"]
        .as_str()
        .unwrap()
        .starts_with("hans-9.9.9-linux"));
    server.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn update_sign_writes_a_verifiable_signature() {
    let dir = temp_dir("update-sign");
    std::fs::create_dir_all(&dir).unwrap();
    let config = write_config(&dir, None);
    let tarball = dir.join("hans-9.9.9-linux-x86_64.tar.gz");
    let bytes = b"release bytes";
    std::fs::write(&tarball, bytes).unwrap();
    let signing = ed25519_dalek::SigningKey::from_bytes(&[44u8; 32]);
    let secret = encode_key(&signing.to_bytes());
    let public = encode_key(&signing.verifying_key().to_bytes());

    let output = hans()
        .args(["update", "sign", "--key", &secret])
        .arg(&tarball)
        .env("HANS_CONFIG", &config)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let signature =
        std::fs::read_to_string(dir.join("hans-9.9.9-linux-x86_64.tar.gz.sig")).unwrap();
    hans::update::verify_signature(&public, bytes, &signature).unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn update_apply_replaces_the_running_binary_from_a_verified_feed() {
    use sha2::{Digest, Sha256};

    let dir = temp_dir("update-apply");
    std::fs::create_dir_all(&dir).unwrap();
    let config = write_config(&dir, None);
    let arch = hans::update::platform();
    let asset = format!("hans-9.9.9-linux-{arch}.tar.gz");

    let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::fast(),
    ));
    let content = b"#!/bin/sh\necho updated\n";
    let mut header = tar::Header::new_gnu();
    header.set_size(content.len() as u64);
    header.set_mode(0o755);
    header.set_cksum();
    builder
        .append_data(
            &mut header,
            format!("hans-9.9.9-linux-{arch}/hans"),
            &content[..],
        )
        .unwrap();
    let tarball = builder.into_inner().unwrap().finish().unwrap();

    // Copy the CLI so the update replaces the copy, not the cargo target.
    let target = dir.join("hans");
    std::fs::copy(env!("CARGO_BIN_EXE_hans"), &target).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();

    let digest = format!("{:x}", Sha256::digest(&tarball));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let feed = json!({
        "tag_name": "v9.9.9",
        "html_url": "https://example.invalid/release",
        "assets": [{
            "name": asset,
            "browser_download_url": format!("http://127.0.0.1:{port}/download")
        }]
    });
    let server = serve_routes_on(
        listener,
        vec![
            (
                "/repos/all-the-rest/hans/releases/latest".to_string(),
                feed.to_string().into_bytes(),
            ),
            ("/download".to_string(), tarball),
            (
                "/download.sha256".to_string(),
                format!("{digest}  {asset}\n").into_bytes(),
            ),
        ],
    );
    set_update_config(&config, port, None);

    // --yes is required for the destructive step.
    let refused = Command::new(&target)
        .args(["update", "apply"])
        .env("HANS_CONFIG", &config)
        .output()
        .unwrap();
    assert!(!refused.status.success());

    let output = Command::new(&target)
        .args(["update", "apply", "--yes"])
        .env("HANS_CONFIG", &config)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("installed hans 9.9.9"));
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "#!/bin/sh\necho updated\n"
    );
    server.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}
