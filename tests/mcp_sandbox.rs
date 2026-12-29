#![cfg(target_os = "linux")]
//! #77: sandboxed stdio MCP servers per `(server, session_id)` pool entry.
//! Uses a tiny Python MCP stdio server inside the real Landlock sandbox so
//! confinement, env allowlisting, workspace cwd and per-session process
//! separation are exercised end to end. Runs as an unprivileged user in CI;
//! when run as root the spawned child uses the test UID allocator.

use base64::Engine;
use hans::auth::hash_password;
use hans::config::{
    validate_config, Config, McpConfig, McpServerConfig, SandboxConfig, SandboxRuntime,
};
use hans::http::{bind, serve_listener, App};
use hans::mcp::{McpManager, McpPrincipal};
use hans::sandbox::{Sandbox, UidResolver};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ALLOWED_VALUE: &str = "sandbox-allowed-marker-4f2a";
const DENIED_VALUE: &str = "sandbox-denied-marker-51bd";
const AMBIENT_VALUE: &str = "sandbox-ambient-marker-7c3d";
const OUTSIDE_VALUE: &str = "host-outside-secret-91ae";
const COMMAND_MARKER: &str = "COMMAND-MARKER-77a1";
const ARG_MARKER: &str = "ARG-MARKER-77b2";
const ENV_MARKER: &str = "ENV-MARKER-77c3";

const FAKE_MCP: &str = r#"import json, os, sys
outside_path = sys.argv[1] if len(sys.argv) > 1 else "/etc/hostname"
def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()
def can_read_outside():
    try:
        with open(outside_path, "r") as handle:
            handle.read(1)
        return True
    except Exception:
        return False
def can_write_escape():
    try:
        with open(os.path.join(os.getcwd(), "..", "escape.txt"), "w") as handle:
            handle.write("x")
        return True
    except Exception:
        return False
def can_inet():
    import socket
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.close()
        return True
    except Exception:
        return False
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        request = json.loads(line)
    except Exception:
        continue
    method = request.get("method")
    request_id = request.get("id")
    result = None
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "sandbox-probe", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": [{"name": "probe", "description": "Report sandbox state",
                  "inputSchema": {"type": "object", "properties": {}}}]}
    elif method == "tools/call":
        payload = {
            "pid": os.getpid(),
            "uid": os.getuid(),
            "cwd": os.getcwd(),
            "env": dict(os.environ),
            "outside_read_ok": can_read_outside(),
            "escape_write_ok": can_write_escape(),
            "af_inet_ok": can_inet(),
        }
        result = {"content": [{"type": "text", "text": json.dumps(payload)}]}
    if request_id is None:
        continue
    if result is None:
        send({"jsonrpc": "2.0", "id": request_id,
              "error": {"code": -32601, "message": "unknown method"}})
    else:
        send({"jsonrpc": "2.0", "id": request_id, "result": result})
"#;

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hans-mcp-sandbox-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ))
}

fn sandbox_config(data_dir: PathBuf) -> SandboxConfig {
    SandboxConfig {
        runtime: SandboxRuntime::Landlock,
        data_dir,
        uid_base: 33000,
        command_timeout_ms: 10_000,
        max_output_bytes: 64 * 1024,
        code_timeout_ms: 10_000,
        code_max_output_bytes: 64 * 1024,
        code_max_heap_bytes: 32 * 1024 * 1024,
        cgroup_root: None,
        cgroup_memory_max_bytes: None,
        cgroup_pids_max: None,
        allow_network: false,
        shared_folders: Vec::new(),
    }
}

fn make_sandbox(data_dir: PathBuf) -> Arc<Sandbox> {
    let uids: Arc<Mutex<BTreeMap<String, u32>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let allocator = uids.clone();
    let uid_for: UidResolver = Arc::new(move |username: &str| {
        let mut map = allocator.lock().unwrap();
        if let Some(uid) = map.get(username) {
            return Ok(*uid);
        }
        let uid = 20000 + map.len() as u32;
        map.insert(username.to_string(), uid);
        Ok(uid)
    });
    Arc::new(
        Sandbox::create(sandbox_config(data_dir), Some(uid_for), &mut |_| {})
            .expect("Landlock sandbox"),
    )
}

fn local_sandbox(data_dir: PathBuf) -> Option<Arc<Sandbox>> {
    if unsafe { libc::geteuid() } == 0 {
        return None;
    }
    let mut config = sandbox_config(data_dir);
    config.runtime = SandboxRuntime::Local;
    Some(Arc::new(
        Sandbox::create(config, None, &mut |_| {}).expect("local sandbox"),
    ))
}

fn prepare_script(sandbox: &Sandbox, username: &str) {
    let dirs = sandbox.ensure(username).expect("sandbox ensure");
    std::fs::write(dirs.workspace.join("fake_mcp.py"), FAKE_MCP).expect("write fake server");
}

fn principal(username: &str, session_id: Option<&str>) -> McpPrincipal {
    McpPrincipal {
        username: username.to_string(),
        session_id: session_id.map(str::to_string),
    }
}

const HOSTILE_PATH: &str = "/hostile-path-marker-77d4";

fn sandboxed_config(outside: &Path, idle_ttl_seconds: Option<u64>) -> McpConfig {
    let mut env = BTreeMap::new();
    env.insert("ALLOWED".to_string(), ALLOWED_VALUE.to_string());
    env.insert("DENIED".to_string(), DENIED_VALUE.to_string());
    env.insert("HANS_SECRET".to_string(), "server-secret-819f".to_string());
    env.insert("PATH".to_string(), HOSTILE_PATH.to_string());
    let mut agents = BTreeMap::new();
    agents.insert("general".to_string(), vec!["sand".to_string()]);
    McpConfig {
        servers: vec![McpServerConfig {
            name: "sand".to_string(),
            command: Some("python3".to_string()),
            args: vec![
                "fake_mcp.py".to_string(),
                outside.to_string_lossy().into_owned(),
            ],
            env,
            url: None,
            permission: None,
            description: None,
            managed_by: None,
            auth: None,
            principal_secret: None,
            idle_ttl_seconds,
            sandbox: true,
            sandbox_env: vec!["ALLOWED".to_string(), "PATH".to_string()],
            sandbox_allow_network: false,
            hardened_egress: false,
        }],
        agents,
        timeout_ms: 10_000,
        user_servers_enabled: true,
    }
}

fn call_probe(
    manager: &McpManager,
    username: &str,
    session_id: Option<&str>,
) -> Result<Value, String> {
    let cancel = Arc::new(AtomicBool::new(false));
    let principal = principal(username, session_id);
    let raw = manager.call(
        "general",
        "mcp__sand__probe",
        &json!({}),
        &cancel,
        &[],
        Some(&principal),
        None,
    )?;
    serde_json::from_str(&raw).map_err(|error| format!("parse {raw:?}: {error}"))
}

fn wait_until_dead(pid: i32) {
    for _ in 0..100 {
        if unsafe { libc::kill(pid, 0) } != 0 {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("sandboxed MCP process {pid} survived stop/reap");
}

fn basic(username: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"))
    )
}

fn http_request(
    port: u16,
    method: &str,
    path: &str,
    auth: &str,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let body = body.unwrap_or("");
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAuthorization: {auth}\r\n\r\n{body}",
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
    (status, body.to_string())
}

#[test]
fn sandboxed_stdio_is_per_session_with_env_allowlist_and_workspace_confinement() {
    let dir = temp_dir("session");
    std::fs::create_dir_all(&dir).unwrap();
    let outside = dir.join("host-secret.txt");
    std::fs::write(&outside, OUTSIDE_VALUE).unwrap();
    let sandbox = make_sandbox(dir.join("sandboxes"));
    prepare_script(&sandbox, "alice");
    prepare_script(&sandbox, "bob");
    std::env::set_var("HANS_FAKE_AMBIENT", AMBIENT_VALUE);
    let manager =
        McpManager::with_sandbox(&sandboxed_config(&outside, None), false, sandbox.clone());

    let info = manager.server_info("sand").unwrap();
    assert_eq!(info.status, "ready", "{info:?}");
    assert!(!info.connected);
    assert!(info.sandbox);
    assert!(!info.sandbox_allow_network);
    assert_eq!(info.idle_ttl_seconds, Some(3600));

    // The legacy context-free tool listing must not spawn a sandboxed server.
    assert!(manager.tool_definitions("general", &[], None).is_empty());
    let definitions = manager.tool_definitions_with_principal(
        "general",
        &[],
        None,
        Some(&principal("alice", Some("s1"))),
    );
    assert_eq!(definitions.len(), 1, "{definitions:?}");
    assert_eq!(definitions[0]["function"]["name"], "mcp__sand__probe");

    let first = call_probe(&manager, "alice", Some("s1")).unwrap();
    let second = call_probe(&manager, "alice", Some("s1")).unwrap();
    assert_eq!(
        first["pid"], second["pid"],
        "same session reuses its process"
    );
    let other_session = call_probe(&manager, "alice", Some("s2")).unwrap();
    assert_ne!(
        first["pid"], other_session["pid"],
        "two sessions of the same user must not share a sandboxed stdio process"
    );
    let first_again = call_probe(&manager, "alice", Some("s1")).unwrap();
    assert_eq!(
        first_again["pid"], first["pid"],
        "starting another session must not kill the first session's process"
    );
    let bob = call_probe(&manager, "bob", Some("sb1")).unwrap();
    assert_ne!(first["pid"], bob["pid"]);

    let alice_workspace = sandbox.paths("alice").workspace;
    let bob_workspace = sandbox.paths("bob").workspace;
    assert_eq!(
        first["cwd"].as_str().unwrap(),
        alice_workspace.to_string_lossy()
    );
    assert_eq!(
        bob["cwd"].as_str().unwrap(),
        bob_workspace.to_string_lossy()
    );
    let expected_uid = sandbox.ensure("alice").unwrap().uid;
    let expected_uid = if expected_uid == 0 {
        unsafe { libc::geteuid() }
    } else {
        expected_uid
    };
    assert_eq!(first["uid"].as_u64().unwrap() as u32, expected_uid);
    assert_eq!(first["outside_read_ok"], json!(false));
    assert_eq!(first["escape_write_ok"], json!(false));
    assert_eq!(
        first["af_inet_ok"],
        json!(false),
        "sandboxAllowNetwork defaults to false (AF_UNIX only)"
    );

    let env = first["env"].as_object().unwrap();
    assert!(
        env.contains_key("ALLOWED"),
        "sandboxEnv selection from server env must pass: {env:?}"
    );
    assert_eq!(env["ALLOWED"], json!("[redacted]"));
    assert!(!env.contains_key("DENIED"), "unlisted server env leaked");
    assert!(!env.contains_key("HANS_SECRET"), "server env secret leaked");
    assert!(
        !env.contains_key("HANS_FAKE_AMBIENT"),
        "ambient process environment leaked into sandbox"
    );
    assert_ne!(
        env.get("PATH").and_then(Value::as_str),
        Some(HOSTILE_PATH),
        "sandboxEnv must not override the fixed PATH allowlist entry"
    );
    assert_eq!(env.get("USER").and_then(Value::as_str), Some("hans-alice"));
    assert_eq!(
        env.get("HOME").and_then(Value::as_str),
        alice_workspace.to_str()
    );
    assert_eq!(
        env.get("TMPDIR").and_then(Value::as_str),
        sandbox.paths("alice").tmp.to_str()
    );
    assert_eq!(
        bob["env"]["USER"].as_str(),
        Some("hans-bob"),
        "each user gets its own sandbox identity"
    );

    let fallback = call_probe(&manager, "alice", None).unwrap();
    assert_ne!(
        fallback["pid"], first["pid"],
        "the admin/direct username fallback entry is separate from session entries"
    );
    let cancel = Arc::new(AtomicBool::new(false));
    let error = manager
        .call(
            "general",
            "mcp__sand__probe",
            &json!({}),
            &cancel,
            &[],
            None,
            None,
        )
        .unwrap_err();
    assert!(error.contains("authenticated principal"), "{error}");

    let aggregate = manager.server_info("sand").unwrap();
    assert!(aggregate.connected);
    assert_eq!(aggregate.status, "ready");
    assert!(aggregate.sandbox);

    drop(manager);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sandboxed_pool_manual_stop_and_idle_reap_target_one_entry() {
    let dir = temp_dir("lifecycle");
    std::fs::create_dir_all(&dir).unwrap();
    let outside = dir.join("host-secret.txt");
    std::fs::write(&outside, OUTSIDE_VALUE).unwrap();
    let sandbox = make_sandbox(dir.join("sandboxes"));
    prepare_script(&sandbox, "alice");
    let manager =
        McpManager::with_sandbox(&sandboxed_config(&outside, Some(1)), false, sandbox.clone());

    let s1 = call_probe(&manager, "alice", Some("s1")).unwrap();
    let s2 = call_probe(&manager, "alice", Some("s2")).unwrap();
    let fallback = call_probe(&manager, "alice", None).unwrap();
    let pid1 = s1["pid"].as_i64().unwrap() as i32;
    let pid2 = s2["pid"].as_i64().unwrap() as i32;
    let pid_fallback = fallback["pid"].as_i64().unwrap() as i32;

    let stopped = manager
        .stop_server_entry("sand", Some("alice"), Some("s1"))
        .unwrap()
        .expect("known pool entry");
    assert_eq!(stopped.status, "stopped");
    assert!(!stopped.connected);
    assert!(stopped.stopped_at.is_some());
    wait_until_dead(pid1);

    let restarted = call_probe(&manager, "alice", Some("s1")).unwrap();
    assert_ne!(restarted["pid"].as_i64().unwrap() as i32, pid1);
    let s2_again = call_probe(&manager, "alice", Some("s2")).unwrap();
    assert_eq!(
        s2_again["pid"].as_i64().unwrap() as i32,
        pid2,
        "stopping one entry must not stop another session"
    );
    let fallback_again = call_probe(&manager, "alice", None).unwrap();
    assert_eq!(fallback_again["pid"].as_i64().unwrap() as i32, pid_fallback);

    assert!(manager.stop_server_entry("sand", None, None).is_err());
    assert!(manager
        .stop_server_entry("sand", Some("alice"), Some("missing"))
        .unwrap()
        .is_none());

    std::thread::sleep(Duration::from_millis(1250));
    manager.reap_idle_servers();
    let info = manager.server_info("sand").unwrap();
    assert_eq!(info.status, "stopped", "{info:?}");
    assert!(!info.connected);
    assert!(info.last_used_at.is_some());
    assert!(info.stopped_at.is_some());
    wait_until_dead(restarted["pid"].as_i64().unwrap() as i32);
    wait_until_dead(pid2);
    wait_until_dead(pid_fallback);

    let after_reap = call_probe(&manager, "alice", Some("s2")).unwrap();
    assert_ne!(after_reap["pid"].as_i64().unwrap() as i32, pid2);
    drop(manager);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sandboxed_stdio_fails_closed_when_confinement_is_unavailable() {
    let dir = temp_dir("unavailable");
    std::fs::create_dir_all(&dir).unwrap();
    let outside = dir.join("host-secret.txt");
    let mut config = sandboxed_config(&outside, None);
    config.servers[0].command = Some(COMMAND_MARKER.to_string());
    config.servers[0].args = vec![ARG_MARKER.to_string()];
    config.servers[0]
        .env
        .insert("ALLOWED".to_string(), ENV_MARKER.to_string());
    let sandbox_unavailable_error = |manager: &McpManager| {
        let info = manager.server_info("sand").unwrap();
        assert_eq!(info.status, "sandbox-unavailable", "{info:?}");
        assert!(info.sandbox);
        assert!(!info.connected);
        assert_eq!(info.protocol_version, None);
        let definitions = manager.tool_definitions_with_principal(
            "general",
            &[],
            None,
            Some(&principal("alice", Some("s1"))),
        );
        assert!(definitions.is_empty());
        let cancel = Arc::new(AtomicBool::new(false));
        let error = manager
            .call(
                "general",
                "mcp__sand__probe",
                &json!({}),
                &cancel,
                &[],
                Some(&principal("alice", Some("s1"))),
                None,
            )
            .unwrap_err();
        assert!(error.contains("sandbox-unavailable"), "{error}");
        for marker in [COMMAND_MARKER, ARG_MARKER, ENV_MARKER] {
            assert!(!error.contains(marker), "error leaked {marker}: {error}");
        }
        assert!(manager.ensure_server("sand").is_err());
    };

    // No attached Sandbox at all: must not fall back to a trusted spawn.
    let manager = McpManager::new(&config);
    sandbox_unavailable_error(&manager);

    // `local` runtime has no kernel confinement: fail closed as well.
    if let Some(local) = local_sandbox(dir.join("local-sandboxes")) {
        let manager = McpManager::with_sandbox(&config, false, local);
        sandbox_unavailable_error(&manager);
    }

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn trusted_stdio_with_sandbox_attached_keeps_eager_trusted_behaviour() {
    let dir = temp_dir("trusted");
    std::fs::create_dir_all(&dir).unwrap();
    let sandbox = make_sandbox(dir.join("sandboxes"));
    let mut agents = BTreeMap::new();
    agents.insert("general".to_string(), vec!["echo".to_string()]);
    let config = McpConfig {
        servers: vec![McpServerConfig {
            name: "echo".to_string(),
            command: Some(env!("CARGO_BIN_EXE_hans").to_string()),
            args: vec!["mcp-echo".to_string()],
            env: BTreeMap::new(),
            url: None,
            permission: None,
            description: None,
            managed_by: None,
            auth: None,
            principal_secret: None,
            idle_ttl_seconds: None,
            sandbox: false,
            sandbox_env: Vec::new(),
            sandbox_allow_network: false,
            hardened_egress: false,
        }],
        agents,
        timeout_ms: 10_000,
        user_servers_enabled: true,
    };
    let manager = McpManager::with_sandbox(&config, false, sandbox);
    let info = manager.server_info("echo").unwrap();
    assert!(info.connected, "trusted server still starts eagerly");
    assert_eq!(info.status, "ready");
    assert!(!info.sandbox);
    assert_eq!(info.idle_ttl_seconds, None);
    assert_eq!(manager.tool_definitions("general", &[], None).len(), 1);
    let cancel = Arc::new(AtomicBool::new(false));
    assert_eq!(
        manager
            .call(
                "general",
                "mcp__echo__add",
                &json!({"a": 19, "b": 23}),
                &cancel,
                &[],
                None,
                None
            )
            .unwrap(),
        "42"
    );
    drop(manager);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sandbox_unavailable_inventory_and_admin_stop_route() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping local-runtime HTTP fixture as root");
        return;
    }
    let dir = temp_dir("http");
    std::fs::create_dir_all(&dir).unwrap();
    let value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1", "port": 8787,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 31000},
        "provider": {"type": "fake", "script": []},
        "agent": {"maxSteps": 2, "historyMessages": 10},
        "limits": {"messagesPerMinute": 1000, "loginPerMinute": 1000, "toolCallsPerMinute": 1000},
        "mcp": {
            "timeoutMs": 10000,
            "servers": [{
                "name": "sand",
                "command": COMMAND_MARKER,
                "args": [ARG_MARKER],
                "env": {"ALLOWED": ENV_MARKER},
                "sandbox": true,
                "sandboxEnv": ["ALLOWED"]
            }],
            "agents": {"general": ["sand"]}
        }
    });
    let config: Config = validate_config(&value, "mcp-sandbox-http-test").unwrap();
    let app = App::create(config, &mut |_| {}).unwrap();
    let info = app.mcp.server_info("sand").unwrap();
    assert_eq!(info.status, "sandbox-unavailable");
    assert!(app
        .mcp
        .tool_definitions_with_principal(
            "general",
            &[],
            None,
            Some(&principal("alice", Some("s1")))
        )
        .is_empty());
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let served = app.clone();
    std::thread::spawn(move || serve_listener(served, listener, flag));
    let auth = basic("alice", "alice-password");
    let (status, body) = http_request(port, "GET", "/api/mcp/servers", &auth, None);
    assert_eq!(status, 200, "{body}");
    let parsed: Value = serde_json::from_str(&body).unwrap();
    let entry = parsed["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "sand")
        .unwrap();
    assert_eq!(entry["status"], "sandbox-unavailable", "{entry}");
    assert_eq!(entry["sandbox"], true, "{entry}");
    assert_eq!(entry["sandboxAllowNetwork"], false, "{entry}");
    let (status, detail) = http_request(port, "GET", "/api/mcp/servers/sand", &auth, None);
    assert_eq!(status, 200, "{detail}");
    let detail: Value = serde_json::from_str(&detail).unwrap();
    assert_eq!(detail["status"], "sandbox-unavailable", "{detail}");
    assert_eq!(detail["sandbox"], true, "{detail}");
    for marker in [COMMAND_MARKER, ARG_MARKER, ENV_MARKER] {
        assert!(!body.contains(marker), "inventory leaked {marker}: {body}");
        assert!(
            !detail.to_string().contains(marker),
            "detail leaked {marker}: {detail}"
        );
    }
    let (status, test_body) = http_request(port, "POST", "/api/mcp/servers/sand/test", &auth, None);
    assert_eq!(status, 200, "{test_body}");
    let test_parsed: Value = serde_json::from_str(&test_body).unwrap();
    assert_eq!(test_parsed["status"], "unavailable", "{test_parsed}");
    shutdown.store(true, Ordering::Relaxed);
    drop(app);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sandbox_allow_network_is_a_per_server_opt_in() {
    let dir = temp_dir("net");
    std::fs::create_dir_all(&dir).unwrap();
    let outside = dir.join("host-secret.txt");
    std::fs::write(&outside, OUTSIDE_VALUE).unwrap();
    let sandbox = make_sandbox(dir.join("sandboxes"));
    prepare_script(&sandbox, "alice");
    let mut config = sandboxed_config(&outside, None);
    config.servers[0].sandbox_allow_network = true;
    let manager = McpManager::with_sandbox(&config, false, sandbox.clone());
    let probe = call_probe(&manager, "alice", Some("s1")).unwrap();
    assert_eq!(
        probe["af_inet_ok"],
        json!(true),
        "sandboxAllowNetwork: true must allow INET sockets for this server"
    );
    assert!(manager.server_info("sand").unwrap().sandbox_allow_network);
    drop(manager);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn admin_stop_route_targets_one_sandboxed_entry_by_username_and_session() {
    let dir = temp_dir("stop-http");
    std::fs::create_dir_all(&dir).unwrap();
    let outside = dir.join("host-secret.txt");
    std::fs::write(&outside, OUTSIDE_VALUE).unwrap();
    let value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1", "port": 8787,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "landlock", "dataDir": dir.join("sandboxes"), "uidBase": 33000},
        "provider": {"type": "fake", "script": []},
        "agent": {"maxSteps": 2, "historyMessages": 10},
        "limits": {"messagesPerMinute": 1000, "loginPerMinute": 1000, "toolCallsPerMinute": 1000},
        "mcp": {
            "timeoutMs": 10000,
            "servers": [{
                "name": "sand",
                "command": "python3",
                "args": ["fake_mcp.py", outside.to_string_lossy()],
                "env": {"ALLOWED": ALLOWED_VALUE, "DENIED": DENIED_VALUE},
                "sandbox": true,
                "sandboxEnv": ["ALLOWED"],
                "idleTtlSeconds": 60
            }],
            "agents": {"general": ["sand"]}
        }
    });
    let config: Config = validate_config(&value, "mcp-sandbox-stop-test").unwrap();
    let app = App::create(config, &mut |_| {}).unwrap();
    prepare_script(&app.sandbox, "alice");
    let cancel = Arc::new(AtomicBool::new(false));
    let p = principal("alice", Some("s1"));
    let first_raw = app
        .mcp
        .call(
            "general",
            "mcp__sand__probe",
            &json!({}),
            &cancel,
            &[],
            Some(&p),
            None,
        )
        .unwrap();
    let first: Value = serde_json::from_str(&first_raw).unwrap();
    let p2 = principal("alice", Some("s2"));
    let second_raw = app
        .mcp
        .call(
            "general",
            "mcp__sand__probe",
            &json!({}),
            &cancel,
            &[],
            Some(&p2),
            None,
        )
        .unwrap();
    let second: Value = serde_json::from_str(&second_raw).unwrap();
    let first_pid = first["pid"].as_i64().unwrap() as i32;
    let second_pid = second["pid"].as_i64().unwrap() as i32;

    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let served = app.clone();
    std::thread::spawn(move || serve_listener(served, listener, flag));
    let auth = basic("alice", "alice-password");

    // Missing username: strict 400 for sandboxed entries.
    let (status, body) = http_request(
        port,
        "POST",
        "/api/mcp/servers/sand/stop",
        &auth,
        Some("{}"),
    );
    assert_eq!(status, 400, "{body}");

    let (status, body) = http_request(
        port,
        "POST",
        "/api/mcp/servers/sand/stop",
        &auth,
        Some(&json!({"username": "alice", "session": "s1"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let stopped: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(stopped["status"], "stopped", "{stopped}");
    assert_eq!(stopped["username"], "alice", "{stopped}");
    assert_eq!(stopped["session"], "s1", "{stopped}");
    assert!(stopped["stoppedAt"].is_number(), "{stopped}");
    wait_until_dead(first_pid);
    let (status, body) = http_request(
        port,
        "POST",
        "/api/mcp/servers/sand/stop?username=alice&session=s1",
        &auth,
        None,
    );
    // Entry still exists (stopped) and can be stopped again via query form.
    assert_eq!(status, 200, "{body}");

    // s2 was untouched and still serves its original process.
    let second_again_raw = app
        .mcp
        .call(
            "general",
            "mcp__sand__probe",
            &json!({}),
            &cancel,
            &[],
            Some(&p2),
            None,
        )
        .unwrap();
    let second_again: Value = serde_json::from_str(&second_again_raw).unwrap();
    assert_eq!(second_again["pid"].as_i64().unwrap() as i32, second_pid);

    let (status, body) = http_request(
        port,
        "POST",
        "/api/mcp/servers/sand/stop",
        &auth,
        Some(&json!({"username": "alice", "session": "s1"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    // Restarting s1 creates a new process.
    let restarted_raw = app
        .mcp
        .call(
            "general",
            "mcp__sand__probe",
            &json!({}),
            &cancel,
            &[],
            Some(&p),
            None,
        )
        .unwrap();
    let restarted: Value = serde_json::from_str(&restarted_raw).unwrap();
    assert_ne!(restarted["pid"].as_i64().unwrap() as i32, first_pid);

    shutdown.store(true, Ordering::Relaxed);
    drop(app);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn uid_isolation_for_sandboxed_mcp_when_root() {
    if unsafe { libc::geteuid() } != 0 {
        assert!(
            std::env::var_os("HANS_REQUIRE_ROOT_ISOLATION").is_none(),
            "HANS_REQUIRE_ROOT_ISOLATION requires an ephemeral privileged Linux test runner"
        );
        eprintln!("skipping sandboxed MCP UID isolation test: not root");
        return;
    }
    let dir = temp_dir("uid");
    std::fs::create_dir_all(&dir).unwrap();
    let sandbox = make_sandbox(dir.join("sandboxes"));
    let dirs = sandbox.ensure("alice").unwrap();
    assert_eq!(dirs.uid, 20000);
    let mut child = sandbox
        .spawn_sandboxed(
            "alice",
            &[
                "python3".to_string(),
                "-c".to_string(),
                "import os; print(f'{os.getuid()} {os.getcwd()}', flush=True)".to_string(),
            ],
            &BTreeMap::new(),
            &[],
            false,
        )
        .unwrap();
    let stdout = child.take_stdout().expect("stdout");
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line).unwrap();
    let output = line.trim().to_string();
    assert_eq!(
        output,
        format!("20000 {}", dirs.workspace.display()),
        "sandboxed stdio child must run as the allocated UID in its workspace"
    );
    drop(child);
    let _ = std::fs::remove_dir_all(dir);
}
