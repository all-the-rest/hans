#![cfg(target_os = "linux")]
//! #77 review regressions: dynamic confinement loss must persist the
//! `sandbox-unavailable` state and stop every pooled sandboxed process,
//! including when an inventory read observes the transition first, and a
//! prefixed workspace failure inside a probe must fail closed the same way.

use hans::config::{McpConfig, McpServerConfig, SandboxConfig, SandboxRuntime};
use hans::mcp::{McpManager, McpPrincipal};
use hans::sandbox::{Sandbox, UidResolver};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const FAKE_MCP: &str = r#"import json, os, sys
def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()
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
                  "serverInfo": {"name": "confinement-probe", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": [{"name": "probe", "description": "pid",
                  "inputSchema": {"type": "object", "properties": {}}}]}
    elif method == "tools/call":
        result = {"content": [{"type": "text", "text": json.dumps({"pid": os.getpid()})}]}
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
        "hans-mcp-confinement-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ))
}

fn make_sandbox(data_dir: PathBuf) -> Arc<Sandbox> {
    let allocator: Arc<Mutex<HashMap<String, u32>>> = Arc::new(Mutex::new(HashMap::new()));
    let map = allocator.clone();
    let uid_for: UidResolver = Arc::new(move |username: &str| {
        let mut guard = map.lock().unwrap();
        let next = 21000 + guard.len() as u32;
        Ok(*guard.entry(username.to_string()).or_insert(next))
    });
    let config = SandboxConfig {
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
    };
    Arc::new(Sandbox::create(config, Some(uid_for), &mut |_| {}).expect("landlock sandbox"))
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

fn manager_for(sandbox: Arc<Sandbox>) -> McpManager {
    let mut agents = BTreeMap::new();
    agents.insert("general".to_string(), vec!["sand".to_string()]);
    let config = McpConfig {
        servers: vec![McpServerConfig {
            name: "sand".to_string(),
            command: Some("python3".to_string()),
            args: vec!["fake_mcp.py".to_string()],
            env: BTreeMap::new(),
            url: None,
            permission: None,
            description: None,
            managed_by: None,
            auth: None,
            principal_secret: None,
            idle_ttl_seconds: None,
            sandbox: true,
            sandbox_env: Vec::new(),
            sandbox_allow_network: false,
            hardened_egress: false,
        }],
        agents,
        timeout_ms: 10_000,
        user_servers_enabled: true,
    };
    McpManager::with_sandbox(&config, false, sandbox)
}

fn call_probe(manager: &McpManager, username: &str) -> Result<Value, String> {
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let p = principal(username, Some("s1"));
    let raw = manager.call(
        "general",
        "mcp__sand__probe",
        &json!({}),
        &cancel,
        &[],
        Some(&p),
        None,
    )?;
    serde_json::from_str(&raw).map_err(|error| format!("parse {raw:?}: {error}"))
}

fn start_live(manager: &McpManager) -> i32 {
    let value = call_probe(manager, "alice").expect("live sandboxed MCP call");
    value["pid"].as_i64().expect("pid") as i32
}

fn wait_until_dead(pid: i32) {
    for _ in 0..200 {
        if unsafe { libc::kill(pid, 0) } != 0 {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("sandboxed MCP process {pid} survived dynamic unavailability");
}

fn set_helper_mode(helper: &Path, executable: bool) {
    let mode = if executable { 0o755 } else { 0o644 };
    std::fs::set_permissions(helper, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn dynamic_confinement_loss_is_fail_closed_for_every_entry_point() {
    let dir = temp_dir("dynamic");
    std::fs::create_dir_all(&dir).unwrap();
    let original = PathBuf::from(env!("CARGO_BIN_EXE_hans"));
    let helper = dir.join("hans-helper");
    std::fs::copy(&original, &helper).expect("copy helper");
    set_helper_mode(&helper, true);
    std::env::set_var("HANS_SANDBOX_HELPER", &helper);

    let sandbox = make_sandbox(dir.join("sandboxes"));
    prepare_script(&sandbox, "alice");

    // 1. Inventory read observes dynamic loss first: persist + stop live pool.
    let manager = manager_for(sandbox.clone());
    let pid = start_live(&manager);
    set_helper_mode(&helper, false);
    let info = manager.server_info("sand").unwrap();
    assert_eq!(info.status, "sandbox-unavailable", "{info:?}");
    assert!(!info.connected);
    wait_until_dead(pid);
    let stopped_at = info.stopped_at;
    assert!(
        stopped_at.is_some(),
        "dynamic loss stop must stamp stoppedAt"
    );
    std::thread::sleep(Duration::from_millis(5));
    let again = manager.server_info("sand").unwrap();
    assert_eq!(
        again.stopped_at, stopped_at,
        "repeated inventory reads must not re-stamp stoppedAt"
    );
    set_helper_mode(&helper, true);
    assert_eq!(
        manager.server_info("sand").unwrap().status,
        "sandbox-unavailable",
        "unavailability must persist after helper returns"
    );
    assert_eq!(
        call_probe(&manager, "alice").unwrap_err(),
        "MCP server sand is sandbox-unavailable"
    );

    // 2. ensure_selected (tool call) observes dynamic loss.
    let manager = manager_for(sandbox.clone());
    let pid = start_live(&manager);
    set_helper_mode(&helper, false);
    let error = call_probe(&manager, "alice").unwrap_err();
    assert_eq!(error, "MCP server sand is sandbox-unavailable");
    wait_until_dead(pid);
    assert_eq!(
        manager.server_info("sand").unwrap().status,
        "sandbox-unavailable"
    );
    set_helper_mode(&helper, true);

    // 3. force_reconnect observes dynamic loss.
    let manager = manager_for(sandbox.clone());
    let pid = start_live(&manager);
    set_helper_mode(&helper, false);
    assert!(manager
        .reconnect_server_with_principal("sand", Some(&principal("alice", Some("s1"))))
        .is_err());
    wait_until_dead(pid);
    assert_eq!(
        manager.server_info("sand").unwrap().status,
        "sandbox-unavailable"
    );
    set_helper_mode(&helper, true);

    // 4. set_enabled(true) observes dynamic loss.
    let manager = manager_for(sandbox.clone());
    let pid = start_live(&manager);
    set_helper_mode(&helper, false);
    let info = manager.set_enabled("sand", true).unwrap();
    assert_eq!(info.status, "sandbox-unavailable", "{info:?}");
    wait_until_dead(pid);
    set_helper_mode(&helper, true);

    // 5. ensure_without_principal observes dynamic loss.
    let manager = manager_for(sandbox.clone());
    let pid = start_live(&manager);
    set_helper_mode(&helper, false);
    assert_eq!(
        manager.ensure_server("sand").unwrap_err(),
        "MCP server sand is sandbox-unavailable"
    );
    wait_until_dead(pid);
    set_helper_mode(&helper, true);

    // 6. Probe prefixed workspace failure marks unavailable + stops live pool.
    let manager = manager_for(sandbox.clone());
    let pid = start_live(&manager);
    let base = sandbox.paths("alice").base;
    std::fs::remove_dir_all(&base).expect("remove workspace tree");
    std::fs::write(&base, b"not a directory").expect("replace base with file");
    let error = manager
        .probe_server_with_principal("sand", Some(&principal("alice", Some("s1"))))
        .unwrap_err();
    assert_eq!(error, "MCP server sand is sandbox-unavailable");
    wait_until_dead(pid);
    let info = manager.server_info("sand").unwrap();
    assert_eq!(info.status, "sandbox-unavailable", "{info:?}");
    assert!(!info.connected);

    // 7. entry_info()/admin-stop path observes dynamic loss and persists it.
    // Use a fresh sandbox dir because scenario 6 sabotaged alice's base path.
    let sandbox2 = make_sandbox(dir.join("sandboxes-stop"));
    prepare_script(&sandbox2, "alice");
    let manager = manager_for(sandbox2);
    let pid = start_live(&manager);
    set_helper_mode(&helper, false);
    let stopped = manager
        .stop_server_entry("sand", Some("alice"), Some("s1"))
        .expect("stop result")
        .expect("sandboxed entry");
    assert_eq!(stopped.status, "sandbox-unavailable", "{stopped:?}");
    assert!(!stopped.connected);
    wait_until_dead(pid);
    set_helper_mode(&helper, true);
    assert_eq!(
        manager.server_info("sand").unwrap().status,
        "sandbox-unavailable",
        "admin-stop enforcement must persist unavailability"
    );
    assert_eq!(
        call_probe(&manager, "alice").unwrap_err(),
        "MCP server sand is sandbox-unavailable"
    );

    std::env::remove_var("HANS_SANDBOX_HELPER");
    let _ = std::fs::remove_dir_all(&dir);
}
