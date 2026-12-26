use hans::auth::{hash_command_password, hash_password};
use hans::config::{load_config, Config, SandboxConfig, SandboxRuntime};
use hans::crypto::{self, Crypto};
use hans::db::Store;
use hans::http::{bind, serve_listener, App};
use hans::sandbox::{sandbox_exec_main, Sandbox};
use hans::update;
use hans::VERSION;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn shutdown_handler(_signal: libc::c_int) {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

fn config_path() -> PathBuf {
    std::env::var("HANS_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            std::env::current_dir()
                .unwrap_or_default()
                .join("hans.json")
        })
}

fn print_help() {
    println!(
        "hans {VERSION}

Usage:
  hans init [password] [--force]   write a starter config (default: ./hans.json)
  hans init --password <password>  same, safe for passwords starting with --
  hans serve                       start the server
  hans hash <password>             create a scrypt password hash
  hans keys generate               print a new 32-byte encryption key
  hans keys rotate [--new-key K]   re-encrypt the database with a new key
  hans sandbox probe               check Landlock, seccomp and the helper
  hans sandbox rebind <username>   forget a workspace inode binding (verify first)
  hans update check [--json]       check the release feed for a newer version
  hans update apply --yes          download, verify and replace this binary
  hans update sign --key <key> <tar> write a detached .sig for a release tarball
  hans doctor                      check config, sandbox, database and provider
  hans prune [--dry-run|--apply]   retention prune (default dry-run; --apply deletes, never drafts offline)
  hans prune --audit-export <path> export path for audit_log truncation (0600, required before delete)
  hans mcp-echo                    internal stdio MCP server (tests)
  hans version                     print the version

Environment:
  HANS_CONFIG            path to hans.json
  HANS_SECRET            overrides config.secret
  HANS_API_KEY           overrides provider.apiKey
  HANS_HOST / HANS_PORT  overrides host/port
  HANS_DB                overrides config.db
  HANS_SANDBOX_RUNTIME   auto | landlock | local
  HANS_ENCRYPTION_KEY    overrides encryption.key
  HANS_PROVIDER          none | openai | fake
  HANS_PROVIDER_BASE_URL OpenAI-compatible base URL
  HANS_PROVIDER_MODEL    model name

Code Mode:
  The `code` tool runs confined psychoscript programs inside the user's
  sandbox. Programs reach only the host functions shell, read_file,
  write_file, edit_file, list_files, glob and grep; never the host
  filesystem, process table or timers directly. `shell` obeys the
  sandbox network policy.
"
    );
}

fn check_database(file: &Path) -> Value {
    let mut probe = file.to_path_buf();
    if !probe.exists() {
        probe = probe.parent().unwrap_or(Path::new(".")).to_path_buf();
        while !probe.exists() && probe.parent().is_some() {
            probe = probe.parent().unwrap_or(Path::new(".")).to_path_buf();
        }
    }
    match std::fs::metadata(&probe) {
        Ok(metadata) => {
            let writable = !metadata.permissions().readonly();
            json!({"path": file, "writable": writable})
        }
        Err(error) => json!({"path": file, "error": error.to_string()}),
    }
}

fn default_sandbox_config() -> SandboxConfig {
    SandboxConfig {
        runtime: SandboxRuntime::Landlock,
        data_dir: std::env::temp_dir().join("hans-sandboxes"),
        uid_base: 20000,
        command_timeout_ms: 120_000,
        max_output_bytes: 64 * 1024,
        code_timeout_ms: 30_000,
        code_max_output_bytes: 256 * 1024,
        code_max_heap_bytes: 128 * 1024 * 1024,
        cgroup_root: None,
        cgroup_memory_max_bytes: None,
        cgroup_pids_max: None,
        allow_network: true,
        shared_folders: Vec::new(),
    }
}

fn write_init_config(file: &Path, password: &str, force: bool) -> Result<(), String> {
    if file.exists() && !force {
        return Err(format!(
            "{} already exists (use --force to overwrite)",
            file.display()
        ));
    }
    let base_dir = file.parent().unwrap_or(Path::new("."));
    let mut secret_bytes = [0u8; 32];
    getrandom::fill(&mut secret_bytes).expect("operating system random source");
    use base64::Engine;
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret_bytes);
    let hash = hash_password(password)?;
    let example = json!({
        "secret": secret,
        "host": "127.0.0.1",
        "port": 8787,
        "db": base_dir.join("hans.db"),
        "users": [{"username": "admin", "passwordHash": hash, "role": "admin"}],
        "sandbox": {
            "runtime": "auto",
            "dataDir": base_dir.join("sandboxes"),
            "uidBase": 20000,
            "commandTimeoutMs": 120000,
            "maxOutputBytes": 65536,
            "codeTimeoutMs": 30000,
            "codeMaxOutputBytes": 262144,
            "codeMaxHeapBytes": 134217728,
            "allowNetwork": true,
            "sharedFolders": []
        },
        "provider": {"type": "none"},
        "agent": {"maxSteps": 16, "historyMessages": 40, "maxSubagentDepth": 2},
        "encryption": {"required": false},
        "limits": {
            "loginPerMinute": 10,
            "messagesPerMinute": 60,
            "toolCallsPerMinute": 240
        },
        "sso": {
            "mode": "off",
            "headers": ["X-Forwarded-User"],
            "trustedProxies": [],
            "allowBasicAuth": false,
            "autoCreateUsers": false
        },
        "update": {
            "enabled": true,
            "repository": "all-the-rest/hans",
            "apiBase": "https://api.github.com"
        },
        "mcp": {
            "timeoutMs": 30000,
            "userServers": {"enabled": true},
            "servers": [],
            "agents": {}
        },
        "sharing": {
            "enabled": false,
            "allowPublic": false,
            "allowedUsers": []
        },
        "automations": {
            "enabled": false,
            "maxPerUser": 20,
            "minIntervalSecs": 60,
            "codeMinIntervalSecs": 15,
            "tickSecs": 5,
            "codeTimeoutMs": 30000
        },
        "functions": {"enabled": false, "maxPerUser": 20}
    });
    std::fs::create_dir_all(base_dir)
        .map_err(|e| format!("cannot create {}: {e}", base_dir.display()))?;
    let text = format!("{}\n", serde_json::to_string_pretty(&example).unwrap());
    std::fs::write(file, text).map_err(|e| format!("cannot write {}: {e}", file.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn workspace_bindings(config: &Config) -> Vec<Value> {
    let store = match Store::open(&config.db) {
        Ok(store) => store,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for user in config.user_list() {
        let base = config.sandbox.data_dir.join(&user.username);
        let binding = store.workspace_binding(&user.username).ok().flatten();
        match (std::fs::symlink_metadata(&base), binding) {
            (Ok(metadata), Some((uid, dev, ino))) => {
                use std::os::unix::fs::MetadataExt;
                let ok = metadata.dev() == dev && metadata.ino() == ino && metadata.uid() == uid;
                out.push(json!({
                    "username": user.username,
                    "uid": uid,
                    "ok": ok,
                    "reason": if ok { Value::Null } else { json!("workspace replaced or owner mismatch; run `hans sandbox rebind` only after verifying") },
                }));
            }
            (Ok(metadata), None) => {
                use std::os::unix::fs::MetadataExt;
                out.push(json!({
                    "username": user.username,
                    "uid": metadata.uid(),
                    "ok": true,
                    "reason": "unbound workspace; it will be bound on first use",
                }));
            }
            (Err(_), Some((uid, dev, ino))) => {
                out.push(json!({
                    "username": user.username,
                    "uid": uid,
                    "ok": false,
                    "reason": format!("workspace is missing but bound to inode {dev}:{ino}"),
                }));
            }
            (Err(_), None) => {}
        }
    }
    out
}

/// Sanitized provider status for doctor: runtime-configured providers read
/// back from the loaded config exactly like file-configured ones (issue
/// #60). OpenCode connectors are probed explicitly here (bounded 2 s);
/// no key material or base URL is reported.
fn provider_status_report(config: &Config) -> Value {
    match hans::models::ModelRegistry::from_config(config) {
        Ok(registry) => hans::provider_status::status_json(&registry, None, true),
        Err(_) => {
            let has_key = config
                .provider
                .api_key
                .as_deref()
                .is_some_and(|key| !key.is_empty());
            json!({
                "models": [{
                    "id": config.provider.model,
                    "kind": config.provider.kind,
                    "hasApiKey": has_key,
                    "configured": hans::models::is_configured(
                        &config.provider.kind, has_key, &config.provider),
                }],
            })
        }
    }
}

/// Read-only storage report (#76 decision 1: measure before choosing
/// retention periods). Opens the DB read-only — never `Store::open`,
/// whose schema/migration side effects must not run against a live
/// server — and reports sizes, per-table row counts, orphan counts
/// and Ebene-1 disposable candidates at a fixed 14-day prototype
/// threshold. Purely diagnostic: it deletes nothing and never fails
/// the doctor exit code.
fn storage_report(config: &Config) -> Value {
    use rusqlite::{Connection, OpenFlags};
    let path = &config.db;
    let file_bytes = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let wal_bytes = std::fs::metadata(format!("{}-wal", path.display()))
        .map(|m| m.len())
        .unwrap_or(0);
    let mut report = json!({
        "path": path,
        "exists": path.exists(),
        "bytes": file_bytes,
        "walBytes": wal_bytes,
        "prototypeThresholdDays": 14,
    });
    if !path.exists() {
        return report;
    }
    let conn = match Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY) {
        Ok(conn) => conn,
        Err(error) => {
            report["error"] = json!(error.to_string());
            return report;
        }
    };
    let scalar =
        |sql: &str| -> Option<i64> { conn.query_row(sql, [], |row| row.get::<_, i64>(0)).ok() };
    let page_count = scalar("PRAGMA page_count");
    let page_size = scalar("PRAGMA page_size");
    let freelist = scalar("PRAGMA freelist_count");
    report["pageCount"] = json!(page_count);
    report["pageSize"] = json!(page_size);
    report["freelistCount"] = json!(freelist);
    let tables = [
        "sessions",
        "messages",
        "session_queue",
        "session_inbox",
        "permission_requests",
        "question_forms",
        "handoff_items",
        "session_compactions",
        "automations",
        "automation_runs",
        "automation_events",
        "automation_counters",
        "mcp_event_inbox",
        "mcp_tools",
        "custom_rules",
        "agent_instructions",
        "kv_store",
        "sandbox_uids",
        "audit_log",
    ];
    let mut counts = serde_json::Map::new();
    for table in tables {
        if let Some(count) = scalar(&format!("SELECT COUNT(*) FROM {table}")) {
            counts.insert(table.to_string(), json!(count));
        }
    }
    report["tables"] = Value::Object(counts);
    let cutoff = hans::db::now_ms() - 14 * 24 * 60 * 60 * 1000;
    let stale_draft_cutoff = hans::db::now_ms() - 24 * 60 * 60 * 1000;
    let candidates = json!({
        "sessionQueueTerminalOlderThan14d": scalar(&format!(
            "SELECT COUNT(*) FROM session_queue WHERE status IN ('delivered','cancelled') AND created_at < {cutoff}"
        )),
        "sessionInboxDeliveredOlderThan14d": scalar(&format!(
            "SELECT COUNT(*) FROM session_inbox WHERE status = 'delivered' AND created_at < {cutoff}"
        )),
        "sessionInboxOrphanedNoSession": scalar(
            "SELECT COUNT(*) FROM session_inbox WHERE session_id NOT IN (SELECT id FROM sessions)"
        ),
        "permissionRequestsFinished14d": scalar(&format!(
            "SELECT COUNT(*) FROM permission_requests WHERE status != 'pending' AND COALESCE(answered_at, expires_at, created_at) < {cutoff}"
        )),
        "questionFormsFinished14d": scalar(&format!(
            "SELECT COUNT(*) FROM question_forms WHERE status != 'pending' AND COALESCE(answered_at, expires_at, created_at) < {cutoff}"
        )),
        "handoffsHandled14d": scalar(&format!(
            "SELECT COUNT(*) FROM handoff_items WHERE status = 'handled' AND handled_at IS NOT NULL AND handled_at < {cutoff}"
        )),
        "compactionsNotLatest": scalar(
            "SELECT COUNT(*) FROM session_compactions c WHERE EXISTS (SELECT 1 FROM session_compactions n WHERE n.session_id = c.session_id AND (n.created_at, n.upto_message_id, n.rowid) > (c.created_at, c.upto_message_id, c.rowid))"
        ),
        "assistantDraftsStale24h": scalar(&format!(
            "SELECT COUNT(*) FROM messages WHERE role = 'assistant_draft' AND created_at < {stale_draft_cutoff}"
        )),
        "automationsOrphanedNoSession": scalar(
            "SELECT COUNT(*) FROM automations WHERE session_id NOT IN (SELECT id FROM sessions)"
        ),
        "archivedSessions": scalar("SELECT COUNT(*) FROM sessions WHERE archived != 0"),
        "oldestArchivedUpdatedAt": scalar(
            "SELECT MIN(updated_at) FROM sessions WHERE archived != 0"
        ),
    });
    report["candidates14d"] = candidates;
    let user_names: Vec<String> = config
        .user_list()
        .iter()
        .map(|u| u.username.clone())
        .collect();
    if !user_names.is_empty() {
        let placeholders = user_names
            .iter()
            .map(|_| "?")
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("SELECT COUNT(*) FROM sessions WHERE username NOT IN ({placeholders})");
        let params: Vec<&dyn rusqlite::ToSql> = user_names
            .iter()
            .map(|name| name as &dyn rusqlite::ToSql)
            .collect();
        report["sessionsOfRemovedUsers"] = json!(conn
            .query_row(&sql, rusqlite::params_from_iter(params), |row| row
                .get::<_, i64>(0))
            .ok());
    }
    if let Some(source_path) = Path::new(&config.source).parent() {
        let backups = std::fs::read_dir(source_path)
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter(|entry| {
                        entry
                            .file_name()
                            .to_string_lossy()
                            .starts_with("hans.json.bak-")
                    })
                    .count()
            })
            .unwrap_or(0);
        report["configBackups"] = json!(backups);
    }
    let mut warnings: Vec<String> = Vec::new();
    if let (Some(pages), Some(free)) = (page_count, freelist) {
        if pages > 0 && free * 4 > pages {
            warnings.push(format!(
                "freelist is {free} of {pages} pages (>25%): consider offline VACUUM after retention deletes"
            ));
        }
    }
    if wal_bytes > 64 * 1024 * 1024 {
        warnings.push(format!(
            "WAL is {wal_bytes} bytes (>64 MiB): checkpoint policy/backup hygiene, see docs/retention.md"
        ));
    }
    report["warnings"] = json!(warnings);
    report
}

/// First dotted numeric token of a browser `--version` line. Deliberately
/// drops every other token (paths, build ids, vendor text) so `hans doctor`
/// can report a version without leaking the binary path or build metadata.
fn browser_version_line(output: &str) -> Option<String> {
    output.split_whitespace().find_map(|token| {
        let parts: Vec<&str> = token.split('.').collect();
        (parts.len() >= 2
            && parts
                .iter()
                .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit())))
        .then(|| token.to_string())
    })
}

/// Sanitized version probe for `hans doctor`. It executes the operator's
/// configured binary with `--version`; only the dotted version is reported and
/// the output read is bounded.
fn browser_version(binary: Option<&Path>) -> Value {
    use std::io::Read;
    let Some(binary) = binary else {
        return Value::Null;
    };
    let Ok(mut child) = std::process::Command::new(binary)
        .arg("--version")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return json!({"detected": false});
    };
    // Bounded read and bounded wait: a binary that floods stdout or never
    // exits must not hang `hans doctor`.
    let stdout = child.stdout.take();
    let (sender, receiver) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut output = Vec::new();
        if let Some(handle) = stdout {
            let _ = handle.take(4096).read_to_end(&mut output);
        }
        let _ = sender.send(output);
    });
    let (output, finished) = match receiver.recv_timeout(std::time::Duration::from_secs(2)) {
        Ok(output) => (output, true),
        Err(_) => (Vec::new(), false),
    };
    let _ = child.kill();
    let _ = child.wait();
    // Only join a reader that already reported: a descendant may still hold
    // the pipe open, and doctor must not wait for it.
    if finished {
        let _ = reader.join();
    }
    let text = String::from_utf8_lossy(&output);
    match browser_version_line(&text) {
        Some(version) => json!({"detected": true, "version": version}),
        None => json!({"detected": false}),
    }
}

fn doctor(config: &Config) -> Value {
    let mut warn = |message: &str| eprintln!("{message}");
    let sandbox = Sandbox::create(config.sandbox.clone(), None, &mut warn);
    let (sandbox_report, exit_failure) = match sandbox {
        Ok(sandbox) => {
            let probe = sandbox.probe();
            let active = sandbox.kind_str();
            if !probe.ok && config.sandbox.runtime != SandboxRuntime::Local {
                (
                    json!({"runtime": config.sandbox.runtime.as_str(), "active": active, "probe": {"ok": probe.ok, "abi": probe.abi, "reason": probe.reason}}),
                    true,
                )
            } else {
                (
                    json!({"runtime": config.sandbox.runtime.as_str(), "active": active, "probe": {"ok": probe.ok, "abi": probe.abi, "reason": probe.reason}}),
                    false,
                )
            }
        }
        Err(error) => (
            json!({"runtime": config.sandbox.runtime.as_str(), "active": format!("error: {error}"), "probe": {"ok": false}}),
            true,
        ),
    };
    let db = check_database(&config.db);
    let db_error = db.get("error").is_some();
    let encryption = match Crypto::from_config(
        config.encryption.key.as_deref(),
        &config.secret,
        config.encryption.required,
    ) {
        Ok(crypto) => json!({"ok": true, "source": crypto.source().as_str()}),
        Err(error) => json!({"ok": false, "source": "none", "reason": error}),
    };
    let encryption_error = encryption["ok"] != json!(true);
    let cgroup = match &config.sandbox.cgroup_root {
        Some(root) => {
            let (ok, reason) = hans::cgroup::probe(root);
            json!({
                "configured": true,
                "root": root,
                "ok": ok,
                "reason": reason,
                "memoryMaxBytes": config.sandbox.cgroup_memory_max_bytes,
                "pidsMax": config.sandbox.cgroup_pids_max,
            })
        }
        None => json!({"configured": false}),
    };
    let cgroup_error = config.sandbox.cgroup_root.is_some() && cgroup["ok"] != json!(true);
    let bindings = workspace_bindings(config);
    let binding_error = bindings.iter().any(|entry| entry["ok"] != json!(true));
    let browser = json!({
        "enabled": config.browser.enabled,
        "engine": config.browser.engine.as_str(),
        "sandbox": config.browser.sandbox.enabled,
        "binaryConfigured": config.browser.sandbox.binary.is_some(),
        "socketDirConfigured": config.browser.sandbox.socket_dir.is_some(),
        "version": browser_version(config.browser.sandbox.binary.as_deref()),
        "networkAllowed": config.sandbox.allow_network,
        "maxTextBytes": config.browser.max_text_bytes,
        "idleTTLSecs": config.browser.idle_ttl_seconds,
        "sandboxIdleTTLSecs": config.browser.sandbox.idle_ttl_seconds,
        "maxConcurrentPerUser": config.browser.max_concurrent_per_user,
        "maxConcurrentGlobal": config.browser.max_concurrent_global,
        "prewarm": config.browser.prewarm,
    });
    let report = json!({
        "version": VERSION,
        "implementation": "rust",
        "config": config.source,
        "db": db,
        "storage": storage_report(config),
        "retention": config.retention.summary_json(),
        "retentionHonesty": hans::retention_cli::HONESTY_NOTE,
        "users": config.user_list().iter().map(|user| json!({"username": user.username, "role": user.role})).collect::<Vec<_>>(),
        "sandbox": sandbox_report,
        "browser": browser,
        "provider": {"type": config.provider.kind, "model": config.provider.model,
            "providers": provider_status_report(config)},
        "codeMode": {"engine": "psychoscript", "hostFunctions": ["shell", "read_file", "write_file", "edit_file", "list_files", "glob", "grep"]},
        "encryption": encryption,
        "sso": {
            "mode": config.sso.mode,
            "headers": config.sso.headers,
            "trustedProxies": config.sso.trusted_proxies.len(),
            "allowBasicAuth": config.sso.allow_basic,
            "autoCreateUsers": config.sso.auto_create_users,
        },
        "limits": {
            "loginPerMinute": config.limits.login_per_minute,
            "messagesPerMinute": config.limits.messages_per_minute,
            "toolCallsPerMinute": config.limits.tool_calls_per_minute,
        },
        "update": {
            "enabled": config.update.enabled,
            "repository": config.update.repository,
            "apiBase": config.update.api_base,
            "signed": config.update.public_key.is_some(),
        },
        "cgroup": cgroup,
        "workspaceBindings": bindings,
        "automations": {
            "enabled": config.automations.enabled,
            "maxPerUser": config.automations.max_per_user,
            "minIntervalSecs": config.automations.min_interval_secs,
            "codeMinIntervalSecs": config.automations.code_min_interval_secs,
            "tickSecs": config.automations.tick_secs,
            "codeTimeoutMs": config.automations.code_timeout_ms,
        },
    });
    if db_error || exit_failure || encryption_error || cgroup_error || binding_error {
        let mut report = report;
        report["error"] = json!(true);
        report
    } else {
        report
    }
}

fn write_encryption_key(file: &Path, key: &str) -> Result<(), String> {
    let raw = std::fs::read_to_string(file)
        .map_err(|error| format!("cannot read {}: {error}", file.display()))?;
    let mut value: Value = serde_json::from_str(&raw)
        .map_err(|error| format!("invalid JSON in {}: {error}", file.display()))?;
    let root = value
        .as_object_mut()
        .ok_or_else(|| "config must be a JSON object".to_string())?;
    let encryption = root.entry("encryption").or_insert_with(|| json!({}));
    if !encryption.is_object() {
        *encryption = json!({});
    }
    encryption["key"] = json!(key);
    let text = format!(
        "{}\n",
        serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
    );
    let temporary = file.with_extension("json.tmp");
    // A stale file or symlink at the temp path must not be followed: the new
    // master key would land in a pre-created location with unknown ownership.
    // Remove it first and require a freshly created file instead.
    if let Err(error) = std::fs::remove_file(&temporary) {
        if error.kind() != std::io::ErrorKind::NotFound {
            return Err(format!(
                "cannot clear stale {}: {error}",
                temporary.display()
            ));
        }
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut created = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|error| format!("cannot write {}: {error}", temporary.display()))?;
        // `mode` is filtered by umask; enforce 0600 on the descriptor before
        // any key bytes are written.
        created
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|error| format!("cannot chmod {}: {error}", temporary.display()))?;
        created
            .write_all(text.as_bytes())
            .map_err(|error| format!("cannot write {}: {error}", temporary.display()))?;
        created
            .flush()
            .map_err(|error| format!("cannot write {}: {error}", temporary.display()))?;
    }
    #[cfg(not(unix))]
    {
        use std::io::Write;
        let mut created = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .map_err(|error| format!("cannot write {}: {error}", temporary.display()))?;
        created
            .write_all(text.as_bytes())
            .map_err(|error| format!("cannot write {}: {error}", temporary.display()))?;
        created
            .flush()
            .map_err(|error| format!("cannot write {}: {error}", temporary.display()))?;
    }
    std::fs::rename(&temporary, file)
        .map_err(|error| format!("cannot replace {}: {error}", file.display()))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let command = args.get(1).map(String::as_str).unwrap_or("serve");

    if command == "sandbox-exec" {
        let code = sandbox_exec_main(&args[2..]);
        std::process::exit(code);
    }
    // Internal helper used by the test suite as a stdio MCP server.
    if command == "mcp-echo" {
        std::process::exit(hans::mcp::echo_server());
    }
    if command == "version" || command == "--version" || command == "-v" {
        println!("hans {VERSION}");
        return;
    }
    if command == "help" || command == "--help" || command == "-h" {
        print_help();
        return;
    }
    if command == "hash" {
        let Some(password) = args.get(2) else {
            eprintln!("hans: usage: hans hash <password>");
            std::process::exit(1);
        };
        match hash_password(password) {
            Ok(hash) => println!("{hash}"),
            Err(error) => {
                eprintln!("hans: {error}");
                std::process::exit(1);
            }
        }
        return;
    }
    if command == "init" {
        let mut force = false;
        let mut password: Option<String> = None;
        let mut index = 2;
        while index < args.len() {
            let arg = &args[index];
            if arg == "--force" {
                force = true;
            } else if arg == "--password" {
                index += 1;
                match args.get(index) {
                    Some(value) => password = Some(value.clone()),
                    None => {
                        eprintln!("hans: usage: hans init --password <password>");
                        std::process::exit(1);
                    }
                }
            } else if !arg.starts_with("--") && password.is_none() {
                password = Some(arg.clone());
            }
            index += 1;
        }
        let password = password.unwrap_or_else(hash_command_password);
        let file = config_path();
        match write_init_config(&file, &password, force) {
            Ok(()) => {
                println!("wrote {}", file.display());
                println!("admin password: {password}");
                println!(
                    "set provider.type/baseUrl/apiKey/model to use a model, then run: hans serve"
                );
            }
            Err(error) => {
                eprintln!("hans: {error}");
                std::process::exit(1);
            }
        }
        return;
    }
    if command == "keys" {
        let sub = args.get(2).map(String::as_str).unwrap_or("");
        let file = config_path();
        if sub == "generate" {
            let mut bytes = [0u8; 32];
            getrandom::fill(&mut bytes).expect("operating system random source");
            println!("{}", crypto::encode_key(&bytes));
            return;
        }
        if sub != "rotate" {
            eprintln!("hans: usage: hans keys generate | hans keys rotate [--new-key <key>]");
            std::process::exit(1);
        }
        let config = match load_config(&file) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("hans: {error}");
                std::process::exit(1);
            }
        };
        let mut new_key_text = None;
        let mut index = 3;
        while index < args.len() {
            if args[index] == "--new-key" {
                index += 1;
                match args.get(index) {
                    Some(value) => new_key_text = Some(value.clone()),
                    None => {
                        eprintln!("hans: usage: hans keys rotate [--new-key <key>]");
                        std::process::exit(1);
                    }
                }
            }
            index += 1;
        }
        let master = match new_key_text {
            Some(text) => match crypto::decode_key(&text) {
                Ok(key) => key,
                Err(error) => {
                    eprintln!("hans: {error}");
                    std::process::exit(1);
                }
            },
            None => {
                let mut bytes = [0u8; 32];
                getrandom::fill(&mut bytes).expect("operating system random source");
                bytes
            }
        };
        let new_key = crypto::encode_key(&master);
        if let Ok(env_key) = std::env::var("HANS_ENCRYPTION_KEY") {
            if !env_key.trim().is_empty() {
                match crypto::decode_key(&env_key) {
                    Ok(env_master) if env_master == master => {}
                    Ok(_) => {
                        eprintln!(
                            "hans: HANS_ENCRYPTION_KEY overrides encryption.key; unset it or set it to the new key before rotating, otherwise the server would keep using the old key"
                        );
                        std::process::exit(1);
                    }
                    Err(error) => {
                        eprintln!("hans: invalid HANS_ENCRYPTION_KEY: {error}");
                        std::process::exit(1);
                    }
                }
            }
        }
        let old = match Crypto::from_config(
            config.encryption.key.as_deref(),
            &config.secret,
            config.encryption.required,
        ) {
            Ok(crypto) => crypto,
            Err(error) => {
                eprintln!("hans: {error}");
                std::process::exit(1);
            }
        };
        // The backup must exist before the database changes; otherwise a failed
        // rekey plus a lost config would be unrecoverable.
        let backup = PathBuf::from(format!("{}.bak-{}", file.display(), hans::db::now_ms()));
        if let Err(error) = std::fs::copy(&file, &backup) {
            eprintln!(
                "hans: cannot write config backup {}: {error}; key rotation aborted",
                backup.display()
            );
            std::process::exit(1);
        }
        let store = match Store::open_with_crypto(&config.db, old.clone()) {
            Ok(store) => store,
            Err(error) => {
                eprintln!("hans: {error}");
                std::process::exit(1);
            }
        };
        let fresh = Crypto::new(master);
        let (sessions, messages) = match store.rekey(&old, &fresh) {
            Ok(counts) => counts,
            Err(error) => {
                eprintln!("hans: key rotation failed, database unchanged: {error}");
                std::process::exit(1);
            }
        };
        if let Err(error) = write_encryption_key(&file, &new_key) {
            eprintln!(
                "hans: database re-encrypted but {} could not be updated: {error}",
                file.display()
            );
            eprintln!("hans: set encryption.key to: {new_key}");
            std::process::exit(1);
        }
        println!("re-encrypted {sessions} sessions and {messages} messages");
        println!("new encryption key written to {}", file.display());
        println!("backup: {}", backup.display());
        return;
    }
    if command == "sandbox" && args.get(2).map(String::as_str) == Some("rebind") {
        let Some(username) = args.get(3) else {
            eprintln!("hans: usage: hans sandbox rebind <username>");
            std::process::exit(1);
        };
        let file = config_path();
        let config = match load_config(&file) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("hans: {error}");
                std::process::exit(1);
            }
        };
        if config.user(username).is_none() {
            eprintln!("hans: unknown user: {username}");
            std::process::exit(1);
        }
        match Store::open(&config.db) {
            Ok(store) => match store.clear_binding(username) {
                Ok(true) => println!("cleared workspace binding for {username}"),
                Ok(false) => println!("no workspace binding for {username}"),
                Err(error) => {
                    eprintln!("hans: {error}");
                    std::process::exit(1);
                }
            },
            Err(error) => {
                eprintln!("hans: {error}");
                std::process::exit(1);
            }
        }
        return;
    }
    if command == "update" {
        let sub = args.get(2).map(String::as_str).unwrap_or("check");
        if sub == "sign" {
            // Signing is a release-time operation; it does not need a server
            // config or a database, unlike check/apply.
            let mut key = std::env::var("HANS_SIGNING_KEY").ok();
            let mut file: Option<String> = None;
            let mut index = 3;
            while index < args.len() {
                if args[index] == "--key" {
                    index += 1;
                    key = args.get(index).cloned();
                } else {
                    file = Some(args[index].clone());
                }
                index += 1;
            }
            let (Some(key), Some(file)) = (key, file) else {
                eprintln!("hans: usage: hans update sign --key <key> <tarball>");
                std::process::exit(1);
            };
            match update::sign_file(&key, Path::new(&file)) {
                Ok(path) => println!("wrote {}", path.display()),
                Err(error) => {
                    eprintln!("hans: {error}");
                    std::process::exit(1);
                }
            }
            return;
        }
        let file = config_path();
        let config = match load_config(&file) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("hans: {error}");
                std::process::exit(1);
            }
        };
        let as_json = args.iter().any(|arg| arg == "--json");
        match sub {
            "check" => match update::check(&config.update, VERSION) {
                Ok(check) => {
                    if as_json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "current": check.current,
                                "latest": check.latest,
                                "updateAvailable": check.update_available,
                                "release": check.html_url,
                                "asset": check.asset.as_ref().map(|asset| asset.name.clone()),
                            }))
                            .unwrap()
                        );
                    } else if check.update_available {
                        println!(
                            "hans {} is available (current {}); see {}",
                            check.latest,
                            check.current,
                            check.html_url.as_deref().unwrap_or("the release page")
                        );
                    } else {
                        println!("hans {} is up to date", check.current);
                    }
                }
                Err(error) => {
                    eprintln!("hans: {error}");
                    std::process::exit(1);
                }
            },
            "apply" => {
                if !args.iter().any(|arg| arg == "--yes") {
                    eprintln!("hans: update apply replaces the running binary; rerun with --yes");
                    std::process::exit(1);
                }
                let check = match update::check(&config.update, VERSION) {
                    Ok(check) => check,
                    Err(error) => {
                        eprintln!("hans: {error}");
                        std::process::exit(1);
                    }
                };
                if !check.update_available {
                    println!("hans {} is up to date", check.current);
                    return;
                }
                let workdir = std::env::temp_dir().join(format!(
                    "hans-update-{}-{}",
                    std::process::id(),
                    hans::db::now_ms()
                ));
                let tar = match update::download(&config.update, &check, &workdir) {
                    Ok(path) => path,
                    Err(error) => {
                        eprintln!("hans: {error}");
                        std::process::exit(1);
                    }
                };
                let current = match std::env::current_exe() {
                    Ok(path) => path,
                    Err(error) => {
                        eprintln!("hans: cannot locate the running binary: {error}");
                        std::process::exit(1);
                    }
                };
                match update::apply(&tar, &current) {
                    Ok(()) => {
                        println!("installed hans {}", check.latest);
                        let _ = std::fs::remove_dir_all(&workdir);
                    }
                    Err(error) => {
                        eprintln!("hans: {error}");
                        std::process::exit(1);
                    }
                }
            }
            other => {
                eprintln!(
                    "hans: unknown update command: {other} (usage: hans update check|apply|sign)"
                );
                std::process::exit(1);
            }
        }
        return;
    }
    if command == "sandbox" {
        let sub = args.get(2).map(String::as_str).unwrap_or("probe");
        if sub != "probe" {
            eprintln!("hans: usage: hans sandbox probe");
            std::process::exit(1);
        }
        let file = config_path();
        let config = if file.exists() {
            match load_config(&file) {
                Ok(config) => config.sandbox,
                Err(error) => {
                    eprintln!("hans: {error}");
                    std::process::exit(1);
                }
            }
        } else {
            default_sandbox_config()
        };
        let mut warn = |message: &str| eprintln!("{message}");
        match Sandbox::create(config, None, &mut warn) {
            Ok(sandbox) => {
                let probe = sandbox.probe();
                let output = json!({
                    "ok": probe.ok,
                    "abi": probe.abi,
                    "runtime": sandbox.kind_str(),
                    "helper": std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default(),
                    "reason": probe.reason,
                });
                println!("{}", serde_json::to_string_pretty(&output).unwrap());
                if !probe.ok {
                    std::process::exit(2);
                }
            }
            Err(error) => {
                eprintln!("hans: {error}");
                std::process::exit(2);
            }
        }
        return;
    }
    if command == "doctor" {
        let file = config_path();
        let config = match load_config(&file) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("hans: {error}");
                std::process::exit(1);
            }
        };
        let report = doctor(&config);
        let failed = report.get("error").is_some();
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        if failed {
            std::process::exit(2);
        }
        return;
    }
    if command == "prune" {
        let mut apply = false;
        let mut dry_run = false;
        let mut audit_export: Option<PathBuf> = None;
        let mut index = 2;
        while index < args.len() {
            match args[index].as_str() {
                "--apply" => apply = true,
                "--dry-run" => dry_run = true,
                "--audit-export" => {
                    index += 1;
                    let Some(path) = args.get(index) else {
                        eprintln!("hans: --audit-export needs a path");
                        std::process::exit(1);
                    };
                    audit_export = Some(PathBuf::from(path));
                }
                other => {
                    eprintln!(
                        "hans: unknown prune option: {other} (usage: hans prune [--dry-run|--apply] [--audit-export <path>])"
                    );
                    std::process::exit(1);
                }
            }
            index += 1;
        }
        if apply && dry_run {
            eprintln!("hans: --dry-run and --apply are mutually exclusive");
            std::process::exit(1);
        }
        let apply = apply && !dry_run;
        let file = config_path();
        let config = match load_config(&file) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("hans: {error}");
                std::process::exit(1);
            }
        };
        let now = hans::db::now_ms();
        match hans::retention_cli::run_prune(&config, apply, audit_export.as_deref(), now) {
            Ok(outcome) => {
                let report = hans::retention_cli::outcome_json(&config, apply, &outcome, now);
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
                return;
            }
            Err(error) => {
                eprintln!("hans: prune failed: {error}");
                std::process::exit(1);
            }
        }
    }
    if command != "serve" {
        eprintln!("hans: unknown command: {command} (try: hans help)");
        std::process::exit(1);
    }

    let file = config_path();
    let config = match load_config(&file) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("hans: {error}");
            std::process::exit(1);
        }
    };
    let host = config.host.clone();
    let port = config.port;
    let users = config.user_list().len();
    let provider = config.provider.kind.clone();
    let source = config.source.clone();
    let mut warn = |message: &str| eprintln!("{message}");
    let app = match App::create(config, &mut warn) {
        Ok(app) => app,
        Err(error) => {
            eprintln!("hans: {error}");
            std::process::exit(1);
        }
    };
    let sandbox = app.sandbox_kind().to_string();
    let (listener, bound) = match bind(&host, port) {
        Ok(bound) => bound,
        Err(error) => {
            eprintln!("hans: {error}");
            std::process::exit(1);
        }
    };

    unsafe {
        libc::signal(
            libc::SIGINT,
            shutdown_handler as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            shutdown_handler as *const () as libc::sighandler_t,
        );
    }

    println!("hans {VERSION} listening on http://{host}:{bound}");
    println!(
        "hans: config={source} users={users} sandbox={sandbox} provider={provider} codeMode=psychoscript sso={} encryption={}",
        app.config.sso.mode,
        app.config.encryption.key.as_deref().map(|_| "key").unwrap_or("secret-derived")
    );
    if sandbox == "local" {
        eprintln!(
            "hans: filesystem-only sandbox active — per-user directories, but NO kernel isolation"
        );
    }
    let shutdown = Arc::new(AtomicBool::new(false));
    hans::automations::spawn_scheduler(&app, shutdown.clone());
    hans::retention::spawn_sweeper(app.store.clone(), app.config.clone(), shutdown.clone());
    let waker = app.automation.clone();
    let watcher = shutdown.clone();
    std::thread::spawn(move || {
        while !SHUTDOWN.load(Ordering::Relaxed) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        watcher.store(true, Ordering::Relaxed);
        // Interrupt a sleeping scheduler instead of waiting up to 30 s.
        waker.wake();
    });
    serve_listener(app, listener, shutdown);
}

#[cfg(test)]
mod tests {
    use super::browser_version_line;

    #[test]
    fn browser_version_is_reduced_to_a_dotted_number() {
        assert_eq!(
            browser_version_line("Chromium 120.0.6099.109 (build /usr/lib/chromium)"),
            Some("120.0.6099.109".to_string())
        );
        assert_eq!(
            browser_version_line("Google Chrome 131.0.6778.85"),
            Some("131.0.6778.85".to_string())
        );
        assert_eq!(browser_version_line("no version here"), None);
        assert_eq!(browser_version_line(""), None);
        assert_eq!(browser_version_line("1"), None);
    }
}
