use hans::auth::{hash_command_password, hash_password};
use hans::config::{load_config, Config, SandboxConfig, SandboxRuntime};
use hans::http::{bind, serve_listener, App};
use hans::sandbox::{sandbox_exec_main, Sandbox};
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
  hans sandbox probe               check Landlock, seccomp and the helper
  hans doctor                      check config, sandbox, database and provider
  hans version                     print the version

Environment:
  HANS_CONFIG            path to hans.json
  HANS_SECRET            overrides config.secret
  HANS_API_KEY           overrides provider.apiKey
  HANS_HOST / HANS_PORT  overrides host/port
  HANS_DB                overrides config.db
  HANS_SANDBOX_RUNTIME   auto | landlock | local
  HANS_PROVIDER          none | openai | fake
  HANS_PROVIDER_BASE_URL OpenAI-compatible base URL
  HANS_PROVIDER_MODEL    model name

Code Mode:
  The `code` tool runs confined psychoscript programs inside the user's
  sandbox. Programs reach only the host functions shell, read_file,
  write_file, edit_file and list_files; never the host filesystem, network,
  process table or timers.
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
            "codeMaxHeapBytes": 134217728
        },
        "provider": {"type": "none"},
        "agent": {"maxSteps": 16, "historyMessages": 40}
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
    let report = json!({
        "version": VERSION,
        "implementation": "rust",
        "config": config.source,
        "db": db,
        "users": config.users.iter().map(|user| json!({"username": user.username, "role": user.role})).collect::<Vec<_>>(),
        "sandbox": sandbox_report,
        "provider": {"type": config.provider.kind, "model": config.provider.model},
        "codeMode": {"engine": "psychoscript", "hostFunctions": ["shell", "read_file", "write_file", "edit_file", "list_files"]},
    });
    if db_error || exit_failure {
        let mut report = report;
        report["error"] = json!(true);
        report
    } else {
        report
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let command = args.get(1).map(String::as_str).unwrap_or("serve");

    if command == "sandbox-exec" {
        let code = sandbox_exec_main(&args[2..]);
        std::process::exit(code);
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
    let users = config.users.len();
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
        "hans: config={source} users={users} sandbox={sandbox} provider={provider} codeMode=psychoscript"
    );
    if sandbox == "local" {
        eprintln!(
            "hans: filesystem-only sandbox active — per-user directories, but NO kernel isolation"
        );
    }
    let shutdown = Arc::new(AtomicBool::new(false));
    let watcher = shutdown.clone();
    std::thread::spawn(move || {
        while !SHUTDOWN.load(Ordering::Relaxed) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        watcher.store(true, Ordering::Relaxed);
    });
    serve_listener(app, listener, shutdown);
}
