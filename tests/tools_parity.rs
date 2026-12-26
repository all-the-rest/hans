//! Issue #19: sandbox tool behaviour — glob, grep, edit_file and shell.
//! All fixtures are local; no credentials, network or external data.

use hans::config::{SandboxConfig, SandboxRuntime};
use hans::db::now_ms;
use hans::sandbox::Sandbox;
use hans::tools::{execute_tool, execute_tool_value};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Fixture {
    dir: PathBuf,
    sandbox: Arc<Sandbox>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture(name: &str, timeout_ms: u64) -> Fixture {
    // Canonical short /tmp: macOS per-user temp is /var-symlinked, which
    // breaks workspace-relative glob/grep prefixes.
    let dir = std::fs::canonicalize("/tmp").unwrap().join(format!(
        "hans-parity-{name}-{}-{}",
        std::process::id(),
        now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let config = SandboxConfig {
        runtime: SandboxRuntime::Local,
        data_dir: dir.clone(),
        uid_base: 22000,
        command_timeout_ms: timeout_ms,
        max_output_bytes: 64 * 1024,
        code_timeout_ms: 5_000,
        code_max_output_bytes: 64 * 1024,
        code_max_heap_bytes: 16 * 1024 * 1024,
        cgroup_root: None,
        cgroup_memory_max_bytes: None,
        cgroup_pids_max: None,
        allow_network: false,
        shared_folders: Vec::new(),
    };
    let sandbox = Arc::new(Sandbox::create(config, None, &mut |_| {}).unwrap());
    Fixture { dir, sandbox }
}

fn invoke(f: &Fixture, name: &str, args: Value) -> Result<Value, String> {
    execute_tool_value(
        &f.sandbox,
        "alice",
        name,
        &args,
        &Arc::new(AtomicBool::new(false)),
    )
}

fn write(f: &Fixture, path: &str, content: &str) {
    invoke(f, "write_file", json!({"path": path, "content": content})).unwrap();
}

fn strings(value: &Value, key: &str) -> Vec<String> {
    value[key]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect()
}

#[test]
fn glob_finds_nested_files_and_honours_hidden_and_limit() {
    let f = fixture("glob", 5_000);
    write(&f, "src/main.rs", "fn main() {}");
    write(&f, "src/lib/util.rs", "fn util() {}");
    write(&f, "notes.txt", "plain");
    write(&f, ".private/secret.txt", "secret");

    let found = invoke(&f, "glob", json!({"pattern": "**/*.rs"})).unwrap();
    let files = strings(&found, "files");
    assert!(files.contains(&"src/main.rs".to_string()), "{files:?}");
    assert!(files.contains(&"src/lib/util.rs".to_string()), "{files:?}");
    assert!(
        !files.iter().any(|file| file.ends_with(".txt")),
        "{files:?}"
    );

    let shown = invoke(&f, "glob", json!({"pattern": "**/*.txt", "hidden": true})).unwrap();
    let files = strings(&shown, "files");
    assert!(files.contains(&"notes.txt".to_string()), "{files:?}");
    assert!(
        files.contains(&".private/secret.txt".to_string()),
        "{files:?}"
    );
    let hidden = invoke(&f, "glob", json!({"pattern": "**/*.txt"})).unwrap();
    assert!(
        !strings(&hidden, "files")
            .iter()
            .any(|file| file.starts_with(".private")),
        "hidden files must be excluded"
    );

    let capped = invoke(&f, "glob", json!({"pattern": "**/*", "limit": 1})).unwrap();
    assert_eq!(strings(&capped, "files").len(), 1);
    assert_eq!(capped["truncated"], true);
    let text = execute_tool(
        &f.sandbox,
        "alice",
        "glob",
        &json!({"pattern": "**/*.rs"}),
        &Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    assert!(text.contains("src/main.rs"), "{text}");
}

#[test]
fn glob_rejects_parent_absolute_and_symlink_escapes() {
    let f = fixture("glob-escape", 5_000);
    write(&f, "src/inside.txt", "inside");
    invoke(&f, "shell", json!({"command": "ln -s /etc src/outside"})).unwrap();
    for path in ["../outside", "../../etc", "/etc", "src/outside"] {
        let error = invoke(&f, "glob", json!({"pattern": "*", "path": path})).unwrap_err();
        assert!(
            error.contains("escapes the sandbox workspace"),
            "{path}: {error}"
        );
    }
}

#[test]
fn grep_matches_regex_and_literal_text_with_filters_and_limits() {
    let f = fixture("grep", 5_000);
    write(&f, "src/app.rs", "Token ALPHA\ntoken beta\n");
    write(&f, "src/notes.md", "ALPHA in markdown\n");
    write(&f, "dots.txt", "a.b\nab\n");
    invoke(&f, "shell", json!({"command": "ln -s /etc src/outside"})).unwrap();

    let found = invoke(&f, "grep", json!({"pattern": "ALPHA"})).unwrap();
    let matches = strings(&found, "matches");
    assert!(
        matches
            .iter()
            .any(|line| line == "src/app.rs:1:Token ALPHA"),
        "{matches:?}"
    );
    assert!(
        matches.iter().any(|line| line.contains("src/notes.md:1:")),
        "{matches:?}"
    );
    let folded = invoke(
        &f,
        "grep",
        json!({"pattern": "alpha", "caseSensitive": false}),
    )
    .unwrap();
    assert_eq!(strings(&folded, "matches").len(), 2);
    let included = invoke(&f, "grep", json!({"pattern": "ALPHA", "include": "*.rs"})).unwrap();
    assert!(strings(&included, "matches")
        .iter()
        .all(|line| line.starts_with("src/app.rs:")));
    let literal = invoke(&f, "grep", json!({"pattern": "a.b", "literal": true})).unwrap();
    assert_eq!(
        strings(&literal, "matches"),
        vec!["dots.txt:1:a.b".to_string()]
    );

    let capped = invoke(&f, "grep", json!({"pattern": "ALPHA", "limit": 1})).unwrap();
    assert_eq!(strings(&capped, "matches").len(), 1);
    assert_eq!(capped["truncated"], true);
    for path in ["../src", "/etc", "src/outside"] {
        let error = invoke(&f, "grep", json!({"pattern": "x", "path": path})).unwrap_err();
        assert!(
            error.contains("escapes the sandbox workspace"),
            "{path}: {error}"
        );
    }
}

#[test]
fn edit_file_replace_all_changes_every_occurrence_within_the_workspace() {
    let f = fixture("edit", 5_000);
    write(&f, "notes.txt", "cat cat cat");
    let once = invoke(
        &f,
        "edit_file",
        json!({
            "path": "notes.txt", "old_text": "cat", "new_text": "dog"
        }),
    )
    .unwrap();
    assert_eq!(once["bytes"], 11);
    assert_eq!(
        std::fs::read_to_string(f.dir.join("alice/workspace/notes.txt")).unwrap(),
        "dog cat cat"
    );
    invoke(
        &f,
        "edit_file",
        json!({
            "path": "notes.txt", "old_text": "cat", "new_text": "dog", "replaceAll": true
        }),
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(f.dir.join("alice/workspace/notes.txt")).unwrap(),
        "dog dog dog"
    );

    // Existing target outside the workspace (macOS has no /etc/hostname).
    let outside_target = f.dir.join("outside-target.txt");
    std::fs::write(&outside_target, "outside").unwrap();
    invoke(
        &f,
        "shell",
        json!({"command": format!("ln -s '{}' outside", outside_target.display())}),
    )
    .unwrap();
    for path in ["../notes.txt", "/etc/hostname", "outside"] {
        let error = invoke(
            &f,
            "edit_file",
            json!({
                "path": path, "old_text": "a", "new_text": "b"
            }),
        )
        .unwrap_err();
        assert!(
            error.contains("escapes the sandbox workspace"),
            "{path}: {error}"
        );
    }
}

#[test]
fn shell_workdir_and_timeout_are_bounded_and_cannot_escape() {
    let f = fixture("shell", 5_000);
    write(&f, "sub/inner.txt", "inside");
    let worked = invoke(
        &f,
        "shell",
        json!({
            "command": "pwd && cat inner.txt", "workdir": "sub"
        }),
    )
    .unwrap();
    assert!(
        worked["stdout"]
            .as_str()
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .ends_with("/sub"),
        "{worked}"
    );
    assert!(
        worked["stdout"].as_str().unwrap().contains("inside"),
        "{worked}"
    );

    let error = invoke(
        &f,
        "shell",
        json!({
            "command": "pwd", "workdir": "../outside"
        }),
    )
    .unwrap_err();
    assert!(error.contains("escapes the sandbox workspace"), "{error}");
    let injected = invoke(
        &f,
        "shell",
        json!({
            "command": "pwd", "workdir": "sub'; touch pwned; echo '"
        }),
    );
    assert!(injected.is_err(), "workdir is a path, never shell syntax");
    assert!(!f.dir.join("alice/workspace/pwned").exists());

    let started = Instant::now();
    let timed_out = invoke(
        &f,
        "shell",
        json!({
            "command": "sleep 5; echo late", "timeout": 150
        }),
    )
    .unwrap();
    assert_eq!(timed_out["code"], 124);
    assert!(!timed_out["stdout"].as_str().unwrap_or("").contains("late"));
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "timeout must cap the command"
    );
}

/// Shared folders are reachable from `shell` (see tests/isolation.rs), never
/// implicitly from the workspace-scoped file tools. This is an intended
/// non-goal, not an oversight.
#[cfg(target_os = "linux")]
#[test]
fn shared_folders_are_not_implicitly_exposed_to_file_tools() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!(
        "hans-parity-shared-{}-{}",
        std::process::id(),
        now_ms()
    ));
    let shared = dir.with_extension("shared");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
    let outside = shared.join("outside.txt");
    std::fs::write(&outside, "outside secret").unwrap();

    let config = SandboxConfig {
        runtime: SandboxRuntime::Landlock,
        data_dir: dir.clone(),
        uid_base: 22_000,
        command_timeout_ms: 5_000,
        max_output_bytes: 64 * 1024,
        code_timeout_ms: 5_000,
        code_max_output_bytes: 64 * 1024,
        code_max_heap_bytes: 16 * 1024 * 1024,
        cgroup_root: None,
        cgroup_memory_max_bytes: None,
        cgroup_pids_max: None,
        allow_network: false,
        shared_folders: vec![shared.clone()],
    };
    let sandbox = Arc::new(Sandbox::create(config, None, &mut |_| {}).unwrap());
    let cancel = Arc::new(AtomicBool::new(false));
    for (tool, args) in [
        ("read_file", json!({"path": outside.to_string_lossy()})),
        (
            "write_file",
            json!({"path": shared.join("injected.txt").to_string_lossy(), "content": "x"}),
        ),
        ("list_files", json!({"path": shared.to_string_lossy()})),
    ] {
        let error = execute_tool_value(&sandbox, "alice", tool, &args, &cancel).unwrap_err();
        assert!(
            error.contains("escapes the sandbox workspace"),
            "{tool}: {error}"
        );
    }
    assert!(!shared.join("injected.txt").exists());
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(shared);
}
