//! Code Mode tool parity: every permitted tool is reachable as a VM global,
//! while the agent's allowlist, owner scope, rate limit and cancel flag still
//! apply. All fixtures are local (fake provider, temporary sandbox and DB).

use base64::Engine;
use hans::agents::find;
use hans::auth::hash_password;
use hans::codemode::{run, CodeHooks, SessionHook};
use hans::config::{validate_config, Config, SandboxConfig, SandboxRuntime};
use hans::db::now_ms;
use hans::http::{bind, serve_listener, App};
use hans::sandbox::Sandbox;
use hans::tools::{execute_tool_value, tool_definitions_for_agent};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SRC: &str = "https://cdn.example.test/app.js";

struct Local {
    dir: PathBuf,
    sandbox: Arc<Sandbox>,
}

impl Drop for Local {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn cancel() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

// The fixture helpers are kept compact: they mirror tests/tools_parity_api.rs
// and tests/apps_m2.rs and are not the subject of these tests.
#[rustfmt::skip]
fn local(name: &str) -> Local {
    let dir = std::env::temp_dir().join(format!("hans-code-parity-{name}-{}-{}", std::process::id(), now_ms()));
    let config = SandboxConfig {
        runtime: SandboxRuntime::Local, data_dir: dir.clone(), uid_base: 25_000,
        command_timeout_ms: 5_000, max_output_bytes: 64 * 1024, code_timeout_ms: 5_000,
        code_max_output_bytes: 64 * 1024, code_max_heap_bytes: 16 * 1024 * 1024,
        cgroup_root: None, cgroup_memory_max_bytes: None, cgroup_pids_max: None,
        allow_network: false, shared_folders: Vec::new(),
    };
    let sandbox = Arc::new(Sandbox::create(config, None, &mut |_| {}).unwrap());
    Local { dir, sandbox }
}

#[rustfmt::skip]
fn write(f: &Local, path: &str, content: &str) {
    execute_tool_value(&f.sandbox, "alice", "write_file", &json!({"path": path, "content": content}), &cancel()).unwrap();
}

#[rustfmt::skip]
fn code(f: &Local, source: &str, hooks: Option<CodeHooks>, flag: &Arc<AtomicBool>) -> Result<String, String> {
    run(&f.sandbox, "alice", source, f.sandbox.config(), flag, hooks)
}

/// Minimal hooks for VM-level tests: one callback flips the cancel flag, the
/// rest are inert. Policy enforcement is covered by the HTTP tests below.
#[rustfmt::skip]
fn hooks(on_rename: impl Fn() + Send + Sync + 'static) -> CodeHooks {
    let inert: SessionHook = Arc::new(|_| Ok("ok".into()));
    let rename: SessionHook = Arc::new(move |_| { on_rename(); Ok("renamed".into()) });
    CodeHooks { rename_session: rename, ui: inert.clone(), app_bundle: inert.clone(), document: inert.clone(), publish_file: None, task: inert.clone(), invoke_function: None, save_function: inert, storage: None, gate: None, browser: None }
}

struct Server {
    port: u16,
    shutdown: Arc<AtomicBool>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

#[rustfmt::skip]
fn config(dir: &Path, script: Value, depth: u32, bundles: Value) -> Config {
    validate_config(&json!({
        "secret": "0123456789abcdef0123456789abcdef", "host": "127.0.0.1", "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 26000, "commandTimeoutMs": 10_000, "codeTimeoutMs": 5_000},
        "provider": {"type": "fake", "script": script},
        "agent": {"maxSteps": 8, "historyMessages": 20, "maxSubagentDepth": depth},
        "web": {"appBundles": bundles}
    }), "code-parity-test").unwrap()
}

#[rustfmt::skip]
fn start(name: &str, script: Value, depth: u32, bundles: Value) -> Server {
    let dir = std::env::temp_dir().join(format!("hans-code-parity-http-{name}-{}-{}", std::process::id(), now_ms()));
    let app = App::create(config(&dir, script, depth, bundles), &mut |_| {}).unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || serve_listener(app, listener, flag));
    Server { port, shutdown }
}

#[rustfmt::skip]
fn basic(user: &str, password: &str) -> String {
    format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}")))
}

#[rustfmt::skip]
fn request(port: u16, method: &str, path: &str, auth: &str, body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let body = body.unwrap_or("");
    let raw = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    stream.write_all(raw.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|c| c.parse().ok()).unwrap_or(0);
    (status, text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or(text))
}

#[rustfmt::skip]
fn json_body(text: &str) -> Value { serde_json::from_str(text).unwrap_or(Value::Null) }

#[rustfmt::skip]
fn events(body: &str) -> Vec<Value> {
    body.lines().filter_map(|line| line.strip_prefix("data: ")).filter_map(|line| serde_json::from_str(line).ok()).collect()
}

#[rustfmt::skip]
fn results(body: &str) -> Vec<Value> {
    events(body).into_iter().filter(|event| event["type"] == "tool_result").collect()
}

#[rustfmt::skip]
fn session(server: &Server, auth: &str, body: Value) -> String {
    let (status, response) = request(server.port, "POST", "/api/sessions", auth, Some(&body.to_string()));
    assert_eq!(status, 201, "{response}");
    json_body(&response)["id"].as_str().unwrap().to_string()
}

#[rustfmt::skip]
fn send(server: &Server, auth: &str, id: &str, content: &str) -> String {
    let (status, body) = request(server.port, "POST", &format!("/api/sessions/{id}/messages"), auth, Some(&json!({"content": content}).to_string()));
    assert_eq!(status, 200, "{body}");
    body
}

#[rustfmt::skip]
fn title(server: &Server, auth: &str, id: &str) -> String {
    let (status, body) = request(server.port, "GET", &format!("/api/sessions/{id}"), auth, None);
    assert_eq!(status, 200, "{body}");
    json_body(&body)["title"].as_str().unwrap().to_string()
}

#[rustfmt::skip]
fn bundles() -> Value { json!([{"src": SRC, "version": "v1", "sha256": HASH}]) }

#[test]
fn sandbox_globals_work_and_validation_errors_are_typed() {
    let f = local("sandbox");
    write(&f, "src/main.rs", "needle here\n");
    let output = code(
        &f,
        r#"const g = glob({pattern: "**/*.rs"}); const m = grep({pattern: "needle"}); return {files: g.files, matches: m.matches};"#,
        None,
        &cancel(),
    )
    .unwrap();
    assert!(output.contains("src/main.rs:1:needle here"), "{output}");
    let error = code(
        &f,
        r#"return glob({pattern: "*", path: "../etc"});"#,
        None,
        &cancel(),
    )
    .unwrap_err();
    assert!(
        error.contains("ToolError") && error.contains("escapes the sandbox workspace"),
        "{error}"
    );
    for source in ["shell()", "shell({command: 'pwd'}, 1)"] {
        let error = code(&f, source, None, &cancel()).unwrap_err();
        assert!(
            error.contains("TypeError") && error.contains("one object argument"),
            "{source}: {error}"
        );
    }
}

#[test]
fn abort_flag_stops_a_program_before_and_during_execution() {
    let f = local("abort");
    let flag = cancel();
    flag.store(true, Ordering::Relaxed);
    let error = code(&f, "return 1;", None, &flag).unwrap_err();
    assert!(error.contains("aborted"), "{error}");
    let flag = cancel();
    let later = flag.clone();
    let error = code(
        &f,
        "rename_session({title: 'x'}); return shell({command: 'printf late'});",
        Some(hooks(move || later.store(true, Ordering::Relaxed))),
        &flag,
    )
    .unwrap_err();
    assert!(
        error.contains("AbortError") && !error.contains("late"),
        "{error}"
    );
}

#[test]
fn session_globals_are_callable_from_one_program() {
    let server = start("all-globals", json!([]), 2, bundles());
    let alice = basic("alice", "alice-password");
    let id = session(
        &server,
        &alice,
        json!({"title": "code all", "agent": "general"}),
    );
    let source = format!(
        "write_file({{path: 'notes.txt', content: 'hello parity'}}); \
         const g = glob({{pattern: '**/*.txt'}}); const m = grep({{pattern: 'parity'}}); \
         const renamed = rename_session({{title: 'code renamed'}}); \
         const widget = ui({{blocks: [{{kind: 'text', text: 'hi'}}]}}); \
         const doc = document({{id: 'd1', title: 'Doc', content: 'body'}}); \
         const app = app_bundle({{src: '{SRC}', version: 'v1', sha256: '{HASH}'}}); \
         const child = task({{description: 'child', prompt: 'say hi', agent: 'plan'}}); \
         return {{files: g.files, matches: m.matches, renamed, widget, doc, app, child}};"
    );
    let body = send(&server, &alice, &id, &format!("code: {source}"));
    let result = &results(&body)[0];
    assert_eq!(result["ok"], true, "{result}");
    let output = result["output"].as_str().unwrap();
    for expected in [
        "notes.txt:1:hello parity",
        "Session renamed to",
        "Typed UI blocks stored",
        "stored as revision 1",
        "Pinned app",
        "Subagent 'child' (plan) finished",
    ] {
        assert!(output.contains(expected), "missing {expected:?}: {output}");
    }
    assert_eq!(title(&server, &alice, &id), "code renamed");
    let emitted = events(&body);
    assert!(emitted.iter().any(|event| event["type"] == "ui"), "{body}");
    assert!(
        emitted.iter().any(|event| event["type"] == "subagent"
            && event["action"] == "finish"
            && event["ok"] == true),
        "{body}"
    );
}

#[test]
fn rename_session_from_code_never_touches_a_foreign_session() {
    let server = start("rename-owner", json!([]), 2, json!([]));
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let alice_id = session(&server, &alice, json!({"title": "alice original"}));
    let bob_id = session(&server, &bob, json!({"title": "bob original"}));
    let source = format!("return rename_session({{title: 'stolen', sessionId: '{alice_id}'}});");
    let body = send(&server, &bob, &bob_id, &format!("code: {source}"));
    assert_eq!(results(&body)[0]["ok"], true, "{body}");
    assert_eq!(title(&server, &bob, &bob_id), "stolen");
    assert_eq!(
        title(&server, &alice, &alice_id),
        "alice original",
        "foreign id ignored"
    );
}

#[test]
fn plan_agent_has_no_code_or_app_tools_even_through_a_program() {
    let script = json!([
        {"tool": "code", "args": {"source": "return 1;"}},
        {"tool": "rename_session", "args": {"title": "hijacked"}},
        {"tool": "app_bundle", "args": {"src": "https://x.test", "version": "v1", "sha256": "a".repeat(64)}},
        {"tool": "document", "args": {"id": "d", "title": "t", "content": "c"}},
        {"content": "plan done"}
    ]);
    let server = start("plan", script, 2, bundles());
    let alice = basic("alice", "alice-password");
    let id = session(
        &server,
        &alice,
        json!({"title": "plan original", "agent": "plan"}),
    );
    let reported = results(&send(&server, &alice, &id, "try the tools"));
    assert_eq!(reported.len(), 4, "{reported:?}");
    for result in &reported {
        assert_eq!(result["ok"], false, "{result}");
        assert!(
            result["output"]
                .as_str()
                .unwrap()
                .contains("not available to the plan agent"),
            "{result}"
        );
    }
    assert_eq!(title(&server, &alice, &id), "plan original");
    let offered: Vec<String> = tool_definitions_for_agent(find("plan").unwrap(), false)
        .iter()
        .filter_map(|tool| tool["function"]["name"].as_str().map(str::to_string))
        .collect();
    for forbidden in [
        "code",
        "rename_session",
        "ui",
        "app_bundle",
        "document",
        "task",
    ] {
        assert!(
            !offered.iter().any(|name| name == forbidden),
            "plan must not get {forbidden}"
        );
    }
}

#[test]
fn task_depth_limit_is_enforced_from_code() {
    let server = start("depth", json!([]), 0, json!([]));
    let alice = basic("alice", "alice-password");
    let id = session(
        &server,
        &alice,
        json!({"title": "no children", "agent": "general"}),
    );
    let body = send(
        &server,
        &alice,
        &id,
        "code: return task({description: 'child', prompt: 'say hi'});",
    );
    let result = &results(&body)[0];
    assert_eq!(result["ok"], false, "{result}");
    assert!(
        result["output"]
            .as_str()
            .unwrap()
            .contains("subagent depth limit reached"),
        "{result}"
    );
    let (_, children) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}/children"),
        &alice,
        None,
    );
    assert!(
        json_body(&children)["data"].as_array().unwrap().is_empty(),
        "{children}"
    );
}

#[test]
fn app_bundle_rejects_a_bad_sha256_with_a_toolerror() {
    let server = start("sha", json!([]), 2, bundles());
    let alice = basic("alice", "alice-password");
    let id = session(&server, &alice, json!({"title": "bad hash"}));
    let source = format!(
        "code: return app_bundle({{src: '{SRC}', version: 'v1', sha256: '{}'}});",
        "z".repeat(64)
    );
    let body = send(&server, &alice, &id, &source);
    let result = &results(&body)[0];
    assert_eq!(result["ok"], false, "{result}");
    let output = result["output"].as_str().unwrap();
    assert!(
        output.contains("ToolError") && output.contains("sha256"),
        "{output}"
    );
}
