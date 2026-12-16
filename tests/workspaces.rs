//! #59: jobs list, git worktrees and workspace/chats search.

use base64::Engine;
use hans::auth::hash_password;
use hans::config::{validate_config, Config};
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    app: App,
    dir: PathBuf,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hans-ws59-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ))
}

fn start(name: &str, extra: Value) -> TestServer {
    let dir = temp_dir(name);
    let mut input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "port": 8787,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {
            "runtime": "local",
            "dataDir": dir.join("sandboxes"),
            "uidBase": 32000,
            "commandTimeoutMs": 10000,
            "maxOutputBytes": 65536,
            "codeTimeoutMs": 5000,
            "codeMaxOutputBytes": 65536,
            "codeMaxHeapBytes": 33554432
        },
        "provider": {"type": "fake", "script": [
            {"content": "turn done"},
            {"content": "chat done"},
            {"content": "bob done"}
        ]},
        "agent": {"maxSteps": 4, "historyMessages": 20},
        "limits": {"messagesPerMinute": 1000, "loginPerMinute": 1000, "toolCallsPerMinute": 1000},
        "automations": {"enabled": true}
    });
    if let Value::Object(map) = extra {
        for (key, value) in map {
            input[key] = value;
        }
    }
    let config: Config = validate_config(&input, "workspaces59-test").unwrap();
    let app = App::create(config, &mut |_| {}).unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let thread_app = app.clone();
    std::thread::spawn(move || serve_listener(thread_app, listener, flag));
    TestServer {
        port,
        shutdown,
        app,
        dir,
    }
}

fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

fn request(
    server: &TestServer,
    method: &str,
    path: &str,
    auth: &str,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .unwrap();
    let body = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAuthorization: {auth}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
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

fn json_body(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

fn workspace(server: &TestServer, username: &str) -> PathBuf {
    let root = server.app.sandbox.paths(username).workspace;
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn git(dir: &Path, args: &[&str]) {
    let output = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn init_repo(server: &TestServer, username: &str) -> PathBuf {
    let root = workspace(server, username);
    git(&root, &["init", "-b", "main"]);
    std::fs::write(root.join("tracked.txt"), "tracked content\n").unwrap();
    git(&root, &["add", "."]);
    git(&root, &["commit", "-m", "initial"]);
    root
}

fn create_session(server: &TestServer, auth: &str) -> String {
    let (status, body) = request(server, "POST", "/api/sessions", auth, Some("{}"));
    assert_eq!(status, 201, "{body}");
    json_body(&body)["id"].as_str().unwrap().to_string()
}

fn send(server: &TestServer, auth: &str, session: &str, content: &str) {
    let (status, body) = request(
        server,
        "POST",
        &format!("/api/sessions/{session}/messages"),
        auth,
        Some(&json!({"content": content}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
}

#[test]
fn jobs_are_owner_scoped_and_update_live() {
    let server = start("jobs", json!({}));
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let session = create_session(&server, &alice);
    send(&server, &alice, &session, "jobpromptsecret-please-run");

    let (status, body) = request(&server, "GET", "/api/jobs", &alice, None);
    assert_eq!(status, 200, "{body}");
    assert!(
        !body.contains("jobpromptsecret"),
        "job labels leak prompt text: {body}"
    );
    let jobs = json_body(&body)["data"].as_array().unwrap().clone();
    let turn = jobs
        .iter()
        .find(|job| job["kind"] == "turn")
        .unwrap_or_else(|| panic!("no turn job in {body}"));
    assert_eq!(turn["status"], "finished", "{turn}");
    assert_eq!(turn["sessionId"], session, "{turn}");
    assert_eq!(turn["label"], "general", "{turn}");
    assert!(turn["endedAt"].is_number(), "{turn}");
    let turn_id = turn["id"].as_str().unwrap().to_string();

    // Bob sees none of Alice's jobs.
    let (status, body) = request(&server, "GET", "/api/jobs", &bob, None);
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(&turn_id), "{body}");
    assert_eq!(
        json_body(&body)["data"].as_array().unwrap().len(),
        0,
        "{body}"
    );

    // A running job appears live, then flips to finished.
    let job_id = server
        .app
        .jobs
        .begin("alice", "subagent", Some(&session), "general");
    let (status, body) = request(&server, "GET", "/api/jobs?limit=1", &alice, None);
    assert_eq!(status, 200, "{body}");
    let jobs = json_body(&body)["data"].as_array().unwrap().clone();
    assert_eq!(jobs[0]["id"], job_id, "{body}");
    assert_eq!(jobs[0]["status"], "running", "{body}");
    assert_eq!(jobs[0]["endedAt"], Value::Null, "{body}");
    server.app.jobs.finish(&job_id, "finished");
    let (status, body) = request(&server, "GET", "/api/jobs", &alice, None);
    assert_eq!(status, 200, "{body}");
    let finished = json_body(&body)["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|job| job["id"] == job_id)
        .unwrap()
        .clone();
    assert_eq!(finished["status"], "finished", "{finished}");
}

#[test]
fn automation_run_registers_a_job() {
    let server = start("automation-job", json!({}));
    let alice = basic("alice", "alice-password");
    let session = create_session(&server, &alice);
    let (status, body) = request(
        &server,
        "POST",
        "/api/automations",
        &alice,
        Some(
            &json!({
                "name": "reminder-job",
                "trigger": {"type": "at", "at": "2099-01-01T00:00:00Z"},
                "action": {"type": "prompt", "prompt": "automationpromptsecret"},
                "sessionId": session,
            })
            .to_string(),
        ),
    );
    assert_eq!(status, 201, "{body}");
    let id = json_body(&body)["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        &server,
        "POST",
        &format!("/api/automations/{id}/run"),
        &alice,
        None,
    );
    assert_eq!(status, 200, "{body}");

    let (status, body) = request(&server, "GET", "/api/jobs", &alice, None);
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("automationpromptsecret"), "{body}");
    let jobs = json_body(&body)["data"].as_array().unwrap().clone();
    let job = jobs
        .iter()
        .find(|job| job["label"] == "reminder-job")
        .unwrap_or_else(|| panic!("no automation job in {body}"));
    assert_eq!(job["kind"], "automation", "{job}");
    assert_eq!(job["status"], "finished", "{job}");
    assert_eq!(job["sessionId"], session, "{job}");
}

#[test]
fn worktree_create_list_remove_round_trip() {
    let server = start("worktrees", json!({}));
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let root = init_repo(&server, "alice");
    // Bob's workspace is not a git repository.
    std::fs::write(workspace(&server, "bob").join("plain.txt"), "plain\n").unwrap();

    let (status, body) = request(&server, "GET", "/api/worktrees", &alice, None);
    assert_eq!(status, 200, "{body}");
    let data = json_body(&body)["data"].as_array().unwrap().clone();
    assert_eq!(data.len(), 1, "{body}");
    assert_eq!(data[0]["path"], ".", "{body}");
    assert_eq!(data[0]["branch"], "main", "{body}");
    assert_eq!(data[0]["detached"], false, "{body}");
    assert_eq!(data[0]["head"].as_str().unwrap().len(), 40, "{body}");

    let (status, body) = request(&server, "GET", "/api/worktrees", &bob, None);
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("not a git repository"), "{body}");

    // Branch validation.
    for bad in [
        "../evil",
        "-bad",
        "a/../b",
        "trailing/",
        ".hidden",
        "with space",
    ] {
        let (status, body) = request(
            &server,
            "POST",
            "/api/worktrees",
            &alice,
            Some(&json!({"branch": bad}).to_string()),
        );
        assert_eq!(status, 400, "{bad}: {body}");
    }

    let (status, body) = request(
        &server,
        "POST",
        "/api/worktrees",
        &alice,
        Some(&json!({"branch": "feat/x"}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let created = json_body(&body);
    assert_eq!(created["path"], ".worktrees/feat/x", "{body}");
    assert_eq!(created["branch"], "feat/x", "{body}");
    assert_eq!(created["head"].as_str().unwrap().len(), 40, "{body}");
    assert!(root.join(".worktrees/feat/x/tracked.txt").exists());

    // Duplicate create conflicts; a bad `from` ref is a 400 from git.
    let (status, body) = request(
        &server,
        "POST",
        "/api/worktrees",
        &alice,
        Some(&json!({"branch": "feat/x"}).to_string()),
    );
    assert_eq!(status, 409, "{body}");
    let (status, body) = request(
        &server,
        "POST",
        "/api/worktrees",
        &alice,
        Some(&json!({"branch": "topic", "from": "no-such-ref-xyz"}).to_string()),
    );
    assert_eq!(status, 400, "{body}");

    let (status, body) = request(&server, "GET", "/api/worktrees", &alice, None);
    assert_eq!(status, 200, "{body}");
    let data = json_body(&body)["data"].as_array().unwrap().clone();
    assert_eq!(data.len(), 2, "{body}");
    assert!(
        data.iter()
            .any(|e| e["path"] == ".worktrees/feat/x" && e["branch"] == "feat/x"),
        "{body}"
    );

    // Dirty tree refuses removal without force.
    std::fs::write(root.join(".worktrees/feat/x/tracked.txt"), "dirty\n").unwrap();
    let encoded = ".worktrees%2Ffeat%2Fx";
    let (status, body) = request(
        &server,
        "DELETE",
        &format!("/api/worktrees?directory={encoded}"),
        &alice,
        None,
    );
    assert_eq!(status, 409, "{body}");

    // Refusals: main workspace, traversal, unknown worktree.
    let (status, body) = request(
        &server,
        "DELETE",
        "/api/worktrees?directory=.",
        &alice,
        None,
    );
    assert_eq!(status, 400, "{body}");
    let (status, body) = request(
        &server,
        "DELETE",
        "/api/worktrees?directory=..%2Fetc",
        &alice,
        None,
    );
    assert_eq!(status, 400, "{body}");
    let (status, body) = request(
        &server,
        "DELETE",
        "/api/worktrees?directory=.worktrees%2Fnope",
        &alice,
        None,
    );
    assert_eq!(status, 404, "{body}");

    // Force removes it; a second removal is a clean 404, not corruption.
    let (status, body) = request(
        &server,
        "DELETE",
        &format!("/api/worktrees?directory={encoded}&force=true"),
        &alice,
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["removed"], true, "{body}");
    assert!(!root.join(".worktrees/feat/x").exists());
    let (status, body) = request(
        &server,
        "DELETE",
        &format!("/api/worktrees?directory={encoded}&force=true"),
        &alice,
        None,
    );
    assert_eq!(status, 404, "{body}");
}

#[test]
fn search_covers_workspace_and_own_chats_only() {
    let server = start("search", json!({}));
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let root = init_repo(&server, "alice");
    std::fs::write(
        root.join("notes.txt"),
        "Hello NeedleWorld here\nsecond needleworld line\nplain\n",
    )
    .unwrap();
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("sub/inner.txt"), "NEEDLEWORLD upper\n").unwrap();
    // Binary (NUL in first 8 KiB) and oversized files are skipped.
    let mut binary = b"needleworld".to_vec();
    binary.push(0);
    binary.extend_from_slice(b"more needleworld");
    std::fs::write(root.join("binary.dat"), &binary).unwrap();
    std::fs::write(root.join("big.txt"), "needleworld ".repeat(30_000)).unwrap();
    // A symlink to a file outside the workspace is never followed.
    let outside = server.dir.join("outside.txt");
    std::fs::write(&outside, "needleworld outside\n").unwrap();
    std::os::unix::fs::symlink(&outside, root.join("link.txt")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("linkdir")).unwrap();

    let alice_session = create_session(&server, &alice);
    send(
        &server,
        &alice,
        &alice_session,
        "a chat NeedleWorld message",
    );
    let bob_session = create_session(&server, &bob);
    send(&server, &bob, &bob_session, "bob needleworld secret");

    let search = |auth: &str, payload: Value| {
        let (status, body) = request(
            &server,
            "POST",
            "/api/search",
            auth,
            Some(&payload.to_string()),
        );
        (status, json_body(&body), body)
    };

    let (status, parsed, body) = search(&alice, json!({"query": "needleworld"}));
    assert_eq!(status, 200, "{body}");
    let ws = parsed["workspace"].as_array().unwrap().clone();
    let paths: Vec<&str> = ws.iter().filter_map(|hit| hit["path"].as_str()).collect();
    assert!(paths.contains(&"notes.txt"), "{body}");
    assert!(paths.contains(&"sub/inner.txt"), "{body}");
    for skipped in ["binary.dat", "big.txt", "link.txt"] {
        assert!(
            !paths.contains(&skipped),
            "{skipped} must be skipped: {body}"
        );
    }
    let note_hits: Vec<_> = ws.iter().filter(|hit| hit["path"] == "notes.txt").collect();
    assert_eq!(note_hits.len(), 2, "{body}");
    assert_eq!(note_hits[0]["line"], 1, "{body}");
    assert!(
        note_hits[0]["snippet"]
            .as_str()
            .unwrap()
            .contains("NeedleWorld"),
        "{body}"
    );
    assert!(!body.contains("outside"), "symlink escape leaked: {body}");

    let chats = parsed["chats"].as_array().unwrap().clone();
    assert_eq!(chats.len(), 1, "{body}");
    assert_eq!(chats[0]["sessionId"], alice_session, "{body}");
    assert_eq!(chats[0]["role"], "user", "{body}");
    assert!(chats[0]["messageId"].is_number(), "{body}");
    assert!(!body.contains("bob needleworld secret"), "{body}");

    // Bob finds only his own chat; Alice's session never appears.
    let (status, parsed, body) =
        search(&bob, json!({"query": "needleworld", "sources": ["chats"]}));
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["workspace"], json!([]), "{body}");
    let chats = parsed["chats"].as_array().unwrap().clone();
    assert_eq!(chats.len(), 1, "{body}");
    assert_eq!(chats[0]["sessionId"], bob_session, "{body}");

    // Source filter empties the other group.
    let (status, parsed, body) = search(
        &alice,
        json!({"query": "needleworld", "sources": ["workspace"]}),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["chats"], json!([]), "{body}");

    // Limit truncates and says so.
    let (status, parsed, body) = search(&alice, json!({"query": "needleworld", "limit": 1}));
    assert_eq!(status, 200, "{body}");
    assert!(parsed["workspace"].as_array().unwrap().len() <= 1, "{body}");
    assert_eq!(parsed["truncated"], true, "{body}");

    // Validation.
    for payload in [
        json!({}),
        json!({"query": ""}),
        json!({"query": "   "}),
        json!({"query": "x".repeat(201)}),
        json!({"query": "needleworld", "sources": ["bogus"]}),
        json!({"query": "needleworld", "limit": 0}),
        json!({"query": "needleworld", "limit": "many"}),
    ] {
        let (status, _, body) = search(&alice, payload);
        assert_eq!(status, 400, "{body}");
    }
}

#[test]
fn job_lifecycle_events_are_owner_scoped_and_correlate_to_jobs() {
    let server = start(
        "job-events",
        json!({
            "provider": {"type": "fake", "script": [
                {"tool": "task", "args": {
                    "description": "inspect the workspace",
                    "prompt": "report what you see",
                    "agent": "build"
                }},
                {"content": "child answer 42"},
                {"content": "parent done"},
                {"content": "bob done"}
            ]}
        }),
    );
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let session = create_session(&server, &alice);
    send(&server, &alice, &session, "job-event-prompt-secret");

    // Real subagent path: the task tool creates the child session and job.
    let (status, body) = request(
        &server,
        "GET",
        &format!("/api/sessions/{session}/children"),
        &alice,
        None,
    );
    assert_eq!(status, 200, "{body}");
    let children = json_body(&body)["data"].as_array().unwrap().clone();
    let child = children[0]["id"].as_str().unwrap().to_string();

    // Real prompt automation run.
    let (status, body) = request(
        &server,
        "POST",
        "/api/automations",
        &alice,
        Some(
            &json!({
                "name": "reminder-job",
                "trigger": {"type": "at", "at": "2099-01-01T00:00:00Z"},
                "action": {"type": "prompt", "prompt": "automationpromptsecret"},
                "sessionId": session,
            })
            .to_string(),
        ),
    );
    assert_eq!(status, 201, "{body}");
    let prompt_automation = json_body(&body)["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        &server,
        "POST",
        &format!("/api/automations/{prompt_automation}/run"),
        &alice,
        None,
    );
    assert_eq!(status, 200, "{body}");

    // Real shell automation run (kind "shell").
    let (status, body) = request(
        &server,
        "POST",
        "/api/automations",
        &alice,
        Some(
            &json!({
                "name": "shell-job",
                "trigger": {"type": "at", "at": "2099-01-01T00:00:00Z"},
                "action": {"type": "shell", "command": "echo shell-marker"},
                "sessionId": session,
            })
            .to_string(),
        ),
    );
    assert_eq!(status, 201, "{body}");
    let shell_automation = json_body(&body)["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        &server,
        "POST",
        &format!("/api/automations/{shell_automation}/run"),
        &alice,
        None,
    );
    assert_eq!(status, 200, "{body}");

    // Actual Bob job for owner isolation.
    let bob_session = create_session(&server, &bob);
    send(&server, &bob, &bob_session, "bob-prompt-secret");

    let drain = |owner: &str| {
        let sub = server.app.events.subscribe(owner, Some(0));
        let mut out = Vec::new();
        while let Ok(event) = sub.rx.try_recv() {
            out.push(event.as_ref().clone());
        }
        out
    };
    let events = drain("alice");
    let job_events: Vec<&Value> = events
        .iter()
        .filter(|event| {
            event["type"]
                .as_str()
                .is_some_and(|ty| ty.starts_with("job."))
        })
        .collect();
    let text = serde_json::to_string(&job_events).unwrap();
    for secret in [
        "job-event-prompt-secret",
        "automationpromptsecret",
        "bob-prompt-secret",
    ] {
        assert!(!text.contains(secret), "job events leaked {secret}: {text}");
    }
    for event in &job_events {
        assert!(
            serde_json::to_vec(event).unwrap().len() <= 8192,
            "job event exceeds cap: {event}"
        );
        let data = &event["data"];
        for field in [
            "jobId",
            "kind",
            "sessionId",
            "label",
            "status",
            "startedAt",
            "endedAt",
        ] {
            assert!(data.get(field).is_some(), "missing {field}: {event}");
        }
    }

    let (status, body) = request(&server, "GET", "/api/jobs", &alice, None);
    assert_eq!(status, 200, "{body}");
    let jobs = json_body(&body)["data"].as_array().unwrap().clone();
    let find_job = |jobs: &[Value], kind: &str, label: &str| {
        jobs.iter()
            .find(|job| job["kind"] == kind && job["label"] == label)
            .unwrap_or_else(|| panic!("missing {kind}/{label} job: {body}"))
            .clone()
    };
    let turn = jobs
        .iter()
        .find(|job| job["kind"] == "turn")
        .unwrap()
        .clone();
    let subagent = find_job(&jobs, "subagent", "build");
    let automation = find_job(&jobs, "automation", "reminder-job");
    let shell = find_job(&jobs, "shell", "shell-job");
    assert_eq!(subagent["sessionId"], child.as_str());
    for job in [&turn, &subagent, &automation, &shell] {
        let job_id = job["id"].as_str().unwrap();
        let kind = job["kind"].as_str().unwrap();
        let session_id = job["sessionId"].as_str().unwrap();
        assert_eq!(job["status"], "finished", "{job}");
        assert!(
            job_events.iter().any(|event| event["type"] == "job.started"
                && event["data"]["jobId"] == job_id
                && event["data"]["kind"] == kind
                && event["data"]["sessionId"] == session_id
                && event["data"]["status"] == "running"
                && event["data"]["endedAt"].is_null()),
            "missing job.started for {job}: {text}"
        );
        assert!(
            job_events.iter().any(|event| event["type"] == "job.updated"
                && event["data"]["jobId"] == job_id
                && event["data"]["kind"] == kind
                && event["data"]["sessionId"] == session_id
                && event["data"]["status"] == "finished"
                && event["data"]["endedAt"].is_number()),
            "missing job.updated for {job}: {text}"
        );
        assert!(
            job_events
                .iter()
                .any(|event| event["type"] == "job.finished"
                    && event["data"]["jobId"] == job_id
                    && event["data"]["kind"] == kind
                    && event["data"]["sessionId"] == session_id
                    && event["data"]["status"] == "finished"
                    && event["data"]["endedAt"].is_number()),
            "missing job.finished for {job}: {text}"
        );
    }

    // Bob's stream carries only his own job lifecycle, with no Alice ids.
    let bob_events = drain("bob");
    let bob_job_events: Vec<&Value> = bob_events
        .iter()
        .filter(|event| {
            event["type"]
                .as_str()
                .is_some_and(|ty| ty.starts_with("job."))
        })
        .collect();
    assert_eq!(bob_job_events.len(), 3, "{bob_job_events:?}");
    let bob_text = serde_json::to_string(&bob_job_events).unwrap();
    for job in [&turn, &subagent, &automation, &shell] {
        let alice_job_id = job["id"].as_str().unwrap();
        assert!(!bob_text.contains(alice_job_id), "{bob_text}");
    }
    let (status, body) = request(&server, "GET", "/api/jobs", &bob, None);
    assert_eq!(status, 200, "{body}");
    let bob_jobs = json_body(&body)["data"].as_array().unwrap().clone();
    let bob_job = bob_jobs
        .iter()
        .find(|job| job["kind"] == "turn" && job["sessionId"] == bob_session.as_str())
        .unwrap_or_else(|| panic!("missing bob job: {body}"));
    let bob_job_id = bob_job["id"].as_str().unwrap();
    for ty in ["job.started", "job.updated", "job.finished"] {
        assert!(
            bob_job_events.iter().any(|event| event["type"] == ty
                && event["data"]["jobId"] == bob_job_id
                && event["data"]["sessionId"] == bob_session.as_str()),
            "missing {ty} for bob job: {bob_job_events:?}"
        );
    }
}
