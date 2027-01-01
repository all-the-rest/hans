//! Issue #22, Milestone 2: schema, admin allowlist and revisioned documents.
//! Fixtures are local: fake provider script, no credentials or network.

use base64::Engine;
use hans::agents::find;
use hans::auth::hash_password;
use hans::config::{validate_config, Config};
use hans::db::now_ms;
use hans::http::{bind, serve_listener, App};
use hans::tools::{tool_definitions, tool_definitions_for_agent, APP_TOOL_NAMES};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use ui_blocks::apps::{
    find_bundle, valid_sha256, valid_version, validate_applet_metadata, AppBundle,
};
use ui_blocks::diff::line_diff;

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn config(dir: &Path, script: Value, bundles: Value) -> Config {
    validate_config(
        &json!({
            "secret": "0123456789abcdef0123456789abcdef",
            "host": "127.0.0.1",
            "db": dir.join("hans.db"),
            "users": [
                {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"},
                {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}
            ],
            "sandbox": {
                "runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 24000,
                "commandTimeoutMs": 10_000, "codeTimeoutMs": 5_000
            },
            "provider": {"type": "fake", "script": script},
            "agent": {"maxSteps": 8, "historyMessages": 20},
            "web": {"appBundles": bundles}
        }),
        "apps-m2-test",
    )
    .unwrap()
}

fn start(name: &str, script: Value, bundles: Value) -> TestServer {
    let dir = std::env::temp_dir().join(format!(
        "hans-apps-m2-{name}-{}-{}",
        std::process::id(),
        now_ms()
    ));
    let app = App::create(config(&dir, script, bundles), &mut |_| {}).unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || serve_listener(app, listener, flag));
    TestServer { port, shutdown }
}

fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

fn request(port: u16, method: &str, path: &str, auth: &str, body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let body = body.unwrap_or("");
    let raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(raw.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (
        status,
        text.split_once("\r\n\r\n")
            .map(|(_, body)| body.to_string())
            .unwrap_or(text),
    )
}

fn json_body(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

fn events(body: &str) -> Vec<Value> {
    body.lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn session(server: &TestServer, auth: &str, title: &str) -> String {
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        auth,
        Some(&json!({"title": title}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    json_body(&body)["id"].as_str().unwrap().to_string()
}

fn send(server: &TestServer, auth: &str, id: &str, content: &str) -> String {
    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/messages"),
        auth,
        Some(&json!({"content": content}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    body
}

#[test]
fn pinned_metadata_is_strict_and_https_only() {
    let hash = "a".repeat(64);
    assert!(valid_version("v1.2.3"));
    assert!(!valid_version(""));
    assert!(!valid_version(&"x".repeat(65)));
    assert!(valid_sha256(&hash));
    assert!(
        !valid_sha256(&"A".repeat(64)),
        "uppercase is not a canonical hash"
    );
    assert!(!valid_sha256(&"z".repeat(64)), "non-hex is rejected");
    assert!(validate_applet_metadata(Some("v1"), Some(&hash), "https://x.test").is_ok());
    assert!(validate_applet_metadata(Some("v1"), Some(&hash), "http://x.test").is_err());
    assert!(validate_applet_metadata(None, None, "http://x.test").is_ok());
    assert!(
        ui_blocks::parse_blocks(&json!([{"kind":"applet","title":"x",
            "src":"http://x.test","sha256":hash}]))
        .is_err()
    );

    let allowed = vec![AppBundle {
        src: "https://x.test".into(),
        version: "v1".into(),
        sha256: hash.clone(),
    }];
    assert!(find_bundle(&allowed, "https://x.test", "v1", &hash).is_some());
    assert!(find_bundle(&allowed, "https://x.test", "v2", &hash).is_none());
    assert!(find_bundle(&allowed, "http://x.test", "v1", &hash).is_none());
}

#[test]
fn app_bundle_tool_requires_an_exact_allowlist_match() {
    let hash = "a".repeat(64);
    let bundles =
        json!([{"src":"https://cdn.example.test/app.js","version":"v1.2.3","sha256":hash}]);
    let script = json!([
        {"tool":"app_bundle","args":{"src":"https://cdn.example.test/app.js","version":"v1.2.3","sha256":"b".repeat(64)}},
        {"tool":"app_bundle","args":{"src":"http://cdn.example.test/app.js","version":"v1.2.3","sha256":hash}},
        {"tool":"app_bundle","args":{"src":"https://cdn.example.test/app.js","version":"v1.2.3","sha256":hash,"title":"Demo","height":320}},
        {"content":"done"}
    ]);
    let server = start("bundle", script, bundles);
    let alice = basic("alice", "alice-password");
    let id = session(&server, &alice, "bundle run");
    let body = send(&server, &alice, &id, "show it");
    let results: Vec<Value> = events(&body)
        .into_iter()
        .filter(|event| event["type"] == "tool_result")
        .collect();
    assert_eq!(results.len(), 3, "{results:?}");
    assert_eq!(results[0]["ok"], false);
    assert!(results[0]["output"]
        .as_str()
        .unwrap()
        .contains("not allowlisted"));
    assert_eq!(results[1]["ok"], false);
    assert!(results[1]["output"].as_str().unwrap().contains("https"));
    assert_eq!(results[2]["ok"], true, "{results:?}");

    let ui = events(&body)
        .into_iter()
        .find(|event| event["type"] == "ui")
        .expect("the matching call emits a ui message");
    let block = &ui["message"]["blocks"][0];
    assert_eq!(block["kind"], "applet");
    assert_eq!(block["src"], "https://cdn.example.test/app.js");
    assert_eq!(block["version"], "v1.2.3");
    assert_eq!(block["sha256"], hash);
    assert_eq!(block["title"], "Demo");
    assert_eq!(block["height"], 320);

    // No configured entry: every URL fails closed, including a plausible one.
    let empty = start(
        "bundle-empty",
        json!([{"tool":"app_bundle","args":{
            "src":"https://cdn.example.test/app.js","version":"v1.2.3","sha256":"a".repeat(64)}}]),
        json!([]),
    );
    let id = session(&empty, &alice, "empty allowlist");
    let body = send(&empty, &alice, &id, "try anyway");
    let result = events(&body)
        .into_iter()
        .find(|event| event["type"] == "tool_result")
        .unwrap();
    assert_eq!(result["ok"], false);
    assert!(result["output"]
        .as_str()
        .unwrap()
        .contains("not allowlisted"));
}

#[test]
fn document_revisions_count_prior_messages_per_session_and_owner() {
    let script = json!([
        {"tool":"document","args":{"id":"note","title":"Note","content":"v1"}},
        {"tool":"document","args":{"id":"note","title":"Note","content":"v2"}},
        {"tool":"document","args":{"id":"other","title":"Other","content":"x"}},
        {"content":"alice done"},
        {"tool":"document","args":{"id":"note","title":"Note","content":"bob"}},
        {"content":"bob done"}
    ]);
    let server = start("document", script, json!([]));
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let alice_id = session(&server, &alice, "notes");
    let body = send(&server, &alice, &alice_id, "write notes");
    let emitted: Vec<Value> = events(&body)
        .into_iter()
        .filter(|event| event["type"] == "ui")
        .map(|event| event["message"]["blocks"][0].clone())
        .collect();
    assert_eq!(emitted.len(), 3, "{emitted:?}");
    let revisions: Vec<u64> = emitted
        .iter()
        .map(|block| block["revision"].as_u64().unwrap())
        .collect();
    assert_eq!(
        revisions,
        vec![1, 2, 1],
        "per-document, per-session revisions"
    );
    assert!(emitted.iter().all(|block| block["kind"] == "document"));

    let (status, body) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{alice_id}"),
        &alice,
        None,
    );
    assert_eq!(status, 200, "{body}");
    let messages = json_body(&body)["messages"].as_array().unwrap().clone();
    let documents: Vec<Value> = messages
        .iter()
        .filter_map(|message| {
            message["blocks"][0]
                .as_object()
                .filter(|block| block["kind"] == "document")
                .cloned()
        })
        .map(Value::Object)
        .collect();
    assert_eq!(documents.len(), 3, "each revision is its own ui message");

    let bob_id = session(&server, &bob, "bob notes");
    let body = send(&server, &bob, &bob_id, "my own note");
    let block = events(&body)
        .into_iter()
        .find(|event| event["type"] == "ui")
        .expect("bob gets his own document")["message"]["blocks"][0]
        .clone();
    assert_eq!(block["revision"], 1, "bob starts at revision 1");
    assert_eq!(block["content"], "bob");
    let (status, _) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{alice_id}"),
        &bob,
        None,
    );
    assert_eq!(status, 404, "bob cannot read alice's document revisions");
}

#[test]
fn line_diff_shows_changes_with_three_context_lines() {
    let old = "a\nb\nc\nd\ne\nf\ng\nh\ni";
    let new = "a\nb\nc\nD\nd\ne\nf\ng\nh\ni";
    assert_eq!(
        line_diff(old, new),
        "@@ -1,6 +1,7 @@\n a\n b\n c\n+D\n d\n e\n f\n"
    );
    assert_eq!(line_diff(old, old), "");
    assert_eq!(line_diff("", "x"), "@@ -0,0 +1,1 @@\n+x\n");
    assert_eq!(line_diff("x\ny\n", ""), "@@ -1,2 +0,0 @@\n-x\n-y\n");
    assert_eq!(line_diff(old, new), line_diff(old, new), "deterministic");
}

#[test]
fn app_tools_are_offered_to_general_and_build_but_not_plan() {
    assert_eq!(
        tool_definitions().len(),
        14,
        "10 original schemas plus 2 app tools plus question plus mcp_config_propose"
    );
    for id in ["general", "build"] {
        let spec = find(id).unwrap();
        let names: Vec<String> = tool_definitions_for_agent(spec, false)
            .into_iter()
            .filter_map(|tool| tool["function"]["name"].as_str().map(str::to_string))
            .collect();
        assert_eq!(names.len(), 14, "{id} sees every schema");
        for name in APP_TOOL_NAMES {
            assert_eq!(names.iter().filter(|offered| *offered == *name).count(), 1);
        }
    }
    let plan = find("plan").unwrap();
    let names: Vec<String> = tool_definitions_for_agent(plan, false)
        .into_iter()
        .filter_map(|tool| tool["function"]["name"].as_str().map(str::to_string))
        .collect();
    assert_eq!(names, vec!["read_file", "glob", "grep", "list_files"]);
    assert!(names
        .iter()
        .all(|name| !APP_TOOL_NAMES.contains(&name.as_str())));
}

#[test]
fn explicit_document_publication_is_a_persisted_owned_download() {
    let content = "Grüße — synthetic published text\n";
    let script = json!([
        {"tool":"document","args":{"id":"note","title":"Note","content":"not published"}},
        {"tool":"document","args":{"id":"note","title":"Note","content":content,"publish":true}},
        {"content":"done"}
    ]);
    let server = start("generated-text", script, json!([]));
    let owner = basic("alice", "alice-password");
    let id = session(&server, &owner, "published document");
    let body = send(&server, &owner, &id, "fixture document");
    let results: Vec<_> = events(&body)
        .into_iter()
        .filter(|event| event["type"] == "tool_result")
        .collect();
    assert_eq!(results.len(), 2);
    assert!(results[0]["message"]["metadata"]["generatedOutput"].is_null());
    let published = &results[1]["message"]["metadata"]["generatedOutput"];
    assert_eq!(results[1]["ok"], true);
    assert_eq!(published["mime"], "text/plain");
    assert_eq!(published["byteLength"], content.len());
    assert_eq!(published["displayName"], "document-r2.txt");
    let asset = published["id"].as_str().unwrap();
    let route = format!("/api/sessions/{id}/assets/{asset}/content");
    let (status, downloaded) = request(server.port, "GET", &route, &owner, None);
    assert_eq!(status, 200);
    assert_eq!(downloaded.as_bytes(), content.as_bytes());

    let (status, stored) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}"),
        &owner,
        None,
    );
    assert_eq!(status, 200);
    assert!(json_body(&stored)["messages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|message| message["id"] == results[1]["message"]["id"]
            && message["metadata"]["generatedOutput"] == *published));
    let (status, list) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}/assets"),
        &owner,
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(
        json_body(&list)["data"],
        json!([]),
        "generated files aren't selectable originals"
    );
    let (status, _) = request(
        server.port,
        "DELETE",
        &format!("/api/sessions/{id}/assets/{asset}"),
        &owner,
        None,
    );
    assert_eq!(status, 200);
    let (status, _) = request(server.port, "GET", &route, &owner, None);
    assert_eq!(status, 404);
}
