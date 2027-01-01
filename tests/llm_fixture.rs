//! Opt-in cross-process contract against the real, published digest-pinned llm-fixture image.
//! Normal unit tests do not need Docker, Google accounts, or provider keys.

use base64::Engine;
use hans::auth::hash_password;
use hans::config::{validate_config, ProviderConfig};
use hans::http::{bind, serve_listener, App};
use hans::provider::{create_provider, DeltaKind, Provider, ProviderDelta};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn fixture_url(kind: &str) -> &'static str {
    match kind {
        "openai" => "http://fixture-openai:8080",
        "anthropic" => "http://fixture-anthropic:8080",
        _ => panic!("not a synthetic fixture"),
    }
}

fn base_url(kind: &str) -> String {
    if kind == "openai" {
        format!("{}/v1", fixture_url(kind))
    } else {
        fixture_url(kind).into()
    }
}

fn ready(kind: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(1))
        .build();
    while Instant::now() < deadline {
        if let Ok(res) = agent.get(&format!("{}/readyz", fixture_url(kind))).call() {
            if res.status() == 200 {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    panic!("fixture was not ready: {kind}");
}

fn config(kind: &str) -> ProviderConfig {
    ProviderConfig {
        kind: kind.into(),
        base_url: Some(base_url(kind)),
        api_key: Some("fixture-only".into()),
        model: Some("fixture".into()),
        temperature: 0.0,
        max_tokens: Some(256),
        timeout_ms: 5000,
        script: Vec::new(),
        questions: None,
        allowed_users: Vec::new(),
    }
}

fn user(text: &str) -> Value {
    json!({"role":"user","content":text})
}

fn lookup_tool() -> Value {
    json!({"type":"function","function":{
        "name":"lookup","description":"synthetic only",
        "parameters":{"type":"object","properties":{"value":{"type":"integer"}}}
    }})
}

fn usage_key(kind: &str, input: bool) -> &'static str {
    match (kind, input) {
        ("openai", true) => "prompt_tokens",
        ("openai", false) => "completion_tokens",
        ("anthropic", true) => "input_tokens",
        ("anthropic", false) => "output_tokens",
        _ => unreachable!(),
    }
}

fn adapter_roundtrip(kind: &str, provider: &dyn Provider) {
    let cancel = AtomicBool::new(false);
    let response = provider
        .chat(&[user("synthetic JSON")], &[], &cancel)
        .unwrap();
    assert_eq!(response.content, "json answer");
    assert_eq!(response.usage[usage_key(kind, true)], 4);
    assert_eq!(response.usage[usage_key(kind, false)], 3);

    let mut deltas: Vec<ProviderDelta> = Vec::new();
    let tools = [lookup_tool()];
    let response = provider
        .chat_stream(&[user("synthetic tool")], &tools, &cancel, &mut |delta| {
            deltas.push(delta.clone())
        })
        .unwrap();
    assert_eq!(response.content, "checking");
    assert_eq!(response.tool_calls.len(), 1);
    let call = &response.tool_calls[0];
    assert_eq!(call.id, "fixture_lookup");
    assert_eq!(call.name, "lookup");
    assert_eq!(call.arguments, json!({"value":7}));
    assert_eq!(response.usage[usage_key(kind, true)], 5);
    assert_eq!(response.usage[usage_key(kind, false)], 4);
    let tool_args: String = deltas
        .iter()
        .filter(|d| d.kind == DeltaKind::ToolArgs)
        .map(|d| d.text.as_str())
        .collect();
    assert_eq!(tool_args, "{\"value\":7}");
    let result = provider
        .chat(
            &[
                json!({"role":"assistant","content":null,"tool_calls":[
                    {"id":call.id,"type":"function","function":{
                        "name":call.name,"arguments":call.arguments.to_string()}}
                ]}),
                json!({"role":"tool","tool_call_id":call.id,"name":call.name,"content":"synthetic"}),
            ],
            &tools,
            &cancel,
        )
        .unwrap();
    assert_eq!(result.content, "synthetic lookup result");
}

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn start_http(kind: &str) -> TestServer {
    start_http_with_history(kind, 40)
}

fn start_http_with_history(kind: &str, history: u32) -> TestServer {
    let dir = std::env::temp_dir().join(format!(
        "hans-llm-fixture-{kind}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ));
    let settings = json!({
        "secret":"0123456789abcdef0123456789abcdef",
        "host":"127.0.0.1",
        "port":8787,
        "db":dir.join("hans.db"),
        "users":[{"username":"fixture-user",
                  "passwordHash":hash_password("fixture-password").unwrap(),"role":"admin"}],
        "sandbox":{"runtime":"local","dataDir":dir.join("sandbox")},
        "providers":{"fixture":{"type":kind,"baseUrl":base_url(kind),
                        "apiKey":"fixture-only","model":"fixture","timeoutMs":5000}},
        "models":[{"id":"fixture-model","provider":"fixture","label":"Synthetic only","inputModalities":["text","image"]}],
        // The asset scenario makes exactly eleven authenticated local requests.
        // Keep the normal production default untouched; this fixture tests provider wire behavior.
        "limits":{"loginPerMinute":11},
        "agent":{"maxSteps":3,"historyMessages":history,"promptProfile":{
            "base":{"mode":"replace","text":"You are FixtureChat."},
            "append":[{"id":"fixture.presentation","text":"Output plain synthetic text."}]
        }}
    });
    let config = validate_config(&settings, "llm-fixture-test").unwrap();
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

fn api(server: &TestServer, method: &str, path: &str, body: Option<Value>) -> String {
    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("fixture-user:fixture-password")
    );
    let client = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(20))
        .build();
    let request = client
        .request(method, &format!("http://127.0.0.1:{}{path}", server.port))
        .set("Authorization", &auth);
    let response = if let Some(body) = body {
        request
            .set("Content-Type", "application/json")
            .send_string(&body.to_string())
    } else {
        request.call()
    };
    response.unwrap().into_string().unwrap()
}

fn session_tool_loop(kind: &str) {
    let server = start_http(kind);
    let created: Value = serde_json::from_str(&api(
        &server,
        "POST",
        "/api/sessions",
        Some(json!({"title":"synthetic","agent":"general"})),
    ))
    .unwrap();
    let id = created["id"].as_str().unwrap();
    let path = format!("/api/sessions/{id}");
    let wire = api(
        &server,
        "POST",
        &format!("{path}/messages"),
        Some(json!({"content":"synthetic session loop"})),
    );
    let events: Vec<Value> = wire
        .lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    assert!(events.iter().any(|e| e["type"] == "done"), "{events:?}");
    assert!(
        events.iter().any(|e| e["type"] == "text_delta"),
        "{events:?}"
    );
    let detail: Value = serde_json::from_str(&api(&server, "GET", &path, None)).unwrap();
    let rows = detail["messages"].as_array().unwrap();
    let tool = rows
        .iter()
        .find(|row| row["role"] == "tool")
        .expect("actual Hans tool result persisted");
    assert!(tool["content"]
        .as_str()
        .unwrap()
        .contains("fixture-code-result"));
    let assistant = rows
        .iter()
        .rev()
        .find(|row| row["role"] == "assistant")
        .unwrap();
    assert_eq!(assistant["content"], "fixture session complete");
    assert_eq!(assistant["usage"]["inputTokens"], 8);
    assert_eq!(assistant["usage"]["outputTokens"], 2);
}

fn upload_fixture_asset(
    server: &TestServer,
    session: &str,
    reference: &str,
    name: &str,
    bytes: &[u8],
) -> String {
    let uploads = format!("/api/sessions/{session}/assets/uploads");
    let begun:Value=serde_json::from_str(&api(server,"POST",&uploads,Some(json!({"operationRef":reference,"issuedAt":hans::db::now_ms(),"displayName":name,"byteLength":bytes.len()})))).unwrap();
    let receipt = begun["id"].as_str().unwrap();
    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("fixture-user:fixture-password")
    );
    let body = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(20))
        .build()
        .post(&format!(
            "http://127.0.0.1:{}{uploads}/{receipt}/content",
            server.port
        ))
        .set("Authorization", &auth)
        .set("Content-Type", "application/octet-stream")
        .send_bytes(bytes)
        .unwrap()
        .into_string()
        .unwrap();
    serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn session_asset_turns(kind: &str) {
    use image::{codecs::png::PngEncoder, ExtendedColorType, ImageEncoder};
    let server = start_http(kind);
    let created: Value = serde_json::from_str(&api(
        &server,
        "POST",
        "/api/sessions",
        Some(json!({"title":"Synthetic asset fixture"})),
    ))
    .unwrap();
    let session = created["id"].as_str().unwrap();
    let path = format!("/api/sessions/{session}");
    let notes = upload_fixture_asset(
        &server,
        session,
        "11111111111111111111111111111111",
        "fixture.txt",
        b"ordinary retained document",
    );
    let mut image = Vec::new();
    PngEncoder::new(&mut image)
        .write_image(&[50; 16], 2, 2, ExtendedColorType::Rgba8)
        .unwrap();
    let selected = upload_fixture_asset(
        &server,
        session,
        "22222222222222222222222222222222",
        "fixture.png",
        &image,
    );
    for (body, answer) in [
        (
            json!({"content":"synthetic asset turn","assets":[{"id":notes},{"id":selected}]}),
            "fixture file only",
        ),
        (
            json!({"content":"synthetic asset turn","assets":[{"id":notes},{"id":selected,"mode":"vision"}]}),
            "fixture selected image",
        ),
        (
            json!({"content":"synthetic asset turn"}),
            "fixture unselected follow-up",
        ),
    ] {
        let wire = api(&server, "POST", &format!("{path}/messages"), Some(body));
        let events: Vec<Value> = wire
            .lines()
            .filter_map(|line| line.strip_prefix("data: "))
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        assert!(events.iter().any(|event| event["type"] == "done"));
        // The real server persists each synthetic answer when the exact wire
        // pointer values in the digest-pinned fixture match.
        let detail: Value = serde_json::from_str(&api(&server, "GET", &path, None)).unwrap();
        let rows = detail["messages"].as_array().unwrap();
        assert_eq!(
            rows.iter()
                .rev()
                .find(|row| row["role"] == "assistant")
                .unwrap()["content"],
            answer
        );
        assert!(!detail.to_string().contains("base64"));
    }
}

fn session_compaction(kind: &str) {
    let server = start_http_with_history(kind, 2);
    let created: Value = serde_json::from_str(&api(
        &server,
        "POST",
        "/api/sessions",
        Some(json!({"title":"Synthetic compaction"})),
    ))
    .unwrap();
    let id = created["id"].as_str().unwrap();
    let path = format!("/api/sessions/{id}");
    let messages_path = format!("{path}/messages");
    for (prompt, answer) in [
        ("fixture compact one", "fixture first answer"),
        ("fixture compact two", "fixture second answer"),
    ] {
        let wire = api(
            &server,
            "POST",
            &messages_path,
            Some(json!({"content":prompt})),
        );
        assert!(wire.contains(answer), "{wire}");
    }
    let before: Value = serde_json::from_str(&api(&server, "GET", &path, None)).unwrap();
    let rows = before["messages"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    let compact_path = format!("{path}/compact");
    let request = json!({"reason":"manual", "idempotencyKey":"fixture-compact"});
    let compacted: Value =
        serde_json::from_str(&api(&server, "POST", &compact_path, Some(request.clone()))).unwrap();
    assert_eq!(compacted["status"], "compacted");
    assert_eq!(compacted["summary"], "fixture conversation summary");
    assert_eq!(compacted["uptoMessageId"], rows[1]["id"]);
    assert_eq!(compacted["coverageVerified"], true);
    let again: Value =
        serde_json::from_str(&api(&server, "POST", &compact_path, Some(request))).unwrap();
    assert_eq!(again, compacted);
    let context: Value =
        serde_json::from_str(&api(&server, "GET", &format!("{path}/context"), None)).unwrap();
    assert_eq!(context["compaction"]["id"], compacted["id"]);
    let wire = api(
        &server,
        "POST",
        &messages_path,
        Some(json!({"content":"fixture compact followup"})),
    );
    assert!(wire.contains("fixture compact final"), "{wire}");
    let after: Value = serde_json::from_str(&api(&server, "GET", &path, None)).unwrap();
    let after_rows = after["messages"].as_array().unwrap();
    assert_eq!(after_rows.len(), 6);
    assert_eq!(&after_rows[..4], rows.as_slice());
    assert_eq!(after_rows[5]["content"], "fixture compact final");
}

fn session_interrupted_text(kind: &str) {
    let server = start_http(kind);
    let created: Value = serde_json::from_str(&api(
        &server,
        "POST",
        "/api/sessions",
        Some(json!({"title":"Synthetic interrupted text"})),
    ))
    .unwrap();
    let id = created["id"].as_str().unwrap();
    let path = format!("/api/sessions/{id}");
    let messages_path = format!("{path}/messages");
    let wire = api(
        &server,
        "POST",
        &messages_path,
        Some(json!({"content":"fixture incomplete text"})),
    );
    assert!(wire.contains("error"), "{wire}");
    let before: Value = serde_json::from_str(&api(&server, "GET", &path, None)).unwrap();
    let rows = before["messages"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["role"], "user");
    assert_eq!(rows[0]["content"], "fixture incomplete text");

    // This is a new, explicit user message, not automatic replay of the failed turn.
    let wire = api(
        &server,
        "POST",
        &messages_path,
        Some(json!({"content":"fixture next message"})),
    );
    assert!(wire.contains("fixture next answer"), "{wire}");
    let after: Value = serde_json::from_str(&api(&server, "GET", &path, None)).unwrap();
    let rows = after["messages"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["content"], "fixture incomplete text");
    assert_eq!(rows[1]["content"], "fixture next message");
    assert_eq!(rows[2]["role"], "assistant");
    assert_eq!(rows[2]["content"], "fixture next answer");
}

fn adapter_faults(provider: &dyn Provider) {
    let cancel = AtomicBool::new(false);
    let tools = [lookup_tool()];
    let error = provider
        .chat_stream(&[user("synthetic truncated")], &tools, &cancel, &mut |_| {})
        .unwrap_err();
    assert!(error.contains("before completion"), "{error}");
    let error = provider
        .chat_stream(&[user("synthetic throttled")], &[], &cancel, &mut |_| {})
        .unwrap_err();
    assert!(error.contains("429"), "{error}");
    assert!(error.contains("retry"), "{error}");
    assert!(!error.contains("fixture-only"), "{error}");
}

#[test]
#[ignore = "requires two isolated fixture services; run the container-contract workflow"]
fn actual_hans_adapters_and_session_tool_loop() {
    for kind in ["openai", "anthropic"] {
        ready(kind);
        let provider = create_provider(&config(kind));
        adapter_roundtrip(kind, provider.as_ref());
        session_tool_loop(kind);
        adapter_faults(provider.as_ref());
        session_asset_turns(kind);
        session_compaction(kind);
        session_interrupted_text(kind);
        let res = ureq::get(&format!("{}/_fixture/state", fixture_url(kind)))
            .call()
            .unwrap()
            .into_string()
            .unwrap();
        let state: Value = serde_json::from_str(&res).unwrap();
        assert_eq!(state, json!({"consumed":16,"remaining":0,"mismatches":0}));
        eprintln!("{kind}: all sixteen synthetic requests consumed");
    }
}
