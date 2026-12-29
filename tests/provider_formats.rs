//! Wire-format evidence for OpenAI Chat Completions, Anthropic Messages and
//! Jev (TypeSafe System One). Every case runs against a local TCP stub: no
//! credentials, no outbound network.

use hans::config::{validate_config, ProviderConfig};
use hans::provider::create_provider;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug)]
struct SeenRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Value,
}

struct Stub {
    url: String,
    seen: Arc<Mutex<Vec<SeenRequest>>>,
}

impl Stub {
    fn requests(&self) -> Vec<SeenRequest> {
        self.seen.lock().unwrap().clone()
    }
}

/// One-shot HTTP server that records method, path, headers and JSON body.
fn stub(status: u16, reply: &str) -> Stub {
    stub_many(status, reply, 1, &[])
}

/// HTTP stub serving `count` requests; `extra_headers` are added to every
/// response (for example `Retry-After`).
fn stub_many(status: u16, reply: &str, count: usize, extra_headers: &[(&str, &str)]) -> Stub {
    stub_many_with_stream(status, reply, count, extra_headers, None)
}

/// When configured, answer a streaming request with genuine SSE rather than
/// a non-streaming completion. The default continues to serve raw JSON.
#[rustfmt::skip]
fn stub_many_with_stream(status: u16, reply: &str, count: usize, extra_headers: &[(&str, &str)], stream_reply: Option<&str>) -> Stub {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (sink, reply) = (seen.clone(), reply.to_string());
    let stream_reply = stream_reply.map(str::to_string);
    let extra: Vec<(String, String)> = extra_headers.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect();
    std::thread::spawn(move || {
        for _ in 0..count {
            let Ok((mut stream, _)) = listener.accept() else { return };
            let (mut data, mut buffer) = (Vec::new(), [0u8; 4096]);
            let header_end = loop {
                let read = stream.read(&mut buffer).unwrap_or(0);
                if read == 0 { return; }
                data.extend_from_slice(&buffer[..read]);
                if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") { break at + 4; }
            };
            let header = String::from_utf8_lossy(&data[..header_end]).to_string();
            let mut lines = header.lines();
            let mut start = lines.next().unwrap_or("").split_whitespace();
            let (method, path) = (start.next().unwrap_or("").to_string(), start.next().unwrap_or("").to_string());
            let mut headers = BTreeMap::new();
            for line in lines {
                if let Some((name, value)) = line.split_once(':') { headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string()); }
            }
            let length = headers.get("content-length").and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
            while data.len() < header_end + length {
                let read = stream.read(&mut buffer).unwrap_or(0);
                if read == 0 { break; }
                data.extend_from_slice(&buffer[..read]);
            }
            let end = (header_end + length).min(data.len());
            let body = serde_json::from_slice(&data[header_end..end]).unwrap_or(Value::Null);
            let (response_type, reply) = match stream_reply.as_deref() {
                Some(sse) if body["stream"] == true => ("text/event-stream", sse),
                _ => ("application/json", reply.as_str()),
            };
            sink.lock().unwrap().push(SeenRequest { method, path, headers, body });
            let reason = if status == 200 { "OK" } else { "ERROR" };
            let mut response = format!("HTTP/1.1 {status} {reason}\r\ncontent-type: {response_type}\r\ncontent-length: {}\r\nconnection: close\r\n", reply.len());
            for (name, value) in &extra { response.push_str(&format!("{name}: {value}\r\n")); }
            response.push_str("\r\n");
            response.push_str(reply);
            let _ = stream.write_all(response.as_bytes());
        }
    });
    Stub { url, seen }
}

fn assert_hans_user_agent(request: &SeenRequest) {
    let agent = request
        .headers
        .get("user-agent")
        .map(String::as_str)
        .unwrap_or("");
    assert_eq!(agent, format!("hans/{}", env!("CARGO_PKG_VERSION")));
    assert!(agent.starts_with("hans/"), "not a Hans UA: {agent}");
    assert_eq!(agent, hans::USER_AGENT);
    assert!(!agent.contains("ureq/"), "HTTP library UA leaked: {agent}");
}

fn provider(kind: &str, url: &str) -> ProviderConfig {
    ProviderConfig {
        kind: kind.to_string(),
        base_url: Some(url.to_string()),
        api_key: Some("unit-test-key".to_string()),
        model: Some("unit-model".to_string()),
        temperature: 0.2,
        max_tokens: Some(256),
        timeout_ms: 2000,
        script: Vec::new(),
        questions: None,
        allowed_users: Vec::new(),
    }
}

fn tool(name: &str) -> Value {
    json!({"type": "function", "function": {
        "name": name, "description": "test tool",
        "parameters": {"type": "object", "properties": {}}}})
}

fn only(stub: &Stub) -> SeenRequest {
    let requests = stub.requests();
    assert_eq!(requests.len(), 1, "exactly one HTTP request expected");
    requests.into_iter().next().unwrap()
}

fn chat(
    config: &ProviderConfig,
    messages: &[Value],
    tools: &[Value],
) -> Result<hans::provider::ChatResponse, String> {
    create_provider(config).chat(messages, tools, &AtomicBool::new(false))
}

#[test]
fn case_openai_roundtrip_baseline() {
    let stub = stub(
        200,
        &json!({
            "choices": [{"message": {
                "role": "assistant",
                "content": "hello",
                "tool_calls": [{"id": "call_1", "type": "function",
                    "function": {"name": "shell", "arguments": "{\"command\":\"pwd\"}"}}]
            }}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 2}
        })
        .to_string(),
    );
    let response = chat(
        &provider("openai", &stub.url),
        &[json!({"role": "user", "content": "hi"})],
        &[tool("shell")],
    )
    .unwrap();
    let request = only(&stub);
    assert_hans_user_agent(&request);
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/chat/completions");
    assert_eq!(request.headers["authorization"], "Bearer unit-test-key");
    assert_eq!(request.headers["content-type"], "application/json");
    assert_eq!(request.body["model"], "unit-model");
    assert_eq!(request.body["temperature"], 0.2);
    assert_eq!(request.body["messages"][0]["content"], "hi");
    assert_eq!(request.body["tools"][0]["function"]["name"], "shell");
    assert_eq!(request.body["tool_choice"], "auto");
    assert_eq!(request.body["max_tokens"], 256);
    assert_eq!(response.content, "hello");
    assert_eq!(response.tool_calls[0].id, "call_1");
    assert_eq!(response.tool_calls[0].name, "shell");
    assert_eq!(response.tool_calls[0].arguments["command"], "pwd");
    assert_eq!(response.usage["prompt_tokens"], 3);
}

#[test]
fn case_anthropic_text_and_tool_use_roundtrip() {
    let stub = stub(
        200,
        &json!({
            "content": [
                {"type": "text", "text": "I will "},
                {"type": "text", "text": "run it"},
                {"type": "tool_use", "id": "tu_1", "name": "shell",
                 "input": {"command": "pwd"}}
            ],
            "usage": {"input_tokens": 5, "output_tokens": 7}
        })
        .to_string(),
    );
    let messages = [
        json!({"role": "system", "content": "be brief"}),
        json!({"role": "user", "content": "where am I?"}),
    ];
    let response = chat(
        &provider("anthropic", &stub.url),
        &messages,
        &[tool("shell")],
    )
    .unwrap();
    let request = only(&stub);
    assert_hans_user_agent(&request);
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/v1/messages");
    assert_eq!(request.headers["x-api-key"], "unit-test-key");
    assert_eq!(request.headers["anthropic-version"], "2023-06-01");
    assert_eq!(request.headers["content-type"], "application/json");
    assert!(!request.headers.contains_key("authorization"));
    assert_eq!(request.body["model"], "unit-model");
    assert_eq!(request.body["max_tokens"], 256);
    assert_eq!(request.body["system"], "be brief");
    assert_eq!(
        request.body["messages"][0]["content"][0]["text"],
        "where am I?"
    );
    assert_eq!(request.body["tools"][0]["name"], "shell");
    assert_eq!(request.body["tools"][0]["input_schema"]["type"], "object");
    assert!(request.body.get("tool_choice").is_none());
    assert_eq!(response.content, "I will run it");
    assert_eq!(response.tool_calls.len(), 1);
    assert_eq!(response.tool_calls[0].id, "tu_1");
    assert_eq!(response.tool_calls[0].name, "shell");
    assert_eq!(response.tool_calls[0].arguments["command"], "pwd");
    assert_eq!(response.usage["output_tokens"], 7);
}

#[test]
fn case_anthropic_tool_result_mapping() {
    let stub = stub(
        200,
        &json!({"content": [{"type": "text", "text": "done"}]}).to_string(),
    );
    let messages = [
        json!({
            "role": "assistant",
            "content": null,
            "tool_calls": [{"id": "tu_1", "type": "function",
                "function": {"name": "shell", "arguments": "{\"command\":\"pwd\"}"}}]
        }),
        json!({"role": "tool", "tool_call_id": "tu_1", "name": "shell", "content": "/tmp"}),
    ];
    let response = chat(
        &provider("anthropic", &stub.url),
        &messages,
        &[tool("shell")],
    )
    .unwrap();
    let request = only(&stub);
    assert_eq!(request.body["messages"][0]["role"], "assistant");
    assert_eq!(
        request.body["messages"][0]["content"][0]["type"],
        "tool_use"
    );
    assert_eq!(request.body["messages"][0]["content"][0]["id"], "tu_1");
    assert_eq!(
        request.body["messages"][0]["content"][0]["input"]["command"],
        "pwd"
    );
    assert_eq!(request.body["messages"][1]["role"], "user");
    assert_eq!(
        request.body["messages"][1]["content"][0]["type"],
        "tool_result"
    );
    assert_eq!(
        request.body["messages"][1]["content"][0]["tool_use_id"],
        "tu_1"
    );
    assert_eq!(request.body["messages"][1]["content"][0]["content"], "/tmp");
    assert_eq!(response.content, "done");
}

#[test]
fn case_jev_choice_renders_compact_json_without_tool_call() {
    let answer = json!({
        "type": "choice", "choice": "finish", "confidence": 0.9,
        "probabilities": {"finish": 0.9, "shell": 0.1}
    });
    let stub = stub(
        200,
        &json!({"answers": {"tool": answer.clone()}, "usage": {"tokens": 4}}).to_string(),
    );
    let response = chat(
        &provider("system-one", &stub.url),
        &[json!({"role": "user", "content": "decide"})],
        &[tool("shell")],
    )
    .unwrap();
    let request = only(&stub);
    assert_hans_user_agent(&request);
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/v1/systemone");
    assert_eq!(request.headers["authorization"], "Bearer unit-test-key");
    assert_eq!(request.headers["content-type"], "application/json");
    assert_eq!(request.body["model"], "unit-model");
    let state = request.body["state"].as_str().unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(state).unwrap()[0]["content"],
        "decide"
    );
    let questions = &request.body["questions"]["tool"];
    assert_eq!(questions["type"], "choice");
    assert_eq!(questions["criteria"]["shell"], Value::Null);
    assert_eq!(questions["criteria"].as_object().unwrap().len(), 1);
    assert_eq!(response.content, answer.to_string());
    assert!(response.tool_calls.is_empty());
    assert_eq!(response.usage["tokens"], 4);
}

#[test]
fn case_jev_alias_with_configured_question_selects_offered_tool() {
    let mut config = provider("jev", "");
    let stub = stub(
        200,
        &json!({"answers": {"tool": {"type": "choice", "choice": "write_file", "confidence": 0.8}}}).to_string(),
    );
    config.base_url = Some(stub.url.clone());
    config.questions = Some(json!({"tool": {"type": "choice", "criteria": {"write_file": null}}}));
    let response = chat(
        &config,
        &[json!({"role": "user", "content": "go"})],
        &[tool("write_file")],
    )
    .unwrap();
    let request = only(&stub);
    assert_eq!(request.path, "/v1/systemone");
    assert_eq!(request.body["questions"], config.questions.clone().unwrap());
    assert_eq!(
        request.body["questions"]["tool"]["criteria"],
        json!({"write_file": null})
    );
    assert_eq!(response.tool_calls.len(), 1);
    assert_eq!(response.tool_calls[0].name, "write_file");
    assert_eq!(response.tool_calls[0].arguments, json!({}));
    assert!(response.content.contains("\"choice\":\"write_file\""));
}

#[test]
fn case_jev_unknown_answer_type_is_rejected() {
    let stub = stub(
        200,
        &json!({"answers": {"tool": {"type": "wat"}}}).to_string(),
    );
    let error = chat(
        &provider("system-one", &stub.url),
        &[json!({"role": "user", "content": "x"})],
        &[],
    )
    .unwrap_err();
    assert!(error.contains("unsupported or missing type"), "{error}");
    assert!(error.contains("wat"), "{error}");
    assert!(!error.contains("unit-test-key"));
}

#[test]
fn case_jev_noul_score_and_box_answers_render_as_json() {
    for answer in [
        json!({"type": "noul"}),
        json!({"type": "score", "score": 0.75}),
        json!({"type": "box", "box": [1, 2, 3]}),
    ] {
        let stub = stub(
            200,
            &json!({"answers": {"topic": answer.clone()}}).to_string(),
        );
        let response = chat(
            &provider("system-one", &stub.url),
            &[json!({"role": "user", "content": "x"})],
            &[tool("shell")],
        )
        .unwrap();
        assert_eq!(response.content, answer.to_string());
        assert!(response.tool_calls.is_empty());
        assert_eq!(only(&stub).path, "/v1/systemone");
    }
}

/// Issue #146: the conversation id travels on chat turns only.
#[test]
fn chat_turns_carry_session_header_but_plain_chat_does_not() {
    let stream_reply = format!(
        "data: {}\n\ndata: [DONE]\n\n",
        json!({"choices":[{"delta":{"content":"ok"},"finish_reason":"stop"}]})
    );
    let stub = stub_many_with_stream(
        200,
        &json!({"choices": [{"message": {"content": "ok"}}]}).to_string(),
        5,
        &[],
        Some(&stream_reply),
    );
    let provider = create_provider(&provider("openai", &stub.url));
    let messages = [json!({"role": "user", "content": "hi"})];
    for key in ["session-a", "session-a", "session-b"] {
        let reply = provider
            .chat_for_session(
                key,
                "alice",
                &messages,
                &[],
                &AtomicBool::new(false),
                &mut |_| {},
            )
            .unwrap();
        assert_eq!(reply.content, "ok");
    }
    let plain = provider
        .chat(&messages, &[], &AtomicBool::new(false))
        .unwrap();
    assert_eq!(plain.content, "ok");
    let streamed = provider
        .chat_stream(&messages, &[], &AtomicBool::new(false), &mut |_| {})
        .unwrap();
    assert_eq!(streamed.content, "ok");
    let requests = stub.requests();
    assert_eq!(requests.len(), 5);
    let header = |index: usize| requests[index].headers.get("x-opencode-session").cloned();
    assert_eq!(header(0).as_deref(), Some("session-a"));
    assert_eq!(header(1).as_deref(), Some("session-a"));
    assert_eq!(header(2).as_deref(), Some("session-b"));
    assert_eq!(
        header(3),
        None,
        "decision/embedding-style chat stays exempt"
    );
    assert_eq!(
        header(4),
        None,
        "chat_stream without a session key stays exempt"
    );
    for (index, request) in requests.iter().enumerate() {
        assert_hans_user_agent(request);
        assert_eq!(request.body["stream"] == true, index != 3);
    }
}

#[test]
fn json_completion_without_sse_terminal_is_not_stream_success() {
    // A provider replying with non-stream JSON despite stream:true is not
    // supported by the stream adapter. Never treat it as empty success.
    let stub = stub(
        200,
        &json!({"choices":[{"message":{"content":"ok"}}]}).to_string(),
    );
    let provider = create_provider(&provider("openai", &stub.url));
    let result = provider.chat_stream(
        &[json!({"role": "user", "content": "hi"})],
        &[],
        &AtomicBool::new(false),
        &mut |_| {},
    );
    assert!(result.unwrap_err().contains("before completion"));
    assert_eq!(only(&stub).body["stream"], true);
}

/// Issue #146: the non-streaming decision fallback also carries the header
/// on session turns (and only there).
#[test]
fn jev_session_turn_carries_header_through_the_non_streaming_fallback() {
    let stub = stub(
        200,
        &json!({"answers": {"tool": {"type": "noul"}}}).to_string(),
    );
    let provider = create_provider(&provider("system-one", &stub.url));
    let response = provider
        .chat_for_session(
            "jev-session",
            "alice",
            &[json!({"role": "user", "content": "decide"})],
            &[],
            &AtomicBool::new(false),
            &mut |_| {},
        )
        .unwrap();
    assert_eq!(response.content, json!({"type": "noul"}).to_string());
    let request = only(&stub);
    assert_eq!(
        request
            .headers
            .get("x-opencode-session")
            .map(String::as_str),
        Some("jev-session")
    );
    assert_hans_user_agent(&request);
}

/// Issue #147: sanitized structured upstream failures.
#[test]
fn upstream_failures_keep_status_code_and_retry_after_without_body_text() {
    let marker = "UPSTREAM-BODY-MARKER";
    let messages = [json!({"role": "user", "content": "hi"})];
    let error_for = |status: u16, body: Value, retry: Option<&str>| {
        let extra: Vec<(&str, &str)> = retry
            .map(|value| vec![("retry-after", value)])
            .unwrap_or_default();
        let stub = stub_many(status, &body.to_string(), 1, &extra);
        chat(&provider("openai", &stub.url), &messages, &[]).unwrap_err()
    };
    let quota = error_for(
        429,
        json!({"error": {"code": "insufficient_quota", "message": marker}}),
        Some("7"),
    );
    assert!(quota.contains("HTTP 429"), "{quota}");
    assert!(quota.contains("code quota_exhausted"), "{quota}");
    assert!(quota.contains("retry-after 7s"), "{quota}");
    assert!(!quota.contains(marker), "{quota}");
    assert!(!quota.contains("unit-test-key"), "{quota}");

    let plain = error_for(429, json!({"error": {"message": marker}}), None);
    assert!(plain.contains("code rate_limited"), "{plain}");
    assert!(!plain.contains("insufficient_quota"), "{plain}");
    assert!(!plain.contains(marker), "{plain}");

    for status in [402u16, 403] {
        let error = error_for(
            status,
            json!({"error": {"code": "insufficient_quota"}}),
            None,
        );
        assert!(error.contains(&format!("HTTP {status}")), "{error}");
        assert!(error.contains("code quota_exhausted"), "{error}");
    }
    let payment = error_for(402, json!({"error": {"message": marker}}), None);
    assert!(payment.contains("code billing"), "{payment}");
}

fn base_config() -> Value {
    json!({
        "secret": "0123456789abcdef",
        "db": "/srv/hans/hans.db",
        "users": [{"username": "admin", "passwordHash": "scrypt$16384$abc$def"}],
        "sandbox": {"dataDir": "/srv/hans/sandboxes"}
    })
}

#[test]
#[rustfmt::skip]
fn case_validation_rejects_missing_credentials_and_misplaced_questions() {
    let mut value = base_config();
    value["provider"] = json!({"type":"anthropic","baseUrl":"http://127.0.0.1:1","model":"m"});
    let error = validate_config(&value,"test").unwrap_err();
    assert!(error.contains("apiKey") && !error.contains("unit-test-key"), "{error}");
    let mut value = base_config();
    value["provider"] = json!({"type":"system-one","baseUrl":"http://127.0.0.1:1","apiKey":"k"});
    assert!(validate_config(&value,"test").unwrap_err().contains("model"));
    let mut value = base_config();
    value["provider"] = json!({"type":"jev","baseUrl":"ftp://x","model":"m","apiKey":"k"});
    assert!(validate_config(&value,"test").unwrap_err().contains("http(s)"));
    let mut value = base_config();
    value["provider"] = json!({"type":"openai","baseUrl":"http://127.0.0.1:1","model":"m","apiKey":"k","questions":{}});
    assert!(validate_config(&value,"test").unwrap_err().contains("only supported"));
    let mut value = base_config();
    value["provider"] = json!({"type":"system-one","baseUrl":"http://127.0.0.1:1","model":"m","apiKey":"k",
        "questions":{"tool":{"type":"choice","criteria":{"shell":null}}}});
    let config = validate_config(&value,"test").unwrap();
    assert_eq!(config.provider.questions.unwrap()["tool"]["type"], "choice");
}

#[test]
fn case_http_error_surfaces_status_without_leaking_key() {
    let stub = stub(
        401,
        &json!({"error": "denied for unit-test-key"}).to_string(),
    );
    let error = chat(
        &provider("anthropic", &stub.url),
        &[json!({"role": "user", "content": "hi"})],
        &[],
    )
    .unwrap_err();
    assert!(error.contains("HTTP 401"), "{error}");
    assert!(!error.contains("denied"), "{error}");
    assert!(!error.contains("[redacted]"), "{error}");
    assert!(!error.contains("unit-test-key"), "{error}");
    assert_eq!(only(&stub).path, "/v1/messages");
}
