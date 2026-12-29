//! Wave 1: streaming provider deltas (OpenAI/Anthropic/Fake) and the
//! multi-model session API (issues #52/#53, usage part of #54).

use base64::Engine;
use hans::auth::hash_password;
use hans::config::{validate_config, Config, ProviderConfig};
use hans::http::{bind, serve_listener, App};
use hans::provider::{create_provider, ChatResponse, DeltaKind, Provider, ProviderDelta};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ---------- SSE stub provider ----------

struct Stub {
    url: String,
    requests: Arc<Mutex<Vec<Value>>>,
    agents: Arc<Mutex<Vec<String>>>,
}

fn sse_stub(frames: Vec<String>, delay_after_first: Option<Duration>) -> Stub {
    sse_stub_with(200, frames, delay_after_first, &[], None)
}

fn sse_stub_with(
    status: u16,
    frames: Vec<String>,
    delay_after_first: Option<Duration>,
    extra_headers: &[(&str, &str)],
    stall_body: Option<Duration>,
) -> Stub {
    sse_stub_with_gate(
        status,
        frames,
        delay_after_first,
        extra_headers,
        stall_body,
        None,
    )
}

/// Test-only deterministic barrier: hold the remaining frames after a known
/// number of emitted SSE frames until the client actually interrupts the turn.
fn sse_stub_with_gate(
    status: u16,
    frames: Vec<String>,
    delay_after_first: Option<Duration>,
    extra_headers: &[(&str, &str)],
    stall_body: Option<Duration>,
    hold: Option<(usize, std::sync::mpsc::Receiver<()>)>,
) -> Stub {
    let extra: Vec<(String, String)> = extra_headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let sink = requests.clone();
    let agents = Arc::new(Mutex::new(Vec::new()));
    let agent_sink = agents.clone();
    std::thread::spawn(move || {
        for (index, stream) in listener.incoming().enumerate() {
            let Ok(stream) = stream else { continue };
            let mut stream = stream;
            let (mut data, mut buffer) = (Vec::new(), [0u8; 4096]);
            let header_end = loop {
                let count = stream.read(&mut buffer).unwrap_or(0);
                if count == 0 {
                    break None;
                }
                data.extend_from_slice(&buffer[..count]);
                if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(at + 4);
                }
            };
            let Some(header_end) = header_end else {
                continue;
            };
            let header = String::from_utf8_lossy(&data[..header_end]).into_owned();
            let agent = header
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.trim()
                        .eq_ignore_ascii_case("user-agent")
                        .then(|| value.trim().to_string())
                })
                .unwrap_or_default();
            agent_sink.lock().unwrap().push(agent);
            let length = header
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                })
                .unwrap_or(0);
            while data.len() < header_end + length {
                let count = stream.read(&mut buffer).unwrap_or(0);
                if count == 0 {
                    break;
                }
                data.extend_from_slice(&buffer[..count]);
            }
            let end = (header_end + length).min(data.len());
            sink.lock()
                .unwrap()
                .push(serde_json::from_slice(&data[header_end..end]).unwrap_or(Value::Null));
            let body = frames.join("");
            let reason = if status == 200 { "OK" } else { "ERROR" };
            let mut response = format!(
                "HTTP/1.1 {status} {reason}\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n",
                body.len()
            );
            for (name, value) in &extra {
                response.push_str(&format!("{name}: {value}\r\n"));
            }
            response.push_str("\r\n");
            response.push_str(&body);
            if let Some(stall) = stall_body {
                // Send complete headers plus one body byte, then stall: the
                // error-body reader must stop on its deadline or cancellation.
                let split = response
                    .find("\r\n\r\n")
                    .map(|at| at + 4)
                    .unwrap_or(response.len());
                let partial = (split + 1).min(response.len());
                let _ = stream.write_all(&response.as_bytes()[..partial]);
                let _ = stream.flush();
                std::thread::sleep(stall);
                let _ = stream.write_all(&response.as_bytes()[partial..]);
                continue;
            }
            if index == 0 {
                if let Some((before, release)) = &hold {
                    let headers = response.find("\r\n\r\n").unwrap() + 4;
                    let split =
                        headers + frames.iter().take(*before).map(String::len).sum::<usize>();
                    let _ = stream.write_all(&response.as_bytes()[..split]);
                    let _ = stream.flush();
                    // Always bounded; if test/client fails, do not park the
                    // fixture indefinitely or accidentally deliver [DONE].
                    if release.recv_timeout(Duration::from_secs(15)).is_ok() {
                        let _ = stream.write_all(&response.as_bytes()[split..]);
                    }
                    continue;
                }
                if let Some(delay) = delay_after_first {
                    // Split after the first SSE frame so a test can cancel
                    // while the provider is blocked mid-stream.
                    let split = response
                        .find("\n\n")
                        .map(|at| at + 2)
                        .unwrap_or(response.len());
                    let _ = stream.write_all(&response.as_bytes()[..split]);
                    let _ = stream.flush();
                    std::thread::sleep(delay);
                    let _ = stream.write_all(&response.as_bytes()[split..]);
                    continue;
                }
            }
            let _ = stream.write_all(response.as_bytes());
        }
    });
    Stub {
        url,
        requests,
        agents,
    }
}

fn assert_hans_user_agent(stub: &Stub) {
    let agents = stub.agents.lock().unwrap();
    assert!(!agents.is_empty(), "no request reached the stub");
    let expected = format!("hans/{}", env!("CARGO_PKG_VERSION"));
    for agent in agents.iter() {
        assert_eq!(agent, &expected);
        assert!(agent.starts_with("hans/"), "not a Hans UA: {agent}");
        assert_eq!(agent, hans::USER_AGENT);
        assert!(!agent.contains("ureq/"), "HTTP library UA leaked: {agent}");
    }
}

fn openai_frames(with_usage: bool) -> Vec<String> {
    let frame = |delta: Value| format!("data: {}\n\n", json!({"choices": [{"delta": delta}]}));
    let mut frames = vec![
        frame(json!({"role": "assistant"})),
        frame(json!({"reasoning_content": "thinking "})),
        frame(json!({"content": "Hel"})),
        frame(json!({"content": "lo"})),
    ];
    if with_usage {
        frames.push(format!(
            "data: {}\n\n",
            json!({
                "choices": [{"delta": {}}],
                "usage": {"prompt_tokens": 11, "completion_tokens": 4,
                          "completion_tokens_details": {"reasoning_tokens": 2},
                          "prompt_tokens_details": {"cached_tokens": 3}}
            })
        ));
    }
    frames.push("data: [DONE]\n\n".to_string());
    frames
}

fn provider_config(kind: &str, url: &str) -> ProviderConfig {
    ProviderConfig {
        kind: kind.to_string(),
        base_url: Some(url.to_string()),
        api_key: Some("unit-test-key".to_string()),
        model: Some("unit-model".to_string()),
        temperature: 0.2,
        max_tokens: Some(256),
        timeout_ms: 5000,
        script: Vec::new(),
        questions: None,
        allowed_users: Vec::new(),
    }
}

fn collect(
    provider: &dyn Provider,
    messages: &[Value],
    tools: &[Value],
) -> (Vec<ProviderDelta>, Result<ChatResponse, String>) {
    let deltas = Arc::new(Mutex::new(Vec::new()));
    let sink = deltas.clone();
    let result = provider.chat_stream(messages, tools, &AtomicBool::new(false), &mut |delta| {
        sink.lock().unwrap().push(delta.clone());
    });
    let out = deltas.lock().unwrap().clone();
    (out, result)
}

#[test]
fn openai_stream_tool_args_and_usage() {
    let mut frames = openai_frames(false);
    frames.insert(
        4,
        format!(
            "data: {}\n\n",
            json!({"choices": [{"delta": {"tool_calls": [
        {"index": 0, "id": "call_9", "function": {"name": "shell", "arguments": "{\"com"}}]}}]})
        ),
    );
    frames.insert(
        5,
        format!(
            "data: {}\n\n",
            json!({"choices": [{"delta": {"tool_calls": [
        {"index": 0, "function": {"arguments": "mand\":\"pwd\"}"}}]}}],
        "usage": {"prompt_tokens": 11, "completion_tokens": 4}})
        ),
    );
    frames.insert(6, "data: [DONE]\n\n".to_string());
    let stub = sse_stub(frames, None);
    let provider = create_provider(&provider_config("openai", &stub.url));
    let (deltas, result) = collect(
        provider.as_ref(),
        &[json!({"role": "user", "content": "hi"})],
        &[],
    );
    let response = result.unwrap();
    let text: String = deltas
        .iter()
        .filter(|d| d.kind == DeltaKind::Text)
        .map(|d| d.text.as_str())
        .collect();
    let reasoning: String = deltas
        .iter()
        .filter(|d| d.kind == DeltaKind::Reasoning)
        .map(|d| d.text.as_str())
        .collect();
    let args: String = deltas
        .iter()
        .filter(|d| d.kind == DeltaKind::ToolArgs)
        .map(|d| d.text.as_str())
        .collect();
    assert_eq!(text, "Hello");
    assert_eq!(response.content, "Hello");
    assert_eq!(reasoning, "thinking ");
    assert_eq!(
        deltas
            .iter()
            .filter(|d| d.kind == DeltaKind::Text)
            .map(|d| d.ordinal)
            .collect::<Vec<_>>(),
        vec![0, 1]
    );
    assert_eq!(args, "{\"command\":\"pwd\"}");
    assert_eq!(response.tool_calls.len(), 1);
    assert_eq!(response.tool_calls[0].id, "call_9");
    assert_eq!(response.tool_calls[0].arguments["command"], "pwd");
    assert_eq!(response.usage["prompt_tokens"], 11);
    assert_eq!(stub.requests.lock().unwrap()[0]["stream"], true);
    assert_hans_user_agent(&stub);
}

#[test]
fn anthropic_stream_text_thinking_and_tool_args() {
    let frame = |event: &str, data: Value| format!("event: {event}\ndata: {data}\n\n");
    let frames = vec![
        frame(
            "message_start",
            json!({"type": "message_start", "message": {"usage": {"input_tokens": 7, "output_tokens": 1}}}),
        ),
        frame(
            "content_block_start",
            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}}),
        ),
        frame(
            "content_block_delta",
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "ponder"}}),
        ),
        frame(
            "content_block_start",
            json!({"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}}),
        ),
        frame(
            "content_block_delta",
            json!({"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "Anth"}}),
        ),
        frame(
            "content_block_delta",
            json!({"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "ropic"}}),
        ),
        frame(
            "content_block_start",
            json!({"type": "content_block_start", "index": 2, "content_block": {"type": "tool_use", "id": "tu_7", "name": "shell", "input": {}}}),
        ),
        frame(
            "content_block_delta",
            json!({"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": "{\"command\":"}}),
        ),
        frame(
            "content_block_delta",
            json!({"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": "\"pwd\"}"}}),
        ),
        frame(
            "content_block_stop",
            json!({"type": "content_block_stop", "index": 2}),
        ),
        frame(
            "message_delta",
            json!({"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 9, "cache_read_input_tokens": 2}}),
        ),
        frame("message_stop", json!({"type": "message_stop"})),
    ];
    let stub = sse_stub(frames, None);
    let provider = create_provider(&provider_config("anthropic", &stub.url));
    let (deltas, result) = collect(
        provider.as_ref(),
        &[json!({"role": "user", "content": "hi"})],
        &[],
    );
    let response = result.unwrap();
    let text: String = deltas
        .iter()
        .filter(|d| d.kind == DeltaKind::Text)
        .map(|d| d.text.as_str())
        .collect();
    let reasoning: String = deltas
        .iter()
        .filter(|d| d.kind == DeltaKind::Reasoning)
        .map(|d| d.text.as_str())
        .collect();
    let args: String = deltas
        .iter()
        .filter(|d| d.kind == DeltaKind::ToolArgs)
        .map(|d| d.text.as_str())
        .collect();
    assert_eq!(text, "Anthropic");
    assert_eq!(response.content, "Anthropic");
    assert_eq!(reasoning, "ponder");
    assert_eq!(args, "{\"command\":\"pwd\"}");
    assert!(deltas
        .iter()
        .filter(|d| d.kind == DeltaKind::ToolArgs)
        .all(|d| d.tool_call_id.as_deref() == Some("tu_7")));
    assert_eq!(response.tool_calls[0].id, "tu_7");
    assert_eq!(response.tool_calls[0].arguments["command"], "pwd");
    let usage = hans::provider::Usage::from_provider_value("anthropic", &response.usage);
    assert_eq!(usage.input_tokens, Some(7));
    assert_eq!(usage.output_tokens, Some(9));
    assert_eq!(usage.cache_read_tokens, Some(2));
    assert_eq!(stub.requests.lock().unwrap()[0]["stream"], true);
    assert_hans_user_agent(&stub);
}

#[test]
fn stream_upstream_error_keeps_classified_code_and_retry_after() {
    let marker = "UPSTREAM-STREAM-BODY";
    let body = json!({"error": {"code": "insufficient_quota", "message": marker}}).to_string();
    let stub = sse_stub_with(429, vec![body], None, &[("retry-after", "3")], None);
    let provider = create_provider(&provider_config("openai", &stub.url));
    let (_deltas, result) = collect(
        provider.as_ref(),
        &[json!({"role": "user", "content": "hi"})],
        &[],
    );
    let error = result.unwrap_err();
    assert!(error.contains("HTTP 429"), "{error}");
    assert!(error.contains("code quota_exhausted"), "{error}");
    assert!(error.contains("retry-after 3s"), "{error}");
    assert!(!error.contains(marker), "{error}");
    assert!(!error.contains("unit-test-key"), "{error}");
    assert_hans_user_agent(&stub);
}

#[test]
fn interrupted_stream_error_body_honors_cancel() {
    let body = json!({"error": {"code": "server_error"}}).to_string();
    let stub = sse_stub_with(500, vec![body], None, &[], Some(Duration::from_secs(5)));
    let provider = create_provider(&provider_config("openai", &stub.url));
    let cancel = Arc::new(AtomicBool::new(false));
    let flag = cancel.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        flag.store(true, Ordering::Relaxed);
    });
    let started = Instant::now();
    let result = provider.chat_stream(
        &[json!({"role": "user", "content": "hi"})],
        &[],
        &cancel,
        &mut |_| {},
    );
    assert_eq!(result.unwrap_err(), "aborted");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    assert_hans_user_agent(&stub);
}

#[test]
fn fake_provider_script_deltas_and_default_usage() {
    let mut config = provider_config("fake", "");
    config.script = vec![json!({
        "deltas": ["fa", "ke"], "reasoning_deltas": ["hum"],
        "usage": {"prompt_tokens": 5, "completion_tokens": 3}})];
    let provider = create_provider(&config);
    let messages = [json!({"role": "user", "content": "hi"})];
    let (deltas, result) = collect(provider.as_ref(), &messages, &[]);
    let response = result.unwrap();
    assert_eq!(response.content, "fake");
    assert_eq!(
        deltas
            .iter()
            .filter(|d| d.kind == DeltaKind::Text)
            .map(|d| d.ordinal)
            .collect::<Vec<_>>(),
        vec![0, 1]
    );
    assert_eq!(response.usage["prompt_tokens"], 5);

    // No explicit usage: deterministic formula (chars/4 + 1).
    config.script = vec![json!({"deltas": ["abcd"]})];
    let provider = create_provider(&config);
    let (_, result) = collect(provider.as_ref(), &messages, &[]);
    let response = result.unwrap();
    assert_eq!(response.usage["completion_tokens"], 2); // 4/4+1
    let prompt_chars = messages[0].to_string().len();
    assert_eq!(
        response.usage["prompt_tokens"],
        (prompt_chars / 4 + 1) as u64
    );
}

#[test]
fn cancel_between_frames_aborts() {
    let frames = openai_frames(false);
    let stub = sse_stub(frames, Some(Duration::from_secs(2)));
    let provider = create_provider(&provider_config("openai", &stub.url));
    let cancel = AtomicBool::new(false);
    let mut seen = 0u64;
    let result = provider.chat_stream(
        &[json!({"role": "user", "content": "hi"})],
        &[],
        &cancel,
        &mut |delta| {
            seen += 1;
            if delta.kind == DeltaKind::Text {
                cancel.store(true, Ordering::Relaxed);
            }
        },
    );
    assert_eq!(result.unwrap_err(), "aborted");
    assert!(seen >= 1);
}

// ---------- HTTP harness ----------

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    store: Arc<hans::db::Store>,
    dir: PathBuf,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn http_config(dir: &Path, stub_url: &str) -> Config {
    let password = hash_password("alice-password").unwrap();
    let value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "port": 8787,
        "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": password, "role": "admin"}],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes")},
        "providers": {
            "main": {"type": "openai", "baseUrl": stub_url, "apiKey": "k", "model": "stub-model", "timeoutMs": 5000},
            "alt": {"type": "fake", "model": "alt-model",
                    "script": [{"deltas": ["Alt ", "reply"], "usage": {"prompt_tokens": 6, "completion_tokens": 2}}]}
        },
        "models": [
            {"id": "main-model", "provider": "main", "label": "Main"},
            {"id": "alt-model", "provider": "alt", "label": "Alt"}
        ]
    });
    validate_config(&value, "test").unwrap()
}

fn start(dir: PathBuf, stub_url: &str) -> TestServer {
    let app = App::create(http_config(&dir, stub_url), &mut |_| {}).unwrap();
    let store = app.store.clone();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || serve_listener(app, listener, flag));
    TestServer {
        port,
        shutdown,
        store,
        dir,
    }
}

fn fresh_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hans-w1-{tag}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ))
}

fn basic() -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("alice:alice-password")
    )
}

fn raw_request(port: u16, text: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream.write_all(text.as_bytes()).unwrap();
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response);
    String::from_utf8_lossy(&response).into_owned()
}

fn request(port: u16, method: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
    let payload = body.map(Value::to_string).unwrap_or_default();
    let mut text = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: {}\r\nContent-Length: {}\r\n", basic(), payload.len());
    if body.is_some() {
        text.push_str("Content-Type: application/json\r\n");
    }
    text.push_str("\r\n");
    text.push_str(&payload);
    let response = raw_request(port, &text);
    let status = response
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let body_text = response
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or("");
    (
        status,
        serde_json::from_str(body_text).unwrap_or(Value::Null),
    )
}

fn sse_events(port: u16, session_id: &str, body: &Value) -> Vec<Value> {
    let payload = body.to_string();
    let text = format!(
        "POST /api/sessions/{session_id}/messages HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        basic(), payload.len(), payload
    );
    let response = raw_request(port, &text);
    response
        .lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn make_session(server: &TestServer, body: Value) -> Value {
    let (status, created) = request(server.port, "POST", "/api/sessions", Some(&body));
    assert_eq!(status, 201, "{created}");
    created
}

#[test]
fn streaming_turn_deltas_usage_and_model_persistence() {
    let stub = sse_stub(openai_frames(true), None);
    let server = start(fresh_dir("turn"), &stub.url);
    let session = make_session(&server, json!({"title": "t"}));
    assert_eq!(session["model"], "main-model");
    let id = session["id"].as_str().unwrap().to_string();

    let events = sse_events(server.port, &id, &json!({"content": "hi"}));
    let kinds: Vec<&str> = events.iter().filter_map(|e| e["type"].as_str()).collect();
    assert!(kinds.contains(&"text_delta"), "{events:?}");
    assert!(kinds.contains(&"reasoning_delta"), "{events:?}");
    assert!(kinds.contains(&"assistant"), "{events:?}");
    assert!(kinds.contains(&"done"), "{events:?}");
    let text: String = events
        .iter()
        .filter(|e| e["type"] == "text_delta")
        .map(|e| e["delta"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(text, "Hello");
    let message_id = events
        .iter()
        .find(|e| e["type"] == "assistant")
        .and_then(|e| e["message"]["id"].as_i64());
    assert!(events
        .iter()
        .filter(|e| e["type"] == "text_delta")
        .all(|e| e["messageId"].as_i64() == message_id));

    let (status, detail) = request(server.port, "GET", &format!("/api/sessions/{id}"), None);
    assert_eq!(status, 200);
    let messages = detail["messages"].as_array().unwrap();
    assert!(messages.iter().all(|m| m["role"] != "assistant_draft"));
    let assistant = messages
        .iter()
        .find(|m| m["role"] == "assistant")
        .expect("assistant row");
    assert_eq!(assistant["content"], "Hello");
    assert_eq!(assistant["model"], "main-model");
    assert_eq!(assistant["usage"]["inputTokens"], 11);
    assert_eq!(assistant["usage"]["outputTokens"], 4);
    assert_eq!(assistant["usage"]["reasoningTokens"], 2);
    assert_eq!(assistant["usage"]["cacheReadTokens"], 3);
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn usage_absent_stays_absent() {
    let stub = sse_stub(openai_frames(false), None);
    let server = start(fresh_dir("nousage"), &stub.url);
    let session = make_session(&server, json!({}));
    let id = session["id"].as_str().unwrap().to_string();
    let events = sse_events(server.port, &id, &json!({"content": "hi"}));
    assert!(events.iter().any(|e| e["type"] == "assistant"));
    let (_, detail) = request(server.port, "GET", &format!("/api/sessions/{id}"), None);
    let assistant = detail["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["role"] == "assistant")
        .expect("assistant row")
        .clone();
    assert!(assistant.get("usage").is_none(), "{assistant}");
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn cancel_mid_stream_deletes_draft() {
    let (release, hold) = std::sync::mpsc::channel();
    // role, reasoning, and first real text delta are sent; the rest (including
    // [DONE]) stays blocked until after the interrupt response is observed.
    let stub = sse_stub_with_gate(200, openai_frames(false), None, &[], None, Some((3, hold)));
    let server = start(fresh_dir("cancel"), &stub.url);
    let session = make_session(&server, json!({}));
    let id = session["id"].as_str().unwrap().to_string();

    // Authenticate once, before the timed stream. Repeated password hashing
    // can otherwise make an interrupt race past an arbitrary sleep under
    // parallel test CPU load. Use the actual issued session cookie.
    let login = raw_request(server.port, &format!("GET /api/me HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: {}\r\n\r\n",basic()));
    assert!(login.starts_with("HTTP/1.1 200"));
    let cookie = login
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("set-cookie")
                .then(|| value.trim().split(';').next().unwrap())
        })
        .expect("actual authenticated session cookie");
    assert!(cookie.starts_with("hans_session="));
    let body = json!({"content":"hi"}).to_string();
    let mut stream = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
    stream.write_all(format!("POST /api/sessions/{id}/messages HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nCookie: {cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.len()).as_bytes()).unwrap();
    let mut reader = BufReader::new(stream);
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut first_line = String::new();
    reader
        .get_ref()
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    reader.read_line(&mut first_line).unwrap();
    assert!(first_line.starts_with("HTTP/1.1 200"));
    let draft_id = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "no real text delta before deadline");
        reader.get_ref().set_read_timeout(Some(remaining)).unwrap();
        let mut line = String::new();
        assert_ne!(
            reader.read_line(&mut line).unwrap(),
            0,
            "stream closed before first text delta"
        );
        if let Some(data) = line.strip_prefix("data: ") {
            let event: Value = serde_json::from_str(data).unwrap();
            if event["type"] == "text_delta" {
                assert_eq!(event["delta"], "Hel");
                break event["messageId"].as_i64().unwrap();
            }
        }
    };
    assert_eq!(
        server
            .store
            .owned_message(draft_id, "alice")
            .unwrap()
            .unwrap()
            .role,
        "assistant_draft",
        "actual durable draft exists while stream is held"
    );
    let interrupt=raw_request(server.port,&format!("POST /api/sessions/{id}/interrupt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nCookie: {cookie}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"));
    assert!(interrupt.starts_with("HTTP/1.1 200"));
    let (_, payload) = interrupt.split_once("\r\n\r\n").unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(payload).unwrap()["interrupted"],
        true
    );
    release.send(()).unwrap();
    let mut tail = String::new();
    reader
        .get_ref()
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    reader.read_to_string(&mut tail).unwrap();
    assert!(
        !tail
            .lines()
            .filter_map(|line| line.strip_prefix("data: "))
            .filter_map(|data| serde_json::from_str::<Value>(data).ok())
            .any(|event| event["type"] == "assistant"),
        "cancelled turn must not emit a final assistant"
    );
    assert!(
        server
            .store
            .owned_message(draft_id, "alice")
            .unwrap()
            .is_none(),
        "cancelled draft must be physically removed, not merely hidden by transcript projection"
    );
    let (_, detail) = request(server.port, "GET", &format!("/api/sessions/{id}"), None);
    let messages = detail["messages"].as_array().unwrap().clone();
    assert!(
        messages
            .iter()
            .all(|m| m["role"] != "assistant" && m["role"] != "assistant_draft"),
        "{messages:?}"
    );
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn model_selection_api_and_persistence() {
    let stub = sse_stub(openai_frames(false), None);
    let dir = fresh_dir("models");
    let server = start(dir.clone(), &stub.url);

    // Unknown model on create: 400 with the catalogue ids.
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        Some(&json!({"model": "nope"})),
    );
    assert_eq!(status, 400);
    assert_eq!(body["_tag"], "BadRequest");
    assert_eq!(body["message"], "unknown model: nope");
    assert_eq!(body["models"], json!(["main-model", "alt-model"]));

    // Default model stored explicitly when absent.
    let session = make_session(&server, json!({"title": "x"}));
    assert_eq!(session["model"], "main-model");
    let id = session["id"].as_str().unwrap().to_string();

    // Legacy row (model NULL in DB) shows the default at the HTTP boundary.
    let legacy = server
        .store
        .create_agent_session("alice", "legacy", "general", None)
        .unwrap();
    assert_eq!(
        server
            .store
            .get_session(&legacy.id, "alice")
            .unwrap()
            .unwrap()
            .model,
        None
    );
    let (status, list) = request(server.port, "GET", "/api/sessions", None);
    assert_eq!(status, 200);
    let shown = list["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == legacy.id)
        .expect("legacy session listed");
    assert_eq!(shown["model"], "main-model");

    // Unknown model on PATCH (model-only and with title).
    let (status, body) = request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{id}"),
        Some(&json!({"model": "nope"})),
    );
    assert_eq!(status, 400);
    assert_eq!(body["models"], json!(["main-model", "alt-model"]));

    // Model-only PATCH works and keeps the title.
    let (status, body) = request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{id}"),
        Some(&json!({"model": "alt-model"})),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["model"], "alt-model");
    assert_eq!(body["title"], "x");

    // Empty PATCH keeps the historical contract.
    let (status, body) = request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{id}"),
        Some(&json!({})),
    );
    assert_eq!(status, 400);
    assert_eq!(body["message"], "title is required");

    // Unknown per-turn override: 400 before any turn starts.
    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/messages"),
        Some(&json!({"content": "hi", "model": "nope"})),
    );
    assert_eq!(status, 400);
    assert_eq!(body["models"], json!(["main-model", "alt-model"]));

    // Per-turn override does not rewrite the session model.
    let other = make_session(&server, json!({"title": "y"}));
    let oid = other["id"].as_str().unwrap().to_string();
    let events = sse_events(
        server.port,
        &oid,
        &json!({"content": "hi", "model": "alt-model"}),
    );
    let assistant = events
        .iter()
        .find(|e| e["type"] == "assistant")
        .expect("assistant event");
    assert_eq!(assistant["message"]["model"], "alt-model");
    assert_eq!(assistant["message"]["content"], "Alt reply");
    let (_, detail) = request(server.port, "GET", &format!("/api/sessions/{oid}"), None);
    assert_eq!(detail["model"], "main-model");
    drop(server);

    // Persisted across restart.
    let server = start(dir.clone(), &stub.url);
    let (_, detail) = request(server.port, "GET", &format!("/api/sessions/{id}"), None);
    assert_eq!(detail["model"], "alt-model");
    let _ = std::fs::remove_dir_all(&server.dir);
}

fn basic_as(user: &str, password: &str) -> String {
    use base64::Engine;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

fn request_as(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&Value>,
    auth: &str,
) -> (u16, Value) {
    let payload = body.map(Value::to_string).unwrap_or_default();
    let mut text = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n", payload.len());
    if body.is_some() {
        text.push_str("Content-Type: application/json\r\n");
    }
    text.push_str("\r\n");
    text.push_str(&payload);
    let response = raw_request(port, &text);
    let status = response
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let body_text = response
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or("");
    (
        status,
        serde_json::from_str(body_text).unwrap_or(Value::Null),
    )
}

#[test]
fn restricted_model_hidden_from_foreign_user_and_default_binds_allowed() {
    let dir = fresh_dir("restricted-models");
    let value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1", "port": 8787, "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes")},
        "providers": {
            "main": {"type": "fake", "model": "shared-model"},
            "private": {"type": "fake", "model": "priv-model", "allowedUsers": ["alice"]}
        },
        "models": [
            {"id": "shared-model", "provider": "main"},
            {"id": "private-model", "provider": "private", "default": true}
        ]
    });
    let config = validate_config(&value, "test").unwrap();
    let app = App::create(config, &mut |_| {}).unwrap();
    let store = app.store.clone();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || serve_listener(app, listener, flag));
    let _server = TestServer {
        port,
        shutdown,
        store,
        dir: dir.clone(),
    };
    let bob = basic_as("bob", "bob-password");
    let (status, body) = request_as(
        port,
        "POST",
        "/api/sessions",
        Some(&json!({"title": "t", "model": "private-model"})),
        &bob,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(
        body["models"],
        json!(["shared-model"]),
        "restricted id must not leak: {body}"
    );
    let (status, body) = request_as(
        port,
        "POST",
        "/api/sessions",
        Some(&json!({"title": "t"})),
        &bob,
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["model"], "shared-model", "{body}");
    let (status, body) = request(
        port,
        "POST",
        "/api/sessions",
        Some(&json!({"title": "t", "model": "private-model"})),
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["model"], "private-model");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn anthropic_error_frame_never_echoes_upstream_message() {
    // #69 F1: an upstream error message may reflect request material
    // (e.g. the API key) — it must never reach the caller verbatim.
    let frames = vec![format!(
        "event: error\ndata: {}\n\n",
        json!({"type": "error", "error": {"message": "bad key SENTINEL-SECRET-123", "type": "authentication_error"}})
    )];
    let stub = sse_stub(frames, None);
    let provider = create_provider(&provider_config("anthropic", &stub.url));
    let (_deltas, result) = collect(
        provider.as_ref(),
        &[json!({"role": "user", "content": "hi"})],
        &[],
    );
    let error = result.unwrap_err();
    assert_eq!(error, "provider stream error");
    assert!(!error.contains("SENTINEL-SECRET-123"), "{error}");
}

#[test]
fn openai_tool_call_huge_index_is_rejected_without_allocation() {
    // #69 F3: a ~100-byte frame with index=10^8 must not size a Vec.
    let frames = vec![
        format!(
            "data: {}\n\n",
            json!({"choices": [{"delta": {"tool_calls": [{"index": 100_000_000, "id": "tc_x", "function": {"name": "shell", "arguments": "{}"}}]}}]})
        ),
        "data: [DONE]\n\n".to_string(),
    ];
    let stub = sse_stub(frames, None);
    let provider = create_provider(&provider_config("openai", &stub.url));
    let (_deltas, result) = collect(
        provider.as_ref(),
        &[json!({"role": "user", "content": "hi"})],
        &[],
    );
    assert_eq!(
        result.unwrap_err(),
        "provider request failed: tool call index out of range"
    );
}

#[test]
fn premature_eof_without_terminal_marker_does_not_dispatch() {
    // Even completely parsed tool arguments may belong to a truncated step.
    let openai = vec![format!(
        "data: {}\n\n",
        json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"tool_1",
            "function":{"name":"read_file","arguments":"{\"path\":\"fixture.txt\"}"}}]}}]})
    )];
    let anthropic = vec![
        format!(
            "data: {}\n\n",
            json!({"type":"content_block_start","index":0,
                "content_block":{"type":"tool_use","id":"tool_1","name":"read_file","input":{}}})
        ),
        format!(
            "data: {}\n\n",
            json!({"type":"content_block_delta","index":0,
                "delta":{"type":"input_json_delta","partial_json":"{\"path\":\"fixture.txt\"}"}})
        ),
    ];
    for (kind, frames) in [("openai", openai.clone()), ("anthropic", anthropic)] {
        let stub = sse_stub(frames, None);
        let provider = create_provider(&provider_config(kind, &stub.url));
        let (_, result) = collect(provider.as_ref(), &[], &[]);
        assert!(result.unwrap_err().contains("before completion"), "{kind}");
    }
    let stub = sse_stub(openai, None);
    let server = start(fresh_dir("truncated"), &stub.url);
    let session = make_session(&server, json!({}));
    let id = session["id"].as_str().unwrap();
    let events = sse_events(server.port, id, &json!({"content":"hi"}));
    assert!(events.iter().any(|e| e["type"] == "error"), "{events:?}");
    assert!(events.iter().all(|e| e["type"] != "tool_call"));
    let (_, detail) = request(server.port, "GET", &format!("/api/sessions/{id}"), None);
    assert!(detail["messages"]
        .as_array()
        .unwrap()
        .iter()
        .all(|m| m["role"] == "user"));
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn compatible_openai_terminal_finish_reason_at_eof() {
    let frames = vec![format!(
        "data: {}\n\n",
        json!({"choices":[{"delta":{"content":"Hello"},"finish_reason":"stop"}]})
    )];
    let stub = sse_stub(frames, None);
    let provider = create_provider(&provider_config("openai", &stub.url));
    let (_, result) = collect(provider.as_ref(), &[], &[]);
    assert_eq!(result.unwrap().content, "Hello");
}

#[test]
fn openai_semantic_error_frame_is_not_success() {
    let frames = vec![
        "data: {\"error\":{\"message\":\"fixture-private-provider-error\"}}\n\n".to_string(),
        "data: [DONE]\n\n".to_string(),
    ];
    let stub = sse_stub(frames, None);
    let provider = create_provider(&provider_config("openai", &stub.url));
    let (_, result) = collect(provider.as_ref(), &[], &[]);
    let error = result.unwrap_err();
    assert!(error.contains("provider stream error"));
    assert!(!error.contains("fixture-private-provider-error"));
}
