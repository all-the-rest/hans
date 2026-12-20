//! Issue #50: OpenCode connector against a fake `opencode serve` HTTP API.
//! No real OpenCode instance, no outbound network.

use hans::config::{validate_config, ProviderConfig};
use hans::provider::{create_provider, DeltaKind, Provider, ProviderDelta};
use hans::provider_opencode::{probe_opencode, probe_status, probe_status_capped};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MARKER: &str = "MARKER-SECRET-OC-7f3a";

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Value,
}

#[derive(Clone, Default)]
struct Behavior {
    mode: Mode,
    prompt_status_first: Option<u16>,
    prompt_delay: Option<Duration>,
    sse_delay_after_first: Option<Duration>,
    probe_status: Option<u16>,
    abort_status: Option<u16>,
    prompt_error_status: Option<u16>,
    stall_error_body: Option<Duration>,
}

#[derive(Clone, Default, PartialEq)]
enum Mode {
    #[default]
    Json,
    Sse,
    SseDelayed,
    Error,
    Quota,
}

#[allow(dead_code)]
struct Fake {
    url: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    sessions: Arc<AtomicUsize>,
    prompts: Arc<AtomicUsize>,
    aborts: Arc<AtomicUsize>,
}

impl Fake {
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
    fn count(&self, needle: &str) -> usize {
        self.seen()
            .iter()
            .filter(|r| r.method == "POST" && r.path.contains(needle))
            .count()
    }
}

fn json_reply(status: u16, body: &Value) -> String {
    let text = body.to_string();
    format!(
        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",
        text.len()
    )
}

/// Error response whose body stalls after one byte when `stall` is set.
fn write_error(stream: &mut impl Write, status: u16, body: &Value, stall: Option<Duration>) {
    let text = body.to_string();
    let head = format!(
        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        text.len()
    );
    let _ = stream.write_all(head.as_bytes());
    match stall {
        Some(delay) => {
            let partial = text.len().min(1);
            let _ = stream.write_all(&text.as_bytes()[..partial]);
            let _ = stream.flush();
            std::thread::sleep(delay);
            let _ = stream.write_all(&text.as_bytes()[partial..]);
        }
        None => {
            let _ = stream.write_all(text.as_bytes());
        }
    }
}

fn start(behavior: Behavior) -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sessions = Arc::new(AtomicUsize::new(0));
    let prompts = Arc::new(AtomicUsize::new(0));
    let aborts = Arc::new(AtomicUsize::new(0));
    let (s_seen, s_sessions, s_prompts, s_aborts) = (
        seen.clone(),
        sessions.clone(),
        prompts.clone(),
        aborts.clone(),
    );
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let (seen, sessions, prompts, aborts) = (
                s_seen.clone(),
                s_sessions.clone(),
                s_prompts.clone(),
                s_aborts.clone(),
            );
            let behavior = behavior.clone();
            std::thread::spawn(move || {
                let (mut data, mut buffer) = (Vec::new(), [0u8; 4096]);
                let header_end = loop {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => data.extend_from_slice(&buffer[..n]),
                    }
                    if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at + 4;
                    }
                };
                let header = String::from_utf8_lossy(&data[..header_end]).into_owned();
                let mut lines = header.lines();
                let mut start = lines.next().unwrap_or("").split_whitespace();
                let method = start.next().unwrap_or("").to_string();
                let path = start.next().unwrap_or("").to_string();
                let mut headers = BTreeMap::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let length = headers
                    .get("content-length")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                while data.len() < header_end + length {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => data.extend_from_slice(&buffer[..n]),
                    }
                }
                let end = (header_end + length).min(data.len());
                let body = serde_json::from_slice(&data[header_end..end]).unwrap_or(Value::Null);
                seen.lock().unwrap().push(Seen {
                    method: method.clone(),
                    path: path.clone(),
                    headers,
                    body,
                });
                if method == "GET" && path == "/version" {
                    match behavior.probe_status {
                        Some(status) => write_error(
                            &mut stream,
                            status,
                            &json!({"error": {"code": "server_error"}}),
                            behavior.stall_error_body,
                        ),
                        None => {
                            let _ = stream.write_all(
                                json_reply(200, &json!({"version": "1.2.3-fake"})).as_bytes(),
                            );
                        }
                    }
                    return;
                }
                if method == "POST" && path == "/session" {
                    let n = sessions.fetch_add(1, Ordering::Relaxed) + 1;
                    let _ = stream
                        .write_all(json_reply(200, &json!({"id": format!("oc-{n}")})).as_bytes());
                    return;
                }
                if method == "POST" && path.ends_with("/abort") {
                    aborts.fetch_add(1, Ordering::Relaxed);
                    match behavior.abort_status {
                        Some(status) => write_error(
                            &mut stream,
                            status,
                            &json!({"error": {"code": "server_error"}}),
                            behavior.stall_error_body,
                        ),
                        None => {
                            let _ =
                                stream.write_all(json_reply(200, &json!({"ok": true})).as_bytes());
                        }
                    }
                    return;
                }
                if method == "POST" && path.ends_with("/message") {
                    let n = prompts.fetch_add(1, Ordering::Relaxed);
                    if behavior.prompt_status_first == Some(404) && n == 0 {
                        let _ =
                            stream.write_all(json_reply(404, &json!({"error": "gone"})).as_bytes());
                        return;
                    }
                    if let Some(status) = behavior.prompt_error_status {
                        write_error(
                            &mut stream,
                            status,
                            &json!({"error": {"code": "server_error"}}),
                            behavior.stall_error_body,
                        );
                        return;
                    }
                    if let Some(delay) = behavior.prompt_delay {
                        std::thread::sleep(delay);
                    }
                    match behavior.mode {
                        Mode::Error => {
                            let _ = stream
                                .write_all(json_reply(500, &json!({"error": MARKER})).as_bytes());
                        }
                        Mode::Quota => {
                            let body =
                                json!({"error": {"code": "insufficient_quota", "message": MARKER}})
                                    .to_string();
                            let response = format!(
                                "HTTP/1.1 429 Too Many Requests\r\ncontent-type: application/json\r\ncontent-length: {}\r\nretry-after: 5\r\nconnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(response.as_bytes());
                        }
                        Mode::Json => {
                            let _ = stream.write_all(
                                json_reply(200, &json!({
                                    "info": {"id": "msg1"},
                                    "parts": [
                                        {"type": "reasoning", "text": "thinking"},
                                        {"type": "text", "text": "Hello "},
                                        {"type": "text", "text": "world"},
                                        {"type": "tool", "id": "t1", "tool": "bash", "args": {"command": "pwd"}},
                                    ],
                                    "usage": {"prompt_tokens": 11, "completion_tokens": 4},
                                }))
                                .as_bytes(),
                            );
                        }
                        Mode::Sse | Mode::SseDelayed => {
                            let frames = [
                                format!("data: {}\n\n", json!({"type":"reasoning.delta","delta":"think "})),
                                format!("data: {}\n\n", json!({"type":"text.delta","delta":"Hel"})),
                                format!("data: {}\n\n", json!({"type":"tool.args","id":"t9","tool":"bash","delta":"{\"com"})),
                                format!("data: {}\n\n", json!({"type":"text.delta","delta":"lo"})),
                                format!("data: {}\n\n", json!({"type":"usage","usage":{"input_tokens":9,"output_tokens":3}})),
                                "data: {\"type\":\"done\"}\n\n".to_string(),
                            ]
                            .concat();
                            let head = format!(
                                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                                frames.len()
                            );
                            if let Some(delay) = behavior.sse_delay_after_first {
                                let split = head.len()
                                    + frames.find("\n\n").map(|at| at + 2).unwrap_or(frames.len());
                                let full = format!("{head}{frames}");
                                let _ = stream.write_all(&full.as_bytes()[..split]);
                                let _ = stream.flush();
                                std::thread::sleep(delay);
                                let _ = stream.write_all(&full.as_bytes()[split..]);
                            } else {
                                let _ = stream.write_all(format!("{head}{frames}").as_bytes());
                            }
                        }
                    }
                    return;
                }
                let _ = stream.write_all(json_reply(404, &json!({})).as_bytes());
            });
        }
    });
    Fake {
        url,
        seen,
        sessions,
        prompts,
        aborts,
    }
}

fn config(url: &str, timeout_ms: u64) -> ProviderConfig {
    ProviderConfig {
        kind: "opencode".to_string(),
        base_url: Some(url.to_string()),
        api_key: Some(MARKER.to_string()),
        model: Some("oc-model".to_string()),
        temperature: 0.2,
        max_tokens: None,
        timeout_ms,
        script: Vec::new(),
        questions: None,
        allowed_users: Vec::new(),
    }
}

fn assert_hans_user_agent(headers: &BTreeMap<String, String>) {
    let agent = headers.get("user-agent").map(String::as_str).unwrap_or("");
    assert_eq!(agent, format!("hans/{}", env!("CARGO_PKG_VERSION")));
    assert!(agent.starts_with("hans/"), "not a Hans UA: {agent}");
    assert_eq!(agent, hans::USER_AGENT);
    assert!(!agent.contains("ureq/"), "HTTP library UA leaked: {agent}");
}

fn collect(
    provider: &dyn Provider,
    messages: &[Value],
) -> (
    Vec<ProviderDelta>,
    Result<hans::provider::ChatResponse, String>,
) {
    let deltas = Arc::new(Mutex::new(Vec::new()));
    let sink = deltas.clone();
    let result = provider.chat_stream(messages, &[], &AtomicBool::new(false), &mut |d| {
        sink.lock().unwrap().push(d.clone());
    });
    let out = deltas.lock().unwrap().clone();
    (out, result)
}

fn text_of(deltas: &[ProviderDelta], kind: DeltaKind) -> String {
    deltas
        .iter()
        .filter(|d| d.kind == kind)
        .map(|d| d.text.as_str())
        .collect()
}

#[test]
fn json_prompt_maps_text_reasoning_tool_and_usage() {
    let fake = start(Behavior {
        mode: Mode::Json,
        prompt_status_first: None,
        prompt_delay: None,
        sse_delay_after_first: None,
        ..Behavior::default()
    });
    let provider = create_provider(&config(&fake.url, 5_000));
    let (deltas, result) = collect(
        provider.as_ref(),
        &[
            json!({"role": "system", "content": "SYS"}),
            json!({"role": "user", "content": "hello oc"}),
        ],
    );
    let response = result.unwrap();
    assert_eq!(response.content, "Hello world");
    assert!(
        response.tool_calls.is_empty(),
        "Hans must not re-dispatch OpenCode tools"
    );
    assert_eq!(text_of(&deltas, DeltaKind::Text), "Hello world");
    assert_eq!(text_of(&deltas, DeltaKind::Reasoning), "thinking");
    assert!(text_of(&deltas, DeltaKind::ToolArgs).contains("pwd"));
    // The tool name travels on the delta, so a turn can filter argument
    // progress by tool instead of dropping every tool's deltas.
    let tool_names: Vec<Option<String>> = deltas
        .iter()
        .filter(|d| d.kind == DeltaKind::ToolArgs)
        .map(|d| d.tool_name.clone())
        .collect();
    assert_eq!(tool_names, vec![Some("bash".to_string())]);
    assert_eq!(response.usage["inputTokens"], 11);
    // Handshake + prompt contract.
    let seen = fake.seen();
    assert_eq!(seen[0].path, "/session");
    assert_eq!(seen[0].body["title"], "hans");
    assert_eq!(seen[1].path, "/session/oc-1/message");
    assert_eq!(seen[1].body["model"], "oc-model");
    assert_eq!(seen[1].body["parts"][0]["type"], "text");
    assert!(seen[1].body["parts"][0]["text"]
        .as_str()
        .unwrap()
        .contains("hello oc"));
    assert_eq!(
        seen[1].headers.get("authorization").map(String::as_str),
        Some(format!("Bearer {MARKER}").as_str())
    );
    for request in &seen {
        assert_hans_user_agent(&request.headers);
        assert!(
            !request.headers.contains_key("x-opencode-session"),
            "plain chat turns must not send a session header"
        );
    }
}

#[test]
fn quota_error_is_classified_without_body_leak() {
    let fake = start(Behavior {
        mode: Mode::Quota,
        prompt_status_first: None,
        prompt_delay: None,
        sse_delay_after_first: None,
        ..Behavior::default()
    });
    let error = create_provider(&config(&fake.url, 5_000))
        .chat(
            &[json!({"role": "user", "content": "hi"})],
            &[],
            &AtomicBool::new(false),
        )
        .unwrap_err();
    assert!(
        error.contains("opencode connector request failed"),
        "{error}"
    );
    assert!(error.contains("HTTP 429"), "{error}");
    assert!(error.contains("code quota_exhausted"), "{error}");
    assert!(error.contains("retry-after 5s"), "{error}");
    assert!(!error.contains(MARKER), "{error}");
}

#[test]
fn sse_streaming_deltas_concatenate_to_final_content() {
    let fake = start(Behavior {
        mode: Mode::Sse,
        prompt_status_first: None,
        prompt_delay: None,
        sse_delay_after_first: None,
        ..Behavior::default()
    });
    let provider = create_provider(&config(&fake.url, 5_000));
    let (deltas, result) = collect(
        provider.as_ref(),
        &[json!({"role": "user", "content": "hi"})],
    );
    let response = result.unwrap();
    assert_eq!(response.content, "Hello");
    assert_eq!(text_of(&deltas, DeltaKind::Text), response.content);
    assert_eq!(text_of(&deltas, DeltaKind::Reasoning), "think ");
    let tool_names: Vec<Option<String>> = deltas
        .iter()
        .filter(|d| d.kind == DeltaKind::ToolArgs)
        .map(|d| d.tool_name.clone())
        .collect();
    assert_eq!(tool_names, vec![Some("bash".to_string())]);
    let ordinals: Vec<u64> = deltas
        .iter()
        .filter(|d| d.kind == DeltaKind::Text)
        .map(|d| d.ordinal)
        .collect();
    assert_eq!(ordinals, vec![0, 1]);
    assert_eq!(response.usage["outputTokens"], 3);
}

#[test]
fn session_is_reused_per_hans_session_and_recreated_on_404() {
    // Reuse: two turns on one Hans session create one OpenCode session.
    let fake = start(Behavior {
        mode: Mode::Json,
        prompt_status_first: None,
        prompt_delay: None,
        sse_delay_after_first: None,
        ..Behavior::default()
    });
    let provider = create_provider(&config(&fake.url, 5_000));
    for _ in 0..2 {
        provider
            .chat_for_session(
                "hans-s1",
                "alice",
                &[json!({"role": "user", "content": "hi"})],
                &[],
                &AtomicBool::new(false),
                &mut |_| {},
            )
            .unwrap();
    }
    assert_eq!(fake.sessions.load(Ordering::Relaxed), 1);
    assert_eq!(fake.count("/message"), 2);
    let message_sessions: Vec<Option<String>> = fake
        .seen()
        .iter()
        .filter(|request| request.path.ends_with("/message"))
        .map(|request| request.headers.get("x-opencode-session").cloned())
        .collect();
    assert_eq!(
        message_sessions,
        vec![Some("hans-s1".to_string()), Some("hans-s1".to_string())]
    );

    // Recreate: a 404 on the cached session triggers one new session + retry.
    let fake = start(Behavior {
        mode: Mode::Json,
        prompt_status_first: Some(404),
        prompt_delay: None,
        sse_delay_after_first: None,
        ..Behavior::default()
    });
    let provider = create_provider(&config(&fake.url, 5_000));
    let response = provider
        .chat_for_session(
            "hans-s9",
            "alice",
            &[json!({"role": "user", "content": "hi"})],
            &[],
            &AtomicBool::new(false),
            &mut |_| {},
        )
        .unwrap();
    assert_eq!(response.content, "Hello world");
    assert_eq!(fake.sessions.load(Ordering::Relaxed), 2);
    let paths: Vec<String> = fake
        .seen()
        .iter()
        .filter(|r| r.path.ends_with("/message"))
        .map(|r| r.path.clone())
        .collect();
    assert_eq!(
        paths,
        vec!["/session/oc-1/message", "/session/oc-2/message"]
    );
}

#[test]
fn cancel_aborts_opencode_session_and_returns_aborted() {
    let fake = start(Behavior {
        mode: Mode::SseDelayed,
        prompt_status_first: None,
        prompt_delay: None,
        sse_delay_after_first: Some(Duration::from_millis(1500)),
        ..Behavior::default()
    });
    let provider = create_provider(&config(&fake.url, 10_000));
    let cancel2 = Arc::new(AtomicBool::new(false));
    let flag2 = cancel2.clone();
    let result = provider.chat_stream(
        &[json!({"role": "user", "content": "hi"})],
        &[],
        &cancel2,
        &mut move |delta| {
            if delta.kind == DeltaKind::Text {
                flag2.store(true, Ordering::Relaxed);
            }
        },
    );
    assert_eq!(result.unwrap_err(), "aborted");
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while fake.aborts.load(Ordering::Relaxed) == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        fake.aborts.load(Ordering::Relaxed) >= 1,
        "abort endpoint must be hit"
    );
}

#[test]
fn abort_error_body_respects_the_timeout_cap() {
    let fake = start(Behavior {
        mode: Mode::SseDelayed,
        sse_delay_after_first: Some(Duration::from_millis(1500)),
        abort_status: Some(500),
        stall_error_body: Some(Duration::from_secs(5)),
        ..Behavior::default()
    });
    let provider = create_provider(&config(&fake.url, 10_000));
    let cancel = Arc::new(AtomicBool::new(false));
    let flag = cancel.clone();
    let started = std::time::Instant::now();
    let result = provider.chat_stream(
        &[json!({"role": "user", "content": "hi"})],
        &[],
        &cancel,
        &mut move |delta| {
            if delta.kind == DeltaKind::Reasoning {
                flag.store(true, Ordering::Relaxed);
            }
        },
    );
    assert_eq!(result.unwrap_err(), "aborted");
    assert!(fake.aborts.load(Ordering::Relaxed) >= 1);
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn cancelled_message_error_body_returns_aborted_promptly() {
    let fake = start(Behavior {
        prompt_error_status: Some(500),
        stall_error_body: Some(Duration::from_secs(10)),
        ..Behavior::default()
    });
    let provider = create_provider(&config(&fake.url, 10_000));
    let cancel = Arc::new(AtomicBool::new(false));
    let flag = cancel.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        flag.store(true, Ordering::Relaxed);
    });
    let started = std::time::Instant::now();
    let result = provider.chat_for_session(
        "s",
        "alice",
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
}

#[test]
fn stalled_message_error_body_without_cancel_keeps_status_classification() {
    let fake = start(Behavior {
        prompt_error_status: Some(500),
        stall_error_body: Some(Duration::from_secs(10)),
        ..Behavior::default()
    });
    let provider = create_provider(&config(&fake.url, 200));
    let started = std::time::Instant::now();
    let error = provider
        .chat_for_session(
            "s",
            "alice",
            &[json!({"role": "user", "content": "hi"})],
            &[],
            &AtomicBool::new(false),
            &mut |_| {},
        )
        .unwrap_err();
    assert!(error.contains("HTTP 500"), "{error}");
    assert!(error.contains("code server_error"), "{error}");
    assert!(!error.contains("aborted"), "{error}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn server_and_network_errors_are_sanitized() {
    let fake = start(Behavior {
        mode: Mode::Error,
        prompt_status_first: None,
        prompt_delay: None,
        sse_delay_after_first: None,
        ..Behavior::default()
    });
    let provider = create_provider(&config(&fake.url, 5_000));
    let error = provider
        .chat(
            &[json!({"role": "user", "content": "hi"})],
            &[],
            &AtomicBool::new(false),
        )
        .unwrap_err();
    assert!(
        error.contains("opencode connector request failed"),
        "{error}"
    );
    assert!(error.contains("HTTP 500"), "{error}");
    assert!(error.contains("code server_error"), "{error}");
    assert!(!error.contains(MARKER), "{error}");
    assert!(!error.contains("127.0.0.1"), "{error}");

    // Unreachable server: bounded, sanitized, no URL/key leak.
    let dead = config("http://127.0.0.1:1", 2_000);
    let provider = create_provider(&dead);
    let started = std::time::Instant::now();
    let error = provider
        .chat(
            &[json!({"role": "user", "content": "hi"})],
            &[],
            &AtomicBool::new(false),
        )
        .unwrap_err();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(
        !error.contains(MARKER) && !error.contains("127.0.0.1"),
        "{error}"
    );
}

#[test]
fn timeout_is_bounded() {
    let fake = start(Behavior {
        mode: Mode::Json,
        prompt_status_first: None,
        prompt_delay: Some(Duration::from_secs(3)),
        sse_delay_after_first: None,
        ..Behavior::default()
    });
    let provider = create_provider(&config(&fake.url, 1_000));
    let started = std::time::Instant::now();
    let error = provider
        .chat(
            &[json!({"role": "user", "content": "hi"})],
            &[],
            &AtomicBool::new(false),
        )
        .unwrap_err();
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "must time out bounded"
    );
    assert!(!error.contains(MARKER), "{error}");
}

#[test]
fn probe_reports_reachable_and_version_without_secrets() {
    let fake = start(Behavior {
        mode: Mode::Json,
        prompt_status_first: None,
        prompt_delay: None,
        sse_delay_after_first: None,
        ..Behavior::default()
    });
    let status = probe_status(&config(&fake.url, 5_000));
    assert_eq!(status["configured"], true);
    assert_eq!(status["reachable"], true);
    assert_eq!(status["version"], "1.2.3-fake");
    assert!(!status.to_string().contains(MARKER));
    assert!(!status.to_string().contains("127.0.0.1"));
    for request in fake.seen() {
        assert_hans_user_agent(&request.headers);
    }
    assert_eq!(probe_opencode(&config(&fake.url, 5_000))["reachable"], true);

    let dead = probe_status(&config("http://127.0.0.1:1", 2_000));
    assert_eq!(dead["reachable"], false);
    assert_eq!(dead["configured"], true);
}

#[test]
fn capped_probe_error_body_respects_the_timeout_cap() {
    let fake = start(Behavior {
        probe_status: Some(500),
        stall_error_body: Some(Duration::from_secs(5)),
        ..Behavior::default()
    });
    let started = std::time::Instant::now();
    let status = probe_status_capped(&config(&fake.url, 5_000), 300);
    assert_eq!(status["reachable"], false);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn config_validation_and_registry_path() {
    let base = |provider: Value| {
        json!({
            "secret": "0123456789abcdef0123456789abcdef",
            "db": "/tmp/hans-oc-test.db",
            "users": [{"username": "alice", "passwordHash": "scrypt$1$a$b", "role": "admin"}],
            "sandbox": {"dataDir": "/tmp/hans-oc-sandboxes"},
            "providers": {"oc": provider},
            "models": [{"id": "oc1", "provider": "oc"}],
        })
    };
    // Userinfo in baseUrl is refused; a model is required; http loopback is fine without a key.
    let bad =
        base(json!({"type": "opencode", "baseUrl": "http://user:pass@127.0.0.1:9", "model": "m"}));
    assert!(validate_config(&bad, "test").is_err());
    let bad = base(json!({"type": "opencode", "baseUrl": "http://127.0.0.1:9"}));
    assert!(validate_config(&bad, "test").is_err());
    let bad = base(json!({"type": "opencode", "model": "m"}));
    assert!(validate_config(&bad, "test").is_err());

    // Registry resolution against the fake server.
    let fake = start(Behavior {
        mode: Mode::Json,
        prompt_status_first: None,
        prompt_delay: None,
        sse_delay_after_first: None,
        ..Behavior::default()
    });
    let good = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": "/tmp/hans-oc-test.db",
        "users": [{"username": "alice", "passwordHash": "scrypt$1$a$b", "role": "admin"}],
        "sandbox": {"dataDir": "/tmp/hans-oc-sandboxes"},
        "providers": {"oc": {"type": "opencode", "baseUrl": fake.url, "model": "oc-model"}},
        "models": [{"id": "oc1", "provider": "oc", "default": true}],
    });
    let config = validate_config(&good, "test").unwrap();
    let registry = hans::models::ModelRegistry::from_config(&config).unwrap();
    let (_, provider) = registry.resolve_for_user(Some("oc1"), "alice").unwrap();
    let response = provider
        .chat_for_session(
            "sess",
            "alice",
            &[json!({"role": "user", "content": "hi"})],
            &[],
            &AtomicBool::new(false),
            &mut |_| {},
        )
        .unwrap();
    assert_eq!(response.content, "Hello world");
    // No apiKey configured -> no Authorization header is invented.
    assert!(fake
        .seen()
        .iter()
        .all(|r| !r.headers.contains_key("authorization")));
}

#[test]
fn without_opencode_config_existing_behaviour_is_unchanged() {
    let mut cfg = config("http://127.0.0.1:1", 1_000);
    cfg.kind = "none".to_string();
    let response = create_provider(&cfg)
        .chat(&[], &[], &AtomicBool::new(false))
        .unwrap();
    assert!(response.content.contains("No model provider is configured"));
    cfg.kind = "fake".to_string();
    let response = create_provider(&cfg)
        .chat(
            &[json!({"role": "user", "content": "ping"})],
            &[],
            &AtomicBool::new(false),
        )
        .unwrap();
    assert_eq!(response.content, "Echo: ping");
}
