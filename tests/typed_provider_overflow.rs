//! Native initial HTTP rejection classification only; no automatic retry.
//! Use synthetic loopback responses and actual Hans adapter entry points.
use hans::config::ProviderConfig;
use hans::provider::{create_provider, ChatResponse, Provider, ProviderFailure};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

fn configuration(kind: &str, url: String) -> ProviderConfig {
    ProviderConfig {
        kind: kind.into(),
        base_url: Some(url),
        api_key: Some("fixture-key".into()),
        model: Some("fixture-model".into()),
        temperature: 0.0,
        max_tokens: Some(64),
        timeout_ms: 2000,
        script: Vec::new(),
        questions: None,
        allowed_users: Vec::new(),
    }
}

fn rejected(
    kind: &str,
    status: u16,
    body: String,
    extra_headers: &str,
) -> (ProviderFailure, usize) {
    let length = body.len();
    rejected_framed(
        kind,
        status,
        body,
        extra_headers,
        Some(length),
        Duration::ZERO,
        2000,
    )
}

fn rejected_framed(
    kind: &str,
    status: u16,
    body: String,
    extra_headers: &str,
    declared_length: Option<usize>,
    linger: Duration,
    timeout_ms: u64,
) -> (ProviderFailure, usize) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    listener.set_nonblocking(true).unwrap();
    let headers = extra_headers.to_string();
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(error) => panic!("synthetic server did not receive request: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut data = Vec::new();
        let mut buf = [0; 4096];
        let end = loop {
            let count = stream.read(&mut buf).unwrap();
            assert_ne!(count, 0);
            data.extend_from_slice(&buf[..count]);
            if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                break at + 4;
            }
        };
        let request_header = String::from_utf8_lossy(&data[..end]);
        let length = request_header
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .and_then(|n| n.trim().parse::<usize>().ok())
            })
            .unwrap_or(0);
        while data.len() < end + length {
            let count = stream.read(&mut buf).unwrap();
            assert_ne!(count, 0);
            data.extend_from_slice(&buf[..count]);
        }
        let content_type = if status == 200 {
            "text/event-stream"
        } else {
            "application/json"
        };
        let length_header = declared_length
            .map(|length| format!("Content-Length: {length}\r\n"))
            .unwrap_or_default();
        let response = format!("HTTP/1.1 {status} fixture\r\nContent-Type: {content_type}\r\n{length_header}Connection: close\r\n{headers}\r\n{body}");
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
        std::thread::sleep(linger);
    });
    let mut config = configuration(kind, url);
    config.timeout_ms = timeout_ms;
    let provider = create_provider(&config);
    let mut deltas = 0;
    let error = provider
        .chat_for_session_classified(
            "session-fixture",
            "alice",
            &[json!({"role":"user","content":"synthetic request"})],
            &[],
            &AtomicBool::new(false),
            &mut |_| deltas += 1,
        )
        .unwrap_err();
    server.join().unwrap();
    (error, deltas)
}

fn rejection(code: &str) -> String {
    json!({"error":{"code":code,"message":"fixture-private-body-marker"}}).to_string()
}

#[test]
fn exact_initial_native_context_codes_are_typed_without_body_or_retry() {
    for (kind, status, code) in [
        ("openai", 400, "context_length_exceeded"),
        ("openai", 413, "context_limit_exceeded"),
        ("anthropic", 400, "context_window_exceeded"),
    ] {
        let (error, deltas) = rejected(kind, status, rejection(code), "");
        assert!(
            error.is_native_context_rejection(),
            "{kind}/{status}/{code}: {error}"
        );
        assert_eq!(deltas, 0);
        let public = error.to_string();
        assert!(public.contains(&format!("HTTP {status}")));
        assert!(!public.contains("fixture-private-body-marker"));
        assert!(!format!("{error:?}").contains("fixture-private-body-marker"));
    }
}

#[test]
fn ambiguous_native_codes_statuses_or_retry_after_stay_terminal() {
    for (status, code, headers) in [
        (429, "context_length_exceeded", ""),
        (500, "context_length_exceeded", ""),
        (413, "other", ""),
        (400, "insufficient_quota", ""),
        (400, "fixture-secret-context_length_exceeded", ""),
        (400, "context_length_exceeded", "Retry-After: 5\r\n"),
        (
            400,
            "context_length_exceeded",
            "Retry-After: Fri, 01 Jan 2027 00:00:00 GMT\r\n",
        ),
    ] {
        let (error, deltas) = rejected("openai", status, rejection(code), headers);
        assert!(
            !error.is_native_context_rejection(),
            "{status}/{code}: {error}"
        );
        assert_eq!(deltas, 0);
        assert!(!error.to_string().contains("fixture-private-body-marker"));
    }
}

#[test]
fn errors_after_accepted_stream_are_terminal_even_with_context_code() {
    for kind in ["openai", "anthropic"] {
        for with_delta in [false, true] {
            let mut body = String::new();
            if with_delta {
                let delta = if kind == "openai" {
                    json!({"choices":[{"delta":{"content":"partial"}}]})
                } else {
                    json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"partial"}})
                };
                body.push_str(&format!("data: {delta}\n\n"));
            }
            let mut error: Value =
                serde_json::from_str(&rejection("context_length_exceeded")).unwrap();
            if kind == "anthropic" {
                error["type"] = json!("error");
            }
            body.push_str(&format!("data: {error}\n\n"));
            let (error, deltas) = rejected(kind, 200, body, "");
            assert!(!error.is_native_context_rejection(), "{kind}/{with_delta}");
            assert_eq!(deltas, usize::from(with_delta));
            assert!(!error.to_string().contains("fixture-private-body-marker"));
        }
    }
}

struct OpaqueProvider;
impl Provider for OpaqueProvider {
    fn chat(&self, _: &[Value], _: &[Value], _: &AtomicBool) -> Result<ChatResponse, String> {
        Err("provider request failed (HTTP 400; code context_length_exceeded)".into())
    }
}

#[test]
fn opaque_and_remote_agent_errors_cannot_claim_native_rejection() {
    let error = OpaqueProvider
        .chat_for_session_classified("s", "alice", &[], &[], &AtomicBool::new(false), &mut |_| {})
        .unwrap_err();
    assert!(!error.is_native_context_rejection());
    // OpenCode's session/remote-agent channel is opaque even if its own HTTP
    // API returns a familiar code. It may have executed external actions.
    for kind in ["opencode", "system-one"] {
        let (error, _) = rejected(kind, 400, rejection("context_length_exceeded"), "");
        assert!(!error.is_native_context_rejection());
        assert!(!error.to_string().contains("fixture-private-body-marker"));
    }
}

#[test]
fn cancelled_native_request_is_terminal_without_network() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let provider = create_provider(&configuration(
        "openai",
        format!("http://{}", listener.local_addr().unwrap()),
    ));
    let error = provider
        .chat_for_session_classified("s", "alice", &[], &[], &AtomicBool::new(true), &mut |_| {
            panic!("cancelled request emitted a delta")
        })
        .unwrap_err();
    assert!(!error.is_native_context_rejection());
    assert!(matches!(listener.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
}

#[test]
fn native_connection_failure_is_terminal() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let provider = create_provider(&configuration("openai", url));
    let error = provider
        .chat_for_session_classified("s", "alice", &[], &[], &AtomicBool::new(false), &mut |_| {})
        .unwrap_err();
    assert!(!error.is_native_context_rejection());
}

#[test]
fn incomplete_http_error_framing_is_never_a_native_candidate() {
    let json = rejection("context_length_exceeded");
    let length = json.len();
    // Complete-looking JSON prefix followed by premature TCP EOF, despite a
    // larger declared body. Public diagnostic text remains sanitized.
    let (error, deltas) = rejected_framed(
        "openai",
        400,
        json.clone(),
        "",
        Some(length + 100),
        Duration::ZERO,
        2000,
    );
    assert!(!error.is_native_context_rejection());
    assert_eq!(deltas, 0);
    assert!(error.to_string().contains("HTTP 400"));
    assert!(!error.to_string().contains("fixture-private-body-marker"));
    // Content-Length is 1*DIGIT. A permissive integer parser may accept a
    // leading plus, but that is not valid HTTP framing and must not qualify.
    let (error, _) = rejected_framed(
        "openai",
        400,
        json.clone(),
        &format!("Content-Length: +{length}\r\n"),
        None,
        Duration::ZERO,
        2000,
    );
    assert!(!error.is_native_context_rejection());
    // Duplicate even identical lengths, and content-encoded bodies, are not
    // trustworthy for this narrow classification contract.
    let (error, _) = rejected_framed(
        "openai",
        400,
        json.clone(),
        &format!("Content-Length: {length}\r\n"),
        Some(length),
        Duration::ZERO,
        2000,
    );
    assert!(!error.is_native_context_rejection());
    let (error, _) = rejected_framed(
        "openai",
        400,
        json.clone(),
        "Content-Encoding: gzip\r\n",
        Some(length),
        Duration::ZERO,
        2000,
    );
    assert!(!error.is_native_context_rejection());
    // A clean close with invalid/truncated JSON also fails closed.
    let truncated = json[..json.len() - 2].to_string();
    let (error, _) = rejected("openai", 400, truncated, "");
    assert!(!error.is_native_context_rejection());
    // Full JSON bytes but no completion before the read deadline.
    let (error, _) = rejected_framed(
        "openai",
        400,
        json.clone(),
        "",
        Some(length + 100),
        Duration::from_millis(650),
        250,
    );
    assert!(!error.is_native_context_rejection());
    // Valid JSON + whitespace at and beyond the diagnostic cap. A parsed
    // prefix does not prove complete, bounded transport framing.
    for cap_size in [64 * 1024, 65 * 1024] {
        let padded = format!("{json}{}", " ".repeat(cap_size - length));
        let (error, _) = rejected("openai", 400, padded, "");
        assert!(!error.is_native_context_rejection());
    }
}

#[test]
fn close_delimited_and_chunked_framing_are_terminal_without_exact_content_length() {
    let json = rejection("context_length_exceeded");
    let (error, _) = rejected_framed(
        "anthropic",
        400,
        json.clone(),
        "",
        None,
        Duration::ZERO,
        2000,
    );
    assert!(!error.is_native_context_rejection());
    let valid = format!("{:x}\r\n{json}\r\n0\r\n\r\n", json.len());
    let (error, _) = rejected_framed(
        "openai",
        400,
        valid,
        "Transfer-Encoding: chunked\r\n",
        None,
        Duration::ZERO,
        2000,
    );
    assert!(!error.is_native_context_rejection(), "{error}");
    let incomplete = format!("{:x}\r\n{json}\r\n", json.len());
    let (error, _) = rejected_framed(
        "openai",
        400,
        incomplete,
        "Transfer-Encoding: chunked\r\n",
        None,
        Duration::ZERO,
        2000,
    );
    assert!(!error.is_native_context_rejection());
    // The decoder may tolerate EOF part-way through an oversized declared
    // chunk. Even a complete-looking JSON prefix cannot qualify.
    let incomplete = format!("{:x}\r\n{json}\r\n", json.len() + 100);
    let (error, _) = rejected_framed(
        "openai",
        400,
        incomplete,
        "Transfer-Encoding: chunked\r\n",
        None,
        Duration::ZERO,
        2000,
    );
    assert!(!error.is_native_context_rejection());
    // Decoders can also normalize a plus-prefixed chunk size or accept a
    // terminating chunk without its final CRLF. Neither is proof of framing.
    for malformed in [
        format!("{:x}\r\n{json}\r\n0\r\n", json.len()),
        format!("+{:x}\r\n{json}\r\n0\r\n\r\n", json.len()),
    ] {
        let (error, _) = rejected_framed(
            "openai",
            400,
            malformed,
            "Transfer-Encoding: chunked\r\n",
            None,
            Duration::ZERO,
            2000,
        );
        assert!(!error.is_native_context_rejection());
    }
    // Conflicting Content-Length and Transfer-Encoding is not trustworthy.
    let valid = format!("{:x}\r\n{json}\r\n0\r\n\r\n", json.len());
    let len = valid.len();
    let (error, _) = rejected_framed(
        "openai",
        400,
        valid,
        "Transfer-Encoding: chunked\r\n",
        Some(len),
        Duration::ZERO,
        2000,
    );
    assert!(!error.is_native_context_rejection());
}

fn redirect_probe(status: u16, classified: bool) -> (Vec<String>, bool, String) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let target = format!("{url}/fixture-private-redirect");
    listener.set_nonblocking(true).unwrap();
    let server = std::thread::spawn(move || {
        let mut methods = Vec::new();
        for attempt in 0..2 {
            let deadline = Instant::now() + Duration::from_secs(if attempt == 0 { 3 } else { 1 });
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return methods;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("synthetic redirect listener: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut data = Vec::new();
            let mut buf = [0; 4096];
            let end = loop {
                let size = stream.read(&mut buf).unwrap();
                assert_ne!(size, 0);
                data.extend_from_slice(&buf[..size]);
                if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    break at + 4;
                }
            };
            let header = String::from_utf8_lossy(&data[..end]);
            methods.push(header.split_whitespace().next().unwrap().to_string());
            let len = header
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|n| n.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            while data.len() < end + len {
                let size = stream.read(&mut buf).unwrap();
                assert_ne!(size, 0);
                data.extend_from_slice(&buf[..size]);
            }
            let response = if attempt == 0 {
                format!("HTTP/1.1 {status} redirect\r\nLocation: {target}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            } else {
                let body = rejection("context_length_exceeded");
                format!("HTTP/1.1 400 bad request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len())
            };
            stream.write_all(response.as_bytes()).unwrap();
        }
        methods
    });
    let provider = create_provider(&configuration("openai", url));
    let messages = [json!({"role":"user","content":"synthetic redirect"})];
    let (typed, display) = if classified {
        let error = provider
            .chat_for_session_classified(
                "s",
                "alice",
                &messages,
                &[],
                &AtomicBool::new(false),
                &mut |_| {},
            )
            .unwrap_err();
        (error.is_native_context_rejection(), error.to_string())
    } else {
        let error = provider
            .chat_for_session(
                "s",
                "alice",
                &messages,
                &[],
                &AtomicBool::new(false),
                &mut |_| {},
            )
            .unwrap_err();
        (false, error)
    };
    (server.join().unwrap(), typed, display)
}

#[test]
fn classified_native_redirects_are_terminal_without_following_location() {
    for status in [302, 307] {
        let (methods, typed, display) = redirect_probe(status, true);
        assert_eq!(methods, vec!["POST"], "{status}");
        assert!(!typed, "{status}: {display}");
        assert!(!display.contains("fixture-private-redirect"));
    }
    let (methods, _, display) = redirect_probe(302, false);
    assert_eq!(
        methods,
        vec!["POST", "GET"],
        "legacy opaque behavior remains unchanged"
    );
    assert!(display.contains("HTTP 400"));
    assert!(!display.contains("fixture-private-body-marker"));
}
