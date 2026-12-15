//! MCP push-events integration: a fake in-process HTTP MCP server (std
//! TcpListener, thread per connection) drives discovery, streaming,
//! dedup/resume, pause, gap and permission regressions end to end through
//! the automation runtime. Local fixtures only; polls use deadlines.

use base64::Engine;
use hans::agent::Agent;
use hans::automations::AutomationRuntime;
use hans::config::{validate_config, Config};
use hans::crypto::Crypto;
use hans::db::Store;
use hans::http::{bind, serve_listener, App};
use hans::mcp::McpManager;
use hans::ratelimit::RateLimiter;
use hans::sandbox::Sandbox;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ---------- fake MCP server ----------

#[derive(Clone)]
enum FrameSpec {
    Active {
        cursor: Option<&'static str>,
        truncated: bool,
    },
    Event {
        event_id: &'static str,
        data: Value,
        cursor: Option<&'static str>,
    },
    Terminated,
    Delay(u64),
}

#[derive(Clone, Copy, PartialEq)]
enum After {
    Hold,
    Close,
    Silent,
}

#[derive(Clone)]
struct Script {
    frames: Vec<FrameSpec>,
    after: After,
}

#[derive(Default)]
struct FakeInner {
    capable: bool,
    events_list_calls: usize,
    stream_params: Vec<Value>,
    scripts: VecDeque<Script>,
    init_offered_events_ext: bool,
    tool_call_headers: Vec<String>,
    active_streams: usize,
    delist_ping: bool,
    payload_strict: bool,
    stream_reject: bool,
    events_list_error: bool,
    bad_event: bool,
    heartbeat_ms: u64,
}

type Shared = Arc<Mutex<FakeInner>>;

fn notif(id: u64, method: &str, params: Value) -> Value {
    let mut params = params;
    if let Some(object) = params.as_object_mut() {
        object.insert(
            "_meta".to_string(),
            json!({"io.modelcontextprotocol/subscriptionId": id}),
        );
    }
    json!({"jsonrpc": "2.0", "method": method, "params": params})
}

fn frame_value(id: u64, frame: &FrameSpec, heartbeat_ms: u64) -> Value {
    match frame {
        FrameSpec::Active { cursor, truncated } => {
            let mut params = json!({"heartbeatMs": heartbeat_ms, "truncated": truncated});
            if let Some(cursor) = cursor {
                params["cursor"] = json!(cursor);
            }
            notif(id, "notifications/events/active", params)
        }
        FrameSpec::Event {
            event_id,
            data,
            cursor,
        } => {
            let mut params = json!({
                "eventId": event_id,
                "name": "ping",
                "timestamp": "2026-12-15T00:00:00Z",
                "data": data.clone(),
            });
            if let Some(cursor) = cursor {
                params["cursor"] = json!(cursor);
            }
            notif(id, "notifications/events/event", params)
        }
        FrameSpec::Terminated => notif(id, "notifications/events/terminated", json!({})),
        FrameSpec::Delay(_) => json!({}),
    }
}

struct StreamGuard(Shared);
impl Drop for StreamGuard {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.0.lock() {
            inner.active_streams = inner.active_streams.saturating_sub(1);
        }
    }
}

fn read_request(stream: &mut TcpStream) -> (String, Value) {
    let mut buffer = [0u8; 8192];
    let mut data: Vec<u8> = Vec::new();
    let header_end = loop {
        let read = stream.read(&mut buffer).unwrap_or(0);
        if read == 0 {
            break data.len();
        }
        data.extend_from_slice(&buffer[..read]);
        if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
    };
    let header = String::from_utf8_lossy(&data[..header_end]).to_string();
    let length = header
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while data.len() < header_end + length {
        let read = stream.read(&mut buffer).unwrap_or(0);
        if read == 0 {
            break;
        }
        data.extend_from_slice(&buffer[..read]);
    }
    let body = &data[header_end..(header_end + length).min(data.len())];
    let request: Value = serde_json::from_slice(body).unwrap_or(json!({}));
    (header, request)
}

fn write_json(stream: &mut TcpStream, value: &Value, session: bool) {
    let body = value.to_string();
    let session_line = if session {
        "mcp-session-id: fake-session\r\n"
    } else {
        ""
    };
    let header = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n{session_line}content-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

fn handle_conn(mut stream: TcpStream, shared: Shared) {
    let (header, request) = read_request(&mut stream);
    let header_lower = header.to_ascii_lowercase();
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let id_num = id.as_u64().unwrap_or(0);
    let method = request
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let capable = shared.lock().map(|inner| inner.capable).unwrap_or(false);
    match method.as_str() {
        "initialize" => {
            let offered = request
                .get("params")
                .and_then(|p| p.get("capabilities"))
                .and_then(|c| c.get("extensions"))
                .and_then(|e| e.get("io.modelcontextprotocol/events"))
                .is_some();
            if let Ok(mut inner) = shared.lock() {
                inner.init_offered_events_ext = offered;
            }
            let result = if capable && offered {
                json!({
                    "protocolVersion": "2026-07-28",
                    "capabilities": {"extensions": {"io.modelcontextprotocol/events": {"listChanged": true}}}
                })
            } else {
                json!({"protocolVersion": "2024-11-05", "capabilities": {}})
            };
            write_json(
                &mut stream,
                &json!({"jsonrpc": "2.0", "id": id, "result": result}),
                true,
            );
        }
        "tools/list" => write_json(
            &mut stream,
            &json!({"jsonrpc": "2.0", "id": id, "result": {"tools": [{
                "name": "add", "description": "Add", "inputSchema": {"type": "object"}
            }]}}),
            false,
        ),
        "tools/call" => {
            if let Ok(mut inner) = shared.lock() {
                inner.tool_call_headers.push(header_lower.clone());
            }
            write_json(
                &mut stream,
                &json!({"jsonrpc": "2.0", "id": id, "result": {"content": [{"type": "text", "text": "42"}]}}),
                false,
            );
        }
        "events/list" => {
            let (delist, strict, list_error, bad_event) = {
                let mut inner = shared.lock().unwrap();
                inner.events_list_calls += 1;
                (
                    inner.delist_ping,
                    inner.payload_strict,
                    inner.events_list_error,
                    inner.bad_event,
                )
            };
            if list_error {
                write_json(
                    &mut stream,
                    &json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "method not found"}}),
                    false,
                );
            } else if capable {
                let mut events = Vec::new();
                if !delist {
                    let required = if strict {
                        json!(["message", "extra_required"])
                    } else {
                        json!(["message"])
                    };
                    events.push(json!({
                        "name": "ping",
                        "description": "A ping happened",
                        "delivery": ["push"],
                        "inputSchema": {
                            "type": "object",
                            "properties": {"topic": {"type": "string"}},
                            "required": ["topic"],
                            "additionalProperties": false
                        },
                        "payloadSchema": {
                            "type": "object",
                            "properties": {
                                "message": {"type": "string"},
                                "n": {"type": "integer"}
                            },
                            "required": required,
                            "additionalProperties": false
                        }
                    }));
                }
                if bad_event {
                    events.push(json!({
                        "name": "badping",
                        "delivery": ["push"],
                        "inputSchema": {"type": "object"},
                        "payloadSchema": {"type": "string", "pattern": "^x"}
                    }));
                }
                write_json(
                    &mut stream,
                    &json!({"jsonrpc": "2.0", "id": id, "result": {"events": events}}),
                    false,
                );
            } else {
                write_json(
                    &mut stream,
                    &json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "method not found"}}),
                    false,
                );
            }
        }
        "events/stream" => {
            if shared
                .lock()
                .map(|inner| inner.stream_reject)
                .unwrap_or(false)
            {
                write_json(
                    &mut stream,
                    &json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32602, "message": "subscription rejected"}}),
                    false,
                );
                return;
            }
            let heartbeat_ms = shared
                .lock()
                .map(|inner| {
                    if inner.heartbeat_ms == 0 {
                        30_000
                    } else {
                        inner.heartbeat_ms
                    }
                })
                .unwrap_or(30_000);
            let (script, _guard) = {
                let mut inner = shared.lock().unwrap();
                inner.active_streams += 1;
                inner
                    .stream_params
                    .push(request.get("params").cloned().unwrap_or(Value::Null));
                let script = inner.scripts.pop_front().unwrap_or(Script {
                    frames: vec![FrameSpec::Active {
                        cursor: None,
                        truncated: false,
                    }],
                    after: After::Hold,
                });
                (script, StreamGuard(shared.clone()))
            };
            let header =
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n";
            let _ = stream.write_all(header.as_bytes());
            for frame in &script.frames {
                if let FrameSpec::Delay(ms) = frame {
                    std::thread::sleep(Duration::from_millis(*ms));
                    continue;
                }
                let line = format!("data: {}\n\n", frame_value(id_num, frame, heartbeat_ms));
                if stream.write_all(line.as_bytes()).is_err() {
                    return;
                }
            }
            let _ = stream.flush();
            if script.after == After::Close {
                return;
            }
            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
            let mut peek = [0u8; 1];
            loop {
                match stream.peek(&mut peek) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        if script.after == After::Silent {
                            continue;
                        }
                        let heartbeat = format!(
                            "data: {}\n\n",
                            notif(id_num, "notifications/events/heartbeat", json!({}))
                        );
                        if stream.write_all(heartbeat.as_bytes()).is_err() {
                            break;
                        }
                        let _ = stream.flush();
                    }
                    Err(_) => break,
                }
            }
        }
        _ => write_json(
            &mut stream,
            &json!({"jsonrpc": "2.0", "id": id, "result": {}}),
            false,
        ),
    }
}

fn spawn_fake(capable: bool) -> (String, Shared) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let shared: Shared = Arc::new(Mutex::new(FakeInner {
        capable,
        ..Default::default()
    }));
    let worker = shared.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            let conn_shared = worker.clone();
            std::thread::spawn(move || handle_conn(stream, conn_shared));
        }
    });
    (url, shared)
}

fn queue_script(shared: &Shared, script: Script) {
    shared.lock().unwrap().scripts.push_back(script);
}

fn fake_get<F: Fn(&FakeInner) -> T, T>(shared: &Shared, f: F) -> T {
    f(&shared.lock().unwrap())
}

// ---------- runtime fixture ----------

struct Fixture {
    dir: PathBuf,
    store: Arc<Store>,
    runtime: AutomationRuntime,
    fake: Shared,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.runtime.stop_event_listeners();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture(capable: bool, permission: Option<&str>) -> Fixture {
    fixture_enabled(capable, permission, true)
}

fn fixture_enabled(capable: bool, permission: Option<&str>, enabled: bool) -> Fixture {
    let (url, fake) = spawn_fake(capable);
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!(
        "hans-mcp-events-{}-{capable}-{suffix}",
        std::process::id()
    ));
    let mut server = json!({"name": "web", "url": url.clone()});
    if let Some(permission) = permission {
        server["permission"] = json!(permission);
    }
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": "scrypt$test", "role": "admin"},
            {"username": "bob", "passwordHash": "scrypt$test", "role": "user"}
        ],
        "sandbox": {
            "runtime": "local",
            "dataDir": dir.join("sandboxes"),
            "uidBase": 29000,
            "commandTimeoutMs": 10000,
            "codeTimeoutMs": 5000,
            "codeMaxOutputBytes": 65536,
            "codeMaxHeapBytes": 33554432
        },
        "provider": {"type": "fake", "script": [{"content": "done"}]},
        "agent": {"maxSteps": 2, "historyMessages": 10, "maxSubagentDepth": 2},
        "limits": {"messagesPerMinute": 1000, "toolCallsPerMinute": 1000},
        "automations": {
            "enabled": enabled,
            "minIntervalSecs": 60,
            "codeMinIntervalSecs": 15,
            "tickSecs": 5,
            "codeTimeoutMs": 4000
        },
        "mcp": {
            "timeoutMs": 2000,
            "servers": [server],
            "agents": {"general": ["web"]}
        }
    });
    let config = validate_config(&input, "mcp-events-test").unwrap();
    let crypto = Crypto::from_config(None, &config.secret, false).unwrap();
    let store = Arc::new(Store::open_with_crypto(&config.db, crypto).unwrap());
    let sandbox = Arc::new(Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap());
    let limiter = Arc::new(RateLimiter::new());
    let mcp = Arc::new(McpManager::with_events_enabled(
        &config.mcp,
        config.automations.enabled,
    ));
    let agent = Arc::new(Agent::new(
        store.clone(),
        sandbox.clone(),
        Arc::new(hans::provider::FakeProvider::new(&config.provider)),
        config.agent.clone(),
        Arc::new(config.clone()),
        config.limits.clone(),
        limiter.clone(),
        mcp.clone(),
    ));
    let runtime = AutomationRuntime {
        store: store.clone(),
        sandbox,
        agent,
        config: Arc::new(config),
        limiter,
        doorbell: Arc::new(hans::automations::Doorbell::new()),
        mcp,
        listeners: hans::automation_events::ListenerRegistry::new(),
        models: None,
        events: Arc::new(hans::events::EventBus::new()),
        jobs: None,
    };
    Fixture {
        dir,
        store,
        runtime,
        fake,
    }
}

fn tick_until<F: FnMut(&Fixture) -> bool>(fixture: &Fixture, what: &str, mut cond: F) {
    let start = Instant::now();
    loop {
        fixture.runtime.tick().unwrap();
        if cond(fixture) {
            return;
        }
        if start.elapsed() > Duration::from_secs(20) {
            panic!("timed out waiting for {what}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wait_until<F: FnMut() -> bool>(what: &str, mut cond: F) {
    let start = Instant::now();
    loop {
        if cond() {
            return;
        }
        if start.elapsed() > Duration::from_secs(20) {
            panic!("timed out waiting for {what}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn event_body(session: &hans::db::Session, action: Value) -> Value {
    json!({
        "name": "on ping",
        "trigger": {"type": "event", "server": "web", "event": "ping", "args": {"topic": "news"}},
        "action": action,
        "sessionId": session.id,
    })
}

fn code_action() -> Value {
    json!({
        "type": "code",
        "source": "return {state: {count: (state.count || 0) + 1, last: args.event.eventId, seen: args.event.data.message, keep: args.keep}}"
    })
}

fn automation(fixture: &Fixture, id: &str) -> hans::automation_store::Automation {
    fixture.store.get_automation(id, "alice").unwrap().unwrap()
}

// ---------- tests ----------

#[test]
fn legacy_server_tools_work_events_never_called_and_create_fails() {
    let fixture = fixture(false, None);
    let manager = &fixture.runtime.mcp;
    let definitions = manager.tool_definitions("general", &[], None);
    assert_eq!(definitions.len(), 1);
    assert_eq!(definitions[0]["function"]["name"], "mcp__web__add");
    let result = manager.call(
        "general",
        "mcp__web__add",
        &json!({"a": 1, "b": 2}),
        &Arc::new(AtomicBool::new(false)),
        &[],
        None,
        None,
    );
    assert_eq!(result.unwrap(), "42");

    let info = manager.server_info("web").unwrap();
    assert_eq!(info.protocol_version.as_deref(), Some("2024-11-05"));
    assert!(!info.events_capable);
    assert!(fake_get(&fixture.fake, |inner| inner.init_offered_events_ext));
    // Legacy negotiation: no modern headers on the tool call.
    let headers = fake_get(&fixture.fake, |inner| inner.tool_call_headers.clone());
    assert!(
        !headers[0].contains("mcp-protocol-version"),
        "legacy servers must not see modern headers: {}",
        headers[0]
    );

    let session = fixture.store.create_session("alice", "legacy").unwrap();
    let error = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(&session, json!({"type": "prompt", "prompt": "hi"})),
            None,
        )
        .unwrap_err();
    assert!(error.contains("offers no push events"), "{error}");
    assert_eq!(fake_get(&fixture.fake, |inner| inner.events_list_calls), 0);
}

#[test]
fn capable_discovery_validates_args_and_rejects_shell() {
    let fixture = fixture(true, None);
    let types = fixture.runtime.mcp.list_events("web", false).unwrap();
    assert_eq!(types.len(), 1);
    assert_eq!(types[0].name, "ping");
    assert_eq!(types[0].delivery, vec!["push".to_string()]);
    let info = fixture.runtime.mcp.server_info("web").unwrap();
    assert_eq!(info.protocol_version.as_deref(), Some("2026-07-28"));
    assert!(info.events_capable);

    let session = fixture.store.create_session("alice", "capable").unwrap();
    for bad_args in [
        json!({"topic": 123}),
        json!({}),
        json!({"topic": "news", "extra": true}),
    ] {
        let mut body = event_body(&session, json!({"type": "prompt", "prompt": "hi"}));
        body["trigger"]["args"] = bad_args.clone();
        let error = fixture
            .runtime
            .create("alice", &session, &body, None)
            .unwrap_err();
        assert!(error.contains("inputSchema"), "{bad_args}: {error}");
    }

    let shell_body = event_body(&session, json!({"type": "shell", "command": "echo hi"}));
    let error = fixture
        .runtime
        .create("alice", &session, &shell_body, None)
        .unwrap_err();
    assert!(error.contains("shell is not allowed"), "{error}");

    let mut body = event_body(&session, json!({"type": "prompt", "prompt": "hi"}));
    body["args"] = json!({"keep": 1});
    let created = fixture
        .runtime
        .create("alice", &session, &body, None)
        .unwrap();
    assert_eq!(
        created.next_due_at,
        i64::MAX,
        "event triggers are never time-due"
    );
    let subscription = fixture
        .store
        .event_subscription(&created.id)
        .unwrap()
        .unwrap();
    assert_eq!(subscription.server, "web");
    assert_eq!(subscription.event_name, "ping");
}

#[test]
fn push_event_runs_code_automation_with_payload() {
    let fixture = fixture(true, None);
    queue_script(
        &fixture.fake,
        Script {
            frames: vec![
                FrameSpec::Active {
                    cursor: Some("c0"),
                    truncated: false,
                },
                FrameSpec::Event {
                    event_id: "e1",
                    data: json!({"message": "hello", "n": 1}),
                    cursor: Some("c1"),
                },
            ],
            after: After::Hold,
        },
    );
    let session = fixture.store.create_session("alice", "push").unwrap();
    let mut body = event_body(&session, code_action());
    body["args"] = json!({"keep": 7});
    let created = fixture
        .runtime
        .create("alice", &session, &body, None)
        .unwrap();

    tick_until(&fixture, "code run with payload", |fx| {
        automation(fx, &created.id).state["seen"] == "hello"
    });
    let after = automation(&fixture, &created.id);
    assert_eq!(after.run_count, 1);
    assert_eq!(after.state["last"], "e1");
    assert_eq!(after.state["keep"], 7);
    let params = fake_get(&fixture.fake, |inner| inner.stream_params.clone());
    assert_eq!(params[0]["name"], "ping");
    assert!(
        params[0].get("cursor").is_none(),
        "first stream has no cursor"
    );

    // Modern negotiation sends the protocol/method/name headers on tools.
    let result = fixture.runtime.mcp.call(
        "general",
        "mcp__web__add",
        &json!({}),
        &Arc::new(AtomicBool::new(false)),
        &[],
        None,
        None,
    );
    assert_eq!(result.unwrap(), "42");
    let headers = fake_get(&fixture.fake, |inner| inner.tool_call_headers.clone());
    let joined = headers.join("\n");
    assert!(
        joined.contains("mcp-protocol-version: 2026-07-28"),
        "{joined}"
    );
    assert!(joined.contains("mcp-method: tools/call"), "{joined}");
    assert!(joined.contains("mcp-name: add"), "{joined}");
}

#[test]
fn replayed_event_after_reconnect_does_not_rerun() {
    let fixture = fixture(true, None);
    for _ in 0..2 {
        queue_script(
            &fixture.fake,
            Script {
                frames: vec![
                    FrameSpec::Active {
                        cursor: Some("c0"),
                        truncated: false,
                    },
                    FrameSpec::Event {
                        event_id: "e1",
                        data: json!({"message": "hello"}),
                        cursor: Some("c1"),
                    },
                ],
                after: After::Close,
            },
        );
    }
    let session = fixture.store.create_session("alice", "dedup").unwrap();
    let created = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(&session, code_action()),
            None,
        )
        .unwrap();
    tick_until(&fixture, "first run", |fx| {
        automation(fx, &created.id).run_count == 1
    });
    // Let the reconnect + replay happen, then prove no second run.
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(1500) {
        fixture.runtime.tick().unwrap();
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(automation(&fixture, &created.id).run_count, 1);
    assert!(
        fake_get(&fixture.fake, |inner| inner.stream_params.len()) >= 2,
        "listener must have reconnected and replayed"
    );
}

#[test]
fn resume_sends_persisted_cursor_and_only_later_events_run() {
    let fixture = fixture(true, None);
    queue_script(
        &fixture.fake,
        Script {
            frames: vec![
                FrameSpec::Active {
                    cursor: Some("c0"),
                    truncated: false,
                },
                FrameSpec::Event {
                    event_id: "e1",
                    data: json!({"message": "first"}),
                    cursor: Some("c1"),
                },
            ],
            after: After::Close,
        },
    );
    queue_script(
        &fixture.fake,
        Script {
            frames: vec![
                FrameSpec::Active {
                    cursor: Some("c1"),
                    truncated: false,
                },
                FrameSpec::Event {
                    event_id: "e2",
                    data: json!({"message": "second"}),
                    cursor: Some("c2"),
                },
            ],
            after: After::Hold,
        },
    );
    let session = fixture.store.create_session("alice", "resume").unwrap();
    let created = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(&session, code_action()),
            None,
        )
        .unwrap();
    tick_until(&fixture, "second run after resume", |fx| {
        let item = automation(fx, &created.id);
        item.run_count == 2 && item.state["seen"] == "second"
    });
    let params = fake_get(&fixture.fake, |inner| inner.stream_params.clone());
    assert_eq!(
        params[1]["cursor"], "c1",
        "reconnect resumes from persisted cursor"
    );
}

#[test]
fn pause_cancels_listener_and_stops_runs() {
    let fixture = fixture(true, None);
    queue_script(
        &fixture.fake,
        Script {
            frames: vec![
                FrameSpec::Active {
                    cursor: Some("c0"),
                    truncated: false,
                },
                FrameSpec::Event {
                    event_id: "e1",
                    data: json!({"message": "hello"}),
                    cursor: Some("c1"),
                },
            ],
            after: After::Hold,
        },
    );
    let session = fixture.store.create_session("alice", "pause").unwrap();
    let created = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(&session, code_action()),
            None,
        )
        .unwrap();
    tick_until(&fixture, "first run", |fx| {
        automation(fx, &created.id).run_count == 1
    });
    assert!(fixture.runtime.listeners.is_listening(&created.id));

    assert!(fixture
        .store
        .set_automation_status(&created.id, "alice", "paused")
        .unwrap());
    tick_until(&fixture, "listener cancelled", |fx| {
        !fx.runtime.listeners.is_listening(&created.id)
    });
    wait_until("fake stream closed", || {
        fake_get(&fixture.fake, |inner| inner.active_streams) == 0
    });
    for _ in 0..4 {
        fixture.runtime.tick().unwrap();
        std::thread::sleep(Duration::from_millis(60));
    }
    assert_eq!(automation(&fixture, &created.id).run_count, 1);
}

#[test]
fn gap_is_visible_preserves_cursor_and_resume_recovers() {
    let fixture = fixture(true, None);
    queue_script(
        &fixture.fake,
        Script {
            frames: vec![
                FrameSpec::Active {
                    cursor: Some("c0"),
                    truncated: false,
                },
                FrameSpec::Event {
                    event_id: "e1",
                    data: json!({"message": "first"}),
                    cursor: Some("c1"),
                },
            ],
            after: After::Close,
        },
    );
    queue_script(
        &fixture.fake,
        Script {
            frames: vec![FrameSpec::Active {
                cursor: None,
                truncated: true,
            }],
            after: After::Hold,
        },
    );
    queue_script(
        &fixture.fake,
        Script {
            frames: vec![
                FrameSpec::Active {
                    cursor: Some("c2"),
                    truncated: false,
                },
                FrameSpec::Event {
                    event_id: "e2",
                    data: json!({"message": "second"}),
                    cursor: Some("c3"),
                },
            ],
            after: After::Hold,
        },
    );
    let session = fixture.store.create_session("alice", "gap").unwrap();
    let created = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(&session, code_action()),
            None,
        )
        .unwrap();
    tick_until(&fixture, "first run", |fx| {
        automation(fx, &created.id).run_count == 1
    });
    tick_until(&fixture, "gap status", |fx| {
        fx.store
            .event_subscription(&created.id)
            .unwrap()
            .map(|sub| sub.status == "gap")
            .unwrap_or(false)
    });
    let sub = fixture
        .store
        .event_subscription(&created.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        sub.cursor.as_deref(),
        Some("c1"),
        "gap must not reset the cursor"
    );
    assert!(sub.error.is_some());
    assert_eq!(
        automation(&fixture, &created.id).run_count,
        1,
        "no run from a gap"
    );

    // Manual resume clears the terminal state; the next stream runs events.
    assert!(fixture
        .store
        .set_automation_status(&created.id, "alice", "active")
        .unwrap());
    tick_until(&fixture, "run after resume", |fx| {
        automation(fx, &created.id).run_count == 2
    });
}

#[test]
fn push_event_prompt_action_gets_delimited_untrusted_block() {
    let fixture = fixture(true, None);
    queue_script(
        &fixture.fake,
        Script {
            frames: vec![
                FrameSpec::Active {
                    cursor: Some("c0"),
                    truncated: false,
                },
                FrameSpec::Event {
                    event_id: "e1",
                    data: json!({"message": "hello"}),
                    cursor: Some("c1"),
                },
            ],
            after: After::Hold,
        },
    );
    let session = fixture
        .store
        .create_session("alice", "prompt-push")
        .unwrap();
    let created = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(
                &session,
                json!({"type": "prompt", "prompt": "ping arrived"}),
            ),
            None,
        )
        .unwrap();
    tick_until(&fixture, "prompt queued", |fx| {
        fx.store.pending_inbox_count(&session.id, "alice").unwrap() == 1
    });
    let _ = &created;
    let drained = fixture.store.drain_inbox(&session.id, "alice").unwrap();
    assert_eq!(drained.len(), 1);
    assert!(drained[0].text.contains("ping arrived"));
    assert!(
        drained[0]
            .text
            .contains("[Untrusted MCP event from \"web\" \"ping\" (\"e1\")"),
        "{}",
        drained[0].text
    );
    assert!(drained[0].text.contains("\"hello\""));
    let metadata = drained[0].metadata.clone().unwrap();
    assert_eq!(metadata["mcpEvent"]["eventId"], "e1");
    assert_eq!(metadata["mcpEvent"]["server"], "web");
}

#[test]
fn oversized_event_is_dropped_without_running() {
    let fixture = fixture(true, None);
    queue_script(
        &fixture.fake,
        Script {
            frames: vec![
                FrameSpec::Active {
                    cursor: Some("c0"),
                    truncated: false,
                },
                FrameSpec::Event {
                    event_id: "big",
                    data: json!({"message": "x".repeat(20_000)}),
                    cursor: Some("c1"),
                },
            ],
            after: After::Hold,
        },
    );
    let session = fixture.store.create_session("alice", "oversize").unwrap();
    let created = fixture
        .runtime
        .create(
            "alice",
            &session,
            &event_body(&session, code_action()),
            None,
        )
        .unwrap();
    tick_until(&fixture, "oversize error status", |fx| {
        fx.store
            .event_subscription(&created.id)
            .unwrap()
            .map(|sub| sub.status == "error")
            .unwrap_or(false)
    });
    assert_eq!(automation(&fixture, &created.id).run_count, 0);
}

#[test]
fn allowlist_and_permission_regressions() {
    // Agent without the server in its allowlist (`plan` has no MCP entry).
    let ungated = fixture(true, None);
    let plan = ungated
        .store
        .create_agent_session("alice", "plan", "plan", None)
        .unwrap();
    let error = ungated
        .runtime
        .create(
            "alice",
            &plan,
            &event_body(&plan, json!({"type": "prompt", "prompt": "hi"})),
            None,
        )
        .unwrap_err();
    assert!(error.contains("not available to the plan agent"), "{error}");
    drop(ungated);

    // Permission-gated server: bob's role holds no permissions.
    let gated = fixture(true, Some("mcp:web"));
    let bob_session = gated.store.create_session("bob", "bob").unwrap();
    let error = gated
        .runtime
        .create(
            "bob",
            &bob_session,
            &event_body(&bob_session, json!({"type": "prompt", "prompt": "hi"})),
            None,
        )
        .unwrap_err();
    assert!(error.contains("requires permission mcp:web"), "{error}");
    // The admin wildcard passes the same gate.
    let alice_session = gated.store.create_session("alice", "alice").unwrap();
    assert!(gated
        .runtime
        .create(
            "alice",
            &alice_session,
            &event_body(&alice_session, json!({"type": "prompt", "prompt": "hi"})),
            None,
        )
        .is_ok());
}

// ---------- HTTP endpoint + slash ----------

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
    store: Arc<Store>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn http_fixture(capable: bool) -> TestServer {
    http_fixture_enabled(capable, true)
}

fn http_fixture_enabled(capable: bool, enabled: bool) -> TestServer {
    let (url, _fake) = spawn_fake(capable);
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).expect("random source");
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!(
        "hans-mcp-events-http-{}-{suffix}",
        std::process::id()
    ));
    let input = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "admin", "passwordHash": hans::auth::hash_password("admin-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hans::auth::hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {
            "runtime": "local",
            "dataDir": dir.join("sandboxes"),
            "uidBase": 30_000,
            "commandTimeoutMs": 10_000,
            "codeTimeoutMs": 5_000,
            "codeMaxOutputBytes": 65_536,
            "codeMaxHeapBytes": 33_554_432
        },
        "provider": {"type": "fake", "script": [{"content": "done"}]},
        "agent": {"maxSteps": 2, "historyMessages": 10},
        "limits": {"messagesPerMinute": 1000, "loginPerMinute": 1000, "toolCallsPerMinute": 1000},
        "automations": {"enabled": enabled},
        "mcp": {
            "timeoutMs": 2000,
            "servers": [{"name": "web", "url": url, "permission": "mcp:web"}],
            "agents": {"general": ["web"]}
        }
    });
    let cfg: Config = validate_config(&input, "mcp-events-http-test").unwrap();
    let app = App::create(cfg, &mut |_| {}).unwrap();
    let store = app.store.clone();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || serve_listener(app, listener, flag));
    TestServer {
        port,
        shutdown,
        dir,
        store,
    }
}

fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

fn request(
    port: u16,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let body = body.unwrap_or("");
    let auth_line = auth
        .map(|a| format!("Authorization: {a}\r\n"))
        .unwrap_or_default();
    let raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\n{auth_line}Content-Length: {}\r\n\r\n{body}",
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
    let payload = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or(text);
    (status, payload)
}

fn sse_events(text: &str) -> Vec<Value> {
    text.lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

#[test]
fn http_endpoint_and_slash_events_report_capability_and_permission() {
    let server = http_fixture(true);
    let admin = basic("admin", "admin-password");
    let bob = basic("bob", "bob-password");

    let (status, body) = request(
        server.port,
        "GET",
        "/api/mcp/servers/web/events",
        Some(&admin),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["status"], "ready");
    assert_eq!(value["eventsCapable"], true);
    assert_eq!(value["protocolVersion"], "2026-07-28");
    assert_eq!(value["events"][0]["name"], "ping");

    let (status, body) = request(
        server.port,
        "GET",
        "/api/mcp/servers/web/events",
        Some(&bob),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["status"], "permission");
    assert_eq!(value["eventsCapable"], false);
    assert!(
        value["protocolVersion"].is_null(),
        "denied discovery must not leak protocolVersion: {body}"
    );
    assert_eq!(value["events"], json!([]));

    let (status, _) = request(
        server.port,
        "GET",
        "/api/mcp/servers/nope/events",
        Some(&admin),
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = request(
        server.port,
        "GET",
        "/api/mcp/servers/web/events",
        None,
        None,
    );
    assert_eq!(status, 401);

    // Slash: /automation events <server> lists capability and types.
    let (_, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        Some(&admin),
        Some("{}"),
    );
    let session_id = serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let command = json!({"command": "automation", "arguments": "events web"}).to_string();
    let path = format!("/api/sessions/{session_id}/command");
    let (status, body) = request(server.port, "POST", &path, Some(&admin), Some(&command));
    assert_eq!(status, 200);
    let notes = sse_events(&body);
    assert!(
        notes.iter().any(|event| {
            event["type"] == "note"
                && event["message"]["content"]
                    .as_str()
                    .unwrap_or("")
                    .contains("ping")
        }),
        "{body}"
    );
}

#[test]
fn http_endpoint_reports_unsupported_for_legacy_server() {
    let server = http_fixture(false);
    let admin = basic("admin", "admin-password");
    let (status, body) = request(
        server.port,
        "GET",
        "/api/mcp/servers/web/events",
        Some(&admin),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["status"], "unsupported");
    assert_eq!(value["eventsCapable"], false);
    assert_eq!(value["protocolVersion"], "2024-11-05");
}

#[path = "mcp_events/round1.rs"]
mod round1;
