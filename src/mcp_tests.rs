use super::*;

#[test]
fn tool_names_round_trip_and_reject_junk() {
    let tool = McpTool {
        server: "echo".to_string(),
        name: "add".to_string(),
        description: String::new(),
        schema: json!({}),
        annotations: Value::Null,
    };
    assert_eq!(tool.full_name(), "mcp__echo__add");
    assert_eq!(
        parse_full_name("mcp__echo__add"),
        Some(("echo".to_string(), "add".to_string()))
    );
    assert_eq!(
        parse_full_name("mcp__echo__nested__name"),
        Some(("echo".to_string(), "nested__name".to_string()))
    );
    assert_eq!(parse_full_name("mcp__echo"), None);
    assert_eq!(parse_full_name("shell"), None);
}

#[test]
fn results_are_flattened_and_errors_marked() {
    let text = flatten_result(&json!({
        "content": [{"type": "text", "text": "42"}]
    }));
    assert_eq!(text, "42");
    let error = flatten_result(&json!({
        "isError": true,
        "content": [{"type": "text", "text": "boom"}]
    }));
    assert_eq!(error, "Error: boom");
    assert_eq!(
        flatten_result(&json!({"content": []})),
        "(empty MCP result)"
    );
}

#[test]
fn tools_are_parsed_with_schema() {
    let tools = parse_tools(
        "echo",
        &json!({"tools": [{
            "name": "add",
            "description": "Add",
            "inputSchema": {"type": "object"}
        }]}),
    );
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].full_name(), "mcp__echo__add");
    assert_eq!(tools[0].schema["type"], "object");
}

#[test]
fn an_agent_without_allowlist_gets_no_tools() {
    let manager = McpManager::empty();
    assert!(manager.tool_definitions("general", &[]).is_empty());
    assert!(manager.server_names().is_empty());
}
#[test]
fn sse_responses_are_parsed_by_id() {
    let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"ok\":true}}\n\n";
    assert_eq!(result_from(sse, 9).unwrap()["ok"], true);
    assert!(result_from(sse, 8).is_err());
    assert_eq!(
        result_from("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":42}", 1).unwrap(),
        json!(42)
    );
}

/// Tiny HTTP MCP server: always advertises `add`, can be told to drop the
/// next tools/call connection so the client has to recover.
#[derive(Default)]
struct HttpObservations {
    notifications: usize,
    session_header_seen: bool,
    offered_versions: Vec<String>,
    reject_modern: bool,
    read_only_tool: bool,
}

fn spawn_http_server(
    fail_call: Arc<AtomicBool>,
    observed: Arc<Mutex<HttpObservations>>,
) -> (String, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handle = std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut buffer = [0u8; 4096];
            let mut data: Vec<u8> = Vec::new();
            let header_end = loop {
                let read = stream.read(&mut buffer).unwrap_or(0);
                if read == 0 {
                    break data.len();
                }
                data.extend_from_slice(&buffer[..read]);
                if let Some(at) = data.windows(4).position(|window| window == b"\r\n\r\n") {
                    break at + 4;
                }
            };
            let header = String::from_utf8_lossy(&data[..header_end]).to_string();
            let length = header
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.eq_ignore_ascii_case("content-length") {
                        value.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while data.len() < header_end + length {
                let read = stream.read(&mut buffer).unwrap_or(0);
                if read == 0 {
                    break;
                }
                data.extend_from_slice(&buffer[..read]);
            }
            let request: Value = serde_json::from_slice(
                &data[header_end..header_end + length.min(data.len() - header_end)],
            )
            .unwrap_or(json!({}));
            let method = request
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if method == "tools/call" && fail_call.swap(false, Ordering::Relaxed) {
                drop(stream);
                continue;
            }
            let reject_modern_init = {
                let mut view = observed.lock().unwrap_or_else(|e| e.into_inner());
                if method == "initialize" {
                    let offered = request
                        .get("params")
                        .and_then(|p| p.get("protocolVersion"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let reject = view.reject_modern && offered == "2026-07-28";
                    view.offered_versions.push(offered);
                    reject
                } else {
                    false
                }
            };
            if reject_modern_init {
                let body = json!({
                    "jsonrpc": "2.0",
                    "id": request.get("id").cloned().unwrap_or(Value::Null),
                    "error": {"code": -32602, "message": "unsupported protocol version"}
                })
                .to_string();
                let header = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(body.as_bytes());
                continue;
            }
            {
                let mut view = observed.lock().unwrap_or_else(|e| e.into_inner());
                if method.starts_with("notifications/") {
                    view.notifications += 1;
                }
                if method == "tools/list" || method == "tools/call" {
                    view.session_header_seen |= header.lines().any(|line| {
                        line.to_ascii_lowercase()
                            .contains("mcp-session-id: hans-test-session")
                    });
                }
            }
            let result = match method.as_str() {
                "initialize" => json!({"protocolVersion": "2024-11-05", "capabilities": {}}),
                "tools/list" => {
                    let read_only = observed
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .read_only_tool;
                    let mut tool = json!({
                        "name": "add",
                        "description": "Add two numbers",
                        "inputSchema": {"type": "object"}
                    });
                    if read_only {
                        tool["annotations"] = json!({"readOnlyHint": true});
                    }
                    json!({"tools": [tool]})
                }
                "tools/call" => json!({"content": [{"type": "text", "text": "42"}]}),
                _ => json!({}),
            };
            let body = json!({
                "jsonrpc": "2.0",
                "id": request.get("id").cloned().unwrap_or(Value::Null),
                "result": result
            })
            .to_string();
            let session = if method == "initialize" {
                "mcp-session-id: hans-test-session\r\n"
            } else {
                ""
            };
            let header = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n{session}content-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(body.as_bytes());
        }
    });
    (url, handle)
}

fn http_config(url: &str) -> McpConfig {
    let mut agents = BTreeMap::new();
    agents.insert("general".to_string(), vec!["web".to_string()]);
    McpConfig {
        servers: vec![McpServerConfig {
            name: "web".to_string(),
            command: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            url: Some(url.to_string()),
            permission: None,
            description: None,
            managed_by: None,
            auth: None,
        }],
        agents,
        timeout_ms: 2000,
    }
}

fn gated_http_config(url: &str) -> McpConfig {
    let mut config = http_config(url);
    config.servers[0].permission = Some("mcp:web".to_string());
    config
}

#[test]
fn http_transport_lists_and_calls_tools() {
    let fail = Arc::new(AtomicBool::new(false));
    let (url, _server) = spawn_http_server(
        fail.clone(),
        Arc::new(Mutex::new(HttpObservations::default())),
    );
    let manager = McpManager::new(&http_config(&url));
    let definitions = manager.tool_definitions("general", &[]);
    assert_eq!(definitions.len(), 1);
    assert_eq!(definitions[0]["function"]["name"], "mcp__web__add");
    let result = manager.call(
        "general",
        "mcp__web__add",
        &json!({"a": 19, "b": 23}),
        &Arc::new(AtomicBool::new(false)),
        &[],
    );
    assert_eq!(result.unwrap(), "42");
}

#[test]
fn gated_server_hides_tools_and_rejects_calls_without_permission() {
    let fail = Arc::new(AtomicBool::new(false));
    let (url, _server) = spawn_http_server(fail, Arc::new(Mutex::new(HttpObservations::default())));
    let manager = McpManager::new(&gated_http_config(&url));
    let cancel = Arc::new(AtomicBool::new(false));

    assert!(manager.tool_definitions("general", &[]).is_empty());
    assert_eq!(
        manager
            .call("general", "mcp__web__add", &json!({}), &cancel, &[])
            .unwrap_err(),
        "MCP server web requires permission mcp:web"
    );

    let granted = vec!["mcp:web".to_string()];
    let definitions = manager.tool_definitions("general", &granted);
    assert_eq!(definitions.len(), 1);
    assert_eq!(definitions[0]["function"]["name"], "mcp__web__add");
    assert_eq!(
        manager
            .call("general", "mcp__web__add", &json!({}), &cancel, &granted)
            .unwrap(),
        "42"
    );
    let admin = vec!["*".to_string()];
    assert_eq!(
        manager
            .call("general", "mcp__web__add", &json!({}), &cancel, &admin)
            .unwrap(),
        "42"
    );
}

#[test]
fn a_crashed_server_reconnects_after_backoff() {
    let fail = Arc::new(AtomicBool::new(false));
    let (url, _server) = spawn_http_server(
        fail.clone(),
        Arc::new(Mutex::new(HttpObservations::default())),
    );
    let manager = McpManager::new(&http_config(&url));
    let cancel = Arc::new(AtomicBool::new(false));

    assert_eq!(
        manager
            .call("general", "mcp__web__add", &json!({}), &cancel, &[])
            .unwrap(),
        "42"
    );
    fail.store(true, Ordering::Relaxed);
    assert!(
        manager
            .call("general", "mcp__web__add", &json!({}), &cancel, &[])
            .is_err(),
        "dropped connection must fail"
    );
    // First failure backs off 500 ms; the retry must re-run initialize and
    // tools/list and succeed instead of offering stale tools forever.
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(
        manager
            .call("general", "mcp__web__add", &json!({}), &cancel, &[])
            .unwrap(),
        "42"
    );
}
#[test]
fn http_handshake_sends_notification_and_session_id() {
    let fail = Arc::new(AtomicBool::new(false));
    let observed = Arc::new(Mutex::new(HttpObservations::default()));
    let (url, _server) = spawn_http_server(fail, observed.clone());
    let manager = McpManager::new(&http_config(&url));
    assert_eq!(manager.tool_definitions("general", &[]).len(), 1);
    assert_eq!(
        manager
            .call(
                "general",
                "mcp__web__add",
                &json!({}),
                &Arc::new(AtomicBool::new(false)),
                &[],
            )
            .unwrap(),
        "42"
    );
    let view = observed.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(view.notifications, 1, "initialized notification on HTTP");
    assert!(view.session_header_seen, "Mcp-Session-Id is forwarded");
    assert_eq!(
        view.offered_versions,
        vec!["2024-11-05".to_string()],
        "default manager must use the byte-identical legacy handshake"
    );
}

#[test]
fn modern_init_failure_retries_legacy_once_and_tools_work() {
    let fail = Arc::new(AtomicBool::new(false));
    let observed = Arc::new(Mutex::new(HttpObservations {
        reject_modern: true,
        ..Default::default()
    }));
    let (url, _server) = spawn_http_server(fail, observed.clone());
    let manager = McpManager::with_events_enabled(&http_config(&url), true);
    assert_eq!(manager.tool_definitions("general", &[]).len(), 1);
    let info = manager.server_info("web").unwrap();
    assert!(!info.events_capable);
    assert_eq!(
        manager
            .call(
                "general",
                "mcp__web__add",
                &json!({}),
                &Arc::new(AtomicBool::new(false)),
                &[],
            )
            .unwrap(),
        "42"
    );
    let view = observed.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(
        view.offered_versions,
        vec!["2026-07-28".to_string(), "2024-11-05".to_string()],
        "modern failure must retry exactly once with legacy"
    );
}

#[test]
fn plan_only_offers_and_calls_read_classified_mcp_tools() {
    // Read-classified tool: offered to plan and callable.
    let observed = Arc::new(Mutex::new(HttpObservations {
        read_only_tool: true,
        ..Default::default()
    }));
    let (url, _srv) = spawn_http_server(Arc::new(AtomicBool::new(false)), observed);
    let mut cfg = http_config(&url);
    cfg.agents
        .insert("plan".to_string(), vec!["web".to_string()]);
    let manager = McpManager::new(&cfg);
    assert_eq!(manager.tool_definitions("plan", &[]).len(), 1);
    assert!(manager
        .call(
            "plan",
            "mcp__web__add",
            &json!({}),
            &Arc::new(AtomicBool::new(false)),
            &[]
        )
        .is_ok());
    // Unknown-classified tool: not offered, call denied for plan.
    let (url2, _srv2) = spawn_http_server(
        Arc::new(AtomicBool::new(false)),
        Arc::new(Mutex::new(HttpObservations::default())),
    );
    let mut cfg2 = http_config(&url2);
    cfg2.agents
        .insert("plan".to_string(), vec!["web".to_string()]);
    let manager2 = McpManager::new(&cfg2);
    assert!(manager2.tool_definitions("plan", &[]).is_empty());
    let err = manager2
        .call(
            "plan",
            "mcp__web__add",
            &json!({}),
            &Arc::new(AtomicBool::new(false)),
            &[],
        )
        .unwrap_err();
    assert!(err.contains("plan"), "{err}");
}
