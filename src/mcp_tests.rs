use super::connection::{flatten_result, parse_tools, result_from};
use super::*;
use serde_json::json;
use std::sync::atomic::Ordering;
use std::sync::Mutex;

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
    assert!(manager.tool_definitions("general", &[], None).is_empty());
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
    /// Answer every tools/call with the fixed upstream-auth failure (#161).
    auth_fail_calls: bool,
    /// `x-hans-*` headers per `tools/call` request, in arrival order.
    principal_calls: Vec<Vec<(String, String)>>,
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
            if method == "tools/call" {
                let hans_headers: Vec<(String, String)> = header
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .filter(|(name, _)| name.trim().to_ascii_lowercase().starts_with("x-hans-"))
                    .map(|(name, value)| {
                        (name.trim().to_ascii_lowercase(), value.trim().to_string())
                    })
                    .collect();
                observed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .principal_calls
                    .push(hans_headers);
            }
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
                "tools/call" => {
                    let auth_fail = observed
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .auth_fail_calls;
                    if auth_fail {
                        json!({
                            "content": [{
                                "type": "text",
                                "text": "needs_auth: sign in first MARKER161"
                            }],
                            "isError": true,
                        })
                    } else {
                        json!({"content": [{"type": "text", "text": "42"}]})
                    }
                }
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
            principal_secret: None,
            idle_ttl_seconds: None,
            sandbox: false,
            sandbox_env: Vec::new(),
            sandbox_allow_network: false,
            hardened_egress: false,
        }],
        agents,
        timeout_ms: 2000,
        user_servers_enabled: true,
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
    let definitions = manager.tool_definitions("general", &[], None);
    assert_eq!(definitions.len(), 1);
    assert_eq!(definitions[0]["function"]["name"], "mcp__web__add");
    let result = manager.call(
        "general",
        "mcp__web__add",
        &json!({"a": 19, "b": 23}),
        &Arc::new(AtomicBool::new(false)),
        &[],
        None,
        None,
    );
    assert_eq!(result.unwrap(), "42");
}

#[test]
fn http_principal_assertion_propagates_and_verifies() {
    // #75: with principalSecret configured, tools/call carries signed
    // x-hans-* headers; without a principal (or secret) it carries none.
    let fail = Arc::new(AtomicBool::new(false));
    let observed = Arc::new(Mutex::new(HttpObservations::default()));
    let (url, _server) = spawn_http_server(fail, observed.clone());
    let mut config = http_config(&url);
    config.servers[0].principal_secret = Some("test-principal-secret".to_string());
    let manager = McpManager::new(&config);
    let principal = McpPrincipal {
        username: "alice".to_string(),
        session_id: Some("ses_1".to_string()),
    };
    let result = manager.call(
        "general",
        "mcp__web__add",
        &json!({"a": 1, "b": 2}),
        &Arc::new(AtomicBool::new(false)),
        &[],
        Some(&principal),
        None,
    );
    assert_eq!(result.unwrap(), "42");
    // No principal: no assertion headers on the wire.
    let no_principal = manager.call(
        "general",
        "mcp__web__add",
        &json!({"a": 1, "b": 2}),
        &Arc::new(AtomicBool::new(false)),
        &[],
        None,
        None,
    );
    assert_eq!(no_principal.unwrap(), "42");
    let calls = observed.lock().unwrap().principal_calls.clone();
    assert_eq!(calls.len(), 2, "{calls:?}");
    let get = |headers: &[(String, String)], name: &str| {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    };
    assert_eq!(get(&calls[0], "x-hans-user").as_deref(), Some("alice"));
    assert_eq!(get(&calls[0], "x-hans-session").as_deref(), Some("ses_1"));
    let ts: u64 = get(&calls[0], "x-hans-assertion-ts")
        .unwrap()
        .parse()
        .unwrap();
    let assertion = get(&calls[0], "x-hans-assertion").unwrap();
    assert!(verify_principal_assertion(
        "test-principal-secret",
        ts,
        "web",
        "add",
        "alice",
        "ses_1",
        &assertion
    ));
    // Forged/absent assertions are detectable.
    assert!(!verify_principal_assertion(
        "wrong-secret",
        ts,
        "web",
        "add",
        "alice",
        "ses_1",
        &assertion
    ));
    assert!(!verify_principal_assertion(
        "test-principal-secret",
        ts,
        "web",
        "add",
        "mallory",
        "ses_1",
        &assertion
    ));
    assert!(!verify_principal_assertion(
        "test-principal-secret",
        ts,
        "web",
        "add",
        "alice",
        "ses_1",
        ""
    ));
    assert!(
        calls[1].is_empty(),
        "no principal, no headers: {:?}",
        calls[1]
    );
}

#[test]
fn http_needs_auth_result_withdraws_tools_until_reprobe() {
    // #161: transport handshake succeeds, but every tools/call answers the
    // fixed upstream-auth code. Hans must flip the server to needs_auth,
    // stop offering its tools, and recover on reconnect after sign-in.
    let observed = Arc::new(Mutex::new(HttpObservations {
        auth_fail_calls: true,
        ..HttpObservations::default()
    }));
    let (url, _server) = spawn_http_server(Arc::new(AtomicBool::new(false)), observed.clone());
    let manager = McpManager::new(&http_config(&url));
    let cancel = Arc::new(AtomicBool::new(false));
    let call = |manager: &McpManager| {
        manager.call(
            "general",
            "mcp__web__add",
            &json!({}),
            &cancel,
            &[],
            None,
            None,
        )
    };

    assert_eq!(manager.tool_definitions("general", &[], None).len(), 1);
    let first = call(&manager).unwrap();
    assert!(first.contains("needs_auth:"), "{first}");
    let info = manager.server_info("web").unwrap();
    assert_eq!(info.status, "needs_auth", "{info:?}");
    assert!(!info.connected, "{info:?}");
    assert!(
        !format!("{info:?}").contains("MARKER161"),
        "upstream text must not leak into inventory: {info:?}"
    );
    assert!(manager.tool_definitions("general", &[], None).is_empty());
    assert!(
        call(&manager).is_err(),
        "tools stay withdrawn while unauthenticated"
    );

    // Sign-in happens upstream; reconnect re-probes and restores the tools.
    observed.lock().unwrap().auth_fail_calls = false;
    let info = manager.reconnect_server("web").unwrap();
    assert_eq!(info.status, "ready", "{info:?}");
    assert_eq!(manager.tool_definitions("general", &[], None).len(), 1);
    assert_eq!(call(&manager).unwrap(), "42");
}

#[test]
fn session_selection_narrows_offer_and_call() {
    // #78: a per-session selection intersects the agent/role view —
    // excluded servers are neither offered nor callable.
    let fail = Arc::new(AtomicBool::new(false));
    let (url, _server) = spawn_http_server(
        fail.clone(),
        Arc::new(Mutex::new(HttpObservations::default())),
    );
    let manager = McpManager::new(&http_config(&url));
    assert_eq!(manager.tool_definitions("general", &[], None).len(), 1);
    assert!(manager
        .tool_definitions("general", &[], Some(&[]))
        .is_empty());
    assert_eq!(
        manager
            .tool_definitions("general", &[], Some(&["web".to_string()]))
            .len(),
        1
    );
    let cancel = Arc::new(AtomicBool::new(false));
    let err = manager
        .call(
            "general",
            "mcp__web__add",
            &json!({}),
            &cancel,
            &[],
            None,
            Some(&[]),
        )
        .unwrap_err();
    assert!(err.contains("not selected for this session"), "{err}");
    assert_eq!(
        manager
            .call(
                "general",
                "mcp__web__add",
                &json!({}),
                &cancel,
                &[],
                None,
                Some(&["web".to_string()]),
            )
            .unwrap(),
        "42"
    );
}

#[test]
fn idle_ttl_reaps_and_next_call_restarts_and_manual_stop() {
    // #79 (singleton level): after the configured idle TTL the status
    // read reaps the connection (stopped, not failed); the next call
    // restarts transparently. Manual stop behaves the same.
    let fail = Arc::new(AtomicBool::new(false));
    let (url, _server) = spawn_http_server(
        fail.clone(),
        Arc::new(Mutex::new(HttpObservations::default())),
    );
    let mut config = http_config(&url);
    config.servers[0].idle_ttl_seconds = Some(1);
    let manager = McpManager::new(&config);
    let cancel = Arc::new(AtomicBool::new(false));
    let call = |manager: &McpManager| {
        manager
            .call(
                "general",
                "mcp__web__add",
                &json!({}),
                &cancel,
                &[],
                None,
                None,
            )
            .unwrap()
    };
    assert_eq!(call(&manager), "42");
    let info = manager.server_info("web").unwrap();
    assert!(info.last_used_at.is_some(), "{info:?}");
    assert!(info.stopped_at.is_none(), "{info:?}");
    assert_eq!(info.status, "ready", "{info:?}");
    std::thread::sleep(Duration::from_millis(1300));
    let info = manager.server_info("web").unwrap();
    assert_eq!(info.status, "stopped", "{info:?}");
    assert!(info.stopped_at.is_some(), "{info:?}");
    assert!(!info.connected, "{info:?}");
    // Transparent restart on next call.
    assert_eq!(call(&manager), "42");
    let info = manager.server_info("web").unwrap();
    assert_eq!(info.status, "ready", "{info:?}");
    assert!(info.stopped_at.is_none(), "{info:?}");
    // Manual stop + unknown server.
    assert!(manager.stop_server("web"));
    let info = manager.server_info("web").unwrap();
    assert_eq!(info.status, "stopped", "{info:?}");
    assert!(!manager.stop_server("nope"));
}

#[test]
fn gated_server_hides_tools_and_rejects_calls_without_permission() {
    let fail = Arc::new(AtomicBool::new(false));
    let (url, _server) = spawn_http_server(fail, Arc::new(Mutex::new(HttpObservations::default())));
    let manager = McpManager::new(&gated_http_config(&url));
    let cancel = Arc::new(AtomicBool::new(false));

    assert!(manager.tool_definitions("general", &[], None).is_empty());
    assert_eq!(
        manager
            .call(
                "general",
                "mcp__web__add",
                &json!({}),
                &cancel,
                &[],
                None,
                None
            )
            .unwrap_err(),
        "MCP server web requires permission mcp:web"
    );

    let granted = vec!["mcp:web".to_string()];
    let definitions = manager.tool_definitions("general", &granted, None);
    assert_eq!(definitions.len(), 1);
    assert_eq!(definitions[0]["function"]["name"], "mcp__web__add");
    assert_eq!(
        manager
            .call(
                "general",
                "mcp__web__add",
                &json!({}),
                &cancel,
                &granted,
                None,
                None
            )
            .unwrap(),
        "42"
    );
    let admin = vec!["*".to_string()];
    assert_eq!(
        manager
            .call(
                "general",
                "mcp__web__add",
                &json!({}),
                &cancel,
                &admin,
                None,
                None
            )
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
            .call(
                "general",
                "mcp__web__add",
                &json!({}),
                &cancel,
                &[],
                None,
                None
            )
            .unwrap(),
        "42"
    );
    fail.store(true, Ordering::Relaxed);
    assert!(
        manager
            .call(
                "general",
                "mcp__web__add",
                &json!({}),
                &cancel,
                &[],
                None,
                None
            )
            .is_err(),
        "dropped connection must fail"
    );
    // First failure backs off 500 ms; the retry must re-run initialize and
    // tools/list and succeed instead of offering stale tools forever.
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(
        manager
            .call(
                "general",
                "mcp__web__add",
                &json!({}),
                &cancel,
                &[],
                None,
                None
            )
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
    assert_eq!(manager.tool_definitions("general", &[], None).len(), 1);
    assert_eq!(
        manager
            .call(
                "general",
                "mcp__web__add",
                &json!({}),
                &Arc::new(AtomicBool::new(false)),
                &[],
                None,
                None,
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
    assert_eq!(manager.tool_definitions("general", &[], None).len(), 1);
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
                None,
                None,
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
    assert_eq!(manager.tool_definitions("plan", &[], None).len(), 1);
    assert!(manager
        .call(
            "plan",
            "mcp__web__add",
            &json!({}),
            &Arc::new(AtomicBool::new(false)),
            &[],
            None,
            None,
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
    assert!(manager2.tool_definitions("plan", &[], None).is_empty());
    let err = manager2
        .call(
            "plan",
            "mcp__web__add",
            &json!({}),
            &Arc::new(AtomicBool::new(false)),
            &[],
            None,
            None,
        )
        .unwrap_err();
    assert!(err.contains("plan"), "{err}");
}
