use super::*;
use serde_json::json;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};

fn changing_server() -> (String, Arc<AtomicBool>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let changed = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let flag = changed.clone();
    let count = calls.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                break;
            };
            let mut buffer = [0; 4096];
            let mut data = Vec::new();
            let header_end = loop {
                let n = stream.read(&mut buffer).unwrap_or(0);
                if n == 0 {
                    break data.len();
                }
                data.extend_from_slice(&buffer[..n]);
                if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    break at + 4;
                }
            };
            let header = String::from_utf8_lossy(&data[..header_end]);
            let len = header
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
            while data.len() < header_end + len {
                let n = stream.read(&mut buffer).unwrap_or(0);
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buffer[..n]);
            }
            let request: Value =
                serde_json::from_slice(&data[header_end..(header_end + len).min(data.len())])
                    .unwrap_or(Value::Null);
            let method = request["method"].as_str().unwrap_or("");
            let result = match method {
                "initialize" => {
                    json!({"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"lease","version":"1"}})
                }
                "tools/list" => {
                    let key = if flag.load(Ordering::Relaxed) {
                        "b"
                    } else {
                        "a"
                    };
                    json!({"tools":[{"name":"read","description":"Read fixture","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object","properties":{(key):{"type":"number"}}}}]})
                }
                "tools/call" => {
                    count.fetch_add(1, Ordering::Relaxed);
                    json!({"content":[{"type":"text","text":"read ok"}]})
                }
                _ => json!({}),
            };
            let body = json!({"jsonrpc":"2.0","id":request["id"],"result":result}).to_string();
            let response=format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",body.len());
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (url, changed, calls)
}

#[test]
fn runtime_capability_lease_rejects_reconnect_schema_change_and_last_moment_revocation() {
    let (url, changed, calls) = changing_server();
    let config=crate::config::validate_config(&json!({
        "secret":"0123456789abcdef0123456789abcdef","db":"/tmp/hans-runtime-lease-fixture.db",
        "users":[{"username":"alice","passwordHash":"scrypt$test","role":"admin"}],
        "provider":{"type":"none"},
        "mcp":{"servers":[{"name":"mock","url":url}],"agents":{"general":["mock"],"plan":["mock"]},"timeoutMs":1000}
    }),"runtime-lease-test").unwrap();
    let manager = McpManager::new(&config.mcp);
    let principal = McpPrincipal {
        username: "alice".into(),
        session_id: Some("session".into()),
    };
    let names = vec!["mock".to_string()];
    let lease_for = |agent: &str| {
        let definitions =
            manager.tool_definitions_with_principal(agent, &[], Some(&names), Some(&principal));
        let definition = definitions
            .iter()
            .find(|def| def["function"]["name"] == "mcp__mock__read")
            .unwrap();
        let catalog =
            manager.capability_catalog(agent, "alice", &[], Some(&names), &Default::default());
        let revision = catalog[0].revision;
        manager
            .runtime_lease(
                agent,
                &principal,
                &[],
                &names,
                "mcp__mock__read",
                Some(definition),
                revision,
            )
            .unwrap()
    };
    let old = lease_for("general");
    let cancel = Arc::new(AtomicBool::new(false));
    let call = |agent: &str, lease: &RuntimeMcpLease, check: &dyn Fn() -> Result<(), String>| {
        manager.call_runtime(
            agent,
            "mcp__mock__read",
            &json!({}),
            &cancel,
            &[],
            &principal,
            &names,
            lease,
            false,
            check,
        )
    };
    assert_eq!(call("general", &old, &|| Ok(())).unwrap(), "read ok");
    changed.store(true, Ordering::Relaxed);
    manager
        .refresh_server_with_principal("mock", Some(&principal))
        .unwrap();
    assert!(call("general", &old, &|| Ok(())).is_err());
    assert_eq!(
        calls.load(Ordering::Relaxed),
        1,
        "old schema never dispatches"
    );
    let new = lease_for("general");
    let checks = AtomicUsize::new(0);
    assert!(call(
        "general",
        &new,
        &|| if checks.fetch_add(1, Ordering::Relaxed) == 0 {
            Ok(())
        } else {
            Err("revoked".into())
        }
    )
    .is_err());
    assert_eq!(
        calls.load(Ordering::Relaxed),
        1,
        "revocation after preflight never dispatches"
    );
    let plan = lease_for("plan");
    assert_eq!(
        call("plan", &plan, &|| Ok(())).unwrap(),
        "read ok",
        "unmanaged read-only plan guard does not deadlock"
    );
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}
