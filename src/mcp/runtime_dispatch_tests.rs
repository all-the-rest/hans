use super::*;
use serde_json::json;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Barrier, Mutex};

type CallBarrier = Arc<Mutex<Option<(Arc<Barrier>, Arc<Barrier>)>>>;
fn changing_server() -> (String, Arc<AtomicBool>, Arc<AtomicUsize>, CallBarrier) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let changed = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let flag = changed.clone();
    let count = calls.clone();
    let admitted: CallBarrier = Arc::new(Mutex::new(None));
    let barriers = admitted.clone();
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
                    let gate = barriers.lock().unwrap().take();
                    if let Some((arrived, resume)) = gate {
                        arrived.wait();
                        resume.wait();
                    }
                    json!({"content":[{"type":"text","text":"read ok"}]})
                }
                _ => json!({}),
            };
            let body = json!({"jsonrpc":"2.0","id":request["id"],"result":result}).to_string();
            let response=format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",body.len());
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (url, changed, calls, admitted)
}

#[test]
fn runtime_capability_lease_rejects_reconnect_schema_change_and_last_moment_revocation() {
    let (url, changed, calls, admitted) = changing_server();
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
    assert!(
        !new.same_offer(&old),
        "a pinned offer cannot replace a raw negotiated schema"
    );
    manager
        .refresh_server_with_principal("mock", Some(&principal))
        .unwrap();
    assert!(
        new.same_offer(&lease_for("general")),
        "same registered server and identical negotiated schema may reconnect"
    );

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
    let entered = Barrier::new(2);
    let proceed = Barrier::new(2);
    let revoked = AtomicBool::new(false);
    let checks = AtomicUsize::new(0);
    std::thread::scope(|threads| {
        let dispatch = threads.spawn(|| {
            call("general", &new, &|| {
                if checks.fetch_add(1, Ordering::Relaxed) > 0 {
                    entered.wait();
                    proceed.wait();
                }
                if revoked.load(Ordering::Acquire) {
                    Err("revoked".into())
                } else {
                    Ok(())
                }
            })
        });
        entered.wait();
        revoked.store(true, Ordering::Release);
        proceed.wait();
        assert!(dispatch.join().unwrap().is_err());
    });
    assert_eq!(
        calls.load(Ordering::Relaxed),
        1,
        "concurrent revocation before admission yields no RPC"
    );
    let plan = lease_for("plan");
    assert_eq!(
        call("plan", &plan, &|| Ok(())).unwrap(),
        "read ok",
        "unmanaged read-only plan guard does not deadlock"
    );
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    // Once the final in-transport check succeeds and the request has been
    // admitted, later revocation cannot retroactively unsend that RPC.
    let arrived = Arc::new(Barrier::new(2));
    let resume = Arc::new(Barrier::new(2));
    *admitted.lock().unwrap() = Some((arrived.clone(), resume.clone()));
    let revoked = AtomicBool::new(false);
    std::thread::scope(|threads| {
        let dispatch = threads.spawn(|| {
            call("general", &new, &|| {
                if revoked.load(Ordering::Acquire) {
                    Err("revoked".into())
                } else {
                    Ok(())
                }
            })
        });
        arrived.wait();
        revoked.store(true, Ordering::Release);
        resume.wait();
        assert_eq!(dispatch.join().unwrap().unwrap(), "read ok");
    });
    assert_eq!(
        calls.load(Ordering::Relaxed),
        3,
        "already admitted request may finish"
    );
    let path = std::env::temp_dir().join(crate::db::random_id("hans-lease-policy-"));
    std::fs::create_dir(&path).unwrap();
    let store = Arc::new(
        crate::db::Store::open_with_crypto(
            &path.join("state.db"),
            crate::crypto::Crypto::new([14; 32]),
        )
        .unwrap(),
    );
    manager.set_tool_policy(store.clone(), "alice".into());
    let approved = lease_for("general");
    let checks = AtomicUsize::new(0);
    assert!(call("general", &approved, &|| {
        if checks.fetch_add(1, Ordering::Relaxed) > 0 {
            crate::mcp_policy_store::patch_tool(&store, "mock", "read", Some(false), None).unwrap();
        }
        Ok(())
    })
    .is_err());
    assert_eq!(
        calls.load(Ordering::Relaxed),
        3,
        "review revocation during final selection check never dispatches"
    );
    manager.tool_policy_attach_set(None);
    drop(store);
    std::fs::remove_dir_all(path).unwrap();
}
