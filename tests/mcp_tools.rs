//! #63: per-tool MCP inventory controls — approved snapshot lifecycle,
//! classification honesty, default modes, gate/run enforcement, sealed
//! stores, rate limits and audit hygiene. Fake MCP HTTP server whose
//! tool set changes between refreshes (`mcp_tools/fake.rs`); shared
//! fixture helpers live in `mcp_tools/harness.rs`.

use serde_json::{json, Value};

#[path = "mcp_tools/fake.rs"]
mod fake;
#[path = "mcp_tools/harness.rs"]
mod harness;

use harness::*;

#[test]
fn classification_is_honest_and_defaults_apply_on_approval() {
    let write = tool(
        "writetool",
        "Writes things",
        Some(json!({"readOnlyHint": false})),
    );
    let mystery = tool("mystery", "delete everything immediately", None);
    let server = start("classify", vec![read_tool(), write, mystery], json!([]));
    let mut bodies: Vec<String> = Vec::new();

    let (status, body) = request(server.port, "GET", "/api/mcp/servers/fake", &alice(), None);
    bodies.push(body.clone());
    assert_eq!(status, 200, "{body}");
    let parsed = json_body(&body);
    // Honesty: only explicit annotations classify; names/descriptions never do.
    assert_eq!(
        tool_entry(&parsed, "readtool")["classification"],
        "read",
        "{parsed}"
    );
    assert_eq!(
        tool_entry(&parsed, "writetool")["classification"],
        "write",
        "{parsed}"
    );
    assert_eq!(
        tool_entry(&parsed, "mystery")["classification"],
        "unknown",
        "{parsed}"
    );
    // Bootstrap: the operator-configured initial set is approved+enabled.
    for name in ["readtool", "writetool", "mystery"] {
        let entry = tool_entry(&parsed, name);
        assert_eq!(entry["approved"], true, "{entry}");
        assert_eq!(entry["enabled"], true, "{entry}");
        assert!(entry["inputSchema"].is_object(), "{entry}");
    }
    // Non-admin with a permission-free allowlisted server may read detail.
    let (status, body) = request(server.port, "GET", "/api/mcp/servers/fake", &bob(), None);
    bodies.push(body.clone());
    assert_eq!(status, 200, "{body}");
    // Unknown server: uniform 404 for both roles.
    for auth in [alice(), bob()] {
        let (status, body) = request(server.port, "GET", "/api/mcp/servers/nope", &auth, None);
        bodies.push(body.clone());
        assert_eq!(status, 404, "{body}");
    }
    for body in &bodies {
        assert!(!body.contains(MARKER), "config marker leaked: {body}");
    }

    // Reset: forget snapshot -> everything pending + disabled again.
    let (status, body) = request(
        server.port,
        "DELETE",
        "/api/mcp/servers/fake/tools",
        &alice(),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let parsed = json_body(&body);
    for name in ["readtool", "writetool", "mystery"] {
        let entry = tool_entry(&parsed, name);
        assert_eq!(entry["pending"], true, "{entry}");
        assert_eq!(entry["enabled"], false, "{entry}");
        assert_eq!(entry["status"], "pending-review", "{entry}");
    }
    // Pending tools are invisible to the model.
    let offered = server.app.mcp.tool_definitions("general", &[], None);
    assert!(
        offered.iter().all(|def| !def["function"]["name"]
            .as_str()
            .unwrap_or_default()
            .starts_with("mcp__fake__")),
        "{offered:?}"
    );
    // Pending tools cannot be enabled before approval; bad shapes fail closed.
    let (status, body) = request(
        server.port,
        "PATCH",
        "/api/mcp/servers/fake/tools/mystery",
        &alice(),
        Some(&json!({"enabled": true}).to_string()),
    );
    assert_eq!(status, 409, "{body}");
    let (status, body) = request(
        server.port,
        "PATCH",
        "/api/mcp/servers/fake/tools/mystery",
        &alice(),
        Some(&json!({"bogus": 1}).to_string()),
    );
    assert_eq!(status, 400, "{body}");
    let (status, body) = request(
        server.port,
        "PATCH",
        "/api/mcp/servers/fake/tools/ghost",
        &alice(),
        Some(&json!({"mode": "allow"}).to_string()),
    );
    assert_eq!(status, 404, "{body}");
    let (status, body) = request(
        server.port,
        "POST",
        "/api/mcp/servers/fake/tools/mystery/approve",
        &bob(),
        None,
    );
    assert_eq!(status, 403, "{body}");

    // Bulk approve: classification defaults (read -> allow, write/unknown -> ask).
    let (status, body) = request(
        server.port,
        "POST",
        "/api/mcp/servers/fake/approve",
        &alice(),
        Some(&json!({"all": true}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let parsed = json_body(&body);
    assert_eq!(tool_entry(&parsed, "readtool")["mode"], "allow", "{parsed}");
    assert_eq!(tool_entry(&parsed, "writetool")["mode"], "ask", "{parsed}");
    assert_eq!(tool_entry(&parsed, "mystery")["mode"], "ask", "{parsed}");
    assert_eq!(
        tool_entry(&parsed, "mystery")["classification"],
        "unknown",
        "{parsed}"
    );
}

#[test]
fn snapshot_diff_lifecycle_persists_across_restart_and_server_delete() {
    let server = start(
        "lifecycle",
        vec![
            read_tool(),
            tool(
                "writetool",
                "Writes v1",
                Some(json!({"readOnlyHint": false})),
            ),
        ],
        json!([]),
    );
    // Live set changes: writetool description changes, newtool appears.
    server.fake.set_tools(vec![
        read_tool(),
        tool(
            "writetool",
            "Writes v2 changed",
            Some(json!({"readOnlyHint": false})),
        ),
        tool("newtool", "Brand new", Some(json!({"readOnlyHint": true}))),
    ]);
    let (status, body) = request(
        server.port,
        "POST",
        "/api/mcp/servers/fake/refresh",
        &bob(),
        None,
    );
    assert_eq!(status, 403, "{body}");
    let (status, body) = request(
        server.port,
        "POST",
        "/api/mcp/servers/fake/refresh",
        &alice(),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(MARKER), "marker leaked: {body}");
    let parsed = json_body(&body);
    let write = tool_entry(&parsed, "writetool");
    assert_eq!(write["pending"], true, "{write}");
    assert_eq!(write["enabled"], false, "{write}");
    assert_eq!(write["approvedDescription"], "Writes v1", "{write}");
    assert_eq!(write["description"], "Writes v2 changed", "{write}");
    let new = tool_entry(&parsed, "newtool");
    assert_eq!(
        (new["pending"].clone(), new["enabled"].clone()),
        (json!(true), json!(false)),
        "{new}"
    );
    let read = tool_entry(&parsed, "readtool");
    assert_eq!(
        (
            read["pending"].clone(),
            read["enabled"].clone(),
            read["mode"].clone()
        ),
        (json!(false), json!(true), json!("allow")),
        "{read}"
    );
    // Only the unchanged approved tool is offered to the model.
    let offered: Vec<String> = server
        .app
        .mcp
        .tool_definitions("general", &[], None)
        .iter()
        .filter_map(|def| def["function"]["name"].as_str().map(str::to_string))
        .collect();
    assert_eq!(
        offered,
        vec!["mcp__fake__readtool".to_string()],
        "{offered:?}"
    );

    // Owner mode preference may be set while pending; enabling may not.
    let (status, body) = request(
        server.port,
        "PATCH",
        "/api/mcp/servers/fake/tools/writetool",
        &alice(),
        Some(&json!({"mode": "allow"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["mode"], "allow", "{body}");
    let (status, body) = request(
        server.port,
        "POST",
        "/api/mcp/servers/fake/approve",
        &alice(),
        Some(&json!({"tools": ["writetool", "newtool"]}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let parsed = json_body(&body);
    assert_eq!(
        tool_entry(&parsed, "writetool")["mode"],
        "allow",
        "{parsed}"
    );
    assert_eq!(
        tool_entry(&parsed, "writetool")["enabled"],
        true,
        "{parsed}"
    );
    assert_eq!(tool_entry(&parsed, "newtool")["mode"], "allow", "{parsed}");

    // Removal drops the row entirely on the next refresh.
    server.fake.set_tools(vec![
        read_tool(),
        tool(
            "writetool",
            "Writes v2 changed",
            Some(json!({"readOnlyHint": false})),
        ),
    ]);
    let (status, body) = request(
        server.port,
        "POST",
        "/api/mcp/servers/fake/refresh",
        &alice(),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let parsed = json_body(&body);
    assert!(
        parsed["tools"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["name"] != "newtool"),
        "{parsed}"
    );
    // the (scrubbed, sealed) description text.
    for suffix in ["hans.db", "hans.db-wal"] {
        let bytes = std::fs::read(server.dir.join(suffix)).unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains(MARKER), "{suffix} leaked marker");
        assert!(!text.contains("Writes v1"), "{suffix} leaked description");
        assert!(
            !text.contains("Reads things safely"),
            "{suffix} leaked description"
        );
    }

    // Restart persistence: approval state and explicit mode survive.
    let server2 = restart(&server);
    let (status, parsed) = detail(&server2, &alice(), "fake");
    assert_eq!(status, 200, "{parsed}");
    let write = tool_entry(&parsed, "writetool");
    assert_eq!(
        (
            write["approved"].clone(),
            write["enabled"].clone(),
            write["mode"].clone()
        ),
        (json!(true), json!(true), json!("allow")),
        "{write}"
    );

    // Deleting an API-created server removes its tool state too.
    let (status, body) = request(
        server2.port,
        "POST",
        "/api/mcp/servers",
        &alice(),
        Some(&json!({"name": "apiweb", "transport": "url", "url": server2.fake_url}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let (status, body) = request(
        server2.port,
        "POST",
        "/api/mcp/servers/apiweb/connect",
        &alice(),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert!(hans::mcp_policy_store::server_initialized(&server2.app.store, "apiweb").unwrap());
    let (status, body) = request(
        server2.port,
        "DELETE",
        "/api/mcp/servers/apiweb",
        &alice(),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert!(!hans::mcp_policy_store::server_initialized(&server2.app.store, "apiweb").unwrap());
    let (status, _) = detail(&server2, &alice(), "apiweb");
    assert_eq!(status, 404);
}

#[test]
fn pending_tool_is_never_called_and_ask_gate_carries_server_and_tool() {
    let script = json!([
        {"tool": "mcp__fake__writetool", "args": {"input": "hello"}},
        {"content": "first done"},
        {"tool": "mcp__fake__writetool", "args": {"input": "hello again"}},
        {"content": "second done"}
    ]);
    let server = start(
        "askgate",
        vec![tool(
            "writetool",
            "Writes",
            Some(json!({"readOnlyHint": false})),
        )],
        script,
    );
    let (status, body) = request(
        server.port,
        "DELETE",
        "/api/mcp/servers/fake/tools",
        &alice(),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let (status, body) = request(server.port, "POST", "/api/sessions", &alice(), Some("{}"));
    assert_eq!(status, 201, "{body}");
    let session = json_body(&body)["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{session}/messages"),
        &alice(),
        Some(&json!({"content": "write something"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let result = events_of(&body)
        .into_iter()
        .find(|event| event["type"] == "tool_result")
        .expect("tool result");
    assert_eq!(result["ok"], false, "{result}");
    assert!(
        result["output"].as_str().unwrap().contains("not available"),
        "{result}"
    );
    assert_eq!(
        server.fake.call_count(),
        0,
        "pending tool reached the server"
    );

    // Approve: write-classified defaults to ask; toolGates stay disabled.
    let (status, body) = request(
        server.port,
        "POST",
        "/api/mcp/servers/fake/tools/writetool/approve",
        &alice(),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["mode"], "ask", "{body}");

    let rx = spawn_turn(&server, &session, "write again");
    let pending = wait_pending(&server, &session);
    assert_eq!(pending["tool"], "mcp__fake__writetool", "{pending}");
    assert_eq!(pending["detail"]["server"], "fake", "{pending}");
    assert_eq!(pending["detail"]["mcpTool"], "writetool", "{pending}");
    let request_id = pending["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{session}/permissions/{request_id}/reply"),
        &alice(),
        Some(&json!({"decision": "allow"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let events = collect(&rx);
    let result = events
        .iter()
        .find(|event| event["type"] == "tool_result")
        .expect("tool result");
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(server.fake.call_count(), 1);
    assert!(
        server.fake.calls()[0].contains("writetool"),
        "{:?}",
        server.fake.calls()
    );
    assert_eq!(audit(&server, "permission.ask").len(), 1);
}

#[test]
fn run_endpoint_honors_modes_rate_limit_and_audit_hygiene() {
    let server = start(
        "run",
        vec![
            read_tool(),
            tool("writetool", "Writes", Some(json!({"readOnlyHint": false}))),
        ],
        json!([]),
    );
    let (status, body) = request(
        server.port,
        "DELETE",
        "/api/mcp/servers/fake/tools",
        &alice(),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let (status, body) = request(
        server.port,
        "POST",
        "/api/mcp/servers/fake/approve",
        &alice(),
        Some(&json!({"all": true}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let run = |auth: &str, server_name: &str, tool: &str, body: Value| {
        request(
            server.port,
            "POST",
            &format!("/api/mcp/servers/{server_name}/tools/{tool}/run"),
            auth,
            Some(&body.to_string()),
        )
    };
    let mut bodies = Vec::new();
    let check = |status: u16, body: String, expect: u16, bodies: &mut Vec<String>| {
        bodies.push(body.clone());
        assert_eq!(status, expect, "{body}");
        body
    };
    // Admin-only, unknown server/tool fixed 404s, strict body fixed 400s.
    let (s, b) = run(&bob(), "fake", "readtool", json!({"arguments": {}}));
    check(s, b, 403, &mut bodies);
    let (s, b) = run(&alice(), "nope", "readtool", json!({"arguments": {}}));
    check(s, b, 404, &mut bodies);
    let (s, b) = run(&alice(), "fake", "ghost", json!({"arguments": {}}));
    check(s, b, 404, &mut bodies);
    for bad_body in [
        json!({"arguments": "nope"}),
        json!({"arguments": [1]}),
        json!({"arguments": {}, "extra": 1}),
        json!({"arguments": {}, "approved": "yes"}),
        json!({}),
    ] {
        let (s, b) = run(&alice(), "fake", "readtool", bad_body);
        check(s, b, 400, &mut bodies);
    }
    // allow: executes; the result may echo the argument (it is the caller's).
    let (s, b) = run(
        &alice(),
        "fake",
        "readtool",
        json!({"arguments": {"input": ARG_MARKER}}),
    );
    let b = check(s, b, 200, &mut bodies);
    assert!(b.contains(ARG_MARKER), "{b}");
    assert_eq!(server.fake.call_count(), 1);
    // ask: never executes without the explicit approval answer.
    let (s, b) = run(
        &alice(),
        "fake",
        "writetool",
        json!({"arguments": {"input": "x"}}),
    );
    let b = check(s, b, 409, &mut bodies);
    assert_eq!(json_body(&b)["_tag"], "ApprovalRequired", "{b}");
    assert_eq!(server.fake.call_count(), 1);
    let (s, b) = run(
        &alice(),
        "fake",
        "writetool",
        json!({"arguments": {"input": "x"}, "approved": true}),
    );
    check(s, b, 200, &mut bodies);
    assert_eq!(server.fake.call_count(), 2);
    // block: fixed failure, no dispatch.
    let (s, b) = request(
        server.port,
        "PATCH",
        "/api/mcp/servers/fake/tools/writetool",
        &alice(),
        Some(&json!({"mode": "block"}).to_string()),
    );
    check(s, b, 200, &mut bodies);
    let (s, b) = run(
        &alice(),
        "fake",
        "writetool",
        json!({"arguments": {"input": "x"}, "approved": true}),
    );
    let b = check(s, b, 409, &mut bodies);
    assert!(b.contains("blocked by policy"), "{b}");
    assert_eq!(server.fake.call_count(), 2);
    // disabled: fixed failure, no dispatch.
    let (s, b) = request(
        server.port,
        "PATCH",
        "/api/mcp/servers/fake/tools/writetool",
        &alice(),
        Some(&json!({"mode": "allow", "enabled": false}).to_string()),
    );
    check(s, b, 200, &mut bodies);
    let (s, b) = run(
        &alice(),
        "fake",
        "writetool",
        json!({"arguments": {"input": "x"}}),
    );
    check(s, b, 409, &mut bodies);
    assert_eq!(server.fake.call_count(), 2);
    // bucket in-process (sequential HTTP calls refill it as fast as
    // they consume), then the endpoint itself must answer 429.
    let mut saw_429 = false;
    for _ in 0..6 {
        for _ in 0..25 {
            let _ = server.app.limiter.check(
                "mcp_run:alice",
                20,
                60_000,
                hans::db::now_ms().max(0) as u64,
            );
        }
        let (s, b) = run(
            &alice(),
            "fake",
            "readtool",
            json!({"arguments": {"input": "x"}}),
        );
        bodies.push(b.clone());
        if s == 429 {
            saw_429 = true;
            break;
        }
    }
    assert!(saw_429, "run endpoint never answered 429");
    // Marker discipline: config secret nowhere; arguments/results never audited.
    for body in &bodies {
        assert!(!body.contains(MARKER), "config marker leaked: {body}");
    }
    let runs = audit(&server, "mcp.tool.run");
    assert!(!runs.is_empty(), "run attempts must be audited");
    for entry in &runs {
        assert!(
            !entry.contains(ARG_MARKER),
            "audit leaked arguments: {entry}"
        );
        assert!(
            !entry.contains("called readtool"),
            "audit leaked results: {entry}"
        );
        assert!(!entry.contains(MARKER), "audit leaked marker: {entry}");
    }
}

#[test]
fn session_create_validates_mcp_selection() {
    // #78: selection is narrowing-only and validated at creation.
    let server = start("selcreate", vec![read_tool()], json!([]));
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        &alice(),
        Some(&json!({"title": "picked", "mcpServers": ["fake"]}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let parsed = json_body(&body);
    assert_eq!(parsed["mcpServers"], json!(["fake"]), "{parsed}");
    // Unknown server and malformed shapes fail closed with 400.
    for bad in [
        json!({"title": "x", "mcpServers": ["nope"]}),
        json!({"title": "x", "mcpServers": "fake"}),
        json!({"title": "x", "mcpServers": [42]}),
    ] {
        let (status, body) = request(
            server.port,
            "POST",
            "/api/sessions",
            &alice(),
            Some(&bad.to_string()),
        );
        assert_eq!(status, 400, "{bad} -> {body}");
    }
    // No selection keeps legacy shape (field absent).
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        &alice(),
        Some(&json!({"title": "plain"}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    assert!(json_body(&body).get("mcpServers").is_none(), "{body}");
}
