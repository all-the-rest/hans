//! #63: per-tool MCP inventory controls — approved snapshot lifecycle,
//! classification honesty, default modes, gate/run enforcement, sealed
//! stores, rate limits and audit hygiene. Fake MCP HTTP server whose
//! tool set changes between refreshes (`mcp_tools/fake.rs`); shared
//! fixture helpers live in `mcp_tools/harness.rs`.

use serde_json::{json, Value};

use hans::run_pins::{RunPins, SystemPromptMode};
use hans::session_store::PatchOutcome;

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

fn tool_names(tools: &[Value]) -> Vec<String> {
    tools
        .iter()
        .filter_map(|tool| tool["function"]["name"].as_str().map(str::to_string))
        .collect()
}

fn has_mcp_tool(tools: &[Value], name: &str) -> bool {
    tool_names(tools).iter().any(|tool| tool == name)
}

#[test]
fn session_patch_narrows_mcp_selection_with_owner_scope_and_metadata_event() {
    let server = start("selpatch", vec![read_tool()], json!([]));
    let sub = server.app.events.subscribe("alice", None);
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        &alice(),
        Some(&json!({"title": "narrow", "mcpServers": ["fake"]}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let id = json_body(&body)["id"].as_str().unwrap().to_string();
    let patch = |value: Value| {
        request(
            server.port,
            "PATCH",
            &format!("/api/sessions/{id}"),
            &alice(),
            Some(&value.to_string()),
        )
    };
    // Drop the `session.created` event from the subscribe-before-create setup.
    while sub.rx.try_recv().is_ok() {}
    // Duplicates are de-duplicated; the value is unchanged, so no event.
    let (status, body) = patch(json!({"mcpServers": ["fake", "fake"]}));
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["mcpServers"], json!(["fake"]));
    assert!(
        sub.rx.try_recv().is_err(),
        "an unchanged subset must not publish an event"
    );
    // Then the selection narrows to nothing.
    let (status, body) = patch(json!({"mcpServers": []}));
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["mcpServers"], json!([]));
    // Never widening, never malformed, never unknown. The first case also
    // surfaces the store's one narrowing message (the same text the
    // in-transaction guard uses); pinned deliberately - clients key on status
    // + tag, not on this wording.
    for (bad, message) in [
        (
            json!({"mcpServers": ["fake"]}),
            Some("is not in the stored selection"),
        ),
        (json!({"mcpServers": "fake"}), None),
        (json!({"mcpServers": [42]}), None),
        (json!({"mcpServers": ["nope"]}), None),
        (json!({"mcpServers": null}), None),
    ] {
        let (status, body) = patch(bad.clone());
        assert_eq!(status, 400, "{bad} -> {body}");
        if let Some(expected) = message {
            assert!(
                json_body(&body)["message"]
                    .as_str()
                    .is_some_and(|message| message.contains(expected)),
                "{bad} -> {body}"
            );
        }
    }
    // A session without a stored subset can be narrowed after the fact.
    let (_, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        &alice(),
        Some(&json!({"title": "plain"}).to_string()),
    );
    let plain = json_body(&body)["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{plain}"),
        &alice(),
        Some(&json!({"mcpServers": ["fake"]}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    // Foreign sessions stay hidden: uniform 404, no field validation first.
    let (status, _) = request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{plain}"),
        &bob(),
        Some(&json!({"mcpServers": []}).to_string()),
    );
    assert_eq!(status, 404);
    // The bus carries metadata only (session id + names), never config.
    let mut seen: Vec<(String, Value)> = Vec::new();
    while let Ok(event) = sub.rx.try_recv() {
        if event["type"] == "session.updated"
            && event["data"]["fields"]
                .as_array()
                .is_some_and(|fields| fields.iter().any(|field| field == "mcpServers"))
        {
            assert!(!event.to_string().contains(MARKER));
            seen.push((
                event["data"]["sessionId"]
                    .as_str()
                    .unwrap_or("")
                    .to_string(),
                event["data"]["mcpServers"].clone(),
            ));
        }
    }
    assert!(seen.contains(&(id.clone(), json!([]))), "{seen:?}");
    assert!(seen.contains(&(plain.clone(), json!(["fake"]))), "{seen:?}");
    // Repeating the stored value is a valid no-op: no new `session.updated`.
    let (status, _) = request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{plain}"),
        &alice(),
        Some(&json!({"mcpServers": ["fake"]}).to_string()),
    );
    assert_eq!(status, 200);
    assert!(
        sub.rx.try_recv().is_err(),
        "an unchanged subset must not publish an event"
    );
    // A server that disappeared after selection is stale: the same name now
    // fails closed instead of silently keeping a dead entry.
    assert!(server.app.mcp.remove_server("fake"));
    let (status, body) = request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{plain}"),
        &alice(),
        Some(&json!({"mcpServers": ["fake"]}).to_string()),
    );
    assert_eq!(status, 400, "{body}");
    assert!(
        json_body(&body)["message"]
            .as_str()
            .is_some_and(|message| message.contains("unknown MCP server")),
        "{body}"
    );
}

#[test]
fn rejected_session_patch_does_not_write_the_mcp_subset() {
    let server = start("selreject", vec![read_tool()], json!([]));
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        &alice(),
        Some(&json!({"title": "keep", "mcpServers": ["fake"]}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let id = json_body(&body)["id"].as_str().unwrap().to_string();
    let sub = server.app.events.subscribe("alice", None);
    // The empty title is rejected before the CAS: nothing is written.
    let (status, body) = request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{id}"),
        &alice(),
        Some(&json!({"title": "   ", "mcpServers": []}).to_string()),
    );
    assert_eq!(status, 400, "{body}");
    let parsed = json_body(&body);
    assert_eq!(parsed["_tag"], "BadRequest", "{parsed}");
    assert!(
        parsed["message"]
            .as_str()
            .is_some_and(|message| message.contains("title")),
        "{parsed}"
    );
    let stored = server.app.store.get_session(&id, "alice").unwrap().unwrap();
    assert_eq!(stored.mcp_servers, Some(vec!["fake".to_string()]));
    assert_eq!(stored.title, "keep");
    // A rejected PATCH leaves no audit row and publishes no event either.
    assert!(audit(&server, "session.update").is_empty());
    assert!(
        sub.rx.try_recv().is_err(),
        "a rejected PATCH must not publish an event"
    );
}

#[test]
fn session_patch_is_visible_at_the_next_step_and_pinned_runs_survive_a_reload() {
    let server = start("pinreload", vec![read_tool()], json!([]));
    let session = server
        .app
        .store
        .create_agent_session("alice", "pinned", "general", None)
        .unwrap();
    let first = server
        .app
        .agent
        .context_for_step(&session, "alice", 0, None);
    assert!(has_mcp_tool(&first.tools, "mcp__fake__readtool"));

    // PATCH is visible on the next step even though the turn started with an
    // older session snapshot.
    set_subset(&server.app.store, &session.id, None, &[]).unwrap();
    let narrowed = server
        .app
        .agent
        .context_for_step(&session, "alice", 0, None);
    assert!(!has_mcp_tool(&narrowed.tools, "mcp__fake__readtool"));

    // A separate session that allows the server, for the pinned-run checks
    // (a stored selection is never widened back).
    let pinned_session = server
        .app
        .store
        .create_agent_session("alice", "pinned-run", "general", None)
        .unwrap();
    set_subset(
        &server.app.store,
        &pinned_session.id,
        None,
        &["fake".to_string()],
    )
    .unwrap();
    let mut pins = RunPins::new(vec!["fake".to_string()], SystemPromptMode::Default);
    let pinned =
        server
            .app
            .agent
            .context_for_step_with_pins(&pinned_session, "alice", 0, None, &mut pins);
    assert!(has_mcp_tool(&pinned.tools, "mcp__fake__readtool"));
    assert!(
        pins.tools.is_some(),
        "the first pinned step captures the set"
    );
    let spec = hans::agents::find("general").unwrap();
    let content = pinned.system_message["content"].as_str().unwrap();
    assert!(!content.trim().is_empty());
    assert!(!content.contains(spec.prompt), "default mode omits it");

    // Hot reload retires the server; the pinned run keeps the captured set
    // while an unpinned step resolves the new config.
    let mut value: Value =
        serde_json::from_str(&std::fs::read_to_string(&server.config_file).unwrap()).unwrap();
    value["mcp"]["servers"] = json!([]);
    value["mcp"]["agents"] = json!({});
    std::fs::write(
        &server.config_file,
        serde_json::to_string_pretty(&value).unwrap(),
    )
    .unwrap();
    let outcome = server.app.reload_config();
    assert!(outcome.is_applied(), "{outcome:?}");
    let after =
        server
            .app
            .agent
            .context_for_step_with_pins(&pinned_session, "alice", 0, None, &mut pins);
    assert_eq!(pinned.tools, after.tools, "pinned tools survive the reload");
    let fresh = server
        .app
        .agent
        .context_for_step(&pinned_session, "alice", 0, None);
    assert!(!has_mcp_tool(&fresh.tools, "mcp__fake__readtool"));

    // plan stays read-only and sees no MCP tool even when pinned to one.
    let plan = server
        .app
        .store
        .create_agent_session("alice", "plan", "plan", None)
        .unwrap();
    let mut plan_pins = RunPins::new(vec!["fake".to_string()], SystemPromptMode::Agent);
    let plan_context =
        server
            .app
            .agent
            .context_for_step_with_pins(&plan, "alice", 0, None, &mut plan_pins);
    assert!(
        tool_names(&plan_context.tools)
            .iter()
            .all(|tool| !tool.starts_with("mcp__")),
        "{:?}",
        tool_names(&plan_context.tools)
    );
}

#[test]
fn session_mcp_write_is_a_compare_and_swap() {
    let server = start("mcpcas", vec![read_tool()], json!([]));
    let session = server
        .app
        .store
        .create_agent_session("alice", "cas", "general", None)
        .unwrap();
    assert_eq!(
        set_subset(&server.app.store, &session.id, None, &["fake".to_string()]).unwrap(),
        PatchOutcome::Updated
    );
    // The expected value is stale now: a blind overwrite would lose the race.
    assert_eq!(
        set_subset(&server.app.store, &session.id, None, &[]).unwrap(),
        PatchOutcome::McpConflict
    );
    assert_eq!(
        server
            .app
            .store
            .get_session(&session.id, "alice")
            .unwrap()
            .unwrap()
            .mcp_servers,
        Some(vec!["fake".to_string()])
    );
    // With the current value the narrowing write succeeds.
    assert_eq!(
        set_subset(
            &server.app.store,
            &session.id,
            Some(&["fake".to_string()]),
            &[]
        )
        .unwrap(),
        PatchOutcome::Updated
    );
    // The store repeats the narrowing check: no caller can widen under a cap.
    let error = set_subset(
        &server.app.store,
        &session.id,
        Some(&[]),
        &["fake".to_string()],
    )
    .unwrap_err();
    assert!(error.contains("only narrow"), "{error}");
    assert_eq!(
        server
            .app
            .store
            .get_session(&session.id, "alice")
            .unwrap()
            .unwrap()
            .mcp_servers,
        Some(Vec::new())
    );
}

#[test]
fn session_patch_cas_conflict_is_a_tagged_409_and_a_missing_row_is_404() {
    let server = start("mcpcashttp", vec![read_tool()], json!([]));
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        &alice(),
        Some(&json!({"title": "cas"}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let id = json_body(&body)["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{id}"),
        &alice(),
        Some(&json!({"mcpServers": ["fake"]}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    // Rewrite the stored JSON with an escape: it decodes to the same value,
    // but the CAS compares the serialized text, so the next PATCH loses
    // deterministically (exactly like a concurrent writer).
    let conn = rusqlite::Connection::open(server.dir.join("hans.db")).unwrap();
    conn.execute(
        "UPDATE sessions SET mcp_servers = '[\"\\u0066ake\"]' WHERE id = ?1",
        rusqlite::params![id],
    )
    .unwrap();
    drop(conn);
    let sub = server.app.events.subscribe("alice", None);
    let (status, body) = request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{id}"),
        &alice(),
        Some(&json!({"mcpServers": []}).to_string()),
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["_tag"], "SessionConflict", "{body}");
    assert!(
        sub.rx.try_recv().is_err(),
        "a lost CAS must not publish an event"
    );
    // A row that vanished before the PATCH is a uniform 404.
    server.app.store.delete_session_tree(&id, "alice").unwrap();
    let (status, body) = request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{id}"),
        &alice(),
        Some(&json!({"mcpServers": []}).to_string()),
    );
    assert_eq!(status, 404, "{body}");
    assert_eq!(json_body(&body)["_tag"], "NotFoundError", "{body}");
}

#[test]
fn agent_dispatch_gates_mcp_calls_by_the_effective_subset() {
    // The round-2 test above calls `mcp.call` directly; this one drives a real
    // turn so the `agent.rs` wiring (context.mcp_servers -> dispatch) is what
    // rejects the hallucinated call.
    let server = start(
        "dispatchgate",
        vec![read_tool()],
        json!([
            {"tool": "mcp__fake__readtool", "args": {"input": "x"}},
            {"content": "done"}
        ]),
    );
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        &alice(),
        Some(&json!({"title": "gated", "mcpServers": []}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let id = json_body(&body)["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{id}/messages"),
        &alice(),
        Some(&json!({"content": "call it"}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let events = events_of(&body);
    let result = events
        .iter()
        .find(|event| event["type"] == "tool_result" && event["name"] == "mcp__fake__readtool")
        .unwrap_or_else(|| panic!("no tool result in {events:?}"));
    assert_eq!(result["ok"], false, "{result}");
    assert!(
        result["output"]
            .as_str()
            .unwrap_or("")
            .contains("not selected"),
        "{result}"
    );
}

#[test]
fn session_patch_accepts_an_own_user_server_and_rejects_a_foreign_owner() {
    let server = start("seluser", vec![read_tool()], json!([]));
    for (auth, name) in [(alice(), "mine"), (bob(), "bobs")] {
        let (status, body) = request(
            server.port,
            "POST",
            "/api/mcp/user-servers",
            &auth,
            Some(&json!({"name": name, "url": "https://example.com/mcp"}).to_string()),
        );
        assert_eq!(status, 201, "{body}");
    }
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        &alice(),
        Some(&json!({"title": "user"}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let id = json_body(&body)["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{id}"),
        &alice(),
        Some(&json!({"mcpServers": ["mine"]}).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["mcpServers"], json!(["mine"]));
    // Another owner's user server is exactly an unknown server: the lookup is
    // owner-scoped, never by bare name across tenants.
    let (status, body) = request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{id}"),
        &alice(),
        Some(&json!({"mcpServers": ["bobs"]}).to_string()),
    );
    assert_eq!(status, 400, "{body}");
    assert!(
        json_body(&body)["message"]
            .as_str()
            .is_some_and(|message| message.contains("unknown MCP server: bobs")),
        "{body}"
    );
}

#[test]
fn reordered_identical_subset_publishes_no_session_updated() {
    let server = start("selperm", vec![read_tool()], json!([]));
    // A second selectable server so a real permutation exists.
    let (status, body) = request(
        server.port,
        "POST",
        "/api/mcp/user-servers",
        &alice(),
        Some(&json!({"name": "mine", "url": "https://example.com/mcp"}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        &alice(),
        Some(&json!({"title": "perm"}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let id = json_body(&body)["id"].as_str().unwrap().to_string();
    let sub = server.app.events.subscribe("alice", None);
    let patch = |value: Value| {
        request(
            server.port,
            "PATCH",
            &format!("/api/sessions/{id}"),
            &alice(),
            Some(&value.to_string()),
        )
    };
    let (status, body) = patch(json!({"mcpServers": ["fake", "mine"]}));
    assert_eq!(status, 200, "{body}");
    let event = sub.rx.try_recv().expect("a real change publishes");
    assert_eq!(event["type"], "session.updated", "{event}");
    assert_eq!(event["data"]["mcpServers"], json!(["fake", "mine"]));
    // Same set, different order: no write and no event, and the stored order
    // is unchanged (the request is not persisted as given).
    let (status, body) = patch(json!({"mcpServers": ["mine", "fake"]}));
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["mcpServers"], json!(["fake", "mine"]));
    assert!(
        sub.rx.try_recv().is_err(),
        "a permutation of the same names must not publish session.updated"
    );
}

#[test]
fn session_patch_rolls_back_every_write_when_a_later_one_fails() {
    let server = start("patchtx", vec![read_tool()], json!([]));
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        &alice(),
        Some(&json!({"title": "tx", "mcpServers": ["fake"]}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let id = json_body(&body)["id"].as_str().unwrap().to_string();
    // Force the write after the CAS to fail: an injected DB error must not
    // answer 500 with the subset already committed.
    let conn = rusqlite::Connection::open(server.dir.join("hans.db")).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_pinned BEFORE UPDATE OF pinned ON sessions
         BEGIN SELECT RAISE(ABORT, 'injected failure'); END;",
    )
    .unwrap();
    let (status, body) = request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{id}"),
        &alice(),
        Some(&json!({"mcpServers": [], "pinned": true}).to_string()),
    );
    assert_eq!(status, 500, "{body}");
    drop(conn);
    let stored = server.app.store.get_session(&id, "alice").unwrap().unwrap();
    assert_eq!(
        stored.mcp_servers,
        Some(vec!["fake".to_string()]),
        "the CAS commits only together with the other writes"
    );
    assert!(!stored.pinned);
}

fn call_fake(server: &TestServer, subset: Option<&[String]>) -> Result<String, String> {
    let permissions = server.app.config.permissions_for_user("alice");
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    server.app.mcp.call(
        "general",
        "mcp__fake__readtool",
        &json!({"input": "x"}),
        &cancel,
        &permissions,
        Some(&hans::mcp::McpPrincipal {
            username: "alice".to_string(),
            session_id: None,
        }),
        subset,
    )
}

#[test]
fn effective_subset_caps_pin_by_session_and_gates_dispatch() {
    let server = start("capgate", vec![read_tool()], json!([]));
    let session = server
        .app
        .store
        .create_agent_session("alice", "cap", "general", None)
        .unwrap();
    set_subset(&server.app.store, &session.id, None, &["fake".to_string()]).unwrap();

    // 1. An empty pin with a non-empty session subset offers and allows nothing.
    let mut pins = RunPins::new(vec![], SystemPromptMode::Default);
    let context = server
        .app
        .agent
        .context_for_step_with_pins(&session, "alice", 0, None, &mut pins);
    assert_eq!(context.mcp_servers, Some(Vec::new()));
    assert!(!has_mcp_tool(&context.tools, "mcp__fake__readtool"));
    assert!(call_fake(&server, context.mcp_servers.as_deref())
        .unwrap_err()
        .contains("not selected"));

    // 2. A pin outside the session subset is pinned out, never unioned in.
    let mut pins = RunPins::new(vec!["other".to_string()], SystemPromptMode::Default);
    let context = server
        .app
        .agent
        .context_for_step_with_pins(&session, "alice", 0, None, &mut pins);
    assert_eq!(context.mcp_servers, Some(Vec::new()));
    assert!(!has_mcp_tool(&context.tools, "mcp__fake__readtool"));
    assert!(call_fake(&server, context.mcp_servers.as_deref())
        .unwrap_err()
        .contains("not selected"));

    // 3. A non-empty pin cannot revive a server from an empty stored subset.
    set_subset(
        &server.app.store,
        &session.id,
        Some(&["fake".to_string()]),
        &[],
    )
    .unwrap();
    let mut pins = RunPins::new(vec!["fake".to_string()], SystemPromptMode::Default);
    let context = server
        .app
        .agent
        .context_for_step_with_pins(&session, "alice", 0, None, &mut pins);
    assert_eq!(context.mcp_servers, Some(Vec::new()));
    assert!(!has_mcp_tool(&context.tools, "mcp__fake__readtool"));
    assert!(call_fake(&server, context.mcp_servers.as_deref())
        .unwrap_err()
        .contains("not selected"));

    // 4. Both sides allow the server: the effective set carries it and the
    // same value is what dispatch receives.
    let both = server
        .app
        .store
        .create_agent_session("alice", "both", "general", None)
        .unwrap();
    set_subset(&server.app.store, &both.id, None, &["fake".to_string()]).unwrap();
    let mut pins = RunPins::new(vec!["fake".to_string()], SystemPromptMode::Agent);
    let context = server
        .app
        .agent
        .context_for_step_with_pins(&both, "alice", 0, None, &mut pins);
    assert_eq!(context.mcp_servers, Some(vec!["fake".to_string()]));
    assert!(has_mcp_tool(&context.tools, "mcp__fake__readtool"));
}
