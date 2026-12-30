//! Actual owner-scoped HTTP contract for #174, with synthetic native and
//! externally managed providers. No external service or production data.
use hans::db::NewMessage;
use serde_json::{json, Value};

#[path = "support/session_prompt_fixture.rs"]
mod fixture;
use fixture::{basic, create, patch, request, start_with, TestServer};

fn call(server: &TestServer, method: &str, path: &str, auth: &str, body: Value) -> (u16, Value) {
    request(server.port, method, path, auth, Some(&body.to_string()))
}
fn get(server: &TestServer, path: &str, auth: &str) -> (u16, Value) {
    request(server.port, "GET", path, auth, None)
}
fn source(name: &str) -> String {
    format!("---\nname: {name}\ndescription: Private {name} description\n---\nPrivate {name} instructions.\n")
}
fn skill(server: &TestServer, auth: &str, name: &str, exposure: &str) -> Value {
    let (status, body) = call(
        server,
        "POST",
        "/api/capabilities/skills",
        auth,
        json!({"source":source(name),"exposure":exposure}),
    );
    assert_eq!(status, 201, "{body}");
    body
}

#[test]
fn runtime_capability_owner_http_selection_defaults_fork_and_atomic_errors() {
    let server = start_with("runtime-cap-http", |config| {
        config["mcp"] = json!({"servers":[{"name":"build","url":"http://127.0.0.1:9/mcp"}],
            "agents":{"general":["build"]},"timeoutMs":1000});
    });
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let (status, info) = get(&server, "/api/capabilities", &alice);
    assert_eq!(status, 200, "{info}");
    assert_eq!(info["version"], 1);
    assert_eq!(info["encryption"], true);
    let skill_a = skill(&server, &alice, "release", "onDemand");
    let skill_b = skill(&server, &bob, "release", "advertised");
    assert_ne!(skill_a["id"], skill_b["id"]);
    let id_a = skill_a["id"].as_str().unwrap();
    let id_b = skill_b["id"].as_str().unwrap();
    let (status, body) = get(&server, "/api/capabilities", &alice);
    assert_eq!(status, 200);
    assert!(body.to_string().contains(id_a));
    assert!(!body.to_string().contains(id_b));
    assert!(!body.to_string().contains("Private release instructions."));
    assert_eq!(
        get(&server, &format!("/api/capabilities/skills/{id_a}"), &bob).0,
        404
    );
    assert_eq!(
        call(
            &server,
            "PATCH",
            &format!("/api/capabilities/skills/{id_a}"),
            &bob,
            json!({"source":source("release"),"exposure":"active","expectedRevision":1})
        )
        .0,
        404
    );
    let (status, body) = call(
        &server,
        "PATCH",
        "/api/capabilities/mcp-defaults",
        &alice,
        json!({"id":"mcp:operator:build","expectedExposure":null,"exposure":"advertised"}),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["exposure"], "advertised");

    let (status, legacy) = create(&server, &alice, json!({"title":"legacy"}));
    assert_eq!(status, 201, "{legacy}");
    assert!(legacy.get("capabilities").is_none());
    let legacy_id = legacy["id"].as_str().unwrap();
    let (status, state) = get(
        &server,
        &format!("/api/sessions/{legacy_id}/capabilities"),
        &alice,
    );
    assert_eq!(status, 200, "{state}");
    assert_eq!(state["mode"], "legacy");
    assert!(state["revision"].is_null());
    let (status, _) = create(
        &server,
        &alice,
        json!({"title":"bad","mcpServers":[],"capabilities":{"version":1,"workspaceRoot":".","activate":["mcp:operator:build"]}}),
    );
    assert_eq!(status, 400, "activation never widens the hard cap");
    let (status, created) = create(
        &server,
        &alice,
        json!({"title":"project","capabilities":{"version":1,"workspaceRoot":".","activate":[id_a]}}),
    );
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["capabilities"]["revision"], 1);
    let id = created["id"].as_str().unwrap();
    let view = format!("/api/sessions/{id}/capabilities");
    let (status, state) = get(&server, &view, &alice);
    assert_eq!(status, 200, "{state}");
    let rows = state["catalog"].as_array().unwrap();
    assert!(rows
        .iter()
        .any(|row| row["metadata"]["id"] == id_a && row["active"] == true));
    assert!(rows
        .iter()
        .any(|row| row["metadata"]["id"] == "mcp:operator:build" && row["advertised"] == true));
    assert!(!state.to_string().contains(id_b));
    assert_eq!(get(&server, &view, &bob).0, 404);
    assert_eq!(
        call(
            &server,
            "POST",
            &format!("/api/sessions/{id}/shares"),
            &alice,
            json!({"username":"bob"})
        )
        .0,
        200
    );
    let (status, shared) = get(&server, &format!("/api/sessions/{id}"), &bob);
    assert_eq!(status, 200);
    assert!(shared.get("capabilities").is_none());
    assert_eq!(get(&server, &view, &bob).0, 403);
    assert_eq!(
        patch(
            &server,
            &bob,
            id,
            json!({"capabilities":{"version":1,"expectedRevision":1,"suppress":[id_a]}})
        )
        .0,
        403
    );
    assert_eq!(patch(&server,&alice,id,json!({"title":"rollback","capabilities":{"version":1,"expectedRevision":99,"suppress":[id_a]}})).0,409);
    assert_eq!(patch(&server,&alice,id,json!({"title":"rollback","capabilities":{"version":1,"expectedRevision":1,"activate":[id_b]}})).0,400);
    assert_eq!(patch(&server,&alice,id,json!({"title":"rollback","mcpServers":[],"capabilities":{"version":1,"expectedRevision":1,"activate":["mcp:operator:build"]}})).0,400);
    let row = server.app.store.get_session(id, "alice").unwrap().unwrap();
    assert_eq!(row.title, "project");
    assert!(row.mcp_servers.is_none());
    let (status, changed) = patch(
        &server,
        &alice,
        id,
        json!({"capabilities":{"version":1,"expectedRevision":1,"suppress":[id_a]}}),
    );
    assert_eq!(status, 200, "{changed}");
    assert_eq!(changed["capabilities"]["revision"], 2);
    let (status, same) = patch(
        &server,
        &alice,
        id,
        json!({"capabilities":{"version":1,"expectedRevision":2,"suppress":[id_a]}}),
    );
    assert_eq!(status, 200, "{same}");
    assert_eq!(same["capabilities"]["revision"], 2);
    let boundary = server
        .app
        .store
        .add_message(
            id,
            "alice",
            NewMessage {
                role: "user",
                content: "boundary",
                ..Default::default()
            },
        )
        .unwrap();
    let (status, fork) = call(
        &server,
        "POST",
        &format!("/api/sessions/{id}/fork"),
        &alice,
        json!({"beforeMessageId":boundary.id}),
    );
    assert_eq!(status, 201, "{fork}");
    assert_eq!(fork["capabilities"]["revision"], 1);
    let fork_id = fork["id"].as_str().unwrap();
    let (status, _) = patch(
        &server,
        &alice,
        fork_id,
        json!({"capabilities":{"version":1,"expectedRevision":1,"activate":[id_a]}}),
    );
    assert_eq!(status, 200);
    let source_state = server
        .app
        .store
        .session_capability_state(id, "alice")
        .unwrap()
        .unwrap();
    let skill_id = hans::runtime_capability::CapabilityId::parse(id_a).unwrap();
    assert!(!source_state.selection.active(&skill_id));
    let (status, initialized) = patch(
        &server,
        &alice,
        legacy_id,
        json!({"capabilities":{"version":1,"expectedRevision":null,"workspaceRoot":".","activate":[id_a]}}),
    );
    assert_eq!(status, 200, "{initialized}");
    assert_eq!(initialized["capabilities"]["revision"], 1);
    let (status, updated) = call(
        &server,
        "PATCH",
        &format!("/api/capabilities/skills/{id_a}"),
        &alice,
        json!({"source":source("release"),"exposure":"active","expectedRevision":1}),
    );
    assert_eq!(status, 200, "{updated}");
    let (status, new) = create(
        &server,
        &alice,
        json!({"title":"new defaults","capabilities":{"version":1,"workspaceRoot":"."}}),
    );
    assert_eq!(status, 201, "{new}");
    assert!(server
        .app
        .store
        .session_capability_state(new["id"].as_str().unwrap(), "alice")
        .unwrap()
        .unwrap()
        .selection
        .active(&skill_id));
    assert!(!server
        .app
        .store
        .session_capability_state(id, "alice")
        .unwrap()
        .unwrap()
        .selection
        .active(&skill_id));
    assert_eq!(
        call(
            &server,
            "DELETE",
            &format!("/api/capabilities/skills/{id_a}"),
            &alice,
            json!({"expectedRevision":2})
        )
        .0,
        200
    );
    assert!(
        !get(&server, &view, &alice).1.to_string().contains(id_a),
        "revoked reference not discoverable"
    );
}

#[test]
fn runtime_capability_api_rejects_delegated_provider_but_legacy_remains_supported() {
    let server = start_with("runtime-delegated", |config| {
        config.as_object_mut().unwrap().remove("provider");
        config["providers"] = json!({
            "native":{"type":"fake","script":[]},
            "oc":{"type":"opencode","baseUrl":"http://127.0.0.1:9","model":"oc-model"}
        });
        config["models"] = json!([
            {"id":"native","provider":"native","model":"native"},
            {"id":"oc","provider":"oc","model":"oc-model"}
        ]);
    });
    let auth = basic("alice", "alice-password");
    let (status, info) = get(&server, "/api/capabilities", &auth);
    assert_eq!(status, 200, "{info}");
    let models = info["models"].as_array().unwrap();
    assert!(models
        .iter()
        .any(|model| model["id"] == "oc" && model["supported"] == false));
    assert!(models
        .iter()
        .any(|model| model["id"] == "native" && model["supported"] == true));
    assert_eq!(
        create(
            &server,
            &auth,
            json!({"title":"bad","model":"oc","capabilities":{"version":1,"workspaceRoot":"."}})
        )
        .0,
        400
    );
    let (status, legacy) = create(&server, &auth, json!({"title":"legacy","model":"oc"}));
    assert_eq!(status, 201, "{legacy}");
    let id = legacy["id"].as_str().unwrap();
    assert_eq!(
        patch(
            &server,
            &auth,
            id,
            json!({"capabilities":{"version":1,"expectedRevision":null,"workspaceRoot":"."}})
        )
        .0,
        400
    );
    let (status, enabled) = patch(
        &server,
        &auth,
        id,
        json!({"model":"native","capabilities":{"version":1,"expectedRevision":null,"workspaceRoot":"."}}),
    );
    assert_eq!(status, 200, "{enabled}");
    assert_eq!(enabled["model"], "native");
    assert_eq!(enabled["capabilities"]["revision"], 1);
    assert_eq!(patch(&server, &auth, id, json!({"model":"oc"})).0, 400);
    assert_eq!(
        server
            .app
            .store
            .get_session(id, "alice")
            .unwrap()
            .unwrap()
            .model
            .as_deref(),
        Some("native")
    );
}

/// The wire-level browser request uses the actual authenticated session cookie
/// issued by Hans, not a forged authentication header or external credentials.
fn browser_write(
    server: &TestServer,
    method: &str,
    path: &str,
    cookie: &str,
    headers: &[(&str, &str)],
    body: &Value,
) -> (u16, Value) {
    use std::io::{Read, Write};
    let body = body.to_string();
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", server.port)).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .unwrap();
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nCookie: {cookie}\r\nContent-Length: {}\r\n",body.len());
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(&body);
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let (head, payload) = response.split_once("\r\n\r\n").unwrap();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, serde_json::from_str(payload).unwrap())
}

#[test]
fn runtime_capability_cookie_writes_reject_untrusted_browser_requests_without_mutation() {
    let server = start_with("runtime-cap-browser-origin", |config| {
        config["web"] = json!({"corsOrigins":["https://client.example.test"]});
        config["mcp"] = json!({"servers":[{"name":"build","url":"http://127.0.0.1:9/mcp"}],
            "agents":{"general":["build"]},"timeoutMs":1000});
    });
    let auth = basic("alice", "alice-password");
    let (status, head, _) = fixture::exchange(server.port, "GET", "/api/capabilities", &auth, None);
    assert_eq!(status, 200);
    let cookie = head
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("set-cookie")
                .then(|| value.trim().split(';').next().unwrap())
        })
        .expect("actual authentication cookie");
    assert!(cookie.starts_with("hans_session="));
    let skill_body = json!({"source":source("private-skill"),"exposure":"active"});
    let defaults = json!({"id":"mcp:operator:build","expectedExposure":null,"exposure":"active"});
    let selection =
        json!({"title":"must-not-write","capabilities":{"version":1,"workspaceRoot":"."}});
    let (status, legacy) = create(&server, &auth, json!({"title":"legacy"}));
    assert_eq!(status, 201);
    let id = legacy["id"].as_str().unwrap();
    let path = format!("/api/sessions/{id}");
    let patch = json!({"title":"must-not-write","capabilities":{"version":1,"expectedRevision":null,"workspaceRoot":"."}});
    let media = [
        ("Content-Type", "text/plain"),
        ("Origin", "http://localhost"),
        ("Sec-Fetch-Site", "same-origin"),
    ];
    let foreign = [
        ("Content-Type", "application/json"),
        ("Origin", "https://sibling.example.test"),
        ("Sec-Fetch-Site", "same-site"),
    ];
    let original_cross_site = [
        ("Content-Type", "text/plain"),
        ("Origin", "http://sibling.example.test"),
        ("Sec-Fetch-Site", "same-site"),
    ];
    let missing_origin_cross_site = [
        ("Content-Type", "application/json"),
        ("Sec-Fetch-Site", "same-site"),
    ];
    let bad_origin = [("Content-Type", "application/json"), ("Origin", "null")];
    let missing_media = [("Origin", "http://localhost")];
    let duplicated_origin = [
        ("Content-Type", "application/json"),
        ("Origin", "http://localhost"),
        ("Origin", "https://sibling.example.test"),
    ];
    let duplicate_media = [
        ("Content-Type", "application/json"),
        ("Content-Type", "text/plain"),
    ];
    let scheme_cross = [
        ("Content-Type", "application/json"),
        ("Origin", "http://localhost"),
        ("Sec-Fetch-Site", "cross-site"),
    ];
    for (headers, status) in [
        (&media[..], 415),
        (&original_cross_site[..], 415),
        (&foreign[..], 403),
        (&missing_origin_cross_site[..], 403),
        (&bad_origin[..], 403),
        (&missing_media[..], 415),
        (&duplicated_origin[..], 400),
        (&duplicate_media[..], 400),
        (&scheme_cross[..], 403),
    ] {
        assert_eq!(
            browser_write(
                &server,
                "POST",
                "/api/capabilities/skills",
                cookie,
                headers,
                &skill_body
            )
            .0,
            status
        );
        assert_eq!(
            browser_write(
                &server,
                "PATCH",
                "/api/capabilities/mcp-defaults",
                cookie,
                headers,
                &defaults
            )
            .0,
            status
        );
        assert_eq!(
            browser_write(
                &server,
                "POST",
                "/api/sessions",
                cookie,
                headers,
                &selection
            )
            .0,
            status
        );
        assert_eq!(
            browser_write(&server, "PATCH", &path, cookie, headers, &patch).0,
            status
        );
    }
    assert!(server
        .app
        .store
        .runtime_skill_catalog("alice")
        .unwrap()
        .is_empty());
    assert!(server
        .app
        .store
        .mcp_capability_defaults("alice")
        .unwrap()
        .is_empty());
    assert!(server
        .app
        .store
        .session_capability_state(id, "alice")
        .unwrap()
        .is_none());
    let sessions = server.app.store.list_sessions("alice").unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].title, "legacy");
    // Same-origin HTTPS proxy (Host preserved) and exact configured origin.
    let trusted = [
        ("Content-Type", "Application/JSON; charset=utf-8"),
        ("Origin", "https://localhost"),
        ("Sec-Fetch-Site", "same-origin"),
    ];
    let configured = [
        ("Content-Type", "application/json"),
        ("Origin", "https://client.example.test"),
        ("Sec-Fetch-Site", "cross-site"),
    ];
    let direct = [
        ("Content-Type", "application/json"),
        ("Origin", "http://localhost"),
    ];
    let (status, created) = browser_write(
        &server,
        "POST",
        "/api/capabilities/skills",
        cookie,
        &trusted,
        &skill_body,
    );
    assert_eq!(status, 201, "{created}");
    let skill_id = created["id"].as_str().unwrap();
    let skill_path = format!("/api/capabilities/skills/{skill_id}");
    assert_eq!(
        browser_write(
            &server,
            "PATCH",
            &skill_path,
            cookie,
            &foreign,
            &json!({"source":source("changed"),"exposure":"active","expectedRevision":1})
        )
        .0,
        403
    );
    assert_eq!(
        browser_write(
            &server,
            "DELETE",
            &skill_path,
            cookie,
            &media,
            &json!({"expectedRevision":1})
        )
        .0,
        415
    );
    assert_eq!(
        server.app.store.runtime_skill_catalog("alice").unwrap()[0].revision,
        1
    );
    assert_eq!(
        browser_write(
            &server,
            "PATCH",
            "/api/capabilities/mcp-defaults",
            cookie,
            &configured,
            &defaults
        )
        .0,
        200
    );
    assert_eq!(
        browser_write(&server, "PATCH", &path, cookie, &direct, &patch).0,
        200
    );
    // Legacy authenticated CLI still uses JSON without a browser Origin.
    assert_eq!(create(&server, &auth, selection).0, 201);
    assert_eq!(
        browser_write(
            &server,
            "DELETE",
            &skill_path,
            cookie,
            &trusted,
            &json!({"expectedRevision":1})
        )
        .0,
        200
    );
}

#[test]
fn automatic_compaction_cost_preference_requires_trusted_origin_and_json() {
    let server = start_with("auto-compaction-browser-origin", |config| {
        config["web"] = json!({"corsOrigins":["https://client.example.test"]});
    });
    let auth = basic("alice", "alice-password");
    let (status, head, _) = fixture::exchange(server.port, "GET", "/api/capabilities", &auth, None);
    assert_eq!(status, 200);
    let cookie = head
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("set-cookie")
                .then(|| value.trim().split(';').next().unwrap())
        })
        .expect("actual authentication cookie");
    let (status, session) = create(&server, &auth, json!({"title":"cost preference"}));
    assert_eq!(status, 201);
    let id = session["id"].as_str().unwrap();
    let path = format!("/api/sessions/{id}/auto-compaction");
    let change = json!({"enabled":true});
    let bad: &[(&[(&str, &str)], u16)] = &[
        (
            &[
                ("Content-Type", "text/plain"),
                ("Origin", "http://localhost"),
                ("Sec-Fetch-Site", "same-origin"),
            ],
            415,
        ),
        (
            &[
                ("Content-Type", "application/json"),
                ("Origin", "https://sibling.example.test"),
                ("Sec-Fetch-Site", "same-site"),
            ],
            403,
        ),
        (
            &[
                ("Content-Type", "application/json"),
                ("Origin", "null"),
                ("Sec-Fetch-Site", "cross-site"),
            ],
            403,
        ),
        (
            &[
                ("Content-Type", "application/json"),
                ("Sec-Fetch-Site", "cross-site"),
            ],
            403,
        ),
        (
            &[
                ("Content-Type", "application/json"),
                ("Origin", "http://localhost"),
                ("Origin", "https://client.example.test"),
                ("Sec-Fetch-Site", "same-origin"),
            ],
            400,
        ),
    ];
    for (headers, expected) in bad {
        assert_eq!(
            browser_write(&server, "PATCH", &path, cookie, headers, &change).0,
            *expected,
            "{headers:?}"
        );
        assert_eq!(
            server
                .app
                .store
                .auto_compaction_override(id, "alice")
                .unwrap(),
            None
        );
    }
    let trusted = [
        ("Content-Type", "application/json"),
        ("Origin", "https://client.example.test"),
        ("Sec-Fetch-Site", "cross-site"),
    ];
    let (status, body) = browser_write(&server, "PATCH", &path, cookie, &trusted, &change);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["ownerOverride"], true);
    // Authenticated non-browser client retains the existing no-Origin contract.
    let (status, body) = call(&server, "PATCH", &path, &auth, json!({"enabled":null}));
    assert_eq!(status, 200, "{body}");
    assert!(body["ownerOverride"].is_null());
}
