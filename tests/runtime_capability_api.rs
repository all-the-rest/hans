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
