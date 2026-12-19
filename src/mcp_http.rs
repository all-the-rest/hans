//! Sanitized MCP inventory + runtime toggles (#58) and
//! `GET /api/mcp/servers/{name}/events` discovery. Authenticated (the
//! `http.rs` dispatcher only routes here after `authenticate`), and the
//! per-server permission gate runs before any server details are returned.
//! Responses never contain command, args, env, url or credentials.

use crate::automation_http::Response;
use crate::http::App;
use serde_json::{json, Value};

fn body(fields: Value) -> Response {
    Response {
        status: 200,
        body: fields,
    }
}

fn not_found() -> Response {
    Response {
        status: 404,
        body: json!({"_tag": "NotFoundError", "message": "Not found"}),
    }
}

/// Replace any configured command/args/env/url value in a server-provided
/// error string so toggles/events responses can never echo a secret marker.
fn scrub(app: &App, text: &str) -> String {
    let mut out = text.to_string();
    // Runtime-registered servers (#62) are not in the startup config
    // snapshot, so scrub against the manager's live configurations too.
    let mut configs: Vec<crate::config::McpServerConfig> = app.config.mcp.servers.clone();
    for name in app.mcp.server_names() {
        if let Some(config) = app.mcp.server_config(&name) {
            if !configs.iter().any(|existing| existing.name == config.name) {
                configs.push(config);
            }
        }
    }
    for server in &configs {
        let mut secrets: Vec<&str> = Vec::new();
        if let Some(url) = &server.url {
            secrets.push(url);
        }
        if let Some(command) = &server.command {
            secrets.push(command);
        }
        if let Some(auth) = &server.auth {
            if let Some(value) = &auth.value {
                secrets.push(value);
            }
            if let Some(name) = &auth.name {
                secrets.push(name);
            }
        }
        secrets.extend(server.args.iter().map(String::as_str));
        secrets.extend(server.env.values().map(String::as_str));
        for secret in secrets {
            if !secret.is_empty() {
                out = out.replace(secret, "[redacted]");
            }
        }
    }
    out.chars().take(300).collect()
}

fn is_admin(app: &App, username: &str) -> bool {
    app.config
        .active_user(username)
        .map(|user| user.role == "admin")
        .unwrap_or(false)
}

/// One sanitized inventory entry. A caller without the server's permission
/// learns only the name and the `permission` status — no protocol version,
/// tool names, agents or events capability.
fn inventory_entry(app: &App, name: &str, permissions: &[String]) -> Value {
    let Some(mut info) = app.automation.mcp.server_info(name) else {
        return Value::Null;
    };
    if app.automation.mcp.permission_allows(name, permissions) == Some(false)
        || !app.automation.mcp.allowlisted_for_any_agent(name)
    {
        let mut entry = json!({
            "name": name,
            "status": "permission",
            "protocolVersion": Value::Null,
            "eventsCapable": false,
            "disabled": info.disabled,
            "managedBy": info.managed_by,
            "sandbox": info.sandbox,
            "sandboxAllowNetwork": info.sandbox_allow_network,
            "tools": [],
            "agents": [],
        });
        if info.managed_by.is_none() {
            entry
                .as_object_mut()
                .expect("inventory entry is an object")
                .remove("managedBy");
        }
        return entry;
    }
    if !info.disabled && !info.connected {
        if let Ok(fresh) = app.automation.mcp.ensure_server(name) {
            info = fresh;
        }
    }
    let secrets: Vec<String> = app
        .automation
        .mcp
        .server_config(name)
        .map(|config| crate::mcp_policy_gate::server_secrets(&config))
        .unwrap_or_default();
    let tools: Vec<Value> = if info.connected && !info.disabled {
        // Additive #63 fields (classification/enabled/mode/pending/status);
        // the input schema itself stays on the detail route only.
        app.automation
            .mcp
            .server_tool_details(name)
            .into_iter()
            .map(|policy| {
                json!({
                    "name": policy.tool,
                    "description": crate::mcp_policy_store::scrub_text(&policy.description, &secrets),
                    "classification": policy.classification,
                    "enabled": policy.enabled,
                    "mode": policy.mode,
                    "pending": policy.pending,
                    "approved": policy.approved,
                    "status": if policy.pending { "pending-review" } else { "approved" },
                })
            })
            .collect()
    } else {
        Vec::new()
    };
    let mut entry = json!({
        "name": name,
        "status": info.status,
        "protocolVersion": info.protocol_version,
        "eventsCapable": info.events_capable,
        "disabled": info.disabled,
        "managedBy": info.managed_by,
        "sandbox": info.sandbox,
        "sandboxAllowNetwork": info.sandbox_allow_network,
        "description": info.description.map(|d| crate::mcp_policy_store::scrub_text(&d, &secrets)),
        "idleTtlSeconds": info.idle_ttl_seconds,
        "lastUsedAt": info.last_used_at,
        "stoppedAt": info.stopped_at,
        "tools": tools,
        "agents": app.automation.mcp.agents_for_server(name),
    });
    if info.managed_by.is_none() {
        entry
            .as_object_mut()
            .expect("inventory entry is an object")
            .remove("managedBy");
    }
    entry
}

fn inventory(app: &App, username: &str) -> Response {
    let permissions = app.config.permissions_for_user(username);
    let data: Vec<Value> = app
        .automation
        .mcp
        .all_server_infos()
        .iter()
        .map(|info| inventory_entry(app, &info.name, &permissions))
        .filter(|entry| !entry.is_null())
        .collect();
    // `skills` is a documented placeholder: Hans has no skills concept yet,
    // so it is always empty and clients need no second migration later.
    body(json!({"data": data, "skills": []}))
}

pub fn handle(
    app: &App,
    path: &str,
    method: &str,
    username: &str,
    ip: Option<&str>,
) -> Result<Response, (u16, String)> {
    if path == "/api/mcp/servers" {
        return Ok(match method {
            "GET" => inventory(app, username),
            _ => Response {
                status: 405,
                body: json!({"_tag": crate::http_io::tag_for_status(405), "message": "method not allowed"}),
            },
        });
    }
    let rest = path
        .strip_prefix("/api/mcp/servers/")
        .unwrap_or("")
        .trim_start_matches('/');
    let (name_raw, tail) = match rest.split_once('/') {
        Some(parts) => parts,
        None => return Ok(not_found()),
    };
    let Some(name) = crate::http_path::decode_segment(name_raw) else {
        return Ok(not_found());
    };
    match tail {
        "connect" | "disconnect" => {
            if method != "POST" {
                return Ok(Response {
                    status: 405,
                    body: json!({"_tag": crate::http_io::tag_for_status(405), "message": "method not allowed"}),
                });
            }
            if !is_admin(app, username) {
                return Ok(Response {
                    status: 403,
                    body: json!({"_tag": "ForbiddenError", "message": "admin role required"}),
                });
            }
            let enabled = tail == "connect";
            match app.automation.mcp.set_enabled(&name, enabled) {
                Ok(_info) => {
                    app.store.audit_best_effort(
                        username,
                        "mcp.toggle",
                        &format!("{name}:{tail}"),
                        ip,
                    );
                    let permissions = app.config.permissions_for_user(username);
                    let mut entry = inventory_entry(app, &name, &permissions);
                    entry["server"] = json!(name);
                    Ok(body(entry))
                }
                Err(error) if error == "MCP server not found" => Ok(not_found()),
                Err(_error) => Ok(Response {
                    status: 500,
                    body: json!({"_tag": crate::http_io::tag_for_status(500), "message": "internal error"}),
                }),
            }
        }
        "events" => events(app, &name, method, username),
        _ => Ok(not_found()),
    }
}

fn events(app: &App, name: &str, method: &str, username: &str) -> Result<Response, (u16, String)> {
    if method != "GET" {
        return Ok(Response {
            status: 405,
            body: json!({"_tag": crate::http_io::tag_for_status(405), "message": "method not allowed"}),
        });
    }
    // Fail closed when automations (and thus event support) are disabled,
    // consistent with the other automation routes.
    if !app.config.automations.enabled {
        return Ok(Response {
            status: 403,
            body: json!({"_tag": "AutomationsDisabled", "message": "automations are disabled"}),
        });
    }
    let permissions = app.config.permissions_for_user(username);
    // Fail closed with a uniform 404: unknown and non-allowlisted servers are
    // indistinguishable, so discovery is not an existence oracle for servers
    // no configured agent may use (matches the slash allowlist+permission gate).
    let Some(info) = app.mcp.server_info(name) else {
        return Ok(not_found());
    };
    if !app.mcp.allowlisted_for_any_agent(name) {
        return Ok(not_found());
    }
    // Permission first: an allowlisted server's caller without its permission
    // learns only that the gate exists, never protocol details or event types.
    if app.mcp.permission_allows(name, &permissions) == Some(false) {
        return Ok(body(json!({
            "server": name,
            "protocolVersion": Value::Null,
            "eventsCapable": false,
            "status": "permission",
            "events": [],
        })));
    }
    if info.disabled {
        return Ok(body(json!({
            "server": name,
            "protocolVersion": Value::Null,
            "eventsCapable": false,
            "status": "disabled",
            "events": [],
        })));
    }
    let now_info = match app.mcp.ensure_server(name) {
        Ok(info) => info,
        Err(error) => {
            return Ok(body(json!({
                "server": name,
                "protocolVersion": info.protocol_version,
                "eventsCapable": false,
                "status": "unavailable",
                "events": [],
                "error": scrub(app, &error),
            })))
        }
    };
    if !now_info.events_capable {
        return Ok(body(json!({
            "server": name,
            "protocolVersion": now_info.protocol_version,
            "eventsCapable": false,
            "status": "unsupported",
            "events": [],
        })));
    }
    match app.mcp.list_events(name, false) {
        Ok(types) => Ok(body(json!({
            "server": name,
            "protocolVersion": now_info.protocol_version,
            "eventsCapable": true,
            "status": "ready",
            "events": serde_json::to_value(types).unwrap_or(Value::Null),
        }))),
        Err(error) => Ok(body(json!({
            "server": name,
            "protocolVersion": now_info.protocol_version,
            "eventsCapable": true,
            "status": "unavailable",
            "events": [],
            "error": scrub(app, &error),
        }))),
    }
}
