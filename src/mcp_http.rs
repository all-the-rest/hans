//! `GET /api/mcp/servers/{name}/events` discovery endpoint. Authenticated
//! (the `http.rs` dispatcher only routes here after `authenticate`), and the
//! per-server permission gate runs before any event details are returned.

use crate::automation_http::Response;
use crate::http::App;
use serde_json::{json, Value};

fn body(fields: Value) -> Response {
    Response {
        status: 200,
        body: fields,
    }
}

pub fn handle(
    app: &App,
    path: &str,
    method: &str,
    username: &str,
) -> Result<Response, (u16, String)> {
    let rest = path
        .strip_prefix("/api/mcp/servers/")
        .unwrap_or("")
        .trim_start_matches('/');
    let (name_raw, tail) = match rest.split_once('/') {
        Some(parts) => parts,
        None => {
            return Ok(Response {
                status: 404,
                body: json!({"_tag": "NotFoundError", "message": "Not found"}),
            })
        }
    };
    let Some(name) = crate::http_path::decode_segment(name_raw) else {
        return Ok(Response {
            status: 404,
            body: json!({"_tag": "NotFoundError", "message": "Not found"}),
        });
    };
    if tail != "events" {
        return Ok(Response {
            status: 404,
            body: json!({"_tag": "NotFoundError", "message": "Not found"}),
        });
    }
    if method != "GET" {
        return Ok(Response {
            status: 405,
            body: json!({"_tag": "BadRequest", "message": "method not allowed"}),
        });
    }
    // Fail closed when automations (and thus event support) are disabled,
    // consistent with the other automation routes.
    if !app.config.automations.enabled {
        return Ok(Response {
            status: 403,
            body: json!({"_tag": "ForbiddenError", "message": "automations are disabled"}),
        });
    }
    let permissions = app.config.permissions_for_user(username);
    // Fail closed with a uniform 404: unknown and non-allowlisted servers are
    // indistinguishable, so discovery is not an existence oracle for servers
    // no configured agent may use (matches the slash allowlist+permission gate).
    let Some(info) = app.mcp.server_info(&name) else {
        return Ok(Response {
            status: 404,
            body: json!({"_tag": "NotFoundError", "message": "Not found"}),
        });
    };
    if !app.mcp.allowlisted_for_any_agent(&name) {
        return Ok(Response {
            status: 404,
            body: json!({"_tag": "NotFoundError", "message": "Not found"}),
        });
    }
    // Permission first: an allowlisted server's caller without its permission
    // learns only that the gate exists, never protocol details or event types.
    if app.mcp.permission_allows(&name, &permissions) == Some(false) {
        // Never leak protocol details to a denied caller.
        return Ok(body(json!({
            "server": name,
            "protocolVersion": Value::Null,
            "eventsCapable": false,
            "status": "permission",
            "events": [],
        })));
    }
    let now_info = match app.mcp.ensure_server(&name) {
        Ok(info) => info,
        Err(error) => {
            return Ok(body(json!({
                "server": name,
                "protocolVersion": info.protocol_version,
                "eventsCapable": false,
                "status": "unavailable",
                "events": [],
                "error": error.chars().take(300).collect::<String>(),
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
    match app.mcp.list_events(&name, false) {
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
            "error": error.chars().take(300).collect::<String>(),
        }))),
    }
}
