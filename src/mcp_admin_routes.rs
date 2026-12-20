//! HTTP routes of the operator MCP admin surface (#62), split from
//! `mcp_admin.rs` (ratchet): they map the shared core outcomes to the
//! fixed responses and never echo a credential or config value.

use super::{
    create_server_locked, delete_server_locked, validate_create_body, AUDIT_CREATE, AUDIT_DELETE,
};
use crate::admin_providers::{config_write_guard, is_admin};
use crate::db::now_ms;
use crate::http::{json_response, send_rate_limited, App, HttpError, Request};
use serde_json::{json, Value};
use std::net::TcpStream;

const CREATE_RATE_MAX: u32 = 10;
const CREATE_RATE_WINDOW_MS: u64 = 60_000;
const PROBE_RATE_MAX: u32 = 10;
const PROBE_RATE_WINDOW_MS: u64 = 60_000;

fn fixed(
    stream: &mut TcpStream,
    status: u16,
    tag: &str,
    message: &str,
    cookie: Option<&str>,
) -> Result<(), HttpError> {
    json_response(
        stream,
        status,
        &json!({"_tag": tag, "message": message}),
        cookie,
    )
}

fn forbidden(stream: &mut TcpStream, cookie: Option<&str>) -> Result<(), HttpError> {
    fixed(stream, 403, "ForbiddenError", "admin role required", cookie)
}

fn not_found(stream: &mut TcpStream, cookie: Option<&str>) -> Result<(), HttpError> {
    fixed(stream, 404, "NotFoundError", "Not found", cookie)
}

/// Rate-limit probe endpoints (test/reconnect/refresh), which each pay
/// a full handshake plus `tools/list`. Answers `429` when limited.
fn probe_rate_limited(
    app: &App,
    stream: &mut TcpStream,
    username: &str,
    cookie: Option<&str>,
) -> Result<bool, HttpError> {
    match app.limiter.check(
        &format!("mcp_probe:{username}"),
        PROBE_RATE_MAX,
        PROBE_RATE_WINDOW_MS,
        now_ms().max(0) as u64,
    ) {
        Ok(()) => Ok(false),
        Err(retry_after_ms) => {
            send_rate_limited(stream, retry_after_ms, cookie)?;
            Ok(true)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn create(
    app: &App,
    request: &Request,
    stream: &mut TcpStream,
    username: &str,
    cookie: Option<&str>,
    ip: Option<&str>,
) -> Result<(), HttpError> {
    if !is_admin(&app.config, username) {
        return forbidden(stream, cookie);
    }
    // Rate-limit creation attempts per user (login-limiter pattern), before
    // any validation or IO.
    if let Err(retry_after_ms) = app.limiter.check(
        &format!("mcp_create:{username}"),
        CREATE_RATE_MAX,
        CREATE_RATE_WINDOW_MS,
        now_ms().max(0) as u64,
    ) {
        return send_rate_limited(stream, retry_after_ms, cookie);
    }
    let body = request.json()?;
    let server = match validate_create_body(&body) {
        Ok(server) => server,
        Err(message) => return fixed(stream, 400, "BadRequest", message, cookie),
    };
    // #103: take the shared config lock BEFORE the collision checks so a
    // concurrent user create (which holds the same lock) can never both pass
    // the bidirectional name-reservation check.
    let _config_guard = config_write_guard();
    if let Err(error) = create_server_locked(app, &server) {
        let (status, tag, message) = error.reply();
        return fixed(stream, status, tag, message, cookie);
    }
    app.store
        .audit_best_effort(username, AUDIT_CREATE, &server.name, ip);
    json_response(
        stream,
        201,
        &json!({
            "name": server.name,
            "description": server.description,
            "transport": "url",
            "status": "disabled",
            "managedBy": "api",
        }),
        cookie,
    )
}

#[allow(clippy::too_many_arguments)]
fn test_server(
    app: &App,
    stream: &mut TcpStream,
    username: &str,
    cookie: Option<&str>,
    ip: Option<&str>,
    name: &str,
) -> Result<(), HttpError> {
    if !is_admin(&app.config, username) {
        return forbidden(stream, cookie);
    }
    if probe_rate_limited(app, stream, username, cookie)? {
        return Ok(());
    }
    let Some(config) = app.mcp.server_config(name) else {
        return not_found(stream, cookie);
    };
    let secrets = crate::mcp_policy_gate::server_secrets(&config);
    let principal = crate::mcp::McpPrincipal {
        username: username.to_string(),
        session_id: None,
    };
    let (status, error, protocol, tools) =
        match app.mcp.probe_server_with_principal(name, Some(&principal)) {
            Ok(probe) => (
                "ready",
                Value::Null,
                crate::mcp_http_shared::sanitized_protocol(&probe.protocol_version),
                crate::mcp_http_shared::sanitize_tool_names(probe.tools, &secrets),
            ),
            Err(probe_error) => {
                let code = crate::mcp::classify_probe_error(&probe_error);
                (
                    crate::mcp_http_shared::probe_status(code),
                    json!(code),
                    Value::Null,
                    Vec::new(),
                )
            }
        };
    app.store
        .audit_best_effort(username, "mcp.server.test", &format!("{name}:{status}"), ip);
    let count = tools.len();
    json_response(
        stream,
        200,
        &json!({
            "name": name,
            "status": status,
            "error": error,
            "protocolVersion": protocol,
            "tools": tools,
            "toolCount": count,
        }),
        cookie,
    )
}

#[allow(clippy::too_many_arguments)]
fn reconnect(
    app: &App,
    stream: &mut TcpStream,
    username: &str,
    cookie: Option<&str>,
    ip: Option<&str>,
    name: &str,
) -> Result<(), HttpError> {
    if !is_admin(&app.config, username) {
        return forbidden(stream, cookie);
    }
    if probe_rate_limited(app, stream, username, cookie)? {
        return Ok(());
    }
    let Some(config) = app.mcp.server_config(name) else {
        return not_found(stream, cookie);
    };
    let secrets = crate::mcp_policy_gate::server_secrets(&config);
    let principal = crate::mcp::McpPrincipal {
        username: username.to_string(),
        session_id: None,
    };
    let body = match app
        .mcp
        .reconnect_server_with_principal(name, Some(&principal))
    {
        Ok(info) => {
            let tools = crate::mcp_http_shared::sanitize_tool_names(
                app.mcp
                    .server_tool_infos(name)
                    .into_iter()
                    .map(|(tool, _)| tool)
                    .collect(),
                &secrets,
            );
            let count = tools.len();
            json!({
                "name": name,
                "status": info.status,
                "error": Value::Null,
                "protocolVersion": crate::mcp_http_shared::sanitized_protocol(info.protocol_version.as_deref().unwrap_or("")),
                "disabled": info.disabled,
                "tools": tools,
                "toolCount": count,
            })
        }
        Err(code) => {
            let status = crate::mcp_http_shared::probe_status(&code);
            let disabled = app
                .mcp
                .server_info(name)
                .map(|i| i.disabled)
                .unwrap_or(false);
            json!({
                "name": name,
                "status": status,
                "error": code,
                "protocolVersion": Value::Null,
                "disabled": disabled,
                "tools": [],
                "toolCount": 0,
            })
        }
    };
    let audit_status = body.get("status").and_then(Value::as_str).unwrap_or("");
    app.store.audit_best_effort(
        username,
        "mcp.server.reconnect",
        &format!("{name}:{audit_status}"),
        ip,
    );
    json_response(stream, 200, &body, cookie)
}

#[allow(clippy::too_many_arguments)]
fn delete(
    app: &App,
    stream: &mut TcpStream,
    username: &str,
    cookie: Option<&str>,
    ip: Option<&str>,
    name: &str,
) -> Result<(), HttpError> {
    if !is_admin(&app.config, username) {
        return forbidden(stream, cookie);
    }
    if app.mcp.server_config(name).is_none() {
        return not_found(stream, cookie);
    }
    let _config_guard = config_write_guard();
    if let Err(error) = delete_server_locked(app, name) {
        let (status, tag, message) = error.reply();
        return fixed(stream, status, tag, message, cookie);
    }
    app.store
        .audit_best_effort(username, AUDIT_DELETE, name, ip);
    json_response(stream, 200, &json!({"name": name, "deleted": true}), cookie)
}

/// Dispatch entry for the #62 routes. Returns `None` for everything else
/// (inventory, connect/disconnect, events) so `mcp_http` keeps owning it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn try_handle(
    app: &App,
    request: &Request,
    stream: &mut TcpStream,
    username: &str,
    cookie: Option<&str>,
    ip: Option<&str>,
) -> Option<Result<(), HttpError>> {
    let path = request.path.trim_end_matches('/');
    if path == "/api/mcp/servers" {
        return (request.method == "POST")
            .then(|| create(app, request, stream, username, cookie, ip));
    }
    let rest = path.strip_prefix("/api/mcp/servers/")?;
    let (raw_name, tail) = match rest.split_once('/') {
        Some((raw, tail)) => (raw, Some(tail)),
        None => (rest, None),
    };
    let action = match (tail, request.method.as_str()) {
        (Some("test"), "POST") => Some("test"),
        (Some("test"), _) => Some("method"),
        (Some("reconnect"), "POST") => Some("reconnect"),
        (Some("reconnect"), _) => Some("method"),
        (Some("stop"), "POST") => Some("stop"),
        (Some("stop"), _) => Some("method"),
        (None, "DELETE") => Some("delete"),
        _ => None,
    }?;
    let result = (|| {
        if !is_admin(&app.config, username) {
            return forbidden(stream, cookie);
        }
        if action == "method" {
            return fixed(
                stream,
                405,
                "MethodNotAllowed",
                "method not allowed",
                cookie,
            );
        }
        let Some(name) = crate::http_path::decode_segment(raw_name) else {
            return not_found(stream, cookie);
        };
        match action {
            "test" => test_server(app, stream, username, cookie, ip, &name),
            "reconnect" => reconnect(app, stream, username, cookie, ip, &name),
            "stop" => stop_server(app, request, stream, username, cookie, ip, &name),
            _ => delete(app, stream, username, cookie, ip, &name),
        }
    })();
    Some(result)
}

#[path = "mcp_admin_stop.rs"]
mod stop;
use stop::stop_server;
