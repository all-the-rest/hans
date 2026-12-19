//! Per-tool MCP inventory controls (#63): server detail with approved
//! snapshot state, refresh/diff, approve/reset, per-tool enable+mode
//! patches, and the permission-gated single-tool run endpoint. Stream
//! based (like `mcp_admin`) so bodies and the run rate limit can answer
//! `429`s. Mutations and runs are admin-only (`403` before any lookup);
//! detail follows the #58 visibility rules with a uniform `404` for
//! unknown, non-allowlisted or permission-denied servers (admins, as
//! operators, may read any configured server). Responses never contain
//! command/args/env/url/credentials: descriptions, schemas and results
//! are scrubbed of every configured secret before they leave.

use crate::db::now_ms;
use crate::http::{json_response, send_rate_limited, App, HttpError, Request};
use serde_json::{json, Value};
use std::net::TcpStream;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

const RUN_RATE_MAX: u32 = 20;
const RUN_RATE_WINDOW_MS: u64 = 60_000;
const PROBE_RATE_MAX: u32 = 10;
const PROBE_RATE_WINDOW_MS: u64 = 60_000;
const MAX_RUN_ARGUMENTS_BYTES: usize = 64 * 1024;

type Cookie<'a> = Option<&'a str>;

fn fixed(
    stream: &mut TcpStream,
    status: u16,
    tag: &str,
    message: &str,
    cookie: Cookie<'_>,
) -> Result<(), HttpError> {
    json_response(
        stream,
        status,
        &json!({"_tag": tag, "message": message}),
        cookie,
    )
}
fn forbidden(stream: &mut TcpStream, cookie: Cookie<'_>) -> Result<(), HttpError> {
    fixed(stream, 403, "ForbiddenError", "admin role required", cookie)
}
fn not_found(stream: &mut TcpStream, cookie: Cookie<'_>) -> Result<(), HttpError> {
    fixed(stream, 404, "NotFoundError", "Not found", cookie)
}
fn bad(stream: &mut TcpStream, message: &str, cookie: Cookie<'_>) -> Result<(), HttpError> {
    fixed(stream, 400, "BadRequest", message, cookie)
}
fn is_admin(app: &App, username: &str) -> bool {
    app.config
        .active_user(username)
        .map(|user| user.role == "admin")
        .unwrap_or(false)
}

fn tool_json(
    app: &App,
    policy: &crate::mcp_policy_store::ToolPolicy,
    include_schema: bool,
) -> Value {
    let secrets = app
        .mcp
        .server_config(&policy.server)
        .map(|config| crate::mcp_policy_gate::server_secrets(&config))
        .unwrap_or_default();
    let description = crate::mcp_policy_store::scrub_text(&policy.description, &secrets)
        .chars()
        .take(crate::mcp_policy_store::MAX_DESCRIPTION_CHARS)
        .collect::<String>();
    let mut out = json!({
        "name": policy.tool,
        "description": description,
        "classification": policy.classification,
        "enabled": policy.enabled,
        "mode": policy.mode,
        "pending": policy.pending,
        "approved": policy.approved,
        "status": if policy.pending { "pending-review" } else { "approved" },
        "fingerprint": policy.fingerprint,
        "approvedDescription": policy.approved_description.as_ref().map(|text| crate::mcp_policy_store::scrub_text(text, &secrets)),
        "approvedClassification": policy.approved_classification,
    });
    if include_schema {
        // Bounded at sync time (<=16 KiB serialized); cap again here so a
        // legacy synthetic row can never widen the response.
        let schema = crate::mcp_policy_store::scrub_value(&policy.input_schema, &secrets);
        out["inputSchema"] = if schema.to_string().len() > crate::mcp_policy_store::MAX_SCHEMA_BYTES
        {
            json!({"type": "object", "properties": {}, "_truncated": true})
        } else {
            schema
        };
    }
    out
}

fn detail_json(app: &App, name: &str) -> Value {
    let info = app.mcp.server_info(name);
    let secrets = app
        .mcp
        .server_config(name)
        .map(|config| crate::mcp_policy_gate::server_secrets(&config))
        .unwrap_or_default();
    let tools: Vec<Value> = app
        .mcp
        .server_tool_details(name)
        .iter()
        .map(|policy| tool_json(app, policy, true))
        .collect();
    json!({
        "name": name,
        "server": name,
        "status": info.as_ref().map(|i| i.status.clone()).unwrap_or_else(|| "unknown".into()),
        "protocolVersion": info.as_ref().and_then(|i| i.protocol_version.clone()),
        "eventsCapable": info.as_ref().map(|i| i.events_capable).unwrap_or(false),
        "disabled": info.as_ref().map(|i| i.disabled).unwrap_or(false),
        "sandbox": info.as_ref().map(|i| i.sandbox).unwrap_or(false),
        "sandboxAllowNetwork": info
            .as_ref()
            .map(|i| i.sandbox_allow_network)
            .unwrap_or(false),
        "description": info
            .as_ref()
            .and_then(|i| i.description.clone())
            .map(|text| crate::mcp_policy_store::scrub_text(&text, &secrets)),
        "tools": tools,
    })
}

fn respond(
    stream: &mut TcpStream,
    status: u16,
    body: &Value,
    cookie: Cookie<'_>,
) -> Result<(), HttpError> {
    json_response(stream, status, body, cookie)
}

#[allow(clippy::too_many_arguments)]
fn detail(
    app: &App,
    stream: &mut TcpStream,
    username: &str,
    cookie: Cookie<'_>,
    name: &str,
) -> Result<(), HttpError> {
    let Some(info) = app.mcp.server_info(name) else {
        return not_found(stream, cookie);
    };
    if !is_admin(app, username) {
        let permissions = app.config.permissions_for_user(username);
        if !app.mcp.allowlisted_for_any_agent(name)
            || app.mcp.permission_allows(name, &permissions) != Some(true)
        {
            return not_found(stream, cookie);
        }
    }
    if !info.disabled && !info.connected {
        let _ = app.mcp.ensure_server(name);
    }
    respond(stream, 200, &detail_json(app, name), cookie)
}

#[allow(clippy::too_many_arguments)]
fn refresh(
    app: &App,
    stream: &mut TcpStream,
    username: &str,
    cookie: Cookie<'_>,
    ip: Option<&str>,
    name: &str,
) -> Result<(), HttpError> {
    if !is_admin(app, username) {
        return forbidden(stream, cookie);
    }
    if let Err(retry_after_ms) = app.limiter.check(
        &format!("mcp_probe:{username}"),
        PROBE_RATE_MAX,
        PROBE_RATE_WINDOW_MS,
        now_ms().max(0) as u64,
    ) {
        return send_rate_limited(stream, retry_after_ms, cookie);
    }
    if app.mcp.server_config(name).is_none() {
        return not_found(stream, cookie);
    }
    let principal = crate::mcp::McpPrincipal {
        username: username.to_string(),
        session_id: None,
    };
    match app
        .mcp
        .refresh_server_with_principal(name, Some(&principal))
    {
        Ok(_) => {
            app.store
                .audit_best_effort(username, "mcp.tools.refresh", name, ip);
            respond(stream, 200, &detail_json(app, name), cookie)
        }
        Err(_) => {
            app.store.audit_best_effort(
                username,
                "mcp.tools.refresh",
                &format!("{name}:error"),
                ip,
            );
            fixed(stream, 502, "BadGateway", "MCP server unavailable", cookie)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn reset(
    app: &App,
    stream: &mut TcpStream,
    username: &str,
    cookie: Cookie<'_>,
    ip: Option<&str>,
    name: &str,
) -> Result<(), HttpError> {
    if !is_admin(app, username) {
        return forbidden(stream, cookie);
    }
    if app.mcp.server_config(name).is_none() {
        return not_found(stream, cookie);
    }
    let _ = app.mcp.ensure_server(name);
    match crate::mcp_policy_store::reset_tools(
        &app.store,
        name,
        &crate::mcp_policy_store::operator_owner(&app.config),
    ) {
        Ok(count) => {
            app.store.audit_best_effort(
                username,
                "mcp.tools.reset",
                &format!("{name}:{count}"),
                ip,
            );
            respond(stream, 200, &detail_json(app, name), cookie)
        }
        Err(_) => fixed(
            stream,
            500,
            "InternalError",
            "MCP tool policy could not be updated",
            cookie,
        ),
    }
}

fn sync_if_connected(app: &App, name: &str) {
    if app.mcp.server_info(name).is_some_and(|info| !info.disabled) {
        let _ = app.mcp.ensure_server(name);
    }
}

#[allow(clippy::too_many_arguments)]
fn approve_one(
    app: &App,
    stream: &mut TcpStream,
    username: &str,
    cookie: Cookie<'_>,
    ip: Option<&str>,
    name: &str,
    tool: &str,
) -> Result<(), HttpError> {
    if !is_admin(app, username) {
        return forbidden(stream, cookie);
    }
    if app.mcp.server_config(name).is_none() {
        return not_found(stream, cookie);
    }
    sync_if_connected(app, name);
    match crate::mcp_policy_store::approve_tools(&app.store, name, &[tool.to_string()]) {
        Ok(()) => {
            app.store.audit_best_effort(
                username,
                "mcp.tool.approve",
                &format!("{name}:{tool}"),
                ip,
            );
            match crate::mcp_policy_store::get_tool(&app.store, name, tool) {
                Ok(Some(policy)) => {
                    let mut body = tool_json(app, &policy, true);
                    body["server"] = json!(name);
                    respond(stream, 200, &body, cookie)
                }
                _ => not_found(stream, cookie),
            }
        }
        Err(error) if error == "unknown tool" => not_found(stream, cookie),
        Err(_) => fixed(
            stream,
            500,
            "InternalError",
            "MCP tool policy could not be updated",
            cookie,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn approve_bulk(
    app: &App,
    request: &Request,
    stream: &mut TcpStream,
    username: &str,
    cookie: Cookie<'_>,
    ip: Option<&str>,
    name: &str,
) -> Result<(), HttpError> {
    if !is_admin(app, username) {
        return forbidden(stream, cookie);
    }
    if app.mcp.server_config(name).is_none() {
        return not_found(stream, cookie);
    }
    let body = request.json()?;
    let object = match body.as_object() {
        Some(object)
            if object
                .keys()
                .all(|key| matches!(key.as_str(), "tools" | "all")) =>
        {
            object
        }
        _ => return bad(stream, "invalid approval request", cookie),
    };
    let all = match object.get("all") {
        None => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => return bad(stream, "invalid approval request", cookie),
    };
    sync_if_connected(app, name);
    if all {
        if object.contains_key("tools") {
            return bad(stream, "invalid approval request", cookie);
        }
        return match crate::mcp_policy_store::approve_all_pending(&app.store, name) {
            Ok(count) => {
                app.store.audit_best_effort(
                    username,
                    "mcp.tools.approve",
                    &format!("{name}:all:{count}"),
                    ip,
                );
                respond(stream, 200, &detail_json(app, name), cookie)
            }
            Err(_) => fixed(
                stream,
                500,
                "InternalError",
                "MCP tool policy could not be updated",
                cookie,
            ),
        };
    }
    let Some(raw_tools) = object.get("tools").and_then(Value::as_array) else {
        return bad(stream, "invalid approval request", cookie);
    };
    if raw_tools.is_empty() || raw_tools.len() > crate::mcp_policy_store::MAX_TOOLS_PER_SERVER {
        return bad(stream, "invalid approval request", cookie);
    }
    let mut tools = Vec::with_capacity(raw_tools.len());
    for raw in raw_tools {
        match raw.as_str() {
            Some(tool) if !tool.is_empty() && tool.chars().count() <= 256 => {
                tools.push(tool.to_string())
            }
            _ => return bad(stream, "invalid approval request", cookie),
        }
    }
    match crate::mcp_policy_store::approve_tools(&app.store, name, &tools) {
        Ok(()) => {
            app.store.audit_best_effort(
                username,
                "mcp.tools.approve",
                &format!("{name}:{}", tools.len()),
                ip,
            );
            respond(stream, 200, &detail_json(app, name), cookie)
        }
        Err(error) if error == "unknown tool" => not_found(stream, cookie),
        Err(_) => fixed(
            stream,
            500,
            "InternalError",
            "MCP tool policy could not be updated",
            cookie,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn patch(
    app: &App,
    request: &Request,
    stream: &mut TcpStream,
    username: &str,
    cookie: Cookie<'_>,
    ip: Option<&str>,
    name: &str,
    tool: &str,
) -> Result<(), HttpError> {
    if !is_admin(app, username) {
        return forbidden(stream, cookie);
    }
    if app.mcp.server_config(name).is_none() {
        return not_found(stream, cookie);
    }
    let body = request.json()?;
    let object = match body.as_object() {
        Some(object)
            if !object.is_empty()
                && object
                    .keys()
                    .all(|key| matches!(key.as_str(), "enabled" | "mode")) =>
        {
            object
        }
        _ => return bad(stream, "invalid tool patch", cookie),
    };
    let enabled = match object.get("enabled") {
        None => None,
        Some(Value::Bool(value)) => Some(*value),
        Some(_) => return bad(stream, "invalid tool patch", cookie),
    };
    let mode = match object.get("mode") {
        None => None,
        Some(Value::String(value)) if matches!(value.as_str(), "allow" | "ask" | "block") => {
            Some(value.clone())
        }
        Some(_) => return bad(stream, "invalid tool patch", cookie),
    };
    sync_if_connected(app, name);
    match crate::mcp_policy_store::patch_tool(&app.store, name, tool, enabled, mode) {
        Ok(policy) => {
            app.store
                .audit_best_effort(username, "mcp.tool.patch", &format!("{name}:{tool}"), ip);
            let mut body = tool_json(app, &policy, true);
            body["server"] = json!(name);
            respond(stream, 200, &body, cookie)
        }
        Err(error) if error == "unknown tool" => not_found(stream, cookie),
        Err(error) if error.contains("pending") => fixed(
            stream,
            409,
            "Conflict",
            "pending tool cannot be enabled before approval",
            cookie,
        ),
        Err(_) => fixed(
            stream,
            500,
            "InternalError",
            "MCP tool policy could not be updated",
            cookie,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn run(
    app: &App,
    request: &Request,
    stream: &mut TcpStream,
    username: &str,
    cookie: Cookie<'_>,
    ip: Option<&str>,
    name: &str,
    tool: &str,
) -> Result<(), HttpError> {
    if !is_admin(app, username) {
        return forbidden(stream, cookie);
    }
    if let Err(retry_after_ms) = app.limiter.check(
        &format!("mcp_run:{username}"),
        RUN_RATE_MAX,
        RUN_RATE_WINDOW_MS,
        now_ms().max(0) as u64,
    ) {
        return send_rate_limited(stream, retry_after_ms, cookie);
    }
    let body = request.json()?;
    let object = match body.as_object() {
        Some(object)
            if object
                .keys()
                .all(|key| matches!(key.as_str(), "arguments" | "approved")) =>
        {
            object
        }
        _ => return bad(stream, "invalid run request", cookie),
    };
    let arguments = match object.get("arguments") {
        Some(value @ Value::Object(_)) if value.to_string().len() <= MAX_RUN_ARGUMENTS_BYTES => {
            value.clone()
        }
        _ => return bad(stream, "invalid arguments", cookie),
    };
    let approved = match object.get("approved") {
        None => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => return bad(stream, "invalid run request", cookie),
    };
    if app.mcp.server_config(name).is_none() {
        return not_found(stream, cookie);
    }
    sync_if_connected(app, name);
    let audit = |outcome: &str| {
        app.store.audit_best_effort(
            username,
            "mcp.tool.run",
            &format!("{name}:{tool}:{outcome}"),
            ip,
        );
    };
    let policy = match crate::mcp_policy_store::get_tool(&app.store, name, tool) {
        Ok(Some(policy)) => policy,
        _ => return not_found(stream, cookie),
    };
    if policy.pending || !policy.enabled {
        audit("disabled");
        return respond(
            stream,
            409,
            &json!({"_tag": "Conflict", "message": "MCP tool is not available", "server": name, "tool": tool, "status": policy_status(&policy)}),
            cookie,
        );
    }
    if policy.mode == "block" {
        audit("blocked");
        return respond(
            stream,
            409,
            &json!({"_tag": "Conflict", "message": "MCP tool is blocked by policy", "server": name, "tool": tool, "mode": "block"}),
            cookie,
        );
    }
    if policy.mode == "ask" && !approved {
        audit("approval-required");
        return respond(
            stream,
            409,
            &json!({"_tag": "ApprovalRequired", "message": "approval required", "server": name, "tool": tool, "mode": "ask", "status": "approval-required"}),
            cookie,
        );
    }
    let cancel = Arc::new(AtomicBool::new(false));
    match app.mcp.call_tool_direct(
        name,
        tool,
        &arguments,
        &cancel,
        Some(&crate::mcp::McpPrincipal {
            username: username.to_string(),
            session_id: None,
        }),
    ) {
        Ok(result) => {
            audit("ok");
            respond(
                stream,
                200,
                &json!({"server": name, "tool": tool, "ok": true, "result": result}),
                cookie,
            )
        }
        Err(_) => {
            audit("error");
            fixed(stream, 502, "BadGateway", "MCP tool call failed", cookie)
        }
    }
}

fn policy_status(policy: &crate::mcp_policy_store::ToolPolicy) -> &'static str {
    if policy.pending {
        "pending-review"
    } else {
        "disabled"
    }
}

/// Dispatch entry for the #63 routes. `None` falls through to the #58
/// inventory/toggle handler in `mcp_http`.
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
    let rest = path.strip_prefix("/api/mcp/servers/")?;
    let mut segments = Vec::new();
    for raw in rest.split('/') {
        if raw.is_empty() {
            return Some(not_found(stream, cookie));
        }
        segments.push(crate::http_path::decode_segment(raw)?);
    }
    let method = request.method.as_str();
    let result: Result<(), HttpError> = match (segments.as_slice(), method) {
        ([name], "GET") => detail(app, stream, username, cookie, name),
        ([_name], _) => return None,
        ([name, tail], "POST") if tail == "refresh" => {
            refresh(app, stream, username, cookie, ip, name)
        }
        ([name, tail], "POST") if tail == "approve" => {
            approve_bulk(app, request, stream, username, cookie, ip, name)
        }
        ([name, tail], "DELETE") if tail == "tools" => {
            reset(app, stream, username, cookie, ip, name)
        }
        ([name, tail, action], "POST") if tail == "tools" && action == "reset" => {
            reset(app, stream, username, cookie, ip, name)
        }
        ([name, tail, tool, action], "POST") if tail == "tools" && action == "approve" => {
            approve_one(app, stream, username, cookie, ip, name, tool)
        }
        ([name, tail, tool, action], "POST") if tail == "tools" && action == "run" => {
            run(app, request, stream, username, cookie, ip, name, tool)
        }
        ([name, tail, _tool], "PATCH") if tail == "tools" => {
            let tool = segments[2].clone();
            patch(app, request, stream, username, cookie, ip, name, &tool)
        }
        ([name, tail, ..], _) if tail == "tools" || tail == "refresh" || tail == "approve" => {
            fixed(
                stream,
                405,
                "MethodNotAllowed",
                "method not allowed",
                cookie,
            )
        }
        _ => return None,
    };
    Some(result)
}
