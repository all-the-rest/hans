//! Admin runtime configuration of MCP servers (#62): create / test /
//! reconnect / delete for HTTP (`url`) servers.
//!
//! Only users with the `admin` role may use these routes (every mutation
//! answers non-admins `403` before any name lookup; unknown names answer
//! `404`). Creation validates fail-closed, writes the server — including
//! its credential, accepted exactly once — atomically into the 0600
//! operator config (`mcp.servers`, marked `"managedBy": "api"`, plus a
//! `general` agent allowlist entry) and registers it runtime-disabled in
//! the MCP manager. Credentials are never echoed, logged or audited
//! (audit detail is the server name only). Stdio servers stay
//! operator-file-only: spawning a process from an HTTP request body would
//! be a remote code-execution surface, so `transport: "stdio"` is a fixed
//! `400`. Operator-file servers are read-only here: delete answers `409`.

use crate::admin_providers::{config_write_guard, is_admin, write_config_atomic};
use crate::config::{
    valid_header_name, valid_mcp_server_name, validate_config, McpAuthConfig, McpServerConfig,
};
use crate::db::now_ms;
use crate::http::{json_response, send_rate_limited, App, HttpError, Request};
use crate::mcp_config_write::{apply_create_to_root, apply_delete_to_root, DeleteOutcome};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream};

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

/// A validated create request. `auth` is `none` unless a credential was
/// supplied; the value is carried only to the config write below.
struct NewServer {
    name: String,
    description: Option<String>,
    url: String,
    auth: McpAuthConfig,
}

fn validate_create_body(body: &Value) -> Result<NewServer, &'static str> {
    let object = body.as_object().ok_or("invalid MCP server")?;
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "name" | "description" | "transport" | "url" | "auth"
        )
    }) {
        return Err("invalid MCP server");
    }
    let name = object
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| name.len() <= 64 && valid_mcp_server_name(name))
        .ok_or("invalid server name")?
        .to_string();
    let description = match object.get("description") {
        None | Some(Value::Null) => None,
        Some(Value::String(value))
            if value.chars().count() <= 512 && !value.chars().any(char::is_control) =>
        {
            Some(value.clone())
        }
        Some(_) => return Err("invalid description"),
    };
    match object.get("transport").and_then(Value::as_str) {
        Some("url") => {}
        Some("stdio") => return Err("stdio MCP servers cannot be created over HTTP"),
        _ => return Err("invalid transport"),
    }
    let url = object
        .get("url")
        .and_then(Value::as_str)
        .filter(|url| valid_create_url(url))
        .ok_or("invalid server url")?
        .to_string();
    let auth = validate_auth(object.get("auth"))?;
    Ok(NewServer {
        name,
        description,
        url,
        auth,
    })
}

fn validate_auth(raw: Option<&Value>) -> Result<McpAuthConfig, &'static str> {
    let none = || McpAuthConfig {
        kind: "none".to_string(),
        name: None,
        value: None,
    };
    let Some(raw) = raw.filter(|value| !value.is_null()) else {
        return Ok(none());
    };
    let object = raw.as_object().ok_or("invalid auth")?;
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "kind" | "name" | "value"))
    {
        return Err("invalid auth");
    }
    let kind = object
        .get("kind")
        .and_then(Value::as_str)
        .filter(|kind| matches!(*kind, "none" | "header" | "bearer"))
        .ok_or("invalid auth")?
        .to_string();
    let present = |key: &str| object.get(key).filter(|value| !value.is_null());
    if kind == "none" {
        if present("value").is_some() || present("name").is_some() {
            return Err("invalid auth");
        }
        return Ok(none());
    }
    let value = present("value")
        .and_then(Value::as_str)
        .filter(|value| {
            !value.is_empty() && value.len() <= 4096 && !value.chars().any(char::is_control)
        })
        .ok_or("invalid auth")?
        .to_string();
    let name = if kind == "header" {
        match present("name") {
            None => None,
            Some(Value::String(value)) if valid_header_name(value) => Some(value.clone()),
            Some(_) => return Err("invalid auth"),
        }
    } else if present("name").is_some() {
        return Err("invalid auth");
    } else {
        None
    };
    Ok(McpAuthConfig {
        kind,
        name,
        value: Some(value),
    })
}

/// URL rule for API creation (stricter than the operator file, which
/// accepts any http(s) URL): https anywhere, http only to loopback / LAN
/// targets; never URL credentials, whitespace, or a fragment.
fn valid_create_url(url: &str) -> bool {
    if url.is_empty() || url.len() > 2048 || url.contains('#') {
        return false;
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    if scheme != "http" && scheme != "https" {
        return false;
    }
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let Some(host) = authority_host(authority) else {
        return false;
    };
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
    {
        return false;
    }
    scheme == "https" || is_loopback_or_lan(&host)
}

fn authority_host(authority: &str) -> Option<String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        if !tail.is_empty() && !tail.starts_with(':') {
            return None;
        }
        if let Some(port) = tail.strip_prefix(':') {
            if port.is_empty() || port.parse::<u16>().is_err() {
                return None;
            }
        }
        return Some(host.to_string());
    }
    match authority.split_once(':') {
        None => Some(authority.to_string()),
        Some((host, port)) => {
            if port.is_empty() || port.parse::<u16>().is_err() {
                None
            } else {
                Some(host.to_string())
            }
        }
    }
}

fn is_loopback_or_lan(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        // Link-local (169.254.0.0/16, fe80::/10) is deliberately excluded:
        // it reaches cloud metadata endpoints (169.254.169.254) from
        // hosts that run an API admin here, so `http` creation must
        // never target it.
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || is_cgnat(v4),
            IpAddr::V6(v6) => v6.is_loopback() || is_unique_local(v6),
        };
    }
    // A single-label hostname can only resolve inside the operator's own
    // network (intranet DNS / hosts file), never to the public internet.
    !lower.contains('.')
}

fn is_cgnat(v4: Ipv4Addr) -> bool {
    let [first, second, ..] = v4.octets();
    first == 100 && (64..=127).contains(&second)
}

fn is_unique_local(v6: Ipv6Addr) -> bool {
    // fc00::/7
    v6.segments()[0] & 0xfe00 == 0xfc00
}

fn load_root(
    stream: &mut TcpStream,
    app: &App,
    cookie: Option<&str>,
) -> Result<Option<Value>, HttpError> {
    let path = match app.config.config_path.clone() {
        Some(path) => path,
        None => {
            fixed(
                stream,
                409,
                "Conflict",
                "runtime configuration is unavailable",
                cookie,
            )?;
            return Ok(None);
        }
    };
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(_) => {
            fixed(
                stream,
                500,
                "InternalError",
                "mcp configuration could not be loaded",
                cookie,
            )?;
            return Ok(None);
        }
    };
    match serde_json::from_str(&raw) {
        Ok(value) => Ok(Some(value)),
        Err(_) => {
            fixed(
                stream,
                500,
                "InternalError",
                "mcp configuration could not be loaded",
                cookie,
            )?;
            Ok(None)
        }
    }
}

fn write_root(
    stream: &mut TcpStream,
    app: &App,
    root: &Value,
    cookie: Option<&str>,
) -> Result<bool, HttpError> {
    let Some(path) = app.config.config_path.clone() else {
        fixed(
            stream,
            409,
            "Conflict",
            "runtime configuration is unavailable",
            cookie,
        )?;
        return Ok(false);
    };
    // The mutated root must pass the full config parser before it is
    // written, guaranteeing the restart/round-trip invariant.
    if validate_config(root, "mcp-admin-write").is_err() {
        fixed(
            stream,
            500,
            "InternalError",
            "mcp configuration could not be updated",
            cookie,
        )?;
        return Ok(false);
    }
    if write_config_atomic(&path, root).is_err() {
        fixed(
            stream,
            500,
            "InternalError",
            "mcp configuration could not be written",
            cookie,
        )?;
        return Ok(false);
    }
    // This path holds CONFIG_WRITE_LOCK; record our own write as the new
    // diff baseline so a later reload does not re-apply/restart our change.
    app.config_store.record_written(root.clone());
    Ok(true)
}

fn entry_value(server: &NewServer) -> Value {
    let mut entry = json!({
        "name": server.name,
        "url": server.url,
        "managedBy": "api",
    });
    if let Some(description) = &server.description {
        entry["description"] = json!(description);
    }
    if server.auth.kind != "none" {
        let mut auth = json!({"kind": server.auth.kind});
        if let Some(name) = &server.auth.name {
            auth["name"] = json!(name);
        }
        if let Some(value) = &server.auth.value {
            auth["value"] = json!(value);
        }
        entry["auth"] = auth;
    }
    entry
}

fn manager_config(server: &NewServer) -> McpServerConfig {
    McpServerConfig {
        name: server.name.clone(),
        command: None,
        args: Vec::new(),
        env: BTreeMap::new(),
        url: Some(server.url.clone()),
        permission: None,
        description: server.description.clone(),
        managed_by: Some("api".to_string()),
        auth: (server.auth.kind != "none").then(|| server.auth.clone()),
        principal_secret: None,
        idle_ttl_seconds: None,
        sandbox: false,
        sandbox_env: Vec::new(),
        sandbox_allow_network: false,
        hardened_egress: false,
    }
}

fn sanitize_tool_names(names: Vec<String>, secrets: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for name in names {
        if out.len() >= 100 {
            break;
        }
        if name.chars().any(char::is_control)
            || secrets
                .iter()
                .any(|secret| !secret.is_empty() && name.contains(secret.as_str()))
        {
            continue;
        }
        let cleaned: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                    c
                } else {
                    '_'
                }
            })
            .take(128)
            .collect();
        if !cleaned.is_empty() {
            out.push(cleaned);
        }
    }
    out
}

fn config_secrets(config: &McpServerConfig) -> Vec<String> {
    let mut secrets = Vec::new();
    if let Some(auth) = &config.auth {
        if let Some(value) = &auth.value {
            secrets.push(value.clone());
        }
    }
    if let Some(url) = &config.url {
        secrets.push(url.clone());
    }
    if let Some(command) = &config.command {
        secrets.push(command.clone());
    }
    secrets.extend(config.args.iter().cloned());
    secrets.extend(config.env.values().cloned());
    secrets
}

fn sanitized_protocol(version: &str) -> Value {
    if !version.is_empty()
        && version.len() <= 64
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        json!(version)
    } else {
        Value::Null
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
    if app.mcp.server_config(&server.name).is_some() {
        return fixed(stream, 409, "Conflict", "MCP server already exists", cookie);
    }
    // #103: the reservation is bidirectional. A name held by ANY user's
    // server is an operator-name conflict too; the response is the same fixed
    // 409 for every owner, so no existence (or owner) leaks.
    match crate::user_mcp_store::exists_any_owner(&app.store, &server.name) {
        Ok(true) => return fixed(stream, 409, "Conflict", "MCP server already exists", cookie),
        Ok(false) => {}
        Err(_) => {
            return fixed(
                stream,
                500,
                "InternalError",
                "mcp configuration could not be updated",
                cookie,
            )
        }
    }
    let _config_guard = config_write_guard();
    let Some(mut root) = load_root(stream, app, cookie)? else {
        return Ok(());
    };
    if apply_create_to_root(&mut root, entry_value(&server)).is_err() {
        return fixed(
            stream,
            500,
            "InternalError",
            "mcp configuration could not be updated",
            cookie,
        );
    }
    // Seed policy state before persisting/registering so the first sync
    // is pending-review, not bootstrap; on failure abort with neither
    // the config file nor the runtime touched. (A seeded row for a
    // server whose config write then fails is inert and fail-closed.)
    let owner = crate::mcp_policy_store::operator_owner(&app.config);
    if crate::mcp_policy_store::ensure_server_row(&app.store, &server.name, &owner).is_err() {
        return fixed(
            stream,
            500,
            "InternalError",
            "mcp configuration could not be updated",
            cookie,
        );
    }
    if !write_root(stream, app, &root, cookie)? {
        return Ok(());
    }
    if app
        .mcp
        .add_server(manager_config(&server), &["general"])
        .is_err()
    {
        return fixed(
            stream,
            500,
            "InternalError",
            "mcp configuration could not be updated",
            cookie,
        );
    }
    app.store
        .audit_best_effort(username, "mcp.server.create", &server.name, ip);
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
    let secrets = config_secrets(&config);
    let principal = crate::mcp::McpPrincipal {
        username: username.to_string(),
        session_id: None,
    };
    let (status, error, protocol, tools) =
        match app.mcp.probe_server_with_principal(name, Some(&principal)) {
            Ok(probe) => (
                "ready",
                Value::Null,
                sanitized_protocol(&probe.protocol_version),
                sanitize_tool_names(probe.tools, &secrets),
            ),
            Err(probe_error) => {
                let code = crate::mcp::classify_probe_error(&probe_error);
                let status = if code == "authentication_failed" {
                    "needs_auth"
                } else {
                    "unavailable"
                };
                (status, json!(code), Value::Null, Vec::new())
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
    let secrets = config_secrets(&config);
    let principal = crate::mcp::McpPrincipal {
        username: username.to_string(),
        session_id: None,
    };
    let body = match app
        .mcp
        .reconnect_server_with_principal(name, Some(&principal))
    {
        Ok(info) => {
            let tools = sanitize_tool_names(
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
                "protocolVersion": sanitized_protocol(info.protocol_version.as_deref().unwrap_or("")),
                "disabled": info.disabled,
                "tools": tools,
                "toolCount": count,
            })
        }
        Err(code) => {
            let status = if code == "authentication_failed" {
                "needs_auth"
            } else {
                "unavailable"
            };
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

/// Parse optional `username`/`session` identification for a sandboxed pool
/// entry from the query string or JSON body (`session`/`sessionId`).
fn stop_entry_identity(
    request: &Request,
    body: &Value,
) -> Result<(String, Option<String>), &'static str> {
    let query_value = |name: &str| -> Result<Option<String>, &'static str> {
        match request.query_param(name) {
            None => Ok(None),
            Some(raw) => crate::http_path::decode_segment(raw)
                .map(Some)
                .ok_or("invalid stop identity"),
        }
    };
    let body_object = body.as_object().ok_or("invalid stop identity")?;
    if body_object
        .keys()
        .any(|key| !matches!(key.as_str(), "username" | "session" | "sessionId"))
    {
        return Err("invalid stop identity");
    }
    let mut username = query_value("username")?;
    if username.is_none() {
        username = match body_object.get("username") {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) => Some(value.clone()),
            Some(_) => return Err("invalid stop identity"),
        };
    }
    let mut session = query_value("session")?;
    if session.is_none() {
        session = query_value("sessionId")?;
    }
    if session.is_none() {
        let pick = |key: &str| -> Result<Option<String>, &'static str> {
            match body_object.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(value)) => Ok(Some(value.clone())),
                Some(_) => Err("invalid stop identity"),
            }
        };
        let from_session = pick("session")?;
        let from_session_id = pick("sessionId")?;
        if from_session.is_some() && from_session_id.is_some() && from_session != from_session_id {
            return Err("invalid stop identity");
        }
        session = from_session.or(from_session_id);
    }
    let Some(username) = username else {
        return Err("username is required");
    };
    if !crate::config::valid_username(&username) {
        return Err("invalid stop identity");
    }
    if session.as_deref().is_some_and(|value| {
        value.is_empty() || value.len() > 128 || value.chars().any(char::is_control)
    }) {
        return Err("invalid stop identity");
    }
    Ok((username, session))
}

/// Manual idle-stop (#79 / #77): drops a live connection/process now; the
/// next call restarts transparently. Trusted servers stop their singleton
/// exactly as before. Sandboxed stdio servers stop one pool entry selected
/// by `username` and optional `session` (None = deterministic
/// `user:<username>` fallback entry) via query string or JSON body.
#[allow(clippy::too_many_arguments)]
fn stop_server(
    app: &App,
    request: &Request,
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
    let (stopped_info, identity) = if config.sandbox {
        let body = request.json()?;
        let (entry_user, session) = match stop_entry_identity(request, &body) {
            Ok(identity) => identity,
            Err(message) => return fixed(stream, 400, "BadRequest", message, cookie),
        };
        match app
            .mcp
            .stop_server_entry(name, Some(&entry_user), session.as_deref())
        {
            Ok(Some(info)) => (info, Some((entry_user, session))),
            Ok(None) => return not_found(stream, cookie),
            Err(message) => return fixed(stream, 400, "BadRequest", &message, cookie),
        }
    } else {
        if !app.mcp.stop_server(name) {
            return not_found(stream, cookie);
        }
        let Some(info) = app.mcp.server_info(name) else {
            return not_found(stream, cookie);
        };
        (info, None)
    };
    app.store
        .audit_best_effort(username, "mcp.server.stop", name, ip);
    let mut body = json!({
        "name": name,
        "status": stopped_info.status,
        "stoppedAt": stopped_info.stopped_at,
        "lastUsedAt": stopped_info.last_used_at,
        "idleTtlSeconds": stopped_info.idle_ttl_seconds,
    });
    if let Some((entry_user, session)) = identity {
        body["username"] = json!(entry_user);
        body["session"] = json!(session);
    }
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
    let Some(mut root) = load_root(stream, app, cookie)? else {
        return Ok(());
    };
    match apply_delete_to_root(&mut root, name) {
        Err(_) => fixed(
            stream,
            500,
            "InternalError",
            "mcp configuration could not be updated",
            cookie,
        ),
        Ok(DeleteOutcome::NotFound) => fixed(
            stream,
            500,
            "InternalError",
            "mcp configuration could not be updated",
            cookie,
        ),
        Ok(DeleteOutcome::OperatorManaged) => fixed(
            stream,
            409,
            "Conflict",
            "server is operator-managed",
            cookie,
        ),
        Ok(DeleteOutcome::Removed) => {
            // Policy state first: on failure abort with config intact.
            if crate::mcp_policy_store::delete_server(&app.store, name).is_err() {
                return fixed(
                    stream,
                    500,
                    "InternalError",
                    "mcp configuration could not be updated",
                    cookie,
                );
            }
            // Config write failed after the policy delete succeeded:
            // re-seed a bare server row (best-effort) so the still
            // configured server's next sync is pending-review instead of
            // bootstrap-approving its tools.
            let reseed_bare_row = |app: &App| {
                let owner = crate::mcp_policy_store::operator_owner(&app.config);
                for _ in 0..10 {
                    let _ = crate::mcp_policy_store::ensure_server_row(&app.store, name, &owner);
                    if crate::mcp_policy_store::server_row_exists(&app.store, name) {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            };
            match write_root(stream, app, &root, cookie) {
                Ok(true) => {}
                Ok(false) => {
                    reseed_bare_row(app);
                    return Ok(());
                }
                Err(error) => {
                    reseed_bare_row(app);
                    return Err(error);
                }
            }
            app.mcp.remove_server(name);
            app.store
                .audit_best_effort(username, "mcp.server.delete", name, ip);
            json_response(stream, 200, &json!({"name": name, "deleted": true}), cookie)
        }
    }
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

#[cfg(test)]
mod create_url_tests {
    use super::valid_create_url;

    #[test]
    fn http_create_rejects_link_local_targets() {
        // #70 F5: link-local reaches cloud metadata (169.254.169.254)
        // and other hop-local services; http creation must refuse it.
        assert!(!valid_create_url("http://169.254.169.254/latest/meta-data"));
        assert!(!valid_create_url("http://169.254.1.1/mcp"));
        assert!(!valid_create_url("http://[fe80::1]/mcp"));
        assert!(valid_create_url("http://127.0.0.1:8080/mcp"));
        assert!(valid_create_url("http://10.0.0.5/mcp"));
        assert!(valid_create_url("https://mcp.example.com/mcp"));
    }
}
