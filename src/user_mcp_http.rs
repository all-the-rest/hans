//! Per-user MCP server HTTP surface (#103, Phase 1).
//!
//! Every authenticated user manages only their OWN servers: the owner is the
//! authenticated username, never a request field. A foreign owner's server is
//! indistinguishable from an unknown one (uniform `404`), operator names are
//! reserved (`409`), and `mcp.userServers.enabled = false` answers a fixed
//! `403` on every route (fail-closed kill switch). Responses are sanitized:
//! never a URL, credential, header name or config content. Credentials are
//! write-only through `PUT …/:name/credential` and are never echoed.
//!
//! Bodies are strict: a user server is HTTPS-only and has no process, so
//! `command`, `args`, `env`, `transport: "stdio"`, `principalSecret`,
//! `permission`, `sandbox*`, `managedBy` and file paths are all unknown keys
//! and answer one fixed `400` without echoing the value.
//!
//! Reconcile policy: the persisted write is the truth. Every write and its
//! reconcile run under the shared `CONFIG_WRITE_LOCK`, so a reconcile always
//! applies the freshest snapshot and can never overwrite a newer one. A
//! failed reconcile never fails the request: the handler still audits,
//! publishes the owner event and returns the entry, prints one fixed
//! content-free warning, and the runtime converges on the next successful
//! reconcile.

use crate::config::{valid_mcp_server_name, McpAuthConfig};
use crate::db::now_ms;
use crate::http::App;
use crate::http_io::tag_for_status;
use crate::mcp::McpPrincipal;
use crate::mcp_http_shared::{probe_status, sanitize_tool_names, sanitized_protocol};
use crate::user_mcp_store::{NewUserServer, UserServerInfo, UserServerPatch, IDLE_TTL_SECONDS};
use serde_json::{json, Value};

const RATE_WINDOW_MS: u64 = 60_000;
/// Persisted writes (create/update/delete) share one per-user bucket.
const WRITE_RATE_MAX: u32 = 10;
const CREDENTIAL_RATE_MAX: u32 = 10;
const PROBE_RATE_MAX: u32 = 10;
/// Fixed, content-free: never a URL, credential or row content.
const RECONCILE_WARNING: &str = "hans: user MCP servers could not be reconciled; runtime keeps the previous state until the next successful reconcile";

/// Audit actions of the user MCP write paths. Shared with the #93 proposal
/// apply path so a confirmed proposal writes exactly the same row as the
/// #103 route instead of duplicating the literal.
pub(crate) const AUDIT_CREATE: &str = "mcp.user_server.create";
pub(crate) const AUDIT_UPDATE: &str = "mcp.user_server.update";
pub(crate) const AUDIT_DELETE: &str = "mcp.user_server.delete";

/// One handler result. `retry_after_ms` is set only for `429`, so the
/// dispatcher can answer through `send_rate_limited` (Retry-After header).
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub body: Value,
    pub retry_after_ms: Option<u64>,
}

fn reply(status: u16, body: Value) -> Reply {
    Reply {
        status,
        body,
        retry_after_ms: None,
    }
}

fn error(status: u16, tag: &str, message: &str) -> Reply {
    reply(status, json!({"_tag": tag, "message": message}))
}

/// Generic errors come from the one central status -> tag map.
fn status_error(status: u16, message: &str) -> Reply {
    error(status, tag_for_status(status), message)
}

fn bad_request(message: &str) -> Reply {
    status_error(400, message)
}

fn not_found() -> Reply {
    status_error(404, "Not found")
}

fn method_not_allowed() -> Reply {
    status_error(405, "method not allowed")
}

fn conflict(message: &str) -> Reply {
    status_error(409, message)
}

fn internal() -> Reply {
    status_error(500, "internal error")
}

/// The fixed kill-switch body, shared with the dispatcher's pre-parse check.
pub(crate) fn kill_switch_body() -> Value {
    json!({"_tag": "UserServersDisabled", "message": "user MCP servers are disabled"})
}

fn kill_switch() -> Reply {
    reply(403, kill_switch_body())
}

/// Per-user token bucket (login-limiter pattern). The `429` body is the same
/// value `send_rate_limited` emits, so tests assert what production sends.
fn rate_limit(app: &App, username: &str, scope: &str, max: u32) -> Result<(), Reply> {
    match app.limiter.check(
        &format!("user_mcp_{scope}:{username}"),
        max,
        RATE_WINDOW_MS,
        now_ms().max(0) as u64,
    ) {
        Ok(()) => Ok(()),
        Err(retry_after_ms) => Err(Reply {
            status: 429,
            body: crate::http_io::rate_limited_body(),
            retry_after_ms: Some(retry_after_ms),
        }),
    }
}

/// Owner-routed event: action, server name and status only. Shared with the
/// #93 proposal apply path, which must write the same per-resource trail.
pub(crate) fn publish(app: &App, username: &str, action: &str, name: &str, status: &str) {
    app.events.publish(
        username,
        "mcp.user_server",
        json!({"action": action, "name": name, "status": status}),
    );
}

fn warn_on_reconcile_failure(reconciled: bool) {
    if !reconciled {
        eprintln!("{RECONCILE_WARNING}");
    }
}

/// Caller holds `CONFIG_WRITE_LOCK`; the persisted write is already done.
/// `Some` = reconciled, and the guard must be dropped only AFTER the caller
/// releases the lock (its `Drop` stops retired connections, which may wait for
/// an in-flight RPC). `None` = the reconcile failed (store read error); the
/// persisted row stays the truth and the runtime converges on the next one.
fn reconcile_after_write(app: &App) -> Option<crate::mcp::user_servers::RetiredServers> {
    app.reconcile_user_servers_locked().ok()
}

/// Sanitized inventory entry: persisted metadata plus runtime status. The URL
/// and credential live only sealed in the store and never appear here. Shared
/// with the #93 proposal apply path for the same event status.
pub(crate) fn info_json(app: &App, username: &str, info: &UserServerInfo) -> Value {
    let runtime = app.mcp.user_server_info(username, &info.name);
    // A persisted disable is the truth for offering: the runtime entry keeps
    // its own toggle state, which reconcile replaces on the next write.
    let (status, connected, protocol) = if info.enabled {
        (
            runtime
                .as_ref()
                .map(|info| info.status.clone())
                .unwrap_or_else(|| "starting".to_string()),
            runtime.as_ref().is_some_and(|info| info.connected),
            runtime
                .as_ref()
                .and_then(|info| info.protocol_version.as_deref())
                .map(sanitized_protocol)
                .unwrap_or(Value::Null),
        )
    } else {
        ("disabled".to_string(), false, Value::Null)
    };
    json!({
        "name": info.name,
        "description": info.description,
        "enabled": info.enabled,
        "status": status,
        "connected": connected,
        "protocolVersion": protocol,
        "idleTtlSeconds": runtime
            .as_ref()
            .and_then(|info| info.idle_ttl_seconds)
            .or(Some(IDLE_TTL_SECONDS)),
        "lastUsedAt": runtime.as_ref().and_then(|info| info.last_used_at),
        "stoppedAt": runtime.as_ref().and_then(|info| info.stopped_at),
        "createdAt": info.created_at,
        "updatedAt": info.updated_at,
    })
}

fn list(app: &App, username: &str) -> Reply {
    match crate::user_mcp_store::list(&app.store, username) {
        Ok(infos) => {
            let data: Vec<Value> = infos
                .iter()
                .map(|info| info_json(app, username, info))
                .collect();
            let (max_servers, max_concurrent, idle_ttl) =
                crate::mcp::McpManager::user_server_quotas();
            reply(
                200,
                json!({
                    "data": data,
                    "limits": {
                        "maxServers": max_servers,
                        "maxConcurrentConnections": max_concurrent,
                        "idleTtlSeconds": idle_ttl,
                    },
                }),
            )
        }
        Err(_) => internal(),
    }
}

fn create(app: &App, username: &str, ip: Option<&str>, payload: &Value) -> Reply {
    if let Err(limited) = rate_limit(app, username, "write", WRITE_RATE_MAX) {
        return limited;
    }
    let Some(object) = payload.as_object() else {
        return bad_request("invalid MCP server");
    };
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "name" | "url" | "description"))
    {
        return bad_request("invalid MCP server");
    }
    let Some(name) = object.get("name").and_then(Value::as_str) else {
        return bad_request("invalid server name");
    };
    if name.is_empty() || name.len() > 64 || !valid_mcp_server_name(name) {
        return bad_request("invalid server name");
    }
    let Some(url) = object.get("url").and_then(Value::as_str) else {
        return bad_request("invalid server url");
    };
    if crate::mcp_egress::validate_url(url).is_err() {
        return bad_request("invalid server url");
    }
    let description = match object.get("description") {
        None | Some(Value::Null) => None,
        Some(Value::String(value))
            if value.chars().count() <= 512 && !value.chars().any(char::is_control) =>
        {
            Some(value.as_str())
        }
        Some(_) => return bad_request("invalid description"),
    };
    // Reservation and insert under one lock: two concurrent creates (user or
    // admin) cannot both pass the collision check.
    let guard = crate::admin_providers::config_write_guard();
    if app.mcp.server_config(name).is_some() {
        return conflict("MCP server name is reserved");
    }
    match crate::user_mcp_store::exists(&app.store, username, name) {
        Ok(true) => return conflict("user MCP server already exists"),
        Ok(false) => {}
        Err(_) => return internal(),
    }
    let new = NewUserServer {
        name,
        url,
        description,
        enabled: true,
        auth: None,
    };
    match crate::user_mcp_store::insert(&app.store, username, &new) {
        Ok(info) => {
            let retired = reconcile_after_write(app);
            let reconciled = retired.is_some();
            // Release the config lock before stopping retired connections.
            drop(guard);
            drop(retired);
            app.store
                .audit_best_effort(username, AUDIT_CREATE, name, ip);
            publish(app, username, "created", name, "registered");
            warn_on_reconcile_failure(reconciled);
            reply(201, info_json(app, username, &info))
        }
        Err(message) if message == "user MCP server quota exceeded" => conflict(&message),
        Err(message) if message == "user MCP server already exists" => conflict(&message),
        Err(_) => internal(),
    }
}

/// Owner-scoped existence: a foreign owner's name is exactly an unknown name.
fn owner_row(app: &App, username: &str, name: &str) -> Option<bool> {
    crate::user_mcp_store::exists(&app.store, username, name).ok()
}

fn update(app: &App, username: &str, name: &str, ip: Option<&str>, payload: &Value) -> Reply {
    if let Err(limited) = rate_limit(app, username, "write", WRITE_RATE_MAX) {
        return limited;
    }
    let guard = crate::admin_providers::config_write_guard();
    match owner_row(app, username, name) {
        Some(true) => {}
        Some(false) => return not_found(),
        None => return internal(),
    }
    let Some(object) = payload.as_object() else {
        return bad_request("invalid MCP server");
    };
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "url" | "description" | "enabled"))
    {
        return bad_request("invalid MCP server");
    }
    let url = match object.get("url") {
        None => None,
        Some(Value::String(value)) => {
            if crate::mcp_egress::validate_url(value).is_err() {
                return bad_request("invalid server url");
            }
            Some(value.as_str())
        }
        Some(_) => return bad_request("invalid server url"),
    };
    let description: Option<Option<&str>> = match object.get("description") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::String(value))
            if value.chars().count() <= 512 && !value.chars().any(char::is_control) =>
        {
            Some(Some(value.as_str()))
        }
        Some(_) => return bad_request("invalid description"),
    };
    let enabled = match object.get("enabled") {
        None => None,
        Some(Value::Bool(value)) => Some(*value),
        Some(_) => return bad_request("invalid enabled"),
    };
    let patch = UserServerPatch {
        url,
        description,
        enabled,
    };
    match crate::user_mcp_store::update(&app.store, username, name, &patch) {
        Ok(Some(info)) => {
            let retired = reconcile_after_write(app);
            let reconciled = retired.is_some();
            drop(guard);
            drop(retired);
            app.store
                .audit_best_effort(username, AUDIT_UPDATE, name, ip);
            // One value for the event and the response.
            let entry = info_json(app, username, &info);
            let status = entry["status"].as_str().unwrap_or("unknown");
            publish(app, username, "updated", name, status);
            warn_on_reconcile_failure(reconciled);
            reply(200, entry)
        }
        Ok(None) => not_found(),
        Err(_) => internal(),
    }
}

fn delete(app: &App, username: &str, name: &str, ip: Option<&str>) -> Reply {
    if let Err(limited) = rate_limit(app, username, "write", WRITE_RATE_MAX) {
        return limited;
    }
    let guard = crate::admin_providers::config_write_guard();
    match crate::user_mcp_store::delete(&app.store, username, name) {
        Ok(true) => {
            // Remove the live entry before reconciling: even a failing
            // reconcile (another owner's broken row) must not keep serving
            // the deleted server from memory. Both guards stop connections
            // only after the config lock is released.
            let removed = app.mcp.take_user_server(username, name);
            let retired = reconcile_after_write(app);
            let reconciled = retired.is_some();
            drop(guard);
            drop(removed);
            drop(retired);
            app.store
                .audit_best_effort(username, AUDIT_DELETE, name, ip);
            publish(app, username, "deleted", name, "removed");
            warn_on_reconcile_failure(reconciled);
            reply(200, json!({"name": name, "deleted": true}))
        }
        Ok(false) => not_found(),
        Err(_) => internal(),
    }
}

/// Strict credential body: `{kind: "none"|"bearer"|"header", name?, value?}`.
/// The store's `valid_auth` validates the complete shape before the handler
/// chooses clear (`none`) or set, so `{"kind":"none","value":…}` is a `400`
/// and header injection is rejected by the same rule as on create.
fn parse_auth(payload: &Value) -> Result<McpAuthConfig, ()> {
    let object = payload.as_object().ok_or(())?;
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "kind" | "name" | "value"))
    {
        return Err(());
    }
    let kind = object.get("kind").and_then(Value::as_str).ok_or(())?;
    let name = match object.get("name") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => Some(value.clone()),
        Some(_) => return Err(()),
    };
    let value = match object.get("value") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => Some(value.clone()),
        Some(_) => return Err(()),
    };
    let auth = McpAuthConfig {
        kind: kind.to_string(),
        name,
        value,
    };
    crate::user_mcp_store::valid_auth(&auth).map_err(|_| ())?;
    Ok(auth)
}

fn credential(app: &App, username: &str, name: &str, ip: Option<&str>, payload: &Value) -> Reply {
    if let Err(limited) = rate_limit(app, username, "credential", CREDENTIAL_RATE_MAX) {
        return limited;
    }
    let guard = crate::admin_providers::config_write_guard();
    match owner_row(app, username, name) {
        Some(true) => {}
        Some(false) => return not_found(),
        None => return internal(),
    }
    let Ok(auth) = parse_auth(payload) else {
        return bad_request("invalid auth");
    };
    let cleared = auth.kind == "none";
    let outcome = if cleared {
        crate::user_mcp_store::clear_credential(&app.store, username, name)
    } else {
        crate::user_mcp_store::set_credential(&app.store, username, name, &auth)
    };
    match outcome {
        Ok(true) => {
            let retired = reconcile_after_write(app);
            let reconciled = retired.is_some();
            drop(guard);
            drop(retired);
            app.store
                .audit_best_effort(username, "mcp.user_server.credential", name, ip);
            let status = if cleared { "cleared" } else { "set" };
            publish(app, username, "credential", name, status);
            warn_on_reconcile_failure(reconciled);
            // Write-only: neither the value nor the header name/kind returns.
            reply(200, json!({"name": name, "credential": status}))
        }
        Ok(false) => not_found(),
        Err(message) if message.starts_with("user MCP server auth") => bad_request("invalid auth"),
        Err(_) => internal(),
    }
}

/// Configured secrets for scrub/sanitize, read from the sealed store row (the
/// runtime entry may be absent). Internal only: never logged or serialized.
fn server_secrets(app: &App, username: &str, name: &str) -> Vec<String> {
    crate::user_mcp_store::config_for(&app.store, username, name)
        .ok()
        .flatten()
        .map(|config| crate::mcp_policy_gate::server_secrets(&config))
        .unwrap_or_default()
}

/// `test` = throwaway probe, `reconnect` = real handshake retry, `stop` =
/// manual lifecycle stop. All three resolve the runtime entry owner-scoped
/// and never touch another owner's server. An existing own row without a
/// runtime entry is a uniform `404`; a persisted-disabled server refuses
/// `test`/`reconnect` with a fixed `409` (`stop` stays allowed).
fn lifecycle(app: &App, username: &str, name: &str, ip: Option<&str>, action: &str) -> Reply {
    if let Err(limited) = rate_limit(app, username, "probe", PROBE_RATE_MAX) {
        return limited;
    }
    let enabled = match crate::user_mcp_store::list(&app.store, username) {
        Ok(rows) => rows
            .iter()
            .find(|row| row.name == name)
            .map(|row| row.enabled),
        Err(_) => return internal(),
    };
    let Some(enabled) = enabled else {
        return not_found();
    };
    if app.mcp.user_server_for(username, name).is_none() {
        // The persisted row is the source of truth: converge once, then
        // fail closed if the runtime still has no entry (e.g. an operator
        // name won the collision).
        let _ = app.reconcile_user_servers();
    }
    if app.mcp.user_server_for(username, name).is_none() {
        return not_found();
    }
    if !enabled && action != "stop" {
        return conflict("user MCP server is disabled");
    }
    let principal = McpPrincipal {
        username: username.to_string(),
        session_id: None,
    };
    match action {
        "test" => {
            let secrets = server_secrets(app, username, name);
            match app.mcp.probe_user_server(username, name, &principal) {
                Ok(probe) => {
                    let tools = sanitize_tool_names(probe.tools, &secrets);
                    let count = tools.len();
                    app.store.audit_best_effort(
                        username,
                        "mcp.user_server.test",
                        &format!("{name}:ready"),
                        ip,
                    );
                    publish(app, username, "tested", name, "ready");
                    reply(
                        200,
                        json!({
                            "name": name,
                            "status": "ready",
                            "error": Value::Null,
                            "protocolVersion": sanitized_protocol(&probe.protocol_version),
                            "tools": tools,
                            "toolCount": count,
                        }),
                    )
                }
                Err(probe_error)
                    if probe_error == crate::mcp::user_servers::CONNECTION_LIMIT_ERROR =>
                {
                    conflict(crate::mcp::user_servers::CONNECTION_LIMIT_ERROR)
                }
                Err(probe_error) => {
                    let code = crate::mcp::classify_probe_error(&probe_error);
                    let status = probe_status(code);
                    app.store.audit_best_effort(
                        username,
                        "mcp.user_server.test",
                        &format!("{name}:{status}"),
                        ip,
                    );
                    publish(app, username, "tested", name, status);
                    reply(
                        200,
                        json!({
                            "name": name,
                            "status": status,
                            "error": code,
                            "protocolVersion": Value::Null,
                            "tools": [],
                            "toolCount": 0,
                        }),
                    )
                }
            }
        }
        "reconnect" => match app.mcp.reconnect_user_server(username, name, &principal) {
            Ok(info) => {
                app.store.audit_best_effort(
                    username,
                    "mcp.user_server.reconnect",
                    &format!("{name}:{}", info.status),
                    ip,
                );
                publish(app, username, "reconnected", name, &info.status);
                reply(
                    200,
                    json!({
                        "name": name,
                        "status": info.status,
                        "error": Value::Null,
                        "protocolVersion": sanitized_protocol(info.protocol_version.as_deref().unwrap_or("")),
                        "connected": info.connected,
                    }),
                )
            }
            Err(code) if code == crate::mcp::user_servers::CONNECTION_LIMIT_ERROR => {
                conflict(&code)
            }
            Err(code) => {
                let status = probe_status(&code);
                app.store.audit_best_effort(
                    username,
                    "mcp.user_server.reconnect",
                    &format!("{name}:{status}"),
                    ip,
                );
                publish(app, username, "reconnected", name, status);
                reply(
                    200,
                    json!({
                        "name": name,
                        "status": status,
                        "error": code,
                        "protocolVersion": Value::Null,
                        "connected": false,
                    }),
                )
            }
        },
        _ => match app.mcp.stop_user_server(username, name) {
            Some(info) => {
                app.store
                    .audit_best_effort(username, "mcp.user_server.stop", name, ip);
                publish(app, username, "stopped", name, "stopped");
                reply(
                    200,
                    json!({
                        "name": name,
                        // The action outcome, not a backoff state left over
                        // from an earlier failed connect.
                        "status": "stopped",
                        "stoppedAt": info.stopped_at,
                        "lastUsedAt": info.last_used_at,
                        "idleTtlSeconds": info.idle_ttl_seconds,
                    }),
                )
            }
            None => not_found(),
        },
    }
}

/// Method check for a matched route shape, run BEFORE the dispatcher parses
/// the body: a wrong method on a known path is a `405`, never a `400` from
/// JSON parsing. Unknown paths/tails return `None` so the handler's `404`
/// wins (same precedence as [`handle`]).
pub(crate) fn precheck_method(path: &str, method: &str) -> Option<Reply> {
    let path = path.trim_end_matches('/');
    let allowed: &[&str] = if path == "/api/mcp/user-servers" {
        &["GET", "POST"]
    } else {
        let rest = path.strip_prefix("/api/mcp/user-servers/")?;
        let (raw_name, tail) = match rest.split_once('/') {
            Some((raw, tail)) => (raw, tail),
            None => (rest, ""),
        };
        crate::http_path::decode_segment(raw_name)?;
        match tail {
            "" => &["PATCH", "DELETE"],
            "credential" => &["PUT"],
            "test" | "reconnect" | "stop" => &["POST"],
            _ => return None,
        }
    };
    if allowed.contains(&method) {
        None
    } else {
        Some(method_not_allowed())
    }
}

/// Dispatch entry for `…/api/mcp/user-servers…`. Authenticated-only (the
/// `http.rs` router authenticates before dispatching); every branch is
/// owner-scoped to `username`.
pub fn handle(
    app: &App,
    path: &str,
    method: &str,
    payload: &Value,
    username: &str,
    ip: Option<&str>,
) -> Reply {
    if !app.mcp.user_servers_enabled() {
        return kill_switch();
    }
    let path = path.trim_end_matches('/');
    if path == "/api/mcp/user-servers" {
        return match method {
            "GET" => list(app, username),
            "POST" => create(app, username, ip, payload),
            _ => method_not_allowed(),
        };
    }
    let Some(rest) = path.strip_prefix("/api/mcp/user-servers/") else {
        return not_found();
    };
    let (raw_name, tail) = match rest.split_once('/') {
        Some((raw, tail)) => (raw, tail),
        None => (rest, ""),
    };
    let Some(name) = crate::http_path::decode_segment(raw_name) else {
        return not_found();
    };
    match tail {
        "" => match method {
            "PATCH" => update(app, username, &name, ip, payload),
            "DELETE" => delete(app, username, &name, ip),
            _ => method_not_allowed(),
        },
        "credential" => match method {
            "PUT" => credential(app, username, &name, ip, payload),
            _ => method_not_allowed(),
        },
        "test" | "reconnect" | "stop" => match method {
            "POST" => lifecycle(app, username, &name, ip, tail),
            _ => method_not_allowed(),
        },
        _ => not_found(),
    }
}

#[cfg(test)]
#[path = "user_mcp_http_tests.rs"]
mod tests;
