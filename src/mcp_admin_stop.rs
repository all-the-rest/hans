//! Manual idle-stop route (#79 / #77), split from `mcp_admin_routes.rs`
//! (ratchet): it selects one live connection/process and drops it now.

use super::{fixed, forbidden, not_found, probe_rate_limited};
use crate::admin_providers::is_admin;
use crate::http::{json_response, App, HttpError, Request};
use serde_json::{json, Value};
use std::net::TcpStream;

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
pub(super) fn stop_server(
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
