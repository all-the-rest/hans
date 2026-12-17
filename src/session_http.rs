//! Session list/create/patch/fork routes, extracted from `http.rs`
//! (ratchet) with the #55 extensions: `pinned`/`archived` PATCH fields,
//! the `?archived=` list filter and `POST /:id/fork`. Owner-only writes
//! answer `404` for invisible ids and `403` for readable non-owners,
//! exactly like the pre-existing PATCH contract. Event/audit payloads
//! carry ids and field names only — never values or content.

use crate::http::{json_response, App, HttpError};
use serde_json::{json, Value};
use std::net::TcpStream;

type HandlerResult = Result<(), HttpError>;

fn bad_request(stream: &mut TcpStream, cookie: Option<&str>, message: &str) -> HandlerResult {
    json_response(
        stream,
        400,
        &json!({"_tag": "BadRequest", "message": message}),
        cookie,
    )
}

/// Owner scope for write routes: invisible ids answer 404, readable
/// non-owners 403. Returns the session on success.
pub(crate) fn owned_session(
    app: &App,
    session_id: &str,
    username: &str,
    public_allowed: bool,
    grants_allowed: bool,
) -> Result<crate::db::Session, (u16, &'static str)> {
    let session = app
        .store
        .get_readable_session(session_id, username, public_allowed, grants_allowed)
        .map_err(|_| (500, "internal error"))?;
    match session {
        None => Err((404, "Not found")),
        Some(session) if session.username != username => {
            Err((403, "sharing is not allowed for this session"))
        }
        Some(session) => Ok(session),
    }
}

pub(crate) fn send_scope_error(
    stream: &mut TcpStream,
    cookie: Option<&str>,
    error: (u16, &'static str),
) -> HandlerResult {
    let tag = if error.0 == 403 {
        "ForbiddenError"
    } else if error.0 == 404 {
        "NotFoundError"
    } else {
        "InternalError"
    };
    json_response(
        stream,
        error.0,
        &json!({"_tag": tag, "message": error.1}),
        cookie,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn list_sessions(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    username: &str,
    public_allowed: bool,
    grants_allowed: bool,
    search: Option<String>,
    parent: Option<String>,
    archived_raw: Option<String>,
) -> HandlerResult {
    let archived_filter = match archived_raw.as_deref() {
        None => None,
        Some("true") => Some(true),
        Some("false") => Some(false),
        Some(_) => {
            return bad_request(stream, cookie, "archived must be true or false");
        }
    };
    let mut sessions = app
        .store
        .list_readable_sessions(username, public_allowed, grants_allowed)
        .map_err(|e| HttpError::new(500, e))?;
    if let Some(search) = search {
        let needle = search.trim().to_lowercase();
        sessions.retain(|session| {
            session.title.to_lowercase().contains(&needle)
                || session.agent.to_lowercase().contains(&needle)
                || session.id.contains(&needle)
        });
    }
    if let Some(parent) = parent {
        if parent.is_empty() {
            sessions.retain(|session| session.parent_id.is_none());
        } else if app
            .store
            .get_readable_session(&parent, username, public_allowed, grants_allowed)
            .map_err(|e| HttpError::new(500, e))?
            .is_some()
        {
            sessions.retain(|session| session.parent_id.as_deref() == Some(parent.as_str()));
        } else {
            sessions.clear();
        }
    }
    if let Some(want) = archived_filter {
        sessions.retain(|session| session.archived == want);
    }
    let data: Vec<Value> = sessions
        .iter()
        .map(|s| crate::models_http::session_value(app, s))
        .collect();
    json_response(stream, 200, &json!({"data": data}), cookie)
}

pub(crate) fn create_session(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    username: &str,
    ip: Option<&str>,
    body: &Value,
) -> HandlerResult {
    let title = body.get("title").and_then(Value::as_str).unwrap_or("");
    let agent = body
        .get("agent")
        .and_then(Value::as_str)
        .unwrap_or(crate::agents::default_agent().id);
    if !crate::agents::is_valid(agent) {
        let valid: Vec<&str> = crate::agents::AGENTS.iter().map(|spec| spec.id).collect();
        return json_response(
            stream,
            400,
            &json!({
                "_tag": "BadRequest",
                "message": format!("unknown agent: {agent}"),
                "agents": valid,
            }),
            cookie,
        );
    }
    let requested = match crate::models_http::requested_model(body) {
        Ok(value) => value,
        Err(message) => {
            return crate::models_http::unknown_model(stream, app, cookie, message, username);
        }
    };
    if let Some(id) = &requested {
        if !app.models.contains_for_user(id, username) {
            return crate::models_http::unknown_model(
                stream,
                app,
                cookie,
                format!("unknown model: {id}"),
                username,
            );
        }
    }
    let model_id = requested.or_else(|| {
        let default = app.models.default_id_for_user(username);
        (!default.is_empty()).then_some(default)
    });
    // Per-session MCP selection (#78): optional, narrowing only. Every
    // selected server must exist and be permitted for the creator —
    // a session can never widen beyond agent allowlist + role rights.
    let mcp_servers: Option<Vec<String>> = match body.get("mcpServers") {
        None | Some(Value::Null) => None,
        Some(Value::Array(items)) => {
            let permissions = app.config.permissions_for_user(username);
            let mut selected: Vec<String> = Vec::new();
            for item in items {
                let Some(name) = item.as_str() else {
                    return json_response(
                        stream,
                        400,
                        &json!({"_tag": "BadRequest", "message": "mcpServers must be an array of strings"}),
                        cookie,
                    );
                };
                let operator_server = app.mcp.server_config(name).is_some();
                // #103: a user may narrow a session to their own server too.
                // Lookup stays owner-scoped, so a foreign name is "unknown".
                let own_server = app.mcp.user_server_config(username, name).is_some();
                if !operator_server && !own_server {
                    return json_response(
                        stream,
                        400,
                        &json!({"_tag": "BadRequest", "message": format!("unknown MCP server: {name}")}),
                        cookie,
                    );
                }
                if operator_server && app.mcp.permission_allows(name, &permissions) != Some(true) {
                    return json_response(
                        stream,
                        400,
                        &json!({"_tag": "BadRequest", "message": format!("MCP server not permitted: {name}")}),
                        cookie,
                    );
                }
                if !selected.iter().any(|existing| existing == name) {
                    selected.push(name.to_string());
                }
            }
            if selected.len() > 64 {
                return json_response(
                    stream,
                    400,
                    &json!({"_tag": "BadRequest", "message": "mcpServers has too many entries"}),
                    cookie,
                );
            }
            Some(selected)
        }
        Some(_) => {
            return json_response(
                stream,
                400,
                &json!({"_tag": "BadRequest", "message": "mcpServers must be an array of strings"}),
                cookie,
            );
        }
    };
    let session = app
        .store
        .create_agent_session_model_mcp(
            username,
            title,
            agent,
            None,
            model_id.as_deref(),
            mcp_servers.as_deref(),
        )
        .map_err(|e| HttpError::new(500, e))?;
    app.store
        .audit_best_effort(username, "session.create", &session.id, ip);
    // Best-effort only: lazy first call remains canonical (#91).
    app.browser.prewarm(username, &session.id);
    app.events.publish(
        username,
        "session.created",
        json!({"sessionId": session.id, "agent": session.agent}),
    );
    json_response(
        stream,
        201,
        &crate::models_http::session_value(app, &session),
        cookie,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn get_session(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    public_allowed: bool,
    grants_allowed: bool,
) -> HandlerResult {
    let Some(session) = app
        .store
        .get_readable_session(session_id, username, public_allowed, grants_allowed)
        .map_err(|e| HttpError::new(500, e))?
    else {
        return Err(HttpError::new(404, "Not found"));
    };
    let messages = app
        .store
        .list_readable_messages(session_id, username, public_allowed, grants_allowed, 1000)
        .map_err(|e| HttpError::new(500, e))?;
    let mut body = crate::models_http::session_value(app, &session);
    body["messages"] = serde_json::to_value(messages).unwrap_or(Value::Null);
    let goal = crate::goals::load(&app.store, &session.id).map_err(|e| HttpError::new(500, e))?;
    body["goal"] = serde_json::to_value(goal).unwrap_or(Value::Null);
    if session.username == username {
        body["pendingAutomations"] = json!(app
            .store
            .pending_inbox_count(&session.id, username)
            .map_err(|e| HttpError::new(500, e))?);
    }
    json_response(stream, 200, &body, cookie)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn patch_session(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    ip: Option<&str>,
    public_allowed: bool,
    grants_allowed: bool,
    body: &Value,
) -> HandlerResult {
    if let Err(error) = owned_session(app, session_id, username, public_allowed, grants_allowed) {
        return send_scope_error(stream, cookie, error);
    }
    let Some(object) = body.as_object() else {
        return bad_request(stream, cookie, "title is required");
    };
    let mut unknown: Vec<&str> = object
        .keys()
        .filter(|key| !matches!(key.as_str(), "title" | "model" | "pinned" | "archived"))
        .map(String::as_str)
        .collect();
    unknown.sort();
    if let Some(key) = unknown.first() {
        return bad_request(stream, cookie, &format!("unknown field: {key}"));
    }
    let pinned = match object.get("pinned") {
        None => None,
        Some(Value::Bool(value)) => Some(*value),
        Some(_) => return bad_request(stream, cookie, "pinned must be a boolean"),
    };
    let archived = match object.get("archived") {
        None => None,
        Some(Value::Bool(value)) => Some(*value),
        Some(_) => return bad_request(stream, cookie, "archived must be a boolean"),
    };
    // A null title is not a change: `{"title":null}` alone must answer
    // 400 (title is required), never a silent 200 no-op with a
    // `session.updated` event claiming a rename that did not happen.
    let title_present = matches!(object.get("title"), Some(Value::String(_)));
    let title = match object.get("title") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(_) => return bad_request(stream, cookie, "title must be a string"),
    };
    let requested = match crate::models_http::requested_model(body) {
        Ok(value) => value,
        Err(message) => {
            return crate::models_http::unknown_model(stream, app, cookie, message, username);
        }
    };
    // Changed-field names in deterministic order for the bus event.
    let mut fields: Vec<&str> = Vec::new();
    if title_present {
        fields.push("title");
    }
    if requested.is_some() {
        fields.push("model");
    }
    if pinned.is_some() {
        fields.push("pinned");
    }
    if archived.is_some() {
        fields.push("archived");
    }
    if fields.is_empty() {
        return bad_request(stream, cookie, "title is required");
    }
    if let Some(id) = &requested {
        if !app.models.contains_for_user(id, username) {
            return crate::models_http::unknown_model(
                stream,
                app,
                cookie,
                format!("unknown model: {id}"),
                username,
            );
        }
    }
    if let Some(title) = &title {
        if title.trim().is_empty() {
            return bad_request(stream, cookie, "title is required");
        }
        app.store
            .rename_session(session_id, username, title.trim())
            .map_err(|e| HttpError::new(500, e))?;
    }
    if let Some(id) = &requested {
        app.store
            .set_session_model(session_id, username, id)
            .map_err(|e| HttpError::new(500, e))?;
    }
    if pinned.is_some() || archived.is_some() {
        app.store
            .set_session_flags(session_id, username, pinned, archived)
            .map_err(|e| HttpError::new(500, e))?;
    }
    app.store
        .audit_best_effort(username, "session.update", session_id, ip);
    // #73: carry the changed values next to `fields` (owner-only bus;
    // title capped so the 8 KiB bus payload bound always holds).
    let mut updated_data = json!({"sessionId": session_id, "fields": fields});
    if let Some(title) = &title {
        updated_data["title"] = json!(title.trim().chars().take(1024).collect::<String>());
    }
    if let Some(model) = &requested {
        updated_data["model"] = json!(model);
    }
    if let Some(value) = pinned {
        updated_data["pinned"] = json!(value);
    }
    if let Some(value) = archived {
        updated_data["archived"] = json!(value);
    }
    app.events
        .publish(username, "session.updated", updated_data);
    match app
        .store
        .get_session(session_id, username)
        .map_err(|e| HttpError::new(500, e))?
    {
        Some(session) => json_response(
            stream,
            200,
            &crate::models_http::session_value(app, &session),
            cookie,
        ),
        None => Err(HttpError::new(404, "Not found")),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn fork_session(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    ip: Option<&str>,
    public_allowed: bool,
    grants_allowed: bool,
    body: &Value,
) -> HandlerResult {
    if let Err(error) = owned_session(app, session_id, username, public_allowed, grants_allowed) {
        return send_scope_error(stream, cookie, error);
    }
    let Some(object) = body.as_object() else {
        return bad_request(stream, cookie, "beforeMessageId is required");
    };
    let mut unknown: Vec<&str> = object
        .keys()
        .filter(|key| key.as_str() != "beforeMessageId")
        .map(String::as_str)
        .collect();
    unknown.sort();
    if let Some(key) = unknown.first() {
        return bad_request(stream, cookie, &format!("unknown field: {key}"));
    }
    // The OpenChat adapter sends the id as a string; plain integers stay
    // accepted for direct Hans clients. Anything else is a fixed 400.
    let boundary = match object.get("beforeMessageId") {
        Some(Value::Number(number)) => number.as_i64(),
        Some(Value::String(text)) => text.trim().parse::<i64>().ok(),
        _ => None,
    };
    let Some(boundary) = boundary else {
        return bad_request(stream, cookie, "beforeMessageId must be an integer id");
    };
    if boundary <= 0 {
        return bad_request(stream, cookie, "beforeMessageId must be a positive integer");
    }
    let forked = app
        .store
        .fork_session(username, session_id, boundary)
        .map_err(|e| HttpError::new(500, e))?;
    let Some(forked) = forked else {
        return bad_request(
            stream,
            cookie,
            "beforeMessageId does not belong to this session",
        );
    };
    app.store.audit_best_effort(
        username,
        "session.fork",
        &format!("{session_id}:{}:{boundary}", forked.id),
        ip,
    );
    app.events.publish(
        username,
        "session.created",
        json!({"sessionId": forked.id, "agent": forked.agent}),
    );
    json_response(
        stream,
        201,
        &crate::models_http::session_value(app, &forked),
        cookie,
    )
}
