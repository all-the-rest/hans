//! Session list/create/patch/fork routes, extracted from `http.rs`
//! (ratchet) with the #55 extensions: `pinned`/`archived` PATCH fields,
//! the `?archived=` list filter and `POST /:id/fork`. Owner-only writes
//! answer `404` for invisible ids and `403` for readable non-owners,
//! exactly like the pre-existing PATCH contract. Event/audit payloads
//! carry ids and field names only — never values or content.

use crate::http::{json_response, send_rate_limited, App, HttpError};
use serde_json::{json, Value};
use std::net::TcpStream;

type HandlerResult = Result<(), HttpError>;

/// Per-user bucket for `PATCH /api/sessions/:id` (#113). Every call can
/// seal a 16 KiB prompt, write an audit row and publish an event, so it
/// shares the limiter with the message/command routes but keeps its own
/// key: 30/min leaves room for UI bursts (rename, pin, archive, prompt)
/// without a new config knob. Excess answers `429` with `Retry-After`.
pub const PATCH_PER_MINUTE: u32 = 30;

/// Per-user bucket for `POST /api/sessions` (#113 follow-up): one create
/// seals the title and an optional 16 KiB prompt, inserts a row, writes an
/// audit row and publishes an event, so it gets the same bound as PATCH.
pub const CREATE_PER_MINUTE: u32 = 30;

/// Per-user bucket for `POST /api/sessions/:id/fork` (#129): a fork inserts a
/// session, re-seals the prompt and re-encrypts every copied message in one
/// transaction, audits and publishes. Lower than create/PATCH because one
/// request copies a whole transcript.
pub const FORK_PER_MINUTE: u32 = 10;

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
    if let Err(retry_after_ms) = app.limiter.check(
        &format!("session_create:{username}"),
        CREATE_PER_MINUTE,
        60_000,
        crate::db::now_ms().max(0) as u64,
    ) {
        crate::http_io::audit_rate_limited(
            app,
            &format!("session.create:{username}"),
            username,
            "session.create",
            ip,
        );
        return send_rate_limited(stream, retry_after_ms, cookie);
    }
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
    // Optional owner-provided session prompt (#108): strict type, 16 KiB cap,
    // empty = none. It is an instruction layer, never a tool grant.
    let system_prompt = match crate::session_prompt::parse_create(body.get("systemPrompt")) {
        Ok(value) => value,
        Err(message) => return bad_request(stream, cookie, &message),
    };
    // Per-session MCP selection (#78): optional, narrowing only. Every
    // selected server must exist and be permitted for the creator.
    let mcp_servers: Option<Vec<String>> =
        match crate::mcp_subset::parse_names(body.get("mcpServers")) {
            Ok(names) => names,
            Err(message) => return bad_request(stream, cookie, &message),
        };
    if let Some(names) = &mcp_servers {
        let permissions = app.config.permissions_for_user(username);
        if let Err(message) =
            crate::mcp_subset::validate_selection(&app.mcp, &permissions, username, names)
        {
            return bad_request(stream, cookie, &message);
        }
    }
    let session = app
        .store
        .create_agent_session_full(
            username,
            title,
            agent,
            None,
            model_id.as_deref(),
            mcp_servers.as_deref(),
            system_prompt.as_deref(),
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
    let mut messages = app
        .store
        .list_readable_messages(session_id, username, public_allowed, grants_allowed, 1000)
        .map_err(|e| HttpError::new(500, e))?;
    if session.username != username {
        // Share grantees and public viewers may read the transcript but not
        // the owner's automation run options.
        for message in &mut messages {
            if let Some(metadata) = message.metadata.as_mut() {
                crate::run_pins::strip_metadata(metadata);
            }
        }
    }
    let mut body = crate::models_http::session_value(app, &session);
    body["messages"] = serde_json::to_value(messages).unwrap_or(Value::Null);
    if session.username == username {
        // Core owner-only fields first, then plugin fields: a plugin can add
        // fields but never replace one the core already set.
        body["pendingAutomations"] = json!(app
            .store
            .pending_inbox_count(&session.id, username)
            .map_err(|e| HttpError::new(500, e))?);
        if let Some(object) = body.as_object_mut() {
            let (fields, errors) = app.plugins.session_view_with_errors(&app.store, &session);
            for (name, error) in errors {
                if name == "goal" {
                    // Null must keep meaning "no goal": corrupt goal state is
                    // an error for the owner, never silently absent. Other
                    // plugin fields stay fail-soft.
                    return Err(HttpError::new(
                        500,
                        format!("goal state is corrupt: {error}"),
                    ));
                }
                eprintln!("hans: plugin '{name}' session view failed: {error}");
            }
            for (key, value) in fields {
                if object.contains_key(&key) {
                    eprintln!(
                        "hans: plugin session field '{}' is already taken",
                        crate::plugin_session::sanitize_note(&key)
                    );
                    continue;
                }
                object.insert(key, value);
            }
            // The pre-plugin payload always carried `goal`, even with no goal
            // and even when the goal plugin is disabled.
            object.entry("goal").or_insert(Value::Null);
        }
    } else {
        // Compatibility (#144): `goal` was ordinary session payload for
        // shared readers before the plugin port (like agent/model/system
        // prompt). Keep exactly that one field; every other plugin view stays
        // owner-only. A corrupt goal is an error for shared readers too (the
        // pre-port code answered 500), never a masked null.
        let goal = app
            .plugins
            .session_view_for_checked(&app.store, &session, "goal")
            .map_err(|error| HttpError::new(500, format!("goal state is corrupt: {error}")))?;
        if let Some(object) = body.as_object_mut() {
            match goal {
                // A key that is not `goal` (or that would replace an existing
                // payload field) is never inserted.
                Some((key, value)) if key == "goal" && !object.contains_key(&key) => {
                    object.insert(key, value);
                }
                _ => {
                    object.insert("goal".to_string(), Value::Null);
                }
            }
        }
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
    let session = match owned_session(app, session_id, username, public_allowed, grants_allowed) {
        Ok(session) => session,
        Err(error) => return send_scope_error(stream, cookie, error),
    };
    if let Err(retry_after_ms) = app.limiter.check(
        &format!("session_patch:{username}"),
        PATCH_PER_MINUTE,
        60_000,
        crate::db::now_ms().max(0) as u64,
    ) {
        crate::http_io::audit_rate_limited(
            app,
            &format!("session.update:{username}"),
            username,
            "session.update",
            ip,
        );
        return send_rate_limited(stream, retry_after_ms, cookie);
    }
    let Some(object) = body.as_object() else {
        return bad_request(stream, cookie, "title is required");
    };
    let mut unknown: Vec<&str> = object
        .keys()
        .filter(|key| {
            !matches!(
                key.as_str(),
                "title" | "model" | "pinned" | "archived" | "mcpServers" | "systemPrompt"
            )
        })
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
    // #106: the subset can be set (or narrowed) after creation. `null` is not
    // a change request here: clearing would widen, so only an array is
    // accepted. Validation against the live registry happens below.
    let mcp_requested: Option<Vec<String>> = match object.get("mcpServers") {
        None => None,
        Some(value) => match crate::mcp_subset::parse_required_names(value) {
            Ok(names) => Some(names),
            Err(message) => return bad_request(stream, cookie, &message),
        },
    };
    if let Some(names) = &mcp_requested {
        let permissions = app.config.permissions_for_user(username);
        if let Err(message) =
            crate::mcp_subset::validate_selection(&app.mcp, &permissions, username, names)
        {
            return bad_request(stream, cookie, &message);
        }
        if let Err(message) =
            crate::mcp_subset::ensure_narrowing(session.mcp_servers.as_deref(), names)
        {
            return bad_request(stream, cookie, &message);
        }
    }
    // #108: absent = unchanged, `null`/non-string = fixed 400 (strict type,
    // like the other PATCH fields), empty string clears the stored prompt.
    let system_prompt = match crate::session_prompt::parse_patch(object.get("systemPrompt")) {
        Ok(value) => value,
        Err(message) => return bad_request(stream, cookie, &message),
    };
    let system_prompt_changed = match &system_prompt {
        crate::session_prompt::Patch::Absent => false,
        crate::session_prompt::Patch::Clear => session.system_prompt.is_some(),
        crate::session_prompt::Patch::Set(text) => {
            session.system_prompt.as_deref() != Some(text.as_str())
        }
    };
    // A null title is rejected even beside another field: `{"title":null}`
    // must answer 400 (title is required), never a silent 200 no-op or a
    // `session.updated` event claiming a rename that did not happen.
    let title = match object.get("title") {
        None => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(Value::Null) => return bad_request(stream, cookie, "title is required"),
        Some(_) => return bad_request(stream, cookie, "title must be a string"),
    };
    let requested = match crate::models_http::requested_model(body) {
        Ok(value) => value,
        Err(message) => {
            return crate::models_http::unknown_model(stream, app, cookie, message, username);
        }
    };
    // Never rewrite (or announce) an unchanged subset: a repeated value is a
    // valid no-op, not a `session.updated` event. Comparison is by set, so a
    // permutation of the same names is no change either; `None` (no cap)
    // differs from an empty stored list and is a real narrowing.
    let mcp_changed = mcp_requested
        .as_ref()
        .is_some_and(|names| crate::mcp_subset::changed(session.mcp_servers.as_deref(), names));
    // Changed-field names in deterministic order for the bus event.
    let mut fields: Vec<&str> = Vec::new();
    if title.is_some() {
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
    if mcp_changed {
        fields.push("mcpServers");
    }
    if system_prompt_changed {
        fields.push("systemPrompt");
    }
    if fields.is_empty() {
        if mcp_requested.is_some() || !matches!(system_prompt, crate::session_prompt::Patch::Absent)
        {
            // The only requested change was the value already stored: answer
            // the current row without a write, audit row or bus event.
            return json_response(
                stream,
                200,
                &crate::models_http::session_value(app, &session),
                cookie,
            );
        }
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
    // Validate every other write before the CAS: a rejected request must
    // not leave the subset written while it answers 400.
    if let Some(title) = &title {
        if title.trim().is_empty() {
            return bad_request(stream, cookie, "title is required");
        }
    }
    // Every write of this PATCH is one transaction: a lost CAS or a failure
    // mid-way rolls back, so the answer can never be 409/404/500 with the
    // subset already committed.
    let outcome = app
        .store
        .patch_session(
            session_id,
            username,
            crate::session_store::SessionPatch {
                mcp_servers: mcp_changed.then(|| {
                    (
                        session.mcp_servers.as_deref(),
                        mcp_requested
                            .as_ref()
                            .expect("changed implies requested")
                            .as_slice(),
                    )
                }),
                title: title.as_deref().map(str::trim),
                model: requested.as_deref(),
                pinned,
                archived,
                system_prompt: system_prompt_changed.then(|| match &system_prompt {
                    crate::session_prompt::Patch::Clear => None,
                    crate::session_prompt::Patch::Set(text) => Some(text.as_str()),
                    crate::session_prompt::Patch::Absent => unreachable!("changed implies present"),
                }),
            },
        )
        .map_err(|e| HttpError::new(500, e))?;
    match outcome {
        crate::session_store::PatchOutcome::Updated => {}
        crate::session_store::PatchOutcome::Missing => {
            return Err(HttpError::new(404, "Not found"))
        }
        crate::session_store::PatchOutcome::McpConflict => {
            // A CAS conflict is a state conflict, not a busy turn: do not
            // report it as `SessionBusy`.
            return Err(HttpError::tagged(
                409,
                "session changed concurrently",
                "SessionConflict",
            ));
        }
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
    if mcp_changed {
        if let Some(names) = &mcp_requested {
            // Metadata only: names the owner may already see in the session
            // payload, never config content, URLs or credentials.
            updated_data["mcpServers"] = json!(names);
        }
    }
    // #108: the session prompt is already named by `fields`; its content is
    // never echoed on the bus or into an audit row.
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
    if let Err(retry_after_ms) = app.limiter.check(
        &format!("session_fork:{username}"),
        FORK_PER_MINUTE,
        60_000,
        crate::db::now_ms().max(0) as u64,
    ) {
        crate::http_io::audit_rate_limited(
            app,
            &format!("session.fork:{username}"),
            username,
            "session.fork",
            ip,
        );
        return send_rate_limited(stream, retry_after_ms, cookie);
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
