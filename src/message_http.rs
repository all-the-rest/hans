//! Ordinary owned-session text submission and its explicit durable variant.

use crate::db::now_ms;
use crate::http::{json_response, send_rate_limited, App, HttpError, Request};
use crate::http_io::{audit_rate_limited, forbidden};
use serde_json::{json, Value};
use std::net::TcpStream;

#[allow(clippy::too_many_arguments)]
pub(crate) fn post_messages(
    app: &App,
    request: &Request,
    stream: &mut TcpStream,
    session_id: &str,
    username: &str,
    public_allowed: bool,
    grants_allowed: bool,
    cookie: Option<&str>,
    ip: Option<&str>,
) -> Result<(), HttpError> {
    let Some(session) = app
        .store
        .get_readable_session(session_id, username, public_allowed, grants_allowed)
        .map_err(|e| HttpError::new(500, e))?
    else {
        return Err(HttpError::new(404, "Not found"));
    };
    if session.username != username {
        return forbidden(stream, cookie);
    }
    let parsed = request.json();
    if let Some(body) = parsed
        .as_ref()
        .ok()
        .filter(|body| crate::durable_text_http::requested(body))
    {
        return crate::durable_text_http::submit(app, stream, cookie, &session, username, ip, body);
    }
    if session.paused {
        return crate::pause_http::paused_conflict(stream, cookie);
    }
    let body = parsed?;
    if body.get("delivery").is_some() {
        return json_response(
            stream,
            400,
            &json!({"_tag": "BadRequest", "message": "unsupported delivery"}),
            cookie,
        );
    }
    let Some(content) = body.get("content").and_then(Value::as_str) else {
        return json_response(
            stream,
            400,
            &json!({"_tag": "BadRequest", "message": "content is required"}),
            cookie,
        );
    };
    if content.trim().is_empty() {
        return json_response(
            stream,
            400,
            &json!({"_tag": "BadRequest", "message": "content is required"}),
            cookie,
        );
    }
    // Per-turn override only: validated here, never stored
    // on the session (the agent resolves it for this turn).
    let model_override = match crate::models_http::requested_model(&body) {
        Ok(value) => value,
        Err(message) => {
            return crate::models_http::unknown_model(stream, app, cookie, message, username);
        }
    };
    if let Some(id) = &model_override {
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
    // Dedicated explicit-action marker (#64): strict shape,
    // scoped to this single turn, never derived from text.
    let explicit_actions: Vec<String> = match body.get("explicitActions") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            let mut markers = Vec::with_capacity(items.len());
            let mut valid = items.len() <= 20;
            for item in items {
                match item.as_str() {
                    Some(text)
                        if !text.is_empty()
                            && text.chars().count() <= 128
                            && !text.chars().any(char::is_whitespace) =>
                    {
                        markers.push(text.to_string());
                    }
                    _ => valid = false,
                }
            }
            if !valid {
                return json_response(
                    stream,
                    400,
                    &json!({"_tag": "BadRequest", "message": "explicitActions must be an array of at most 20 non-empty strings without whitespace"}),
                    cookie,
                );
            }
            markers
        }
        Some(_) => {
            return json_response(
                stream,
                400,
                &json!({"_tag": "BadRequest", "message": "explicitActions must be an array of strings"}),
                cookie,
            );
        }
    };
    if let Err(retry_after_ms) = app.limiter.check(
        &format!("messages:{username}"),
        app.config.limits.messages_per_minute,
        60_000,
        now_ms().max(0) as u64,
    ) {
        audit_rate_limited(app, &format!("message:{username}"), username, "message", ip);
        return send_rate_limited(stream, retry_after_ms, cookie);
    }
    let queue_requested = match crate::queue_http::queue_requested(&body) {
        Ok(value) => value,
        Err(message) => {
            return json_response(
                stream,
                400,
                &json!({"_tag": "BadRequest", "message": message}),
                cookie,
            );
        }
    };
    // Fresh re-check: a pause that landed after the session
    // fetch above must still fail closed (no queue, no turn).
    if app
        .store
        .session_is_paused(session_id)
        .map_err(|e| HttpError::new(500, e))?
    {
        return crate::pause_http::paused_conflict(stream, cookie);
    }
    if queue_requested && app.agent.is_busy(session_id) {
        return crate::queue_http::enqueue_for_busy(
            app,
            stream,
            cookie,
            session_id,
            username,
            ip,
            content,
            model_override.as_deref(),
        );
    }
    let Some(lock) = app.agent.reserve(session_id) else {
        return Err(HttpError::tagged(
            409,
            "session is already running",
            "SessionBusy",
        ));
    };
    let cancel = app.agent.begin_turn(session_id);
    if !explicit_actions.is_empty() {
        app.agent.set_turn_explicit(session_id, explicit_actions);
    }
    app.store
        .audit_best_effort(username, "message", session_id, ip);
    crate::turn_stream::stream_messages(
        app,
        stream,
        &session,
        username,
        content,
        model_override,
        lock,
        cancel,
        cookie,
    )
}
