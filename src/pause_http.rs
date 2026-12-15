//! Session pause/resume routes (#65): owner-only state gate.
//!
//! `POST /api/sessions/:id/pause` persists the paused state first, then
//! signals the active main turn through the existing cancel flag
//! (`Agent::interrupt`), so the interrupted turn unwinds with the usual
//! interrupted outcome instead of a provider failure and no inbox/queue
//! drain runs after the pause is persisted. Only this session's own turn
//! is cancelled — no child/subagent session is interrupted and no
//! automation schedule is touched. `resume` only clears the state.
//! Both routes are idempotent: repeating the current state answers `200`
//! with the session and publishes no new audit row or bus event.
//! Bodies take no arguments: an empty body or `{}` is accepted, any
//! field is a strict `400` (same shape as fork/patch).

use crate::http::{json_response, App, HttpError};
use serde_json::{json, Value};
use std::net::TcpStream;

type HandlerResult = Result<(), HttpError>;

#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_pause(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    ip: Option<&str>,
    public_allowed: bool,
    grants_allowed: bool,
    body: &Value,
    paused: bool,
) -> HandlerResult {
    let session = app
        .store
        .get_readable_session(session_id, username, public_allowed, grants_allowed)
        .map_err(|e| HttpError::new(500, e))?;
    let Some(session) = session else {
        return Err(HttpError::new(404, "Not found"));
    };
    if session.username != username {
        return json_response(
            stream,
            403,
            &json!({
                "_tag": "ForbiddenError",
                "message": "sharing is not allowed for this session",
            }),
            cookie,
        );
    }
    if let Some(object) = body.as_object() {
        let mut unknown: Vec<&str> = object.keys().map(String::as_str).collect();
        unknown.sort();
        if let Some(key) = unknown.first() {
            return json_response(
                stream,
                400,
                &json!({"_tag": "BadRequest", "message": format!("unknown field: {key}")}),
                cookie,
            );
        }
    } else if !body.is_null() {
        return json_response(
            stream,
            400,
            &json!({"_tag": "BadRequest", "message": "body must be an object"}),
            cookie,
        );
    }
    let Some((updated, changed)) = app
        .store
        .set_paused(username, session_id, paused)
        .map_err(|e| HttpError::new(500, e))?
    else {
        return Err(HttpError::new(404, "Not found"));
    };
    if paused {
        // Persisted first: from here on drains hold their entries and new
        // turns are refused. Cancelling only this session's own flag ends
        // the active main turn as interrupted (never cascades, never
        // touches schedules).
        app.agent.interrupt(session_id);
    }
    if changed {
        app.store.audit_best_effort(
            username,
            if paused {
                "session.pause"
            } else {
                "session.resume"
            },
            session_id,
            ip,
        );
        app.events.publish(
            username,
            "session.updated",
            json!({"sessionId": session_id, "fields": ["paused"], "paused": paused}),
        );
    }
    json_response(
        stream,
        200,
        &crate::models_http::session_value(app, &updated),
        cookie,
    )
}

/// Fixed `409` body for messages/commands while paused (shared contract,
/// see `docs/session-pause.md`).
pub(crate) fn paused_conflict(stream: &mut TcpStream, cookie: Option<&str>) -> HandlerResult {
    json_response(
        stream,
        409,
        &json!({"_tag": "Conflict", "message": "session is paused"}),
        cookie,
    )
}
