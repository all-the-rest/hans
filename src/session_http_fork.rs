//! `POST /api/sessions/:id/fork` (#55/#129), split out of `session_http.rs`
//! for the ratchet paydown. The order of the guards is part of the contract:
//! scope first (an invisible id is a `404`, a readable session owned by
//! somebody else is a `403`; neither takes a token), then the cheap body
//! `400`s, then the fork limiter, then the fork transaction.

use super::{bad_request, owned_session, send_scope_error, HandlerResult, FORK_PER_MINUTE};
use crate::http::{json_response, send_rate_limited, App, HttpError};
use serde_json::{json, Value};
use std::net::TcpStream;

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
    let session = match owned_session(app, session_id, username, public_allowed, grants_allowed) {
        Ok(session) => session,
        Err(error) => return send_scope_error(stream, cookie, error),
    };
    // Cheapest rejections first: a malformed body is a `400` that must not
    // burn the client's fork quota.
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
    // One fork copies a whole transcript, so it is metered: the token is
    // taken only now, right before the transaction, and a rejected request
    // (400 above, 404/403 scope) never consumes one.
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
    let prepared = crate::runtime_capability_http::prepared_fork(app, &session, username)?;
    let forked = app
        .store
        .fork_session_with_selection(
            username,
            session_id,
            boundary,
            prepared
                .as_ref()
                .map(|(revision, selection)| (*revision, selection)),
        )
        .map_err(|error| {
            if error == crate::runtime_capability_fork::FORK_CONFLICT {
                HttpError::tagged(409, "session changed concurrently", "SessionConflict")
            } else {
                HttpError::new(500, error)
            }
        })?;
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
        &crate::runtime_capability_http::owner_response(
            app,
            &forked,
            prepared.is_some().then_some(1),
        ),
        cookie,
    )
}
