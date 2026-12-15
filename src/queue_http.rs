//! User prompt inbox routes (#57): list pending entries and cancel one.
//! Owner-only data: an invisible session answers `404`, a readable
//! non-owner `403` (mirroring the gate permission list). Audit/event
//! payloads carry ids only — never queued text.

use crate::http::{json_response, App, HttpError};
use serde_json::{json, Value};
use std::net::TcpStream;

type HandlerResult = Result<(), HttpError>;

fn scope_check(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    public_allowed: bool,
    grants_allowed: bool,
) -> Result<bool, HttpError> {
    let session = app
        .store
        .get_readable_session(session_id, username, public_allowed, grants_allowed)
        .map_err(|e| HttpError::new(500, e))?;
    match session {
        None => {
            json_response(
                stream,
                404,
                &json!({"_tag": "NotFoundError", "message": "Not found"}),
                cookie,
            )?;
            Ok(false)
        }
        Some(session) if session.username != username => {
            json_response(
                stream,
                403,
                &json!({"_tag": "ForbiddenError", "message": "sharing is not allowed for this session"}),
                cookie,
            )?;
            Ok(false)
        }
        Some(_) => Ok(true),
    }
}

/// Parse the `queue` / `delivery` flags of a message body. Hans clients
/// send `queue: true`; the OpenChat adapter sends `delivery: "queue"`.
/// Either one requests queueing; wrong types are a fixed 400 message.
pub(crate) fn queue_requested(body: &Value) -> Result<bool, String> {
    let delivery = match body.get("delivery") {
        None => false,
        Some(Value::String(text)) if text == "queue" => true,
        Some(Value::String(_)) => return Err("delivery must be \"queue\"".to_string()),
        Some(_) => return Err("delivery must be a string".to_string()),
    };
    let queued = match body.get("queue") {
        None => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => return Err("queue must be a boolean".to_string()),
    };
    Ok(delivery || queued)
}

/// Enqueue a prompt for a busy session and answer `202`, or the fixed
/// `409` queue-full conflict. Validation (content/model/rate limit) has
/// already happened in the messages route before this is reached.
#[allow(clippy::too_many_arguments)]
pub(crate) fn enqueue_for_busy(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    ip: Option<&str>,
    content: &str,
    model: Option<&str>,
) -> HandlerResult {
    if content.trim().len() > crate::queue_store::MAX_TEXT_BYTES {
        return json_response(
            stream,
            400,
            &json!({"_tag": "BadRequest", "message": "message exceeds 128 KiB"}),
            cookie,
        );
    }
    match app.store.enqueue_queue(
        username,
        session_id,
        content,
        model,
        app.config.queue_max_depth,
    ) {
        Ok((entry, position)) => {
            app.store.audit_best_effort(
                username,
                "queue.enqueue",
                &format!("{session_id}:{}", entry.id),
                ip,
            );
            app.events.publish(
                username,
                "queue.enqueued",
                json!({"sessionId": session_id, "entryId": entry.id}),
            );
            json_response(
                stream,
                202,
                &json!({"id": entry.id, "status": "queued", "position": position}),
                cookie,
            )
        }
        Err(crate::queue_store::QueueError::Full) => json_response(
            stream,
            409,
            &json!({"_tag": "Conflict", "message": "queue is full"}),
            cookie,
        ),
        Err(crate::queue_store::QueueError::InvalidText) => json_response(
            stream,
            400,
            &json!({"_tag": "BadRequest", "message": "message exceeds 128 KiB"}),
            cookie,
        ),
        Err(crate::queue_store::QueueError::NotFound) => Err(HttpError::new(404, "Not found")),
        Err(crate::queue_store::QueueError::Store(error)) => Err(HttpError::new(500, error)),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn list_inbox(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    public_allowed: bool,
    grants_allowed: bool,
) -> HandlerResult {
    if !scope_check(
        app,
        stream,
        cookie,
        session_id,
        username,
        public_allowed,
        grants_allowed,
    )? {
        return Ok(());
    }
    let entries = app
        .store
        .list_pending_queue(username, session_id)
        .map_err(|e| HttpError::new(500, e))?;
    let data: Vec<Value> = entries
        .iter()
        .map(|entry| {
            json!({
                "id": entry.id,
                "text": entry.text,
                "model": entry.model,
                "createdAt": entry.created_at,
            })
        })
        .collect();
    json_response(stream, 200, &json!({"data": data}), cookie)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn cancel_inbox(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    entry_id: &str,
    username: &str,
    ip: Option<&str>,
    public_allowed: bool,
    grants_allowed: bool,
) -> HandlerResult {
    if !scope_check(
        app,
        stream,
        cookie,
        session_id,
        username,
        public_allowed,
        grants_allowed,
    )? {
        return Ok(());
    }
    let cancelled = app
        .store
        .cancel_queue_entry(username, session_id, entry_id)
        .map_err(|e| HttpError::new(500, e))?;
    if !cancelled {
        return json_response(
            stream,
            404,
            &json!({"_tag": "NotFoundError", "message": "Not found"}),
            cookie,
        );
    }
    app.store.audit_best_effort(
        username,
        "queue.cancel",
        &format!("{session_id}:{entry_id}"),
        ip,
    );
    app.events.publish(
        username,
        "queue.cancelled",
        json!({"sessionId": session_id, "entryId": entry_id}),
    );
    json_response(stream, 200, &json!({"cancelled": true}), cookie)
}
