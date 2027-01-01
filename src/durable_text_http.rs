//! Explicit durable plain-text submission on the existing owned messages route.
//! The accepted turn remains on the existing bounded connection-handler
//! thread. An acknowledgement is not a cancellation channel.

use crate::db::{now_ms, Session};
use crate::http::{json_response, send_rate_limited, App, HttpError};
use crate::queue_run_store::{RunReceipt, RunReceiptError, RunReceiptStatus};
use crate::queue_store::{QueueError, MAX_TEXT_BYTES};
use serde_json::{json, Value};
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

pub(crate) fn requested(body: &Value) -> bool {
    body.get("delivery").and_then(Value::as_str) == Some("durable")
}

fn bad_request(
    stream: &mut TcpStream,
    cookie: Option<&str>,
    message: &str,
) -> Result<(), HttpError> {
    json_response(
        stream,
        400,
        &json!({"_tag": "BadRequest", "message": message}),
        cookie,
    )
}

fn conflict(
    stream: &mut TcpStream,
    cookie: Option<&str>,
    tag: &str,
    message: &str,
) -> Result<(), HttpError> {
    json_response(
        stream,
        409,
        &json!({"_tag": tag, "message": message}),
        cookie,
    )
}

fn respond_receipt(
    stream: &mut TcpStream,
    cookie: Option<&str>,
    operation_id: &str,
    receipt: &RunReceipt,
) -> Result<(), HttpError> {
    let (status, state) = match receipt.status {
        RunReceiptStatus::StartedOrUnknown => (202, "started-or-unknown"),
        RunReceiptStatus::Completed => (200, "completed"),
        RunReceiptStatus::Interrupted => (200, "interrupted"),
        RunReceiptStatus::Failed => (200, "failed"),
    };
    json_response(
        stream,
        status,
        &json!({
            "delivery": "durable",
            "operationId": operation_id,
            "id": receipt.entry_id,
            "messageId": receipt.message_id,
            "status": state,
        }),
        cookie,
    )
}

fn respond_error(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    username: &str,
    error: RunReceiptError,
) -> Result<(), HttpError> {
    match error {
        RunReceiptError::InvalidOperation => bad_request(stream, cookie, "invalid operationId"),
        RunReceiptError::Expired => conflict(
            stream,
            cookie,
            "ReceiptExpired",
            "operationId retry window expired",
        ),
        RunReceiptError::Conflict => conflict(
            stream,
            cookie,
            "ReceiptConflict",
            "operationId refers to a different submission",
        ),
        RunReceiptError::Busy => {
            conflict(stream, cookie, "SessionBusy", "session is already running")
        }
        RunReceiptError::Paused => crate::pause_http::paused_conflict(stream, cookie),
        RunReceiptError::UnavailableModel => crate::models_http::unknown_model(
            stream,
            app,
            cookie,
            "requested model unavailable".to_string(),
            username,
        ),
        RunReceiptError::Queue(QueueError::InvalidText) => bad_request(
            stream,
            cookie,
            "content must be nonempty and at most 128 KiB",
        ),
        RunReceiptError::Queue(QueueError::Full) => {
            conflict(stream, cookie, "Conflict", "queue is full")
        }
        RunReceiptError::Queue(QueueError::NotFound) => Err(HttpError::new(404, "Not found")),
        RunReceiptError::Queue(QueueError::Store(_)) => {
            Err(HttpError::new(500, "submission receipt unavailable"))
        }
    }
}

struct Submission<'a> {
    operation_id: &'a str,
    content: &'a str,
    model: Option<String>,
}

enum InputError {
    BadRequest(&'static str),
    Model(String),
}

// Submission and observation must compare exactly the same canonical input.
fn parse_input(body: &Value) -> Result<Submission<'_>, InputError> {
    let Some(fields) = body.as_object() else {
        return Err(InputError::BadRequest("body must be an object"));
    };
    if !requested(body) {
        return Err(InputError::BadRequest("delivery must be durable"));
    }
    if fields.keys().any(|key| {
        !matches!(
            key.as_str(),
            "delivery" | "operationId" | "content" | "model" | "queue" | "explicitActions"
        )
    }) {
        return Err(InputError::BadRequest(
            "durable delivery supports text only",
        ));
    }
    let no_actions = match body.get("explicitActions") {
        None | Some(Value::Null) => true,
        Some(Value::Array(actions)) => actions.is_empty(),
        _ => false,
    };
    if !matches!(body.get("queue"), None | Some(Value::Bool(false))) || !no_actions {
        return Err(InputError::BadRequest(
            "durable delivery cannot be combined with queue or explicit actions",
        ));
    }
    let Some(operation_id) = body.get("operationId").and_then(Value::as_str) else {
        return Err(InputError::BadRequest("operationId is required"));
    };
    let Some(content) = body.get("content").and_then(Value::as_str) else {
        return Err(InputError::BadRequest("content is required"));
    };
    if content.trim().is_empty() || content.trim().len() > MAX_TEXT_BYTES {
        return Err(InputError::BadRequest(
            "content must be nonempty and at most 128 KiB",
        ));
    }
    let model = crate::models_http::requested_model(body).map_err(InputError::Model)?;
    Ok(Submission {
        operation_id,
        content,
        model,
    })
}

fn respond_input_error(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    username: &str,
    error: InputError,
) -> Result<(), HttpError> {
    match error {
        InputError::BadRequest(message) => bad_request(stream, cookie, message),
        InputError::Model(message) => {
            crate::models_http::unknown_model(stream, app, cookie, message, username)
        }
    }
}

/// Read-only observation of the existing durable submission receipt. Never
/// call the agent, claim a receipt, recover a session or write an audit row.
pub(crate) fn observe(
    app: &App,
    request: &crate::http::Request,
    stream: &mut TcpStream,
    session_id: &str,
    username: &str,
    cookie: Option<&str>,
) -> Result<(), HttpError> {
    // Unlike transcript access, a receipt is an owner-only control record.
    if app
        .store
        .get_session(session_id, username)
        .map_err(|e| HttpError::new(500, e))?
        .is_none()
    {
        return Err(HttpError::new(404, "Not found"));
    }
    let body = request.json()?;
    let Submission {
        operation_id,
        content,
        model,
    } = match parse_input(&body) {
        Ok(input) => input,
        Err(error) => return respond_input_error(app, stream, cookie, username, error),
    };
    // Same bounded in-memory message rate bucket as durable POST, without
    // persisting audit entries for a mere observation.
    if let Err(retry_after_ms) = app.limiter.check(
        &format!("messages:{username}"),
        app.config.limits.messages_per_minute,
        60_000,
        now_ms().max(0) as u64,
    ) {
        return send_rate_limited(stream, retry_after_ms, cookie);
    }
    match app.store.run_receipt(
        username,
        session_id,
        operation_id,
        content,
        model.as_deref(),
    ) {
        Ok(Some(receipt)) => respond_receipt(stream, cookie, operation_id, &receipt),
        // A missing row is a point-in-time observation, not a reservation
        // or a guarantee that a previous in-flight request cannot commit.
        Ok(None) => json_response(
            stream,
            200,
            &json!({
                "delivery": "durable",
                "operationId": operation_id,
                "status": "not-observed",
            }),
            cookie,
        ),
        Err(error) => respond_error(app, stream, cookie, username, error),
    }
}

/// The caller has already passed the ordinary POST messages ownership gate.
/// New acceptance still reserves the same session and enforces the Agent's
/// actual owner/model/pause checks. A retained receipt is read-only.
pub(crate) fn submit(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session: &Session,
    username: &str,
    ip: Option<&str>,
    body: &Value,
) -> Result<(), HttpError> {
    let Submission {
        operation_id,
        content,
        model,
    } = match parse_input(body) {
        Ok(input) => input,
        Err(error) => return respond_input_error(app, stream, cookie, username, error),
    };
    // Same rate bucket as ordinary streaming / busy-queue messages. A
    // repeated receipt lookup does not bypass this bound.
    if let Err(retry_after_ms) = app.limiter.check(
        &format!("messages:{username}"),
        app.config.limits.messages_per_minute,
        60_000,
        now_ms().max(0) as u64,
    ) {
        crate::http_io::audit_rate_limited(
            app,
            &format!("message:{username}"),
            username,
            "message",
            ip,
        );
        return send_rate_limited(stream, retry_after_ms, cookie);
    }

    let mut acknowledgement_attempted = false;
    let outcome = {
        let mut acknowledge = |receipt: &RunReceipt| {
            acknowledgement_attempted = true;
            app.store
                .audit_best_effort(username, "message", &session.id, ip);
            // Bound the response write. Neither failure nor closing the
            // socket is a cancel request for an already committed turn.
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let _ = respond_receipt(stream, cookie, operation_id, receipt);
            let _ = stream.shutdown(Shutdown::Write);
        };
        app.agent.run_accepted_operation_with_ack(
            &session.id,
            username,
            operation_id,
            content,
            model.as_deref(),
            &mut acknowledge,
            &mut |_| true,
        )
    };
    if acknowledgement_attempted {
        // Exactly one response attempt. An uncertain terminal outcome is
        // reconciled by the same retained receipt, never by writing a
        // second HTTP response or starting another turn.
        return Ok(());
    }
    match outcome {
        Ok(receipt) => respond_receipt(stream, cookie, operation_id, &receipt),
        Err(error) => respond_error(app, stream, cookie, username, error),
    }
}
