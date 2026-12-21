//! HTTP control-plane routes for session-bound client attachments (#89).
//!
//! All routes are owner-only and reuse the existing authentication middleware
//! plus `session_http::owned_session`: invisible foreign session ids answer
//! `404`, readable non-owners (grants/public) answer `403`, never write.
//! Request/response payloads stay in bounded JSON control-plane fields; no
//! argument, result, capability detail or URL is ever written to events,
//! audit rows or the database.

use crate::attachment::{
    AttachmentError, COMMAND_POLL_DEFAULT_MS, COMMAND_POLL_MAX_MS, MAX_CAPABILITIES_BYTES,
    MAX_RESULT_BYTES,
};
use crate::db::now_ms;
use crate::http::{json_response, send_rate_limited, App, HttpError};
use crate::http_io::{audit_rate_limited, response_headers, Request};
use crate::http_path::decode_segment;
use crate::session_http::{owned_session, send_scope_error};
use serde_json::{json, Value};
use std::io::Write;
use std::net::TcpStream;
use std::time::Duration;

type HandlerResult = Result<(), HttpError>;

fn not_found(stream: &mut TcpStream, cookie: Option<&str>) -> HandlerResult {
    json_response(
        stream,
        404,
        &json!({"_tag": "NotFoundError", "message": "Not found"}),
        cookie,
    )
}

fn bad_request(stream: &mut TcpStream, cookie: Option<&str>, message: &str) -> HandlerResult {
    json_response(
        stream,
        400,
        &json!({"_tag": "BadRequest", "message": message}),
        cookie,
    )
}

fn too_large(stream: &mut TcpStream, cookie: Option<&str>, message: &str) -> HandlerResult {
    json_response(
        stream,
        413,
        &json!({"_tag": "PayloadTooLarge", "message": message}),
        cookie,
    )
}

fn method_not_allowed(stream: &mut TcpStream, cookie: Option<&str>) -> HandlerResult {
    json_response(stream, 405, &json!({"_tag": "MethodNotAllowed"}), cookie)
}

fn conflict(stream: &mut TcpStream, cookie: Option<&str>, message: &str) -> HandlerResult {
    json_response(
        stream,
        409,
        &json!({"_tag": "ConflictError", "message": message}),
        cookie,
    )
}

fn no_content(stream: &mut TcpStream, cookie: Option<&str>) -> HandlerResult {
    let headers = response_headers(204, "application/json; charset=utf-8", 0, cookie);
    stream
        .write_all(headers.as_bytes())
        .map_err(|error| HttpError::new(500, error.to_string()))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn handle(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    ip: Option<&str>,
    action: &str,
    request: &Request,
    public_allowed: bool,
    grants_allowed: bool,
) -> HandlerResult {
    if let Err(error) = owned_session(app, session_id, username, public_allowed, grants_allowed) {
        return send_scope_error(stream, cookie, error);
    }
    if let Err(retry_after_ms) = app.limiter.check(
        &format!("attachments:{username}"),
        300,
        60_000,
        now_ms().max(0) as u64,
    ) {
        audit_rate_limited(
            app,
            &format!("attachments:{username}"),
            username,
            "attachments",
            ip,
        );
        return send_rate_limited(stream, retry_after_ms, cookie);
    }

    if action == "attachments" {
        return match request.method.as_str() {
            "GET" => list(app, stream, cookie, session_id, username),
            "POST" => attach(app, stream, cookie, session_id, username, ip, request),
            _ => method_not_allowed(stream, cookie),
        };
    }
    let Some(rest) = action.strip_prefix("attachments/") else {
        return not_found(stream, cookie);
    };
    let (raw_id, sub) = match rest.split_once('/') {
        Some((id, sub)) => (id, Some(sub)),
        None => (rest, None),
    };
    let Some(attachment_id) = decode_segment(raw_id).filter(|id| !id.is_empty()) else {
        return not_found(stream, cookie);
    };
    match sub {
        None => match request.method.as_str() {
            "DELETE" => detach(
                app,
                stream,
                cookie,
                session_id,
                username,
                ip,
                &attachment_id,
            ),
            _ => method_not_allowed(stream, cookie),
        },
        Some("command") => match request.method.as_str() {
            "GET" => command(
                app,
                stream,
                cookie,
                session_id,
                username,
                request,
                &attachment_id,
            ),
            _ => method_not_allowed(stream, cookie),
        },
        Some("result") => match request.method.as_str() {
            "POST" => result(
                app,
                stream,
                cookie,
                session_id,
                username,
                request,
                &attachment_id,
            ),
            _ => method_not_allowed(stream, cookie),
        },
        Some(_) => not_found(stream, cookie),
    }
}

fn list(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
) -> HandlerResult {
    let data: Vec<Value> = app
        .attachments
        .list(username, session_id)
        .iter()
        .map(|summary| summary.to_json())
        .collect();
    json_response(stream, 200, &json!({"data": data}), cookie)
}

fn attach(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    ip: Option<&str>,
    request: &Request,
) -> HandlerResult {
    if request.body_len() > MAX_CAPABILITIES_BYTES {
        return too_large(
            stream,
            cookie,
            "attach body must not exceed 4 KiB (including capabilities)",
        );
    }
    let body = request.json()?;
    let Some(object) = body.as_object() else {
        return bad_request(stream, cookie, "body must be a JSON object");
    };
    if let Some(key) = object.keys().find(|key| {
        !matches!(
            key.as_str(),
            "surface" | "version" | "capabilities" | "role"
        )
    }) {
        return bad_request(stream, cookie, &format!("unknown field: {key}"));
    }
    let Some(surface) = object.get("surface").and_then(Value::as_str) else {
        return bad_request(stream, cookie, "surface must be a string");
    };
    let Some(version) = object.get("version").and_then(Value::as_i64) else {
        return bad_request(stream, cookie, "version must be an integer");
    };
    let Some(capabilities) = object.get("capabilities").cloned() else {
        return bad_request(stream, cookie, "capabilities is required");
    };
    let role = match object.get("role") {
        None => crate::attachment::AttachmentRole::Controller,
        Some(value) => match value
            .as_str()
            .and_then(crate::attachment::AttachmentRole::parse)
        {
            Some(role) => role,
            None => {
                return bad_request(stream, cookie, "role must be \"controller\" or \"viewer\"")
            }
        },
    };
    match app.attachments.attach_with_role(
        username,
        session_id,
        surface,
        version,
        capabilities,
        role,
    ) {
        Ok(result) => {
            app.store.audit_best_effort(
                username,
                "attachment.attach",
                &format!("{}:{}", session_id, result.attachment_id),
                ip,
            );
            let mut response = json!({
                "attachmentID": result.attachment_id,
                "seq": result.seq,
                "role": result.role.as_str(),
            });
            if surface == "browser" {
                response["protocol"] = json!(crate::browser::CLIENT_PROTOCOL);
            }
            json_response(stream, 200, &response, cookie)
        }
        Err(AttachmentError::BadRequest(message)) => bad_request(stream, cookie, &message),
        Err(AttachmentError::PayloadTooLarge) => {
            too_large(stream, cookie, "capabilities must not exceed 4 KiB")
        }
        Err(AttachmentError::NotFound) => not_found(stream, cookie),
        Err(AttachmentError::LimitReached) => conflict(stream, cookie, "attachment limit reached"),
    }
}

fn detach(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    ip: Option<&str>,
    attachment_id: &str,
) -> HandlerResult {
    match app.attachments.detach(username, session_id, attachment_id) {
        Ok(()) => {
            app.store.audit_best_effort(
                username,
                "attachment.detach",
                &format!("{session_id}:{attachment_id}"),
                ip,
            );
            no_content(stream, cookie)
        }
        Err(AttachmentError::NotFound) => not_found(stream, cookie),
        Err(AttachmentError::BadRequest(message)) => bad_request(stream, cookie, &message),
        Err(AttachmentError::PayloadTooLarge) => too_large(stream, cookie, "payload too large"),
        Err(AttachmentError::LimitReached) => conflict(stream, cookie, "attachment limit reached"),
    }
}

fn command(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    request: &Request,
    attachment_id: &str,
) -> HandlerResult {
    let wait_ms = match request
        .query_param("timeoutMs")
        .or_else(|| request.query_param("waitMs"))
    {
        None => COMMAND_POLL_DEFAULT_MS,
        Some(raw) => match raw.parse::<u64>() {
            Ok(value) => value.min(COMMAND_POLL_MAX_MS),
            Err(_) => {
                return bad_request(stream, cookie, "timeoutMs must be a non-negative integer")
            }
        },
    };
    match app.attachments.poll_command(
        username,
        session_id,
        attachment_id,
        Duration::from_millis(wait_ms),
    ) {
        Ok(Some(command)) => {
            let result = json_response(stream, 200, &command, cookie);
            if result.is_err() {
                let _ = app
                    .attachments
                    .disconnect(username, session_id, attachment_id);
            }
            result
        }
        Ok(None) => {
            let result = no_content(stream, cookie);
            if result.is_err() {
                let _ = app
                    .attachments
                    .disconnect(username, session_id, attachment_id);
            }
            result
        }
        Err(AttachmentError::NotFound) => not_found(stream, cookie),
        Err(AttachmentError::BadRequest(message)) => bad_request(stream, cookie, &message),
        Err(AttachmentError::PayloadTooLarge) => too_large(stream, cookie, "payload too large"),
        Err(AttachmentError::LimitReached) => conflict(stream, cookie, "attachment limit reached"),
    }
}

fn result(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    request: &Request,
    attachment_id: &str,
) -> HandlerResult {
    if request.body_len() > MAX_RESULT_BYTES {
        return too_large(stream, cookie, "result body must not exceed 64 KiB");
    }
    let body = request.json()?;
    let serialized = serde_json::to_vec(&body).unwrap_or_else(|_| Vec::new());
    if serialized.len() > MAX_RESULT_BYTES {
        return too_large(stream, cookie, "result body must not exceed 64 KiB");
    }
    let Some(object) = body.as_object() else {
        return bad_request(stream, cookie, "body must be a JSON object");
    };
    if let Some(key) = object
        .keys()
        .find(|key| !matches!(key.as_str(), "requestID" | "ok" | "result" | "error"))
    {
        return bad_request(stream, cookie, &format!("unknown field: {key}"));
    }
    let Some(request_id) = object.get("requestID").and_then(Value::as_str) else {
        return bad_request(stream, cookie, "requestID must be a string");
    };
    if request_id.is_empty() || request_id.len() > 128 || request_id.chars().any(char::is_control) {
        return bad_request(
            stream,
            cookie,
            "requestID must be a non-empty string of at most 128 characters",
        );
    }
    let Some(ok) = object.get("ok").and_then(Value::as_bool) else {
        return bad_request(stream, cookie, "ok must be a boolean");
    };
    let outcome: Result<Value, String> = if ok {
        if object.contains_key("error") {
            return bad_request(stream, cookie, "error is only allowed when ok is false");
        }
        let Some(result) = object.get("result") else {
            return bad_request(stream, cookie, "result is required when ok is true");
        };
        Ok(result.clone())
    } else {
        if object.contains_key("result") {
            return bad_request(stream, cookie, "result is only allowed when ok is true");
        }
        let Some(error) = object.get("error").and_then(Value::as_str) else {
            return bad_request(stream, cookie, "error must be a string when ok is false");
        };
        if error.is_empty() {
            return bad_request(stream, cookie, "error must not be empty");
        }
        Err(error.to_string())
    };
    match app
        .attachments
        .submit_result(username, session_id, attachment_id, request_id, outcome)
    {
        Ok(()) => {
            let result = json_response(stream, 200, &json!({"accepted": true}), cookie);
            if result.is_err() {
                let _ = app
                    .attachments
                    .disconnect(username, session_id, attachment_id);
            }
            result
        }
        Err(AttachmentError::NotFound) => not_found(stream, cookie),
        Err(AttachmentError::BadRequest(message)) => bad_request(stream, cookie, &message),
        Err(AttachmentError::PayloadTooLarge) => {
            too_large(stream, cookie, "result payload must not exceed 64 KiB")
        }
        Err(AttachmentError::LimitReached) => conflict(stream, cookie, "attachment limit reached"),
    }
}
