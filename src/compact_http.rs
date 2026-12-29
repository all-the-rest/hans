//! Context read and manual compaction routes (#54), dispatched from
//! `http.rs`. `GET .../context` is readable-scope (a shared reader may
//! read context like the session itself); `POST .../compact` is
//! owner-only. Audit/event payloads carry ids only — never the reason,
//! the idempotency key, message text or the summary. The consuming
//! OpenChat adapter reads exactly `{usage, streaming}` from `/context`
//! (the extra fields here are additive) and the compaction outcome
//! fields `{status, id?, summary?, error?}` from `/compact`.

use crate::compaction_store::{CompactOutcome, Compaction};
use crate::http::{json_response, App, HttpError};
use serde_json::{json, Value};
use std::net::TcpStream;

type HandlerResult = Result<(), HttpError>;

fn meta(session_id: &str, record: &Compaction) -> Value {
    json!({
        "id": record.id,
        "sessionId": session_id,
        "uptoMessageId": record.upto_message_id,
        "createdAt": record.created_at,
        "coverageVerified": record.coverage_verified,
    })
}

/// Full compaction outcome for the owner: meta plus the consumed
/// `{status, id, summary}` fields. The summary goes only to the owner
/// over this owner-only route — never to events, audit or logs.
fn outcome_body(session_id: &str, record: &Compaction) -> Value {
    let mut body = meta(session_id, record);
    body["status"] = json!("compacted");
    body["summary"] = json!(record.summary);
    body
}

/// Consumer TokenUsage shape: reported fields only, absent stays absent.
fn consumer_usage(usage: Option<Value>) -> Value {
    let Some(usage) = usage else {
        return Value::Null;
    };
    let pick = |keys: &[&str]| keys.iter().find_map(|key| usage.get(*key).cloned());
    let mut out = serde_json::Map::new();
    if let Some(v) = pick(&["inputTokens", "input"]) {
        out.insert("input".into(), v);
    }
    if let Some(v) = pick(&["outputTokens", "output"]) {
        out.insert("output".into(), v);
    }
    if let Some(v) = pick(&["reasoningTokens", "reasoning"]) {
        out.insert("reasoning".into(), v);
    }
    let mut cache = serde_json::Map::new();
    if let Some(v) = pick(&["cacheReadTokens", "cacheRead"]) {
        cache.insert("read".into(), v);
    }
    if let Some(v) = pick(&["cacheWriteTokens", "cacheWrite"]) {
        cache.insert("write".into(), v);
    }
    if !cache.is_empty() {
        out.insert("cache".into(), Value::Object(cache));
    }
    Value::Object(out)
}

fn bad_request(stream: &mut TcpStream, cookie: Option<&str>, message: &str) -> HandlerResult {
    json_response(
        stream,
        400,
        &json!({"_tag": "BadRequest", "message": message, "status": "error", "error": message}),
        cookie,
    )
}

/// Keep the HTTP router within its existing source-file ratchet. Every
/// operation still uses its existing method and authorization surface.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_action(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session: &str,
    owner: &str,
    ip: Option<&str>,
    public_allowed: bool,
    grants_allowed: bool,
    action: &str,
    request: &crate::http::Request,
) -> HandlerResult {
    match (action, request.method.as_str()) {
        ("auto-compaction", "GET") => {
            handle_auto_preference(app, stream, cookie, session, owner, None)
        }
        ("auto-compaction", "PATCH") => handle_auto_preference(
            app,
            stream,
            cookie,
            session,
            owner,
            Some(&request.capability_json(&app.config)?),
        ),
        ("context", "GET") => handle_context(
            app,
            stream,
            cookie,
            session,
            owner,
            public_allowed,
            grants_allowed,
        ),
        ("compact", "POST") => handle_compact(
            app,
            stream,
            cookie,
            session,
            owner,
            ip,
            public_allowed,
            grants_allowed,
            &request.json()?,
        ),
        _ => Err(HttpError::new(404, "Not found")),
    }
}

pub(crate) fn handle_auto_preference(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session: &str,
    owner: &str,
    body: Option<&Value>,
) -> HandlerResult {
    if app
        .store
        .get_session(session, owner)
        .map_err(|e| HttpError::new(500, e))?
        .is_none()
    {
        return json_response(
            stream,
            404,
            &json!({"_tag":"NotFoundError","message":"Not found"}),
            cookie,
        );
    }
    if let Some(body) = body {
        let Some(object) = body.as_object().filter(|v| v.len() == 1) else {
            return bad_request(stream, cookie, "expected enabled: boolean or null");
        };
        let value = match object.get("enabled") {
            Some(Value::Null) => None,
            Some(Value::Bool(v)) => Some(*v),
            _ => return bad_request(stream, cookie, "expected enabled: boolean or null"),
        };
        if !app
            .store
            .set_auto_compaction_override(session, owner, value)
            .map_err(|e| HttpError::new(500, e))?
        {
            return json_response(
                stream,
                404,
                &json!({"_tag":"NotFoundError","message":"Not found"}),
                cookie,
            );
        }
    }
    let value = app
        .store
        .auto_compaction_override(session, owner)
        .map_err(|e| HttpError::new(500, e))?;
    let snapshot = app.config_store.current();
    let config = &snapshot.config.agent;
    json_response(
        stream,
        200,
        &json!({"sessionId":session,"enabled":value.unwrap_or(config.auto_compaction),"ownerOverride":value,"operatorDefault":config.auto_compaction,"softThresholdPercent":config.auto_compaction_soft_percent}),
        cookie,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_context(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    public_allowed: bool,
    grants_allowed: bool,
) -> HandlerResult {
    let session = app
        .store
        .get_readable_session(session_id, username, public_allowed, grants_allowed)
        .map_err(|e| HttpError::new(500, e))?;
    let Some(session) = session else {
        return json_response(
            stream,
            404,
            &json!({"_tag": "NotFoundError", "message": "Not found"}),
            cookie,
        );
    };
    let owner = session.username.clone();
    let usage = app
        .store
        .latest_assistant_usage(session_id, &owner)
        .map_err(|e| HttpError::new(500, e))?;
    let model = crate::models_http::session_value(app, &session)
        .get("model")
        .cloned()
        .unwrap_or(Value::Null);
    let compaction = app
        .store
        .latest_compaction(session_id, &owner)
        .map_err(|e| HttpError::new(500, e))?;
    let active = app.agent.is_busy(session_id);
    let mut body = json!({
        "sessionId": session_id,
        "usage": consumer_usage(usage),
        "streaming": active,
        "active": active,
        "model": model,
        "compaction": compaction.as_ref().map(|record| meta(session_id, record)),
    });
    if let Some(id) = body["model"].as_str() {
        if let Some(limit) = app.models.context_limit(id) {
            body["contextLimit"] = json!(limit);
        }
    }
    json_response(stream, 200, &body, cookie)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_compact(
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
    let session = app
        .store
        .get_readable_session(session_id, username, public_allowed, grants_allowed)
        .map_err(|e| HttpError::new(500, e))?;
    let Some(session) = session else {
        return json_response(
            stream,
            404,
            &json!({"_tag": "NotFoundError", "message": "Not found"}),
            cookie,
        );
    };
    if session.username != username {
        return json_response(
            stream,
            403,
            &json!({"_tag": "ForbiddenError", "message": "sharing is not allowed for this session"}),
            cookie,
        );
    }
    let Some(object) = body.as_object() else {
        return bad_request(stream, cookie, "compact body must be an object");
    };
    let mut unknown: Vec<&str> = object
        .keys()
        .filter(|key| !matches!(key.as_str(), "reason" | "idempotencyKey"))
        .map(String::as_str)
        .collect();
    unknown.sort();
    if let Some(key) = unknown.first() {
        return json_response(
            stream,
            400,
            &json!({"_tag": "BadRequest", "message": format!("unknown field: {key}"), "status": "error", "error": format!("unknown field: {key}")}),
            cookie,
        );
    }
    let string_field = |name: &str| -> Result<Option<String>, String> {
        match object.get(name) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(_) => Err(format!("{name} must be a string")),
        }
    };
    let reason = match string_field("reason") {
        Ok(value) => value,
        Err(message) => return bad_request(stream, cookie, &message),
    };
    if reason
        .as_deref()
        .is_some_and(|text| text.chars().count() > 500)
    {
        return bad_request(stream, cookie, "reason exceeds 500 characters");
    }
    let idempotency_key = match string_field("idempotencyKey") {
        Ok(value) => value,
        Err(message) => return bad_request(stream, cookie, &message),
    };
    if let Some(key) = idempotency_key.as_deref() {
        if key.is_empty() || key.chars().count() > 200 {
            return bad_request(stream, cookie, "idempotencyKey must be 1..200 characters");
        }
    }
    let outcome = match app
        .agent
        .compact_session(&session, username, idempotency_key.as_deref())
    {
        Ok(outcome) => outcome,
        Err(_) => {
            // Fixed text only: provider/store error bodies never leak.
            return json_response(
                stream,
                500,
                &json!({"_tag": "InternalError", "message": "compaction failed", "status": "error", "error": "compaction failed"}),
                cookie,
            );
        }
    };
    match outcome {
        CompactOutcome::Created(record) => {
            app.store.audit_best_effort(
                username,
                "session.compact",
                &format!("{session_id}:{}", record.id),
                ip,
            );
            app.events.publish(
                username,
                "session.compacted",
                json!({"sessionId": session_id, "compactionId": record.id}),
            );
            json_response(stream, 201, &outcome_body(session_id, &record), cookie)
        }
        CompactOutcome::Existing(record) => {
            json_response(stream, 200, &outcome_body(session_id, &record), cookie)
        }
        CompactOutcome::NothingToCompact => json_response(
            stream,
            400,
            &json!({"_tag": "BadRequest", "message": "nothing to compact", "status": "nothing_to_compact", "error": "nothing to compact"}),
            cookie,
        ),
        CompactOutcome::Conflict => json_response(
            stream,
            409,
            &json!({"_tag": "Conflict", "message": "session is already running", "status": "conflict", "error": "session is already running"}),
            cookie,
        ),
    }
}
