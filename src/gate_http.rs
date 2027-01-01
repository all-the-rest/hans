//! HTTP surface for turn gates: pending permission list and the
//! permission/form reply routes. `http.rs` only dispatches here.
//! Owner-only: an unreadable session id answers 404 (existence must not
//! leak); a readable session owned by someone else answers 403.
//! Audit/event payloads carry ids and decisions only — never tool
//! arguments or form answers.

use crate::db::now_ms;
use crate::gate_store::{self, ReplyOutcome};
use crate::http::{json_response, App, HttpError};
use serde_json::{json, Value};
use std::net::TcpStream;

type GateResult = Result<(), HttpError>;

fn scope_check(
    app: &App,
    session_id: &str,
    username: &str,
    public_allowed: bool,
    grants_allowed: bool,
) -> Result<(), (u16, String)> {
    let session = app
        .store
        .get_readable_session(session_id, username, public_allowed, grants_allowed)
        .map_err(|error| (500, error))?;
    match session {
        None => Err((404, "Not found".to_string())),
        Some(session) if session.username != username => Err((403, "Forbidden".to_string())),
        Some(_) => Ok(()),
    }
}

fn send_error(stream: &mut TcpStream, cookie: Option<&str>, error: (u16, String)) -> GateResult {
    let tag = crate::http_io::tag_for_status(error.0);
    json_response(
        stream,
        error.0,
        &json!({"_tag": tag, "message": error.1}),
        cookie,
    )
}

/// `GET /api/sessions/:id/permissions` — pending requests, oldest first.
#[allow(clippy::too_many_arguments)]
pub(crate) fn list_permissions(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    ip: Option<&str>,
    public_allowed: bool,
    grants_allowed: bool,
) -> GateResult {
    if let Err(error) = scope_check(app, session_id, username, public_allowed, grants_allowed) {
        let _ = ip;
        return send_error(stream, cookie, error);
    }
    match gate_store::list_pending_permissions(&app.store, username, session_id, now_ms()) {
        Ok(rows) => {
            let data: Vec<Value> = rows
                .iter()
                .map(|row| {
                    json!({
                        "id": row.id,
                        "tool": row.tool,
                        "detail": row.detail,
                        "createdAt": row.created_at,
                        "expiresAt": row.expires_at,
                    })
                })
                .collect();
            json_response(stream, 200, &json!({"data": data}), cookie)
        }
        Err(error) => send_error(stream, cookie, (500, error)),
    }
}

/// `GET /api/sessions/:id/forms` — pending unexpired question forms, oldest first.
pub(crate) fn list_forms(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    public_allowed: bool,
    grants_allowed: bool,
) -> GateResult {
    if let Err(error) = scope_check(app, session_id, username, public_allowed, grants_allowed) {
        return send_error(stream, cookie, error);
    }
    match gate_store::list_pending_forms(&app.store, username, session_id, now_ms()) {
        Ok(rows) => {
            let data: Vec<Value> = rows
                .iter()
                .map(|row| {
                    json!({
                        "id": row.id,
                        "question": row.question,
                        "fields": row.fields,
                        "createdAt": row.created_at,
                        "expiresAt": row.expires_at,
                    })
                })
                .collect();
            json_response(stream, 200, &json!({"data": data}), cookie)
        }
        Err(_) => send_error(
            stream,
            cookie,
            (500, "cannot list pending forms".to_string()),
        ),
    }
}

/// `POST /api/sessions/:id/permissions/:requestId/reply` `{decision}`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn reply_permission(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    request_id: &str,
    body: &Value,
    username: &str,
    ip: Option<&str>,
    public_allowed: bool,
    grants_allowed: bool,
) -> GateResult {
    if let Err(error) = scope_check(app, session_id, username, public_allowed, grants_allowed) {
        return send_error(stream, cookie, error);
    }
    for key in body
        .as_object()
        .map(|o| o.keys().collect::<Vec<_>>())
        .unwrap_or_default()
    {
        if !["decision", "allowAsRule"].contains(&key.as_str()) {
            return send_error(stream, cookie, (400, format!("{key} is not a known key")));
        }
    }
    let allow_as_rule = match body.get("allowAsRule") {
        None => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => {
            return send_error(
                stream,
                cookie,
                (400, "allowAsRule must be a boolean".to_string()),
            );
        }
    };
    let decision = body.get("decision").and_then(Value::as_str).unwrap_or("");
    if !matches!(decision, "allow" | "deny") {
        return send_error(
            stream,
            cookie,
            (400, "decision must be \"allow\" or \"deny\"".to_string()),
        );
    }
    if allow_as_rule && decision != "allow" {
        return send_error(
            stream,
            cookie,
            (
                400,
                "allowAsRule is only allowed with decision \"allow\"".to_string(),
            ),
        );
    }
    match gate_store::reply_permission(&app.store, username, session_id, request_id, decision) {
        Ok((ReplyOutcome::Applied, tool)) => {
            app.events.publish(
                username,
                "permission.replied",
                json!({
                    "sessionId": session_id, "requestId": request_id, "decision": decision,
                }),
            );
            app.store.audit_best_effort(
                username,
                "permission.reply",
                &format!(
                    "{}:{}:{}",
                    session_id,
                    request_id,
                    tool.as_deref().unwrap_or("")
                ),
                ip,
            );
            let mut response = json!({"id": request_id, "decision": decision});
            if allow_as_rule {
                // Standing rule (#64): derive the pattern from the stored
                // request (tool/server + exact resource), mode `auto`.
                if let Ok(Some(rule)) = standing_rule(app, username, session_id, request_id) {
                    app.store.audit_best_effort(
                        username,
                        "rule.create",
                        &format!("{}:{}", rule.id, request_id),
                        ip,
                    );
                    response["rule"] = serde_json::to_value(&rule).unwrap_or(Value::Null);
                }
            }
            json_response(stream, 200, &response, cookie)
        }
        Ok((ReplyOutcome::NotFound, _)) => {
            send_error(stream, cookie, (404, "Not found".to_string()))
        }
        Ok((ReplyOutcome::Conflict, _)) => send_error(
            stream,
            cookie,
            (409, "request already answered or expired".to_string()),
        ),
        Err(error) => send_error(stream, cookie, (500, error)),
    }
}

/// Build the `auto` standing rule for an approved request: MCP tools keep
/// server+tool, other tools keep the tool name, and the resource is the
/// exact (glob-escaped, length-capped) resource from the stored detail.
fn standing_rule(
    app: &App,
    username: &str,
    session_id: &str,
    request_id: &str,
) -> Result<Option<crate::policy_store::CustomRule>, String> {
    let Some((tool, detail)) =
        gate_store::get_permission_detail(&app.store, username, session_id, request_id)?
    else {
        return Ok(None);
    };
    if tool == "code" {
        return Ok(None);
    }
    let arguments = detail.get("arguments").cloned().unwrap_or(json!({}));
    // Raw resource before any truncation: >256 chars must abort, not widen.
    let raw_resource: Option<String> = ["path", "command", "url", "pattern"]
        .iter()
        .find_map(|key| {
            arguments
                .get(*key)
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .or_else(|| {
            let a = crate::gates::action_string(&tool, &arguments);
            Some(a)
        });
    let Some(raw_resource) = raw_resource else {
        return Ok(None);
    };
    if raw_resource.is_empty() || raw_resource.chars().count() > 256 {
        return Ok(None);
    }
    let resource = Some(crate::policy_store::glob_escape(&raw_resource));
    let pattern = match crate::mcp::parse_full_name(&tool) {
        Some((server, bare)) => crate::policy_store::ActionPattern {
            tool: Some(bare),
            server: Some(server),
            resource,
        },
        None => crate::policy_store::ActionPattern {
            tool: Some(tool),
            server: None,
            resource,
        },
    };
    let note = format!("Created from permission request {request_id}");
    crate::policy_store::create_rule(&app.store, username, pattern, "auto", Some(note)).map(Some)
}

/// `POST /api/sessions/:id/forms/:formId/reply` `{answers}`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn reply_form(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    form_id: &str,
    body: &Value,
    username: &str,
    ip: Option<&str>,
    public_allowed: bool,
    grants_allowed: bool,
) -> GateResult {
    if let Err(error) = scope_check(app, session_id, username, public_allowed, grants_allowed) {
        return send_error(stream, cookie, error);
    }
    let form = match gate_store::get_form(&app.store, username, session_id, form_id) {
        Ok(Some(form)) => form,
        Ok(None) => return send_error(stream, cookie, (404, "Not found".to_string())),
        Err(error) => return send_error(stream, cookie, (500, error)),
    };
    if form.status != "pending" || form.expires_at.is_some_and(|expires| expires <= now_ms()) {
        return send_error(
            stream,
            cookie,
            (409, "form already answered or expired".to_string()),
        );
    }
    let Some(fields) = form.payload.get("fields").and_then(Value::as_array) else {
        return send_error(
            stream,
            cookie,
            (500, "stored form schema is invalid".to_string()),
        );
    };
    let answers = match body.get("answers") {
        Some(answers) => match crate::gates::validate_answers(fields, answers) {
            Ok(answers) => answers,
            Err(error) => return send_error(stream, cookie, (400, error)),
        },
        None => return send_error(stream, cookie, (400, "answers is required".to_string())),
    };
    match gate_store::reply_form(&app.store, username, session_id, form_id, &answers) {
        Ok(ReplyOutcome::Applied) => {
            app.events.publish(
                username,
                "form.replied",
                json!({
                    "sessionId": session_id, "formId": form_id,
                }),
            );
            app.store.audit_best_effort(
                username,
                "form.reply",
                &format!("{}:{}", session_id, form_id),
                ip,
            );
            json_response(
                stream,
                200,
                &json!({"id": form_id, "status": "answered"}),
                cookie,
            )
        }
        Ok(ReplyOutcome::NotFound) => send_error(stream, cookie, (404, "Not found".to_string())),
        Ok(ReplyOutcome::Conflict) => send_error(
            stream,
            cookie,
            (409, "form already answered or expired".to_string()),
        ),
        Err(error) => send_error(stream, cookie, (500, error)),
    }
}
