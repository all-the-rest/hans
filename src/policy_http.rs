//! HTTP surface for owner policy (issue #64): custom instructions,
//! custom rules CRUD and session handoffs. `http.rs` only dispatches here.
//! Owner-only throughout: foreign/unknown ids answer 404. Audit records
//! agent/rule/handoff ids and outcomes only — never bodies or patterns.

use crate::http::App;
use crate::http_path::decode_segment;
use crate::policy_store;
use serde_json::{json, Value};

pub struct Response {
    pub status: u16,
    pub body: Value,
}

fn error(status: u16, message: &str) -> Response {
    let tag = match status {
        404 => "NotFoundError",
        405 => "MethodNotAllowed",
        _ => "BadRequest",
    };
    Response {
        status,
        body: json!({"_tag": tag, "message": message}),
    }
}

fn not_found() -> Response {
    error(404, "Not found")
}

pub(crate) fn respond_http(
    stream: &mut std::net::TcpStream,
    cookie: Option<&str>,
    result: Result<Response, (u16, String)>,
) -> Result<(), crate::http::HttpError> {
    match result {
        Ok(r) => crate::http::json_response(stream, r.status, &r.body, cookie),
        Err((s, m)) => crate::http::json_response(
            stream,
            s,
            &json!({"_tag": "BadRequest", "message": m}),
            cookie,
        ),
    }
}

/// Strict string-only object check shared by the policy bodies.
fn reject_unknown(body: &Value, allowed: &[&str]) -> Result<(), String> {
    let object = body
        .as_object()
        .ok_or_else(|| "body must be an object".to_string())?;
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{key} is not a known key"));
        }
    }
    Ok(())
}

fn instruction_agent(path: &str) -> Option<String> {
    let rest = path.strip_prefix("/api/agents/")?;
    let agent = rest.strip_suffix("/instructions")?;
    if agent.contains('/') {
        return None;
    }
    decode_segment(agent)
}

/// `GET/PUT /api/agents/:agentId/instructions`. Unknown agent ids answer
/// 400 (the registry is public via `GET /api/agents`, so nothing leaks).
pub fn handle_instructions(
    app: &App,
    path: &str,
    method: &str,
    body: &Value,
    username: &str,
    ip: Option<&str>,
) -> Result<Response, (u16, String)> {
    let Some(agent_id) = instruction_agent(path) else {
        return Ok(not_found());
    };
    if !crate::agents::is_valid(&agent_id) {
        return Ok(error(400, "unknown agent"));
    }
    match method {
        "GET" => match policy_store::get_instructions(&app.store, username, &agent_id) {
            Ok(text) => Ok(Response {
                status: 200,
                body: json!({"instructions": text, "agent": agent_id}),
            }),
            Err(message) => Err((500, message)),
        },
        "PUT" => {
            if let Err(message) = reject_unknown(body, &["instructions"]) {
                return Ok(error(400, &message));
            }
            let Some(text) = body.get("instructions").and_then(Value::as_str) else {
                return Ok(error(400, "instructions must be a string"));
            };
            if text.chars().count() > policy_store::MAX_INSTRUCTIONS_CHARS {
                return Ok(error(400, "instructions exceeds 8000 characters"));
            }
            match policy_store::put_instructions(&app.store, username, &agent_id, text) {
                Ok(stored) => {
                    app.store
                        .audit_best_effort(username, "instructions.update", &agent_id, ip);
                    Ok(Response {
                        status: 200,
                        body: json!({"instructions": stored, "agent": agent_id}),
                    })
                }
                Err(message) => Err((500, message)),
            }
        }
        _ => Ok(error(405, "method not allowed")),
    }
}

/// `GET/POST /api/rules` and `GET/PATCH/DELETE /api/rules/:id`.
pub fn handle_rules(
    app: &App,
    path: &str,
    method: &str,
    body: &Value,
    username: &str,
    ip: Option<&str>,
) -> Result<Response, (u16, String)> {
    let rest = path
        .strip_prefix("/api/rules")
        .unwrap_or("")
        .trim_start_matches('/');
    if rest.is_empty() {
        return match method {
            "GET" => match policy_store::list_rules(&app.store, username) {
                Ok(rules) => Ok(Response {
                    status: 200,
                    body: json!({"data": serde_json::to_value(rules).unwrap_or(Value::Null)}),
                }),
                Err(message) => Err((500, message)),
            },
            "POST" => match policy_store::parse_create_body(body) {
                Ok((pattern, mode, note)) => {
                    match policy_store::create_rule(&app.store, username, pattern, &mode, note) {
                        Ok(rule) => {
                            app.store
                                .audit_best_effort(username, "rule.create", &rule.id, ip);
                            Ok(Response {
                                status: 201,
                                body: serde_json::to_value(&rule).unwrap_or(Value::Null),
                            })
                        }
                        Err(message) => Ok(error(400, &message)),
                    }
                }
                Err(message) => Ok(error(400, &message)),
            },
            _ => Ok(error(405, "method not allowed")),
        };
    }
    if rest.contains('/') {
        return Ok(not_found());
    }
    let Some(id) = decode_segment(rest).filter(|id| !id.is_empty()) else {
        return Ok(not_found());
    };
    match method {
        "GET" => match policy_store::get_rule(&app.store, username, &id) {
            Ok(Some(rule)) => Ok(Response {
                status: 200,
                body: serde_json::to_value(rule).unwrap_or(Value::Null),
            }),
            Ok(None) => Ok(not_found()),
            Err(message) => Err((500, message)),
        },
        "PATCH" => match policy_store::parse_patch_body(body) {
            Ok(patch) => {
                match policy_store::update_rule(
                    &app.store,
                    username,
                    &id,
                    patch.pattern,
                    patch.mode,
                    patch.note,
                ) {
                    Ok(Some(rule)) => {
                        app.store
                            .audit_best_effort(username, "rule.update", &id, ip);
                        Ok(Response {
                            status: 200,
                            body: serde_json::to_value(rule).unwrap_or(Value::Null),
                        })
                    }
                    Ok(None) => Ok(not_found()),
                    Err(message) => Err((500, message)),
                }
            }
            Err(message) => Ok(error(400, &message)),
        },
        "DELETE" => match policy_store::delete_rule(&app.store, username, &id) {
            Ok(true) => {
                app.store
                    .audit_best_effort(username, "rule.delete", &id, ip);
                Ok(Response {
                    status: 200,
                    body: json!({"ok": true}),
                })
            }
            Ok(false) => Ok(not_found()),
            Err(message) => Err((500, message)),
        },
        _ => Ok(error(405, "method not allowed")),
    }
}

/// `GET /api/sessions/:id/handoffs` and
/// `PATCH /api/sessions/:id/handoffs/:handoffId` `{status: "handled"}`.
/// Owner-only: a foreign or unknown session answers 404.
pub fn handle_handoffs(
    app: &App,
    session_id: &str,
    sub: Option<&str>,
    method: &str,
    body: &Value,
    username: &str,
    ip: Option<&str>,
) -> Result<Response, (u16, String)> {
    match app.store.get_session(session_id, username) {
        Ok(Some(_)) => {}
        Ok(None) => return Ok(not_found()),
        Err(message) => return Err((500, message)),
    }
    match (sub, method) {
        (None, "GET") => match policy_store::list_handoffs(&app.store, username, session_id) {
            Ok(rows) => Ok(Response {
                status: 200,
                body: json!({"data": serde_json::to_value(rows).unwrap_or(Value::Null)}),
            }),
            Err(message) => Err((500, message)),
        },
        (Some(id_text), "PATCH") => {
            let Some(id) = decode_segment(id_text).filter(|id| !id.is_empty()) else {
                return Ok(not_found());
            };
            if let Err(message) = reject_unknown(body, &["status"]) {
                return Ok(error(400, &message));
            }
            if body.get("status").and_then(Value::as_str) != Some("handled") {
                return Ok(error(400, "status must be \"handled\""));
            }
            match policy_store::mark_handoff_handled(&app.store, username, session_id, &id) {
                Ok(true) => {
                    app.store.audit_best_effort(
                        username,
                        "handoff.handled",
                        &format!("{session_id}:{id}"),
                        ip,
                    );
                    Ok(Response {
                        status: 200,
                        body: json!({"id": id, "status": "handled"}),
                    })
                }
                Ok(false) => Ok(not_found()),
                Err(message) => Err((500, message)),
            }
        }
        _ => Ok(error(405, "method not allowed")),
    }
}
