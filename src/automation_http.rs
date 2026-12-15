//! HTTP surface for automations. `http.rs` only dispatches here; all auth,
//! rate-limit and audit behavior follows the session handlers.

use crate::automation_store::Automation;
use crate::http::App;
use serde_json::{json, Value};

/// Serialize an automation, adding `eventStatus`/`eventError` for event
/// automations so subscription state (connecting/active/gap/error) is
/// visible without breaking existing clients.
fn with_event_status(app: &App, item: &Automation) -> Value {
    let mut value = serde_json::to_value(item).unwrap_or(Value::Null);
    if crate::mcp_event_store::event_trigger_parts(&item.trigger).is_some() {
        // The i64::MAX internal sentinel is never time-due; don't leak it.
        value["nextDueAt"] = Value::Null;
        match app.store.event_subscription(&item.id) {
            Ok(Some(subscription)) => {
                value["eventStatus"] = json!(subscription.status);
                value["eventError"] = json!(subscription.error);
            }
            Ok(None) => {
                value["eventStatus"] = json!("connecting");
                value["eventError"] = Value::Null;
            }
            Err(_) => {}
        }
    }
    value
}

pub struct Response {
    pub status: u16,
    pub body: Value,
}

fn error(status: u16, message: &str) -> Response {
    Response {
        status,
        body: json!({"_tag": "BadRequest", "message": message}),
    }
}

fn not_found() -> Response {
    Response {
        status: 404,
        body: json!({"_tag": "NotFoundError", "message": "Not found"}),
    }
}

fn forbidden() -> Response {
    Response {
        status: 403,
        body: json!({"_tag": "ForbiddenError", "message": "automations are disabled"}),
    }
}

/// Write a handler result as the JSON response `http.rs` expects. Kept here
/// so the dispatcher arm in `http.rs` stays a one-line delegation.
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

/// Handle `/api/automations[/:id[/:action]]` for an authenticated user.
/// Foreign ids return 404 — the owner scope is part of every store query.
pub fn handle(
    app: &App,
    path: &str,
    method: &str,
    body: &Value,
    username: &str,
    ip: Option<&str>,
) -> Result<Response, (u16, String)> {
    if !app.config.automations.enabled {
        return Ok(forbidden());
    }
    let runtime = &app.automation;
    let rest = path
        .strip_prefix("/api/automations")
        .unwrap_or("")
        .trim_start_matches('/');
    if rest.is_empty() {
        return match method {
            "POST" => {
                let session_id = body
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .ok_or_else(|| (400, "sessionId is required".to_string()))?;
                let session = app
                    .store
                    .get_session(session_id, username)
                    .map_err(|error| (500, error))?
                    .ok_or_else(|| (404, "Not found".to_string()))?;
                match runtime.create(username, &session, body, ip) {
                    Ok(item) => Ok(Response {
                        status: 201,
                        body: with_event_status(app, &item),
                    }),
                    Err(message) => Ok(error(400, &message)),
                }
            }
            "GET" => match app.store.list_automations(username) {
                Ok(items) => Ok(Response {
                    status: 200,
                    body: json!({"data": items.iter().map(|item| with_event_status(app, item)).collect::<Vec<_>>()}),
                }),
                Err(message) => Err((500, message)),
            },
            _ => Ok(error(405, "method not allowed")),
        };
    }
    let (id, action) = match rest.split_once('/') {
        Some((id, action)) => (id, Some(action)),
        None => (rest, None),
    };
    if id.is_empty() {
        return Ok(not_found());
    }
    match (action, method) {
        (None, "GET") => match app.store.get_automation(id, username) {
            Ok(Some(item)) => Ok(Response {
                status: 200,
                body: with_event_status(app, &item),
            }),
            Ok(None) => Ok(not_found()),
            Err(message) => Err((500, message)),
        },
        (None, "DELETE") => match app.store.delete_automation(id, username) {
            Ok(true) => {
                app.store
                    .audit_best_effort(username, "automation.delete", id, ip);
                Ok(Response {
                    status: 200,
                    body: json!({"ok": true}),
                })
            }
            Ok(false) => Ok(not_found()),
            Err(message) => Err((500, message)),
        },
        (Some("pause"), "POST") | (Some("resume"), "POST") => {
            let status = if action == Some("pause") {
                "paused"
            } else {
                "active"
            };
            match app.store.set_automation_status(id, username, status) {
                Ok(true) => {
                    app.store.audit_best_effort(
                        username,
                        if status == "paused" {
                            "automation.pause"
                        } else {
                            "automation.resume"
                        },
                        id,
                        ip,
                    );
                    runtime.wake();
                    match app.store.get_automation(id, username) {
                        Ok(Some(item)) => Ok(Response {
                            status: 200,
                            body: with_event_status(app, &item),
                        }),
                        Ok(None) => Ok(not_found()),
                        Err(message) => Err((500, message)),
                    }
                }
                Ok(false) => Ok(not_found()),
                Err(message) => Err((500, message)),
            }
        }
        (Some("run"), "POST") => match runtime.run_now(id, username, ip) {
            Ok(item) => Ok(Response {
                status: 200,
                body: with_event_status(app, &item),
            }),
            Err(message) if message == "automation not found" => Ok(not_found()),
            Err(message) => Ok(error(400, &message)),
        },
        _ => Ok(not_found()),
    }
}
