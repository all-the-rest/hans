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
        body: json!({"_tag": crate::http_io::tag_for_status(status), "message": message}),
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
        // Distinct stable code (#72): clients must not guess
        // "automations disabled" from a generic authz 403.
        body: json!({"_tag": "AutomationsDisabled", "message": "automations are disabled"}),
    }
}

/// One history row as returned by `GET /api/automations/:id/runs`:
/// `{"id","automationId","run","trigger","action","startedAt","finishedAt",
/// "durationMs","outcome","output","error","messageId"}` with `null` for an
/// absent preview. Output/error are the owner's decrypted capped previews.
fn run_value(run: &crate::automation_history::AutomationRun) -> Value {
    json!({
        "id": run.id,
        "automationId": run.automation_id,
        "run": run.run_index,
        "trigger": run.trigger_kind,
        "action": run.action_type,
        "startedAt": run.started_at,
        "finishedAt": run.finished_at,
        "durationMs": run.duration_ms(),
        "outcome": run.outcome,
        "output": run.output,
        "error": run.error,
        "messageId": run.message_id,
    })
}

/// Parse `?limit=` from the raw query string: default 20, cap 100. A
/// present-but-invalid value (non-integer or `<= 0`) is a fixed error.
fn query_limit(query: &str) -> Result<i64, String> {
    let raw = query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == "limit").then_some(value)
    });
    match raw {
        None => Ok(20),
        Some(raw) => match raw.parse::<i64>() {
            Ok(value) if value > 0 => Ok(value.min(100)),
            _ => Err("limit must be a positive integer".to_string()),
        },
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
            &json!({"_tag": crate::http_io::tag_for_status(s), "message": m}),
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
    query: &str,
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
        (None, "PATCH") => match runtime.update(id, username, body, ip) {
            Ok(Some(item)) => Ok(Response {
                status: 200,
                body: with_event_status(app, &item),
            }),
            Ok(None) => Ok(not_found()),
            Err(message) => Ok(error(400, &message)),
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
        (Some("runs"), "GET") => {
            // Owner scope first: a foreign/unknown id is a fixed 404 and
            // never reveals whether a limit was valid. Validation of the
            // owner's own route then answers a fixed 400; values above
            // the cap are clamped, not rejected.
            match app.store.get_automation(id, username) {
                Ok(Some(_)) => {}
                Ok(None) => return Ok(not_found()),
                Err(message) => return Err((500, message)),
            }
            let limit = match query_limit(query) {
                Ok(limit) => limit,
                Err(message) => return Ok(error(400, &message)),
            };
            match app.store.list_automation_runs(id, username, limit) {
                Ok(runs) => Ok(Response {
                    status: 200,
                    body: json!({"data": runs.iter().map(run_value).collect::<Vec<_>>() }),
                }),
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
