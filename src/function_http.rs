//! HTTP surface for persisted functions. `http.rs` only dispatches here;
//! owner scope, encryption and audit follow the automation handlers.

use crate::functions;
use crate::http::App;
use serde_json::{json, Value};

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
        body: json!({"_tag": "ForbiddenError", "message": "functions are disabled"}),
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

fn string_field<'a>(body: &'a Value, key: &str) -> Result<&'a str, String> {
    body.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{key} must be a string"))
}

/// Handle `/api/functions[/:id]` for an authenticated user. Foreign ids
/// return 404 — the owner scope is part of every store query. List rows are
/// metadata only; single reads (and the upsert result) include the source.
pub fn handle(
    app: &App,
    path: &str,
    method: &str,
    body: &Value,
    username: &str,
    ip: Option<&str>,
) -> Result<Response, (u16, String)> {
    if !app.config.functions.enabled {
        return Ok(forbidden());
    }
    let rest = path
        .strip_prefix("/api/functions")
        .unwrap_or("")
        .trim_start_matches('/');
    if rest.is_empty() {
        return match method {
            "POST" => {
                let parsed = (|| {
                    let name = string_field(body, "name")?;
                    let project = match body.get("project") {
                        None | Some(Value::Null) => "",
                        Some(Value::String(text)) => text.as_str(),
                        Some(_) => return Err("project must be a string".to_string()),
                    };
                    let source = string_field(body, "source")?;
                    functions::save_named(
                        &app.store,
                        username,
                        project,
                        name,
                        source,
                        app.config.functions.max_per_user,
                    )
                })();
                match parsed {
                    Ok(item) => {
                        app.store
                            .audit_best_effort(username, "function.save", &item.id, ip);
                        Ok(Response {
                            status: 201,
                            body: serde_json::to_value(item).unwrap_or(Value::Null),
                        })
                    }
                    Err(message) => Ok(error(400, &message)),
                }
            }
            "GET" => match app.store.list_functions(username) {
                Ok(items) => Ok(Response {
                    status: 200,
                    body: json!({"data": items}),
                }),
                Err(message) => Err((500, message)),
            },
            _ => Ok(error(405, "method not allowed")),
        };
    }
    if rest.contains('/') {
        return Ok(not_found());
    }
    let id = rest;
    match method {
        "GET" => match app.store.get_function(id, username) {
            Ok(Some(item)) => Ok(Response {
                status: 200,
                body: serde_json::to_value(item).unwrap_or(Value::Null),
            }),
            Ok(None) => Ok(not_found()),
            Err(message) => Err((500, message)),
        },
        "DELETE" => match app.store.delete_function(id, username) {
            Ok(true) => {
                app.store
                    .audit_best_effort(username, "function.delete", id, ip);
                Ok(Response {
                    status: 200,
                    body: json!({"ok": true}),
                })
            }
            Ok(false) => Ok(not_found()),
            Err(message) => Err((500, message)),
        },
        _ => Ok(not_found()),
    }
}
