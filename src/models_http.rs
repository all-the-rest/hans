//! `GET /api/models`: sanitized model catalogue for authenticated users.
//! The catalogue never contains base URLs or API keys.

use crate::automation_http::Response;
use crate::http::{json_response, App, HttpError};
use serde_json::{json, Value};
use std::net::TcpStream;

/// Session JSON with the effective model: legacy rows stored before
/// per-session models show the registry default without rewriting the DB.
pub(crate) fn session_value(app: &App, session: &crate::db::Session) -> Value {
    let mut session = session.clone();
    if session.model.is_none() {
        let default = app.models.default_id_for_user(&session.username);
        if !default.is_empty() {
            session.model = Some(default);
        }
    }
    let mut value = serde_json::to_value(session).unwrap_or(Value::Null);
    // OpenChat branch markers (#55): additive aliases of the stored
    // forkOf/forkBeforeMessageId columns, in every session payload.
    if let Some(fork_of) = value.get("forkOf").cloned() {
        value["branchOf"] = fork_of;
    }
    if let Some(before) = value.get("forkBeforeMessageId").cloned() {
        value["branchBefore"] = before;
    }
    value
}

/// Optional `"model"` field of a request body. `Ok(None)` = absent/null.
pub(crate) fn requested_model(body: &Value) -> Result<Option<String>, String> {
    match body.get("model") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if !text.is_empty() => Ok(Some(text.clone())),
        Some(Value::String(_)) => Err("model must not be empty".to_string()),
        Some(_) => Err("model must be a string".to_string()),
    }
}

pub(crate) fn unknown_model(
    stream: &mut TcpStream,
    app: &App,
    cookie: Option<&str>,
    message: String,
    username: &str,
) -> Result<(), HttpError> {
    json_response(
        stream,
        400,
        &json!({"_tag": "BadRequest", "message": message, "models": app.models.ids_for_user(username)}),
        cookie,
    )
}

pub fn handle(app: &App, method: &str, username: &str) -> Result<Response, (u16, String)> {
    if method != "GET" {
        return Ok(Response {
            status: 405,
            body: json!({"_tag": crate::http_io::tag_for_status(405), "message": "method not allowed"}),
        });
    }
    Ok(Response {
        status: 200,
        body: app.models.catalogue_for_user(username),
    })
}
