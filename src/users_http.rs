//! Admin user-provisioning HTTP surface (issue #131).
//!
//! - `GET    /api/admin/users`              list (sanitized)
//! - `POST   /api/admin/users`              create, idempotent by `externalId`
//! - `GET    /api/admin/users/{name}`       one user
//! - `PATCH  /api/admin/users/{name}`       rename/role/externalId/password/disabled
//! - `DELETE /api/admin/users/{name}`       remove account and cascade wipe
//! - `POST   /api/admin/users/{name}/disable|enable`  convenience toggles
//!
//! Admin-only like the other `/api/admin/*` routes; a non-admin always gets
//! `403`, an admin asking for an unknown user gets `404`. Bodies are strict
//! (unknown fields are `400`), responses never contain password hashes, and
//! audit rows carry only actor, action and target.

use crate::http::{json_response, App, HttpError};
use crate::http_io::Request;
use crate::users_admin::{
    create_user, delete_user, list_users, public_user, update_user, NewUser, UserAdminError,
    UserPatch,
};
use serde_json::{json, Value};
use std::net::TcpStream;

fn fixed(
    stream: &mut TcpStream,
    status: u16,
    tag: &str,
    message: &str,
    cookie: Option<&str>,
) -> Result<(), HttpError> {
    json_response(
        stream,
        status,
        &json!({"_tag": tag, "message": message}),
        cookie,
    )
}

fn failure(
    stream: &mut TcpStream,
    error: UserAdminError,
    cookie: Option<&str>,
) -> Result<(), HttpError> {
    let (status, tag, message) = error.reply();
    fixed(stream, status, tag, message, cookie)
}

fn bad_request(
    stream: &mut TcpStream,
    message: &str,
    cookie: Option<&str>,
) -> Result<(), HttpError> {
    fixed(stream, 400, "BadRequest", message, cookie)
}

fn method_not_allowed(stream: &mut TcpStream, cookie: Option<&str>) -> Result<(), HttpError> {
    fixed(
        stream,
        405,
        "MethodNotAllowed",
        "method not allowed",
        cookie,
    )
}

fn optional_string(value: &Value, key: &str, max: usize) -> Result<Option<String>, String> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if !text.is_empty() && text.len() <= max => {
            Ok(Some(text.clone()))
        }
        Some(_) => Err(format!("invalid {key}")),
    }
}

fn parse_new_user(body: &Value) -> Result<NewUser, String> {
    let object = body.as_object().ok_or("body must be an object")?;
    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "username" | "externalId" | "role" | "password" | "disabled"
        ) {
            return Err(format!("unknown field: {key}"));
        }
    }
    let username = body
        .get("username")
        .and_then(Value::as_str)
        .ok_or("username is required")?
        .to_string();
    let role = optional_string(body, "role", 64)?;
    let external_id = optional_string(body, "externalId", 128)?;
    let password = optional_string(body, "password", 4096)?;
    let disabled = match body.get("disabled") {
        None => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => return Err("disabled must be a boolean".to_string()),
    };
    Ok(NewUser {
        username,
        external_id,
        role,
        password,
        disabled,
    })
}

fn parse_patch(body: &Value) -> Result<UserPatch, String> {
    let object = body.as_object().ok_or("body must be an object")?;
    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "username" | "externalId" | "role" | "password" | "disabled"
        ) {
            return Err(format!("unknown field: {key}"));
        }
    }
    let mut patch = UserPatch {
        username: optional_string(body, "username", 64)?,
        role: optional_string(body, "role", 64)?,
        password: optional_string(body, "password", 4096)?,
        ..UserPatch::default()
    };
    if let Some(value) = body.get("externalId") {
        patch.external_id = Some(match value {
            Value::Null => None,
            Value::String(text) if text.len() <= 128 => Some(text.clone()),
            _ => return Err("invalid externalId".to_string()),
        });
    }
    if let Some(value) = body.get("disabled") {
        patch.disabled = Some(value.as_bool().ok_or("disabled must be a boolean")?);
    }
    Ok(patch)
}

fn create(
    app: &App,
    request: &Request,
    stream: &mut TcpStream,
    actor: &str,
    cookie: Option<&str>,
    ip: Option<&str>,
) -> Result<(), HttpError> {
    let body = request.json()?;
    let input = match parse_new_user(&body) {
        Ok(input) => input,
        Err(message) => return bad_request(stream, &message, cookie),
    };
    // Remember the requested shape: an idempotent retry returns the existing
    // account, and the caller deserves to see which requested fields differ
    // instead of silently believing everything matched. `disabled` counts
    // only when the body actually set it - the parser defaults an omitted
    // field to `false`, which must not read as "requested enabled".
    let requested = (
        input.username.clone(),
        input.role.clone(),
        body.get("disabled").map(|_| input.disabled),
    );
    match create_user(app, actor, input, ip) {
        Ok((user, created)) => {
            let status = if created { 201 } else { 200 };
            let mut payload = json!({"user": public_user(&user), "created": created});
            if !created {
                let mut mismatch = Vec::new();
                if requested.0 != user.username {
                    mismatch.push("username");
                }
                if requested.1.as_deref().is_some_and(|role| role != user.role) {
                    mismatch.push("role");
                }
                if requested
                    .2
                    .is_some_and(|disabled| disabled != user.disabled)
                {
                    mismatch.push("disabled");
                }
                payload["mismatch"] = json!(mismatch);
            }
            json_response(stream, status, &payload, cookie)
        }
        Err(error) => failure(stream, error, cookie),
    }
}

fn patch(
    app: &App,
    request: &Request,
    stream: &mut TcpStream,
    actor: &str,
    target: &str,
    cookie: Option<&str>,
    ip: Option<&str>,
) -> Result<(), HttpError> {
    let body = request.json()?;
    let patch = match parse_patch(&body) {
        Ok(patch) => patch,
        Err(message) => return bad_request(stream, &message, cookie),
    };
    match update_user(app, actor, target, patch, ip) {
        Ok(user) => json_response(stream, 200, &json!({"user": public_user(&user)}), cookie),
        Err(error) => failure(stream, error, cookie),
    }
}

fn toggle(
    app: &App,
    stream: &mut TcpStream,
    actor: &str,
    target: &str,
    disabled: bool,
    cookie: Option<&str>,
    ip: Option<&str>,
) -> Result<(), HttpError> {
    let patch = UserPatch {
        disabled: Some(disabled),
        ..UserPatch::default()
    };
    match update_user(app, actor, target, patch, ip) {
        Ok(user) => json_response(stream, 200, &json!({"user": public_user(&user)}), cookie),
        Err(error) => failure(stream, error, cookie),
    }
}

fn item(
    app: &App,
    request: &Request,
    stream: &mut TcpStream,
    actor: &str,
    rest: &str,
    cookie: Option<&str>,
    ip: Option<&str>,
) -> Result<(), HttpError> {
    let (raw_name, action) = match rest.split_once('/') {
        Some((name, action)) => (name, Some(action)),
        None => (rest, None),
    };
    let Some(target) = crate::http_path::decode_segment(raw_name) else {
        return fixed(stream, 404, "NotFoundError", "Not found", cookie);
    };
    match (request.method.as_str(), action) {
        ("GET", None) => match app.config.user(&target) {
            Some(user) => json_response(stream, 200, &json!({"user": public_user(&user)}), cookie),
            None => fixed(stream, 404, "NotFoundError", "Not found", cookie),
        },
        ("PATCH", None) => patch(app, request, stream, actor, &target, cookie, ip),
        ("DELETE", None) => match delete_user(app, actor, &target, ip) {
            Ok(()) => json_response(
                stream,
                200,
                &json!({"deleted": true, "username": target}),
                cookie,
            ),
            Err(error) => failure(stream, error, cookie),
        },
        ("POST", Some("disable")) => toggle(app, stream, actor, &target, true, cookie, ip),
        ("POST", Some("enable")) => toggle(app, stream, actor, &target, false, cookie, ip),
        (_, Some(_)) => fixed(stream, 404, "NotFoundError", "Not found", cookie),
        _ => method_not_allowed(stream, cookie),
    }
}

pub(crate) fn handle_request(
    app: &App,
    request: &Request,
    stream: &mut TcpStream,
    username: &str,
    cookie: Option<&str>,
    ip: Option<&str>,
) -> Result<(), HttpError> {
    if !crate::admin_providers::is_admin(&app.config, username) {
        return fixed(stream, 403, "ForbiddenError", "admin role required", cookie);
    }
    let path = request.path.trim_end_matches('/');
    let rest = path
        .strip_prefix("/api/admin/users")
        .unwrap_or(path)
        .trim_start_matches('/');
    if rest.is_empty() {
        return match request.method.as_str() {
            "GET" => json_response(stream, 200, &list_users(app), cookie),
            "POST" => create(app, request, stream, username, cookie, ip),
            _ => method_not_allowed(stream, cookie),
        };
    }
    item(app, request, stream, username, rest, cookie, ip)
}
