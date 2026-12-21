//! Owner-only HTTP surface for browser frames, remote actions and control (#92).
//!
//! Every route first requires the authenticated session owner: foreign ids
//! and readable grantee/public recipients both answer `404` (existence must
//! not leak and the visible browser is owner-exclusive). Frame bytes come
//! only from the encrypted artifact store via Basic/cookie auth; no token is
//! accepted in a URL or header. Events, audit rows and errors carry ids and
//! statuses only — never page content, form values, URLs or credentials.

use crate::browser::actions::{parse_action, MAX_ACTION_ARGS_BYTES};
use crate::db::now_ms;
use crate::http::{json_response, send_rate_limited, App, HttpError};
use crate::http_io::{audit_rate_limited, response_headers, Request};
use crate::http_path::decode_segment;
use serde_json::{json, Value};
use std::io::Write;
use std::net::TcpStream;

type HandlerResult = Result<(), HttpError>;

const ERR_ATTACHMENT: &str = "browser attachment unavailable";
const ERR_ACTION: &str = "browser action failed";
const ERR_CONTROL: &str = "browser control is owner-only";
const ERR_PLAN: &str = "plan sessions cannot drive the browser";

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

fn conflict(stream: &mut TcpStream, cookie: Option<&str>, message: &str) -> HandlerResult {
    json_response(
        stream,
        409,
        &json!({"_tag": "ConflictError", "message": message}),
        cookie,
    )
}

fn method_not_allowed(stream: &mut TcpStream, cookie: Option<&str>) -> HandlerResult {
    json_response(stream, 405, &json!({"_tag": "MethodNotAllowed"}), cookie)
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-'))
}

/// All browser routes are owner-only and deliberately answer `404` for any
/// non-owner, including a readable grantee/public recipient.
fn owner_only(app: &App, session_id: &str, username: &str, public: bool, grants: bool) -> bool {
    app.store
        .get_readable_session(session_id, username, public, grants)
        .ok()
        .flatten()
        .is_some_and(|session| session.username == username)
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
    if !owner_only(app, session_id, username, public_allowed, grants_allowed) {
        return not_found(stream, cookie);
    }
    if let Err(retry_after_ms) = app.limiter.check(
        &format!("browser:{username}"),
        600,
        60_000,
        now_ms().max(0) as u64,
    ) {
        audit_rate_limited(app, &format!("browser:{username}"), username, "browser", ip);
        return send_rate_limited(stream, retry_after_ms, cookie);
    }
    if action == "browser/control" {
        return match request.method.as_str() {
            "GET" => json_response(
                stream,
                200,
                &app.browser_control.view(username, session_id).to_json(),
                cookie,
            ),
            "PATCH" => control_patch(app, stream, cookie, session_id, username, ip, request),
            _ => method_not_allowed(stream, cookie),
        };
    }
    if action == "browser/actions" {
        return match request.method.as_str() {
            "POST" => actions_post(app, stream, cookie, session_id, username, ip, request),
            _ => method_not_allowed(stream, cookie),
        };
    }
    if action == "browser/profile" {
        return match request.method.as_str() {
            // Owner deletion of the persistent per-user browser data (#105):
            // stops the one browser process and removes the shared profile.
            "DELETE" => {
                let session = app
                    .store
                    .get_session(session_id, username)
                    .ok()
                    .flatten()
                    .ok_or_else(|| HttpError::new(404, "Not found"))?;
                if session.agent == "plan" {
                    return json_response(
                        stream,
                        403,
                        &json!({"_tag": "ForbiddenError", "message": ERR_PLAN}),
                        cookie,
                    );
                }
                // Owner cleanup does not depend on the tree removal: a failed
                // deletion must not leave a stale Owner lease blocking agents
                // until its grace expires. Removing the control records first
                // also means a takeover that commits during the deletion is a
                // new owner intent, not something a later cleanup silently
                // discards.
                app.browser_control.remove_user(username);
                app.browser_frames.remove_user(username);
                let removal = app.browser.clear_owner_data(username);
                // After the drive-locked deletion: the artifact generation
                // rejects a frame captured before it, so nothing captured for
                // the deleted profile can survive here. A DELETE error is a
                // real cleanup failure, not "zero rows".
                let artifacts = app.browser_artifacts.remove_user(username);
                if removal.is_err() || artifacts.is_err() {
                    app.store
                        .audit_best_effort(username, "browser.profile", "delete-failed", ip);
                    return Err(HttpError::new(500, "browser data cleanup failed"));
                }
                app.store
                    .audit_best_effort(username, "browser.profile", "deleted", ip);
                json_response(stream, 200, &json!({"deleted": true}), cookie)
            }
            _ => method_not_allowed(stream, cookie),
        };
    }
    if action == "browser/signin" {
        return match request.method.as_str() {
            "POST" => signin_post(app, stream, cookie, session_id, username, ip, request),
            _ => method_not_allowed(stream, cookie),
        };
    }
    if action == "browser/stream-ticket" {
        return match request.method.as_str() {
            "POST" => stream_ticket_post(app, stream, cookie, session_id, username, request),
            _ => method_not_allowed(stream, cookie),
        };
    }
    if action == "browser/stream" {
        return match request.method.as_str() {
            "GET" => {
                crate::browser::stream::handle(app, stream, cookie, session_id, username, request)
            }
            _ => method_not_allowed(stream, cookie),
        };
    }
    let Some(raw_frame) = action.strip_prefix("browser/frames/") else {
        return not_found(stream, cookie);
    };
    if raw_frame.contains('/') || request.method != "GET" {
        return not_found(stream, cookie);
    }
    let Some(frame_id) = decode_segment(raw_frame).filter(|id| valid_id(id)) else {
        return not_found(stream, cookie);
    };
    frame_get(app, stream, cookie, session_id, username, &frame_id)
}

/// Owner-only credential handoff (#153). Values stay in memory: the strict
/// body is parsed here, driven through the whitelisted input actions and
/// never written to events, audit, logs or errors.
fn signin_post(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    ip: Option<&str>,
    request: &Request,
) -> HandlerResult {
    if request.body_len() > crate::browser::signin::MAX_SIGNIN_BODY_BYTES {
        return json_response(stream, 413, &json!({"_tag": "PayloadTooLarge"}), cookie);
    }
    if let Err(retry_after_ms) = app.limiter.check(
        &format!("browser-signin:{username}"),
        10,
        60_000,
        now_ms().max(0) as u64,
    ) {
        audit_rate_limited(
            app,
            &format!("browser-signin:{username}"),
            username,
            "browser",
            ip,
        );
        return send_rate_limited(stream, retry_after_ms, cookie);
    }
    let body = request.json()?;
    let signin = match crate::browser::signin::parse(&body) {
        Ok(signin) => signin,
        Err(message) => return bad_request(stream, cookie, &message),
    };
    let object = body.as_object().expect("parse validated an object");
    let Some(attachment_id) = object.get("attachmentID").and_then(Value::as_str) else {
        return bad_request(stream, cookie, "attachmentID must be a string");
    };
    let Some(tab_id) = object.get("tabID").and_then(Value::as_str) else {
        return bad_request(stream, cookie, "tabID must be a string");
    };
    if !valid_id(attachment_id) || !valid_id(tab_id) {
        return not_found(stream, cookie);
    }
    let session = app
        .store
        .get_session(session_id, username)
        .ok()
        .flatten()
        .ok_or_else(|| HttpError::new(404, "Not found"))?;
    if session.agent == "plan" {
        return json_response(
            stream,
            403,
            &json!({"_tag": "ForbiddenError", "message": ERR_PLAN}),
            cookie,
        );
    }
    let active = match app
        .attachments
        .require_attachment(username, session_id, "browser")
    {
        Ok(active) if active.id == attachment_id => active,
        _ => return conflict(stream, cookie, ERR_ATTACHMENT),
    };
    if active.role != crate::attachment::AttachmentRole::Controller {
        return conflict(stream, cookie, ERR_ATTACHMENT);
    }
    if app
        .browser_control
        .authorize_owner(username, session_id, attachment_id)
        .is_err()
    {
        return conflict(stream, cookie, ERR_CONTROL);
    }
    let agent = session.agent.clone();
    let outcome = crate::browser::signin::run(&signin, |action, args| {
        app.browser
            .owner_action(username, session_id, &agent, tab_id, action, args)
            .map(|_| ())
    });
    match outcome {
        Ok(()) => {
            app.store.audit_best_effort(
                username,
                "browser.signin",
                &format!("{session_id}:{attachment_id}:ok"),
                ip,
            );
            json_response(stream, 200, &json!({"ok": true}), cookie)
        }
        Err(_) => {
            app.store.audit_best_effort(
                username,
                "browser.signin",
                &format!("{session_id}:{attachment_id}:failed"),
                ip,
            );
            conflict(stream, cookie, ERR_ACTION)
        }
    }
}

/// Mint a single-use ticket for the live browser WebSocket (#149). The
/// attachment must be an active browser attachment of this owner/session;
/// the ticket is bound to it and is never accepted from a URL.
fn stream_ticket_post(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    request: &Request,
) -> HandlerResult {
    let body = request.json()?;
    let Some(object) = body.as_object() else {
        return bad_request(stream, cookie, "body must be a JSON object");
    };
    if let Some(key) = object.keys().find(|key| key.as_str() != "attachmentID") {
        return bad_request(stream, cookie, &format!("unknown field: {key}"));
    }
    let Some(attachment_id) = object.get("attachmentID").and_then(Value::as_str) else {
        return bad_request(stream, cookie, "attachmentID must be a string");
    };
    if !valid_id(attachment_id) {
        return not_found(stream, cookie);
    }
    let active = match app.attachments.require_owned_attachment(
        username,
        session_id,
        "browser",
        attachment_id,
    ) {
        Ok(active) => active,
        _ => return conflict(stream, cookie, ERR_ATTACHMENT),
    };
    if active.owner != username || active.session_id != session_id {
        return not_found(stream, cookie);
    }
    match app
        .browser_frames
        .stream_tickets()
        .mint(username, session_id, attachment_id)
    {
        Ok((ticket, expires_at)) => json_response(
            stream,
            200,
            &json!({
                "ticket": ticket,
                "expiresAt": expires_at,
                "attachmentID": attachment_id,
            }),
            cookie,
        ),
        Err(message) => conflict(stream, cookie, &message),
    }
}

fn frame_get(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    frame_id: &str,
) -> HandlerResult {
    let frame = app
        .browser_artifacts
        .get_frame(username, session_id, frame_id);
    // Missing, foreign, wrong-session, expired and undecryptable rows are
    // indistinguishable to the caller: one fixed 404.
    let Ok(Some((_, bytes))) = frame else {
        return not_found(stream, cookie);
    };
    // A client that reads frames is watching: refresh the attachments of
    // this key so the idle TTL does not reap them mid-stream.
    app.attachments
        .touch_surface(username, session_id, "browser");
    let headers = response_headers(200, "image/jpeg", bytes.len(), cookie);
    stream
        .write_all(headers.as_bytes())
        .and_then(|_| stream.write_all(&bytes))
        .map_err(|error| HttpError::new(500, error.to_string()))
}

fn actions_post(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    ip: Option<&str>,
    request: &Request,
) -> HandlerResult {
    // A `plan` session owner must not drive the visible browser. The agent
    // comes from the stored session, never from the request or a hardcoded
    // value, so the engine's `available()` plan gate cannot be bypassed.
    let session = app
        .store
        .get_session(session_id, username)
        .ok()
        .flatten()
        .ok_or_else(|| HttpError::new(404, "Not found"))?;
    if session.agent == "plan" {
        return json_response(
            stream,
            403,
            &json!({"_tag": "ForbiddenError", "message": ERR_PLAN}),
            cookie,
        );
    }
    if request.body_len() > 2 * MAX_ACTION_ARGS_BYTES {
        return json_response(
            stream,
            413,
            &json!({"_tag": "PayloadTooLarge", "message": "action body exceeds 8 KiB"}),
            cookie,
        );
    }
    let body = request.json()?;
    let Some(object) = body.as_object() else {
        return bad_request(stream, cookie, "body must be a JSON object");
    };
    if let Some(key) = object
        .keys()
        .find(|key| !matches!(key.as_str(), "attachmentID" | "action" | "tabID" | "args"))
    {
        return bad_request(stream, cookie, &format!("unknown field: {key}"));
    }
    let Some(attachment_id) = object.get("attachmentID").and_then(Value::as_str) else {
        return bad_request(stream, cookie, "attachmentID must be a string");
    };
    let Some(action) = object.get("action").and_then(Value::as_str) else {
        return bad_request(stream, cookie, "action must be a string");
    };
    let Some(tab_id) = object.get("tabID").and_then(Value::as_str) else {
        return bad_request(stream, cookie, "tabID must be a string");
    };
    let Some(args) = object.get("args") else {
        return bad_request(stream, cookie, "args is required");
    };
    if !valid_id(attachment_id) || !valid_id(tab_id) {
        return not_found(stream, cookie);
    }
    // Reject the verb/args before any engine/profile is touched. There is no
    // client path to `evaluate`, raw CDP, a URL or an oversized payload.
    if let Err(message) = parse_action(action, args) {
        return bad_request(stream, cookie, &message);
    }
    let active = match app
        .attachments
        .require_attachment(username, session_id, "browser")
    {
        Ok(active) if active.id == attachment_id => active,
        _ => return conflict(stream, cookie, ERR_ATTACHMENT),
    };
    if active.owner != username || active.session_id != session_id {
        return not_found(stream, cookie);
    }
    app.attachments
        .touch_attachment(username, session_id, "browser", attachment_id);
    if app
        .browser_control
        .authorize_owner(username, session_id, &active.id)
        .is_err()
    {
        return conflict(stream, cookie, ERR_ATTACHMENT);
    }
    if app
        .browser
        .owner_action(username, session_id, &session.agent, tab_id, action, args)
        .is_err()
    {
        app.store.audit_best_effort(
            username,
            "browser.action",
            &format!("{session_id}:{attachment_id}:{action}:failed"),
            ip,
        );
        return conflict(stream, cookie, ERR_ACTION);
    }
    app.store.audit_best_effort(
        username,
        "browser.action",
        &format!("{session_id}:{attachment_id}:{action}:ok"),
        ip,
    );
    json_response(
        stream,
        200,
        &json!({"ok": true, "attachmentID": attachment_id, "tabID": tab_id, "action": action}),
        cookie,
    )
}

fn control_patch(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    ip: Option<&str>,
    request: &Request,
) -> HandlerResult {
    if request.body_len() > MAX_ACTION_ARGS_BYTES {
        return json_response(
            stream,
            413,
            &json!({"_tag": "PayloadTooLarge", "message": "control body exceeds 4 KiB"}),
            cookie,
        );
    }
    let body = request.json()?;
    let Some(object) = body.as_object() else {
        return bad_request(stream, cookie, "body must be a JSON object");
    };
    if let Some(key) = object
        .keys()
        .find(|key| !matches!(key.as_str(), "control" | "release"))
    {
        return bad_request(stream, cookie, &format!("unknown field: {key}"));
    }
    if let Some(release) = object.get("release") {
        if !release.is_boolean() {
            return bad_request(stream, cookie, "release must be a boolean");
        }
    }
    let Some(control) = object.get("control").and_then(Value::as_str) else {
        return bad_request(stream, cookie, "control must be agent or owner");
    };
    let release = object
        .get("release")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !matches!(control, "agent" | "owner") {
        return bad_request(stream, cookie, "control must be agent or owner");
    }
    let session = app
        .store
        .get_session(session_id, username)
        .ok()
        .flatten()
        .ok_or_else(|| HttpError::new(404, "Not found"))?;
    if session.agent == "plan" {
        return json_response(
            stream,
            403,
            &json!({"_tag": "ForbiddenError", "message": ERR_CONTROL}),
            cookie,
        );
    }
    let view = if control == "agent" || release {
        app.browser_control.release(username, session_id)
    } else {
        let active = match app
            .attachments
            .require_attachment(username, session_id, "browser")
        {
            Ok(active) => active,
            Err(_) => return conflict(stream, cookie, ERR_ATTACHMENT),
        };
        match app
            .browser_control
            .takeover(username, session_id, &active.id, &session.agent)
        {
            Ok(view) => view,
            Err(_) => {
                return json_response(
                    stream,
                    403,
                    &json!({"_tag": "ForbiddenError", "message": ERR_CONTROL}),
                    cookie,
                )
            }
        }
    };
    if let Ok(active) = app
        .attachments
        .require_attachment(username, session_id, "browser")
    {
        app.attachments
            .touch_attachment(username, session_id, "browser", &active.id);
    }
    app.store.audit_best_effort(
        username,
        "browser.control",
        &format!("{session_id}:{control}"),
        ip,
    );
    json_response(stream, 200, &view.to_json(), cookie)
}
