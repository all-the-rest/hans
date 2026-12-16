//! Admin-only config reload endpoint (issue #97, Phase 1).
//!
//! `POST /api/admin/config/reload` triggers the fail-closed reload. Response,
//! audit row and owner event carry only a generation number, changed top-level
//! key names and a fixed outcome label — never config values, file content,
//! file paths or secrets. Invalid/restart-required reloads keep the last valid
//! snapshot; nothing is applied partially.

use crate::admin_providers::is_admin;
use crate::config_store::ReloadOutcome;
use crate::http::{json_response, App, HttpError};
use serde_json::json;
use std::net::TcpStream;

pub(crate) fn handle_reload(
    app: &App,
    stream: &mut TcpStream,
    method: &str,
    username: &str,
    cookie: Option<&str>,
    ip: Option<&str>,
) -> Result<(), HttpError> {
    if !is_admin(&app.config, username) {
        app.store
            .audit_best_effort(username, "config.reload", "forbidden", ip);
        return json_response(
            stream,
            403,
            &json!({"_tag": "ForbiddenError", "message": "admin role required"}),
            cookie,
        );
    }
    if method != "POST" {
        return json_response(
            stream,
            405,
            &json!({"_tag": "MethodNotAllowed", "message": "method not allowed"}),
            cookie,
        );
    }

    let outcome = app.reload_config();
    // Read after the reload: non-applied outcomes keep the current snapshot,
    // and a concurrent reload must not make the reported generation stale.
    let after = app.generation();
    let (generation, keys, label) = outcome.summary(after);
    let status = match &outcome {
        ReloadOutcome::Applied { .. } => 200,
        ReloadOutcome::RestartRequired { .. } => 409,
        ReloadOutcome::Invalid { .. } => 400,
    };
    let audit_detail = format!("{label}:gen={generation}:keys={}", keys.join(","));
    let mut body = json!({
        "generation": generation,
        "changedKeys": keys,
        "outcome": label,
    });
    if status != 200 {
        body["message"] = json!(outcome.detail());
    }
    app.store
        .audit_best_effort(username, "config.reload", &audit_detail, ip);
    app.events.publish(
        username,
        "config.reloaded",
        json!({
            "generation": generation,
            "changedKeys": body["changedKeys"].clone(),
            "outcome": label,
        }),
    );
    json_response(stream, status, &body, cookie)
}
