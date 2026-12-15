//! HTTP cleanup surface for the global KV namespace (issue #67).
//! `http.rs` only dispatches here. Owner-scoped like functions: foreign
//! keys are indistinguishable from absent ones (fixed 404). Values are
//! never read, returned or audited — list shows metadata only.

use crate::http::App;
use crate::http_path::decode_segment;
use crate::kv_store::{validate_key, GLOBAL_NAMESPACE};
use serde_json::{json, Value};

fn not_found() -> Value {
    json!({"_tag": "NotFoundError", "message": "Not found"})
}

fn forbidden() -> Value {
    json!({"_tag": "ForbiddenError", "message": "storage is disabled"})
}

/// `GET /api/storage/global`, `DELETE /api/storage/global/:key`,
/// `POST /api/storage/global/purge` for the authenticated caller.
/// Disabled feature: fixed 403, consistent with functions/automations.
/// Delete answers `200 {"ok": true}`; purge answers `200 {"purged": n}`.
pub fn handle(
    app: &App,
    path: &str,
    method: &str,
    username: &str,
    ip: Option<&str>,
) -> (u16, Value) {
    if !app.config.storage.enabled {
        return (403, forbidden());
    }
    let rest = path
        .strip_prefix("/api/storage/global")
        .unwrap_or("")
        .trim_start_matches('/');
    if rest.is_empty() {
        return match method {
            "GET" => match app.store.kv_list_meta(username, GLOBAL_NAMESPACE) {
                Ok(items) => {
                    app.store.audit_best_effort(
                        username,
                        "storage.global.list",
                        GLOBAL_NAMESPACE,
                        ip,
                    );
                    (200, json!({"data": items}))
                }
                Err(_) => (
                    500,
                    json!({"_tag": "InternalError", "message": "storage unavailable"}),
                ),
            },
            _ => (404, not_found()),
        };
    }
    if rest == "purge" && method == "POST" {
        return match app.store.kv_purge(username, GLOBAL_NAMESPACE) {
            Ok(count) => {
                app.store.audit_best_effort(
                    username,
                    "storage.global.purge",
                    &format!("{GLOBAL_NAMESPACE}:{count}"),
                    ip,
                );
                (200, json!({"purged": count}))
            }
            Err(_) => (
                500,
                json!({"_tag": "InternalError", "message": "storage unavailable"}),
            ),
        };
    }
    if rest.contains('/') {
        return (404, not_found());
    }
    if method != "DELETE" {
        return (404, not_found());
    }
    let Some(key) = decode_segment(rest).filter(|key| !key.is_empty()) else {
        return (404, not_found());
    };
    if validate_key(&key).is_err() {
        return (
            400,
            json!({"_tag": "BadRequest", "message": "invalid storage key"}),
        );
    }
    match app.store.kv_delete(username, GLOBAL_NAMESPACE, &key) {
        Ok(true) => {
            app.store.audit_best_effort(
                username,
                "storage.global.delete",
                &format!("{GLOBAL_NAMESPACE}:{key}"),
                ip,
            );
            (200, json!({"ok": true}))
        }
        Ok(false) => (404, not_found()),
        Err(_) => (
            500,
            json!({"_tag": "InternalError", "message": "storage unavailable"}),
        ),
    }
}
