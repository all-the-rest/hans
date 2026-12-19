//! Admin-only runtime provider credential configuration (issue #60).
//!
//! - `PUT    /api/admin/providers/{modelId}/key`  `{"apiKey":"..."}`
//! - `DELETE /api/admin/providers/{modelId}/key`
//! - `GET    /api/admin/providers/status` (actively probes OpenCode, 2 s cap)
//!
//! Only the apiKey can be changed at runtime — kind/baseUrl/model changes
//! stay operator-file changes. The value is written through atomically to
//! the operator config file (0600) and applied live via the model registry,
//! so the next turn uses it without a restart. Key material is never
//! returned, logged, or audited (audit detail is the model id only).
//! Onboarding is API-key-only; there is no OAuth/device flow in Hans —
//! OpenChat hides the OAuth path when its backend is Hans.

use crate::config::Config;
use crate::db::now_ms;
use crate::http::{json_response, send_rate_limited, App, HttpError};
use serde_json::{json, Map, Value};
use std::io::Write;
use std::net::TcpStream;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

/// Shared lock serializing operator-config load->validate->write->apply
/// sequences (provider keys and MCP admin create/delete).
pub(crate) static CONFIG_WRITE_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn config_write_guard() -> MutexGuard<'static, ()> {
    CONFIG_WRITE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

const MAX_KEY_BYTES: usize = 4096;
const KEY_RATE_MAX: u32 = 10;
const KEY_RATE_WINDOW_MS: u64 = 60_000;

pub fn is_admin(config: &Config, username: &str) -> bool {
    config
        .active_user(username)
        .map(|user| user.role == "admin")
        .unwrap_or(false)
}

/// Strict PUT body: exactly `{"apiKey": "<non-empty, bounded, no controls>"}`.
pub fn validate_key_body(body: &Value) -> Result<String, String> {
    let object = body
        .as_object()
        .ok_or_else(|| "invalid apiKey".to_string())?;
    if object.len() != 1 {
        return Err("invalid apiKey".to_string());
    }
    let key = object
        .get("apiKey")
        .and_then(Value::as_str)
        .ok_or_else(|| "invalid apiKey".to_string())?;
    if key.is_empty() || key.len() > MAX_KEY_BYTES || key.chars().any(|c| c.is_control()) {
        return Err("invalid apiKey".to_string());
    }
    Ok(key.to_string())
}

/// Environment-managed provider keys (legacy `provider` block only; the
/// `providers`/`models` modes have no env overrides). Pure helper so tests
/// need no global environment mutation.
pub fn env_managed_root(root: &Value, env_present: impl Fn(&str) -> bool) -> bool {
    if !root.is_object() || root.get("provider").is_none() {
        return false;
    }
    [
        "HANS_API_KEY",
        "HANS_PROVIDER",
        "HANS_PROVIDER_BASE_URL",
        "HANS_PROVIDER_MODEL",
    ]
    .iter()
    .any(|name| env_present(name))
}

fn env_managed(root: &Value) -> bool {
    env_managed_root(root, |name| std::env::var_os(name).is_some())
}

/// Where a model's apiKey lives in the config file JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialTarget {
    /// Legacy root `"provider"` object.
    Legacy,
    /// `"providers": {"<name>": {...}}` (also covers `decision`).
    Named(String),
    /// Inline provider object at `models[index].provider`.
    Inline(usize),
}

pub fn credential_target(
    root: &Value,
    provider_name: &str,
    model_id: &str,
) -> Result<CredentialTarget, String> {
    if let Some(models) = root.get("models").and_then(Value::as_array) {
        for (index, entry) in models.iter().enumerate() {
            if entry.get("id").and_then(Value::as_str) == Some(model_id)
                && entry.get("provider").is_some_and(Value::is_object)
            {
                return Ok(CredentialTarget::Inline(index));
            }
        }
    }
    if root.get("provider").is_some_and(Value::is_object) {
        return Ok(CredentialTarget::Legacy);
    }
    if provider_name.is_empty() {
        return Err("provider configuration could not be updated".to_string());
    }
    Ok(CredentialTarget::Named(provider_name.to_string()))
}

fn target_object_mut<'a>(
    root: &'a mut Value,
    target: &CredentialTarget,
) -> Result<&'a mut Map<String, Value>, String> {
    let err = || "provider configuration could not be updated".to_string();
    match target {
        CredentialTarget::Legacy => root
            .get_mut("provider")
            .and_then(Value::as_object_mut)
            .ok_or_else(err),
        CredentialTarget::Named(name) => root
            .get_mut("providers")
            .and_then(Value::as_object_mut)
            .and_then(|providers| providers.get_mut(name))
            .and_then(Value::as_object_mut)
            .ok_or_else(err),
        CredentialTarget::Inline(index) => root
            .get_mut("models")
            .and_then(Value::as_array_mut)
            .and_then(|models| models.get_mut(*index))
            .and_then(|entry| entry.get_mut("provider"))
            .and_then(Value::as_object_mut)
            .ok_or_else(err),
    }
}

/// Set (`Some(key)`) or clear (`None` → explicit empty string, the valid
/// unconfigured marker) a target provider's apiKey in the parsed config.
pub fn apply_key_to_root(
    root: &mut Value,
    target: &CredentialTarget,
    key: Option<&str>,
) -> Result<(), String> {
    let object = target_object_mut(root, target)?;
    match key {
        Some(key) => {
            object.insert("apiKey".to_string(), Value::String(key.to_string()));
        }
        None => {
            object.insert("apiKey".to_string(), Value::String(String::new()));
        }
    }
    Ok(())
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Atomically replace `path` with pretty JSON at mode 0600. Errors are
/// fixed strings: no path, key, or io detail reaches the caller.
#[cfg(unix)]
pub fn write_config_atomic(path: &Path, root: &Value) -> Result<(), String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let text = format!(
        "{}\n",
        serde_json::to_string_pretty(root)
            .map_err(|_| "provider configuration could not be written".to_string())?
    );
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    for _ in 0..16 {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let unique = format!(
            ".hans.json.tmp.{}.{}",
            std::process::id(),
            (now_ms().max(0) as u64) * 1000 + n
        );
        let temp = dir.join(unique);
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err("provider configuration could not be written".to_string()),
        };
        let attempt = (|| -> Result<(), String> {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|_| "provider configuration could not be written".to_string())?;
            file.write_all(text.as_bytes())
                .map_err(|_| "provider configuration could not be written".to_string())?;
            file.sync_all()
                .map_err(|_| "provider configuration could not be written".to_string())?;
            drop(file);
            std::fs::rename(&temp, path)
                .map_err(|_| "provider configuration could not be written".to_string())?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|_| "provider configuration could not be written".to_string())?;
            Ok(())
        })();
        if attempt.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        return attempt;
    }
    Err("provider configuration could not be written".to_string())
}

#[cfg(not(unix))]
pub fn write_config_atomic(path: &Path, root: &Value) -> Result<(), String> {
    let text = format!(
        "{}\n",
        serde_json::to_string_pretty(root)
            .map_err(|_| "provider configuration could not be written".to_string())?
    );
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    for _ in 0..16 {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp = dir.join(format!(".hans.json.tmp.{}.{n}", std::process::id()));
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err("provider configuration could not be written".to_string()),
        };
        let attempt = (|| -> Result<(), String> {
            use std::io::Write;
            file.write_all(text.as_bytes())
                .map_err(|_| "provider configuration could not be written".to_string())?;
            file.sync_all()
                .map_err(|_| "provider configuration could not be written".to_string())?;
            drop(file);
            std::fs::rename(&temp, path)
                .map_err(|_| "provider configuration could not be written".to_string())
        })();
        if attempt.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        return attempt;
    }
    Err("provider configuration could not be written".to_string())
}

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

fn forbidden_admin(stream: &mut TcpStream, cookie: Option<&str>) -> Result<(), HttpError> {
    fixed(stream, 403, "ForbiddenError", "admin role required", cookie)
}

/// Dispatcher entry point: parses the PUT body, then delegates to `handle`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_request(
    app: &App,
    request: &crate::http::Request,
    stream: &mut TcpStream,
    username: &str,
    cookie: Option<&str>,
    ip: Option<&str>,
) -> Result<(), HttpError> {
    if !is_admin(&app.config, username) {
        return forbidden_admin(stream, cookie);
    }
    let body = if request.method == "PUT" {
        request.json()?
    } else {
        json!({})
    };
    handle(
        app,
        stream,
        &request.method,
        request.path.trim_end_matches('/'),
        username,
        cookie,
        ip,
        &body,
    )
}

/// Route handler for `/api/admin/providers...`. `path` is the trimmed request
/// path; `body` is the parsed JSON body for PUT (else ignored).
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle(
    app: &App,
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    username: &str,
    cookie: Option<&str>,
    ip: Option<&str>,
    body: &Value,
) -> Result<(), HttpError> {
    if !is_admin(&app.config, username) {
        return forbidden_admin(stream, cookie);
    }
    // Rate-limit key attempts (and the status probe, which actively
    // probes every OpenCode base URL) before any further work.
    if let Err(retry_after_ms) = app.limiter.check(
        &format!("provider_key:{username}"),
        KEY_RATE_MAX,
        KEY_RATE_WINDOW_MS,
        now_ms().max(0) as u64,
    ) {
        return send_rate_limited(stream, retry_after_ms, cookie);
    }

    if path == "/api/admin/providers/status" {
        if method != "GET" {
            return fixed(
                stream,
                405,
                "MethodNotAllowed",
                "method not allowed",
                cookie,
            );
        }
        let body = crate::provider_status::status_json(&app.models, None, true);
        return json_response(stream, 200, &body, cookie);
    }

    // /api/admin/providers/{modelId}/key
    let Some(rest) = path.strip_prefix("/api/admin/providers/") else {
        return fixed(stream, 404, "NotFoundError", "Not found", cookie);
    };
    let Some((raw_model, action)) = rest.split_once('/') else {
        return fixed(stream, 404, "NotFoundError", "Not found", cookie);
    };
    if action != "key" || matches!(method, "GET" | "POST" | "PATCH") {
        if action != "key" {
            return fixed(stream, 404, "NotFoundError", "Not found", cookie);
        }
        return fixed(
            stream,
            405,
            "MethodNotAllowed",
            "method not allowed",
            cookie,
        );
    }
    let Some(model_id) = crate::http_path::decode_segment(raw_model) else {
        return fixed(stream, 404, "NotFoundError", "Not found", cookie);
    };

    let new_key: Option<String> = if method == "PUT" {
        match validate_key_body(body) {
            Ok(key) => Some(key),
            Err(_) => return fixed(stream, 400, "BadRequest", "invalid apiKey", cookie),
        }
    } else if method == "DELETE" {
        None
    } else {
        return fixed(
            stream,
            405,
            "MethodNotAllowed",
            "method not allowed",
            cookie,
        );
    };

    if !app.models.contains(&model_id) {
        return fixed(stream, 404, "NotFoundError", "unknown model", cookie);
    }
    let _config_guard = config_write_guard();
    let Some(config_path) = app.config.config_path.clone() else {
        return fixed(
            stream,
            409,
            "Conflict",
            "runtime configuration is unavailable",
            cookie,
        );
    };
    let raw = match std::fs::read_to_string(&config_path) {
        Ok(raw) => raw,
        Err(_) => {
            return fixed(
                stream,
                500,
                "InternalError",
                "provider configuration could not be loaded",
                cookie,
            )
        }
    };
    let mut root: Value = match serde_json::from_str(&raw) {
        Ok(value) => value,
        Err(_) => {
            return fixed(
                stream,
                500,
                "InternalError",
                "provider configuration could not be loaded",
                cookie,
            )
        }
    };
    if env_managed(&root) {
        return fixed(
            stream,
            409,
            "Conflict",
            "provider key is managed by the environment",
            cookie,
        );
    }
    let provider_name = app.models.provider_name_for(&model_id).unwrap_or_default();
    let target = match credential_target(&root, &provider_name, &model_id) {
        Ok(target) => target,
        Err(_) => {
            return fixed(
                stream,
                500,
                "InternalError",
                "provider configuration could not be updated",
                cookie,
            )
        }
    };
    if apply_key_to_root(&mut root, &target, new_key.as_deref()).is_err() {
        return fixed(
            stream,
            500,
            "InternalError",
            "provider configuration could not be updated",
            cookie,
        );
    }
    if write_config_atomic(&config_path, &root).is_err() {
        return fixed(
            stream,
            500,
            "InternalError",
            "provider configuration could not be written",
            cookie,
        );
    }
    // Keep the reload diff baseline in sync with our own write (guard held).
    // Otherwise the next admin reload would see this key as an external
    // provider change and block hot reloads with a spurious restart-required.
    app.config_store.record_written(root.clone());
    // Live apply after the durable write succeeded: the next turn resolves
    // the model from the registry and uses the new provider immediately.
    match &new_key {
        Some(key) => {
            let _ = app.models.replace_key(&model_id, key.clone());
            app.store
                .audit_best_effort(username, "provider.key_set", &model_id, ip);
        }
        None => {
            app.models.clear_key(&model_id);
            app.store
                .audit_best_effort(username, "provider.key_clear", &model_id, ip);
        }
    }
    let mut response = crate::provider_status::model_status(&app.models, &model_id)
        .unwrap_or_else(|| json!({"id": model_id}));
    response["providers"] = crate::provider_status::status_json(&app.models, None, false);
    json_response(stream, 200, &response, cookie)
}
