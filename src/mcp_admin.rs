//! Admin runtime configuration of MCP servers (#62): create / test /
//! reconnect / delete for HTTP (`url`) servers.
//!
//! Only users with the `admin` role may use these routes (every mutation
//! answers non-admins `403` before any name lookup; unknown names answer
//! `404`). Creation validates fail-closed, writes the server — including
//! its credential, accepted exactly once — atomically into the 0600
//! operator config (`mcp.servers`, marked `"managedBy": "api"`, plus a
//! `general` agent allowlist entry) and registers it runtime-disabled in
//! the MCP manager. Credentials are never echoed, logged or audited
//! (audit detail is the server name only). Stdio servers stay
//! operator-file-only: spawning a process from an HTTP request body would
//! be a remote code-execution surface, so `transport: "stdio"` is a fixed
//! `400`. Operator-file servers are read-only here: delete answers `409`.

use crate::admin_providers::write_config_atomic;
use crate::config::{
    valid_header_name, valid_mcp_server_name, validate_config, McpAuthConfig, McpServerConfig,
};
use crate::http::App;
use crate::mcp_config_write::{apply_create_to_root, apply_delete_to_root, DeleteOutcome};
use serde_json::{json, Value};
use std::collections::BTreeMap;

// Split to keep this file inside the ratchet paydown target; the parent
// re-exports the same paths callers already use.
#[path = "mcp_admin_url.rs"]
mod url_rules;
pub(crate) use url_rules::valid_create_url;

#[path = "mcp_admin_routes.rs"]
mod routes;
pub(crate) use routes::try_handle;

/// Audit actions of the operator MCP write paths. Shared with the proposal
/// apply path (#93) so a confirmed proposal writes exactly the same row as
/// the direct admin route instead of duplicating the literal.
pub(crate) const AUDIT_CREATE: &str = "mcp.server.create";
pub(crate) const AUDIT_DELETE: &str = "mcp.server.delete";

/// One validated write outcome shared by the admin HTTP routes and the
/// proposal apply path (#93): both must go through the SAME load -> validate
/// -> atomic write sequence. Variants map to the fixed responses the #62
/// routes already sent, so extracting the core changed no behaviour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdminWriteError {
    Conflict(&'static str),
    Unavailable,
    Load,
    Invalid,
    Write,
}

impl AdminWriteError {
    /// `(status, tag, fixed message)` - never a path, value or credential.
    pub(crate) fn reply(self) -> (u16, &'static str, &'static str) {
        match self {
            Self::Conflict(message) => (409, "Conflict", message),
            Self::Unavailable => (409, "Conflict", "runtime configuration is unavailable"),
            Self::Load => (
                500,
                "InternalError",
                "mcp configuration could not be loaded",
            ),
            Self::Invalid => (
                500,
                "InternalError",
                "mcp configuration could not be updated",
            ),
            Self::Write => (
                500,
                "InternalError",
                "mcp configuration could not be written",
            ),
        }
    }
}

/// Read the operator config root from disk. Callers that mutate it hold
/// `CONFIG_WRITE_LOCK` across load -> validate -> write.
pub(crate) fn load_root_value(config: &crate::config::Config) -> Result<Value, AdminWriteError> {
    let Some(path) = config.config_path.clone() else {
        return Err(AdminWriteError::Unavailable);
    };
    let raw = std::fs::read_to_string(&path).map_err(|_| AdminWriteError::Load)?;
    serde_json::from_str(&raw).map_err(|_| AdminWriteError::Load)
}

/// Fully validate a mutated root and atomically replace the 0600 operator
/// config. The caller holds `CONFIG_WRITE_LOCK`.
pub(crate) fn write_root_value(
    config: &crate::config::Config,
    config_store: &crate::config_store::ConfigStore,
    root: &Value,
) -> Result<(), AdminWriteError> {
    let Some(path) = config.config_path.clone() else {
        return Err(AdminWriteError::Unavailable);
    };
    // The mutated root must pass the full config parser before it is
    // written, guaranteeing the restart/round-trip invariant.
    if validate_config(root, "mcp-admin-write").is_err() {
        return Err(AdminWriteError::Invalid);
    }
    if write_config_atomic(&path, root).is_err() {
        return Err(AdminWriteError::Write);
    }
    // This path holds CONFIG_WRITE_LOCK; record our own write as the new
    // diff baseline so a later reload does not re-apply/restart our change.
    config_store.record_written(root.clone());
    Ok(())
}

/// A validated create request. `auth` is `none` unless a credential was
/// supplied; the value is carried only to the config write below.
pub(crate) struct NewServer {
    pub(crate) name: String,
    pub(crate) description: Option<String>,
    pub(crate) url: String,
    pub(crate) auth: McpAuthConfig,
}

pub(crate) fn validate_create_body(body: &Value) -> Result<NewServer, &'static str> {
    let object = body.as_object().ok_or("invalid MCP server")?;
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "name" | "description" | "transport" | "url" | "auth"
        )
    }) {
        return Err("invalid MCP server");
    }
    let name = object
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| name.len() <= 64 && valid_mcp_server_name(name))
        .ok_or("invalid server name")?
        .to_string();
    let description = match object.get("description") {
        None | Some(Value::Null) => None,
        Some(Value::String(value))
            if value.chars().count() <= 512 && !value.chars().any(char::is_control) =>
        {
            Some(value.clone())
        }
        Some(_) => return Err("invalid description"),
    };
    match object.get("transport").and_then(Value::as_str) {
        Some("url") => {}
        Some("stdio") => return Err("stdio MCP servers cannot be created over HTTP"),
        _ => return Err("invalid transport"),
    }
    let url = object
        .get("url")
        .and_then(Value::as_str)
        .filter(|url| valid_create_url(url))
        .ok_or("invalid server url")?
        .to_string();
    let auth = validate_auth(object.get("auth"))?;
    Ok(NewServer {
        name,
        description,
        url,
        auth,
    })
}

fn validate_auth(raw: Option<&Value>) -> Result<McpAuthConfig, &'static str> {
    let none = || McpAuthConfig {
        kind: "none".to_string(),
        name: None,
        value: None,
    };
    let Some(raw) = raw.filter(|value| !value.is_null()) else {
        return Ok(none());
    };
    let object = raw.as_object().ok_or("invalid auth")?;
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "kind" | "name" | "value"))
    {
        return Err("invalid auth");
    }
    let kind = object
        .get("kind")
        .and_then(Value::as_str)
        .filter(|kind| matches!(*kind, "none" | "header" | "bearer"))
        .ok_or("invalid auth")?
        .to_string();
    let present = |key: &str| object.get(key).filter(|value| !value.is_null());
    if kind == "none" {
        if present("value").is_some() || present("name").is_some() {
            return Err("invalid auth");
        }
        return Ok(none());
    }
    let value = present("value")
        .and_then(Value::as_str)
        .filter(|value| {
            !value.is_empty() && value.len() <= 4096 && !value.chars().any(char::is_control)
        })
        .ok_or("invalid auth")?
        .to_string();
    let name = if kind == "header" {
        match present("name") {
            None => None,
            Some(Value::String(value)) if valid_header_name(value) => Some(value.clone()),
            Some(_) => return Err("invalid auth"),
        }
    } else if present("name").is_some() {
        return Err("invalid auth");
    } else {
        None
    };
    Ok(McpAuthConfig {
        kind,
        name,
        value: Some(value),
    })
}

/// Complete the cross-store invariants shared by every path that creates an
/// API-managed operator server: the bidirectional user-name reservation, the
/// policy seed and the runtime registration. `persist` runs after the seed and
/// before the registration - the normal create writes the config there, the
/// crash-retry convergence has nothing left to persist. An existing runtime
/// registration is left alone, so a retry is idempotent.
pub(crate) fn ensure_created_server<F>(
    app: &App,
    server: &NewServer,
    persist: F,
) -> Result<(), AdminWriteError>
where
    F: FnOnce() -> Result<(), AdminWriteError>,
{
    // The reservation is bidirectional. A name held by ANY user's server is
    // an operator-name conflict too; the response is the same fixed 409 for
    // every owner, so no existence (or owner) leaks.
    match crate::user_mcp_store::exists_any_owner(&app.store, &server.name) {
        Ok(true) => return Err(AdminWriteError::Conflict("MCP server already exists")),
        Ok(false) => {}
        Err(_) => return Err(AdminWriteError::Invalid),
    }
    // Seed policy state before persisting/registering so the first sync
    // is pending-review, not bootstrap; on failure abort with neither
    // the config file nor the runtime touched. A row this call created is
    // removed again when the persist fails, so a failed create leaves no
    // inert operator-owned policy row behind (an existing row is kept: it
    // may belong to an earlier partial attempt that is about to converge).
    let owner = crate::mcp_policy_store::operator_owner(&app.config);
    // One atomic check-and-insert: the row count decides whether *this* call
    // seeded it, so a failed persist deletes only its own seed.
    let seeded = match crate::mcp_policy_store::ensure_server_row(&app.store, &server.name, &owner)
    {
        Ok(inserted) => inserted,
        Err(_) => return Err(AdminWriteError::Invalid),
    };
    if let Err(error) = persist() {
        if seeded {
            let _ = crate::mcp_policy_store::delete_server(&app.store, &server.name);
        }
        return Err(error);
    }
    if app.mcp.server_config(&server.name).is_none() {
        app.mcp
            .add_server(manager_config(server), &["general"])
            .map_err(|_| AdminWriteError::Invalid)?;
    }
    Ok(())
}

/// Create one API-managed operator server. The caller holds
/// `CONFIG_WRITE_LOCK`; on success the operator config, the policy seed and
/// the runtime registration are updated exactly like the #62 route.
pub(crate) fn create_server_locked(app: &App, server: &NewServer) -> Result<(), AdminWriteError> {
    if app.mcp.server_config(&server.name).is_some() {
        return Err(AdminWriteError::Conflict("MCP server already exists"));
    }
    ensure_created_server(app, server, || {
        let mut root = load_root_value(&app.config)?;
        if apply_create_to_root(&mut root, entry_value(server)).is_err() {
            return Err(AdminWriteError::Invalid);
        }
        write_root_value(&app.config, &app.config_store, &root)
    })
}

/// Remove one API-managed operator server and its runtime registration.
/// The caller holds `CONFIG_WRITE_LOCK` and already checked that the runtime
/// knows the name (the #62 route answers `404` otherwise).
pub(crate) fn delete_server_locked(app: &App, name: &str) -> Result<(), AdminWriteError> {
    let mut root = load_root_value(&app.config)?;
    match apply_delete_to_root(&mut root, name) {
        Err(_) => return Err(AdminWriteError::Invalid),
        Ok(DeleteOutcome::NotFound) => return Err(AdminWriteError::Invalid),
        Ok(DeleteOutcome::OperatorManaged) => {
            return Err(AdminWriteError::Conflict("server is operator-managed"))
        }
        Ok(DeleteOutcome::Removed) => {}
    }
    // Policy state first: on failure abort with config intact.
    if crate::mcp_policy_store::delete_server(&app.store, name).is_err() {
        return Err(AdminWriteError::Invalid);
    }
    // Config write failed after the policy delete succeeded: re-seed a bare
    // server row (best-effort) so the still configured server's next sync is
    // pending-review instead of bootstrap-approving its tools.
    let reseed_bare_row = |app: &App| {
        let owner = crate::mcp_policy_store::operator_owner(&app.config);
        for _ in 0..10 {
            let _ = crate::mcp_policy_store::ensure_server_row(&app.store, name, &owner);
            if crate::mcp_policy_store::server_row_exists(&app.store, name) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    };
    if let Err(error) = write_root_value(&app.config, &app.config_store, &root) {
        reseed_bare_row(app);
        return Err(error);
    }
    app.mcp.remove_server(name);
    Ok(())
}

pub(crate) fn entry_value(server: &NewServer) -> Value {
    let mut entry = json!({
        "name": server.name,
        "url": server.url,
        "managedBy": "api",
    });
    if let Some(description) = &server.description {
        entry["description"] = json!(description);
    }
    if server.auth.kind != "none" {
        let mut auth = json!({"kind": server.auth.kind});
        if let Some(name) = &server.auth.name {
            auth["name"] = json!(name);
        }
        if let Some(value) = &server.auth.value {
            auth["value"] = json!(value);
        }
        entry["auth"] = auth;
    }
    entry
}

pub(crate) fn manager_config(server: &NewServer) -> McpServerConfig {
    McpServerConfig {
        name: server.name.clone(),
        command: None,
        args: Vec::new(),
        env: BTreeMap::new(),
        url: Some(server.url.clone()),
        permission: None,
        description: server.description.clone(),
        managed_by: Some("api".to_string()),
        auth: (server.auth.kind != "none").then(|| server.auth.clone()),
        principal_secret: None,
        idle_ttl_seconds: None,
        sandbox: false,
        sandbox_env: Vec::new(),
        sandbox_allow_network: false,
        hardened_egress: false,
    }
}
