//! User provisioning core for the admin API (issue #131).
//!
//! The operator config file stays the durable user store; every mutation is
//! validated as a whole document and written atomically under the shared
//! `CONFIG_WRITE_LOCK`, then mirrored into the live [`crate::user_directory`]
//! so authentication and permissions change on the very next request.
//! Owner decisions 2026-12-19: `externalId` is the idempotency key (an
//! existing id returns that user), delete always cascades (account removal
//! first, then the wipe), disable keeps data but fails every authentication
//! path and stops background work, and implicit SSO creation is off unless
//! `sso.autoCreateUsers` is true.
//!
//! Name reuse is never silent: create/rename refuse a name with residual
//! owner state (DB rows, workspace, sandbox binding), and rename additionally
//! refuses an identity that still owns data because the data would stay
//! behind under the old name. Delete is the only way to release a name, and
//! the name stays reserved (see [`DeletingUsers`]) until its cleanup finished.

use crate::admin_providers::config_write_guard;
use crate::auth::hash_password;
use crate::config::{valid_external_id, valid_username, User};
use crate::http::App;
use serde_json::{json, Map, Value};

#[path = "users_admin_create.rs"]
mod create;
#[path = "users_admin_delete.rs"]
mod delete;
#[path = "users_admin_reservation.rs"]
mod reservation;
#[path = "users_admin_update.rs"]
mod update;

pub use create::{create_user, provision_sso_user};
pub use delete::delete_user;
pub use reservation::{DeletingGuard, DeletingUsers};
pub use update::update_user;

/// One user as returned by the API: never a password hash or other secret.
pub fn public_user(user: &User) -> Value {
    json!({
        "username": user.username,
        "role": user.role,
        "externalId": user.external_id,
        "disabled": user.disabled,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserAdminError {
    Unavailable,
    NotFound,
    Conflict(&'static str),
    Invalid(&'static str),
    Internal,
}

impl UserAdminError {
    /// Fixed `(status, tag, message)` reply: no paths, ids or values.
    pub fn reply(self) -> (u16, &'static str, &'static str) {
        match self {
            Self::Unavailable => (409, "Conflict", "runtime configuration is unavailable"),
            Self::NotFound => (404, "NotFoundError", "Not found"),
            Self::Conflict(message) => (409, "Conflict", message),
            Self::Invalid(message) => (400, "BadRequest", message),
            Self::Internal => (
                500,
                "InternalError",
                "user configuration could not be updated",
            ),
        }
    }
}

#[derive(Clone, Default)]
pub struct NewUser {
    pub username: String,
    pub external_id: Option<String>,
    pub role: Option<String>,
    pub password: Option<String>,
    pub disabled: bool,
}

impl std::fmt::Debug for NewUser {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NewUser")
            .field("username", &self.username)
            .field("external_id", &self.external_id)
            .field("role", &self.role)
            .field("password", &self.password.as_deref().map(|_| "<redacted>"))
            .field("disabled", &self.disabled)
            .finish()
    }
}

#[derive(Clone, Default)]
pub struct UserPatch {
    pub username: Option<String>,
    pub external_id: Option<Option<String>>,
    pub role: Option<String>,
    pub password: Option<String>,
    pub disabled: Option<bool>,
}

impl std::fmt::Debug for UserPatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UserPatch")
            .field("username", &self.username)
            .field("external_id", &self.external_id)
            .field("role", &self.role)
            .field("password", &self.password.as_deref().map(|_| "<redacted>"))
            .field("disabled", &self.disabled)
            .finish()
    }
}

impl UserPatch {
    pub fn is_empty(&self) -> bool {
        self.username.is_none()
            && self.external_id.is_none()
            && self.role.is_none()
            && self.password.is_none()
            && self.disabled.is_none()
    }
}

fn random_password_hash() -> Result<String, UserAdminError> {
    hash_password(&crate::auth::hash_command_password()).map_err(|_| UserAdminError::Internal)
}

/// Mirror a validated user list into every live config handle that callers
/// may hold: the router/agent startup config and the reload snapshot.
pub(crate) fn sync_directory(app: &App, users: &[User]) {
    app.config.runtime_users.replace(users);
    app.config_store
        .current()
        .config
        .runtime_users
        .replace(users);
}

fn users_array(root: &mut Value) -> Result<&mut Vec<Value>, UserAdminError> {
    root.get_mut("users")
        .and_then(Value::as_array_mut)
        .ok_or(UserAdminError::Internal)
}

fn user_entry(user: &User) -> Value {
    let mut entry = Map::new();
    entry.insert("username".to_string(), json!(user.username));
    entry.insert("passwordHash".to_string(), json!(user.password_hash));
    entry.insert("role".to_string(), json!(user.role));
    if let Some(external) = &user.external_id {
        entry.insert("externalId".to_string(), json!(external));
    }
    if user.disabled {
        entry.insert("disabled".to_string(), json!(true));
    }
    Value::Object(entry)
}

fn entry_for<'a>(
    root: &'a mut Value,
    username: &str,
) -> Result<&'a mut Map<String, Value>, UserAdminError> {
    users_array(root)?
        .iter_mut()
        .filter_map(Value::as_object_mut)
        .find(|entry| entry.get("username").and_then(Value::as_str) == Some(username))
        .ok_or(UserAdminError::NotFound)
}

fn load_root(app: &App) -> Result<Value, UserAdminError> {
    crate::mcp_admin::load_root_value(&app.config).map_err(|error| match error {
        crate::mcp_admin::AdminWriteError::Unavailable => UserAdminError::Unavailable,
        _ => UserAdminError::Internal,
    })
}

/// Refuse one name that is not live yet but is being deleted or still owns
/// data. The single implementation behind every provisioning path.
fn check_new_username(app: &App, username: &str) -> Result<(), UserAdminError> {
    if app.deleting.contains(username) {
        return Err(UserAdminError::Conflict("user is being deleted"));
    }
    if has_residual(app, username)? {
        return Err(UserAdminError::Conflict(
            "username still has data from a previous account",
        ));
    }
    Ok(())
}

/// Central guard for every user document (commit and reload): a name that is
/// not live yet must be clean. Without it an unrelated update could load a
/// file that a reload rejected and commit it wholesale, resurrecting a name
/// whose delete is still running.
pub(crate) fn check_new_users(app: &App, users: &[User]) -> Result<(), UserAdminError> {
    let live = app.config.user_list();
    for user in users {
        if live.iter().any(|old| old.username == user.username) {
            continue;
        }
        check_new_username(app, &user.username)?;
    }
    Ok(())
}

/// Validate the whole document, guard every newly introduced name, persist it
/// atomically and publish the parsed user list. The caller holds
/// `CONFIG_WRITE_LOCK`.
fn commit(app: &App, root: Value) -> Result<Vec<User>, UserAdminError> {
    let parsed = crate::config::validate_config(&root, "user-admin")
        .map_err(|_| UserAdminError::Internal)?;
    check_new_users(app, &parsed.user_list())?;
    crate::mcp_admin::write_root_value(&app.config, &app.config_store, &root).map_err(|error| {
        match error {
            crate::mcp_admin::AdminWriteError::Unavailable => UserAdminError::Unavailable,
            crate::mcp_admin::AdminWriteError::Conflict(message) => {
                UserAdminError::Conflict(message)
            }
            crate::mcp_admin::AdminWriteError::Invalid => UserAdminError::Internal,
            crate::mcp_admin::AdminWriteError::Load => UserAdminError::Internal,
            crate::mcp_admin::AdminWriteError::Write => UserAdminError::Internal,
        }
    })?;
    sync_directory(app, &parsed.initial_users);
    Ok(parsed.user_list())
}

/// Point the live per-tool policy attach at the current operator owner. Runs
/// after every mutation that can change the first enabled admin (delete,
/// rename, disable, enable).
pub(crate) fn refresh_operator_owner(app: &App) {
    let owner = crate::mcp_policy_store::operator_owner(&app.config);
    app.mcp.set_tool_policy(app.store.clone(), owner);
}

/// Pause every active automation of an owner. A disabled account must not
/// keep running shell/prompt actions in the background; a deleted one must
/// not write rows after the wipe. Failures are reported, never swallowed.
fn pause_automations(app: &App, username: &str) -> Result<(), UserAdminError> {
    let rows = app
        .store
        .list_automations(username)
        .map_err(|_| UserAdminError::Internal)?;
    for row in rows.iter().filter(|row| row.status == "active") {
        app.store
            .set_automation_status(&row.id, username, "paused")
            .map_err(|_| UserAdminError::Internal)?;
    }
    Ok(())
}

/// Drop every owner-keyed in-memory registry entry on delete. Without this a
/// re-created name could replay the old identity's events, jobs, attachments
/// or MCP proposals, and inherit its rate-limit exhaustion.
pub(crate) fn purge_runtime_state(app: &App, username: &str) {
    app.events.remove_owner(username);
    app.jobs.remove_owner(username);
    app.attachments.remove_owner(username);
    app.agent.mcp_proposals().remove_owner(username);
    app.limiter.remove_owner(username);
}

fn admin_count(users: &[User], excluding: &str) -> usize {
    users
        .iter()
        .filter(|user| user.username != excluding && user.role == "admin" && !user.disabled)
        .count()
}

fn role_exists(app: &App, role: &str) -> bool {
    app.config.permissions.contains_key(role)
}

fn check_external_id_free(app: &App, external: &str, except: &str) -> Result<(), UserAdminError> {
    if !valid_external_id(external) {
        return Err(UserAdminError::Invalid("invalid externalId"));
    }
    match app.config.user_by_external_id(external) {
        Some(user) if user.username != except => {
            Err(UserAdminError::Conflict("externalId is already in use"))
        }
        _ => Ok(()),
    }
}

/// Whether a name still has owner state behind it. Reusing such a name would
/// hand the old owner's rows/workspace (and the name-derived DEK) to the new
/// account.
fn has_residual(app: &App, username: &str) -> Result<bool, UserAdminError> {
    crate::user_wipe::residual_state(&app.store, username, &app.config.sandbox.data_dir)
        .map_err(|_| UserAdminError::Internal)
}

/// Whether any name-bound `allowedUsers` list in the document (sharing,
/// models, providers, decision provider) still names `name`.
fn references_allowlist(value: &Value, name: &str) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, child)| {
            if key == "allowedUsers" {
                child
                    .as_array()
                    .is_some_and(|items| items.iter().any(|item| item.as_str() == Some(name)))
            } else {
                references_allowlist(child, name)
            }
        }),
        Value::Array(items) => items.iter().any(|item| references_allowlist(item, name)),
        _ => false,
    }
}

/// Whether removing `name` from an `allowedUsers` list would empty it. For a
/// provider/model an empty list means *unrestricted*, so deleting the last
/// allowed user would silently grant the model to everyone.
fn would_widen_allowlist(list: &Value, name: &str) -> bool {
    list.as_array().is_some_and(|items| {
        !items.is_empty() && items.iter().all(|item| item.as_str() == Some(name))
    })
}

/// Whether stripping `name` would widen a provider/model allowlist somewhere
/// in this subtree. Only lists under `providers`, `models` or the legacy root
/// `provider` block are restrictions: an empty `sharing.allowedUsers` grants
/// nothing.
fn widens_allowlist(value: &Value, name: &str, restricted: bool) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, child)| {
            if key == "allowedUsers" {
                restricted && would_widen_allowlist(child, name)
            } else {
                widens_allowlist(
                    child,
                    name,
                    restricted || key == "providers" || key == "models" || key == "provider",
                )
            }
        }),
        Value::Array(items) => items
            .iter()
            .any(|item| widens_allowlist(item, name, restricted)),
        _ => false,
    }
}

/// Remove `name` from every `allowedUsers` list so a delete leaves a valid
/// document instead of failing on an unknown-user reference.
fn strip_allowlist_reference(value: &mut Value, name: &str) {
    match value {
        Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                if key == "allowedUsers" {
                    if let Some(items) = child.as_array_mut() {
                        items.retain(|item| item.as_str() != Some(name));
                    }
                } else {
                    strip_allowlist_reference(child, name);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                strip_allowlist_reference(item, name);
            }
        }
        _ => {}
    }
}

/// Sanitized list for `GET /api/admin/users`.
pub fn list_users(app: &App) -> Value {
    json!({"data": app.config.user_list().iter().map(public_user).collect::<Vec<_>>()})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stripping_an_allowlist_only_conflicts_when_it_would_widen() {
        let widens = |value: Value| widens_allowlist(&value, "carol", false);
        assert!(widens(
            json!({"providers": {"p": {"allowedUsers": ["carol"]}}})
        ));
        assert!(widens(
            json!({"models": [{"id": "m", "provider": {"allowedUsers": ["carol"]}}]})
        ));
        assert!(!widens(
            json!({"providers": {"p": {"allowedUsers": ["carol", "dave"]}}})
        ));
        assert!(!widens(json!({"providers": {"p": {"allowedUsers": []}}})));
        // The legacy root provider block is parsed and enforced the same way.
        assert!(widens(json!({"provider": {"allowedUsers": ["carol"]}})));
        // Sharing is not a restriction: an empty list grants nothing.
        assert!(!widens(json!({"sharing": {"allowedUsers": ["carol"]}})));
    }
}
