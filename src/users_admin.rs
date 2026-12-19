//! User provisioning core for the admin API (issue #131).
//!
//! The operator config file stays the durable user store; every mutation is
//! validated as a whole document and written atomically under the shared
//! `CONFIG_WRITE_LOCK`, then mirrored into the live [`crate::user_directory`]
//! so authentication and permissions change on the very next request.
//! Owner decisions 2026-12-19: `externalId` is the idempotency key (an
//! existing id returns that user), delete always cascades (wipe, then remove),
//! disable keeps data but fails every authentication path, and implicit SSO
//! creation is off unless `sso.autoCreateUsers` is true.

use crate::admin_providers::config_write_guard;
use crate::auth::hash_password;
use crate::config::{valid_external_id, valid_username, User};
use crate::http::App;
use serde_json::{json, Map, Value};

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

#[derive(Clone, Debug, Default)]
pub struct NewUser {
    pub username: String,
    pub external_id: Option<String>,
    pub role: Option<String>,
    pub password: Option<String>,
    pub disabled: bool,
}

#[derive(Clone, Debug, Default)]
pub struct UserPatch {
    pub username: Option<String>,
    pub external_id: Option<Option<String>>,
    pub role: Option<String>,
    pub password: Option<String>,
    pub disabled: Option<bool>,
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

/// Validate the whole document, persist it atomically and publish the parsed
/// user list. The caller holds `CONFIG_WRITE_LOCK`.
fn commit(app: &App, root: Value) -> Result<Vec<User>, UserAdminError> {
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
    let parsed = crate::config::validate_config(&root, "user-admin")
        .map_err(|_| UserAdminError::Internal)?;
    sync_directory(app, &parsed.users);
    Ok(parsed.users)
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

/// Create one user. Returns `(user, created)`; an existing `externalId`
/// returns that user with `created = false` (idempotent retry, HTTP 200).
pub fn create_user(
    app: &App,
    actor: &str,
    input: NewUser,
    ip: Option<&str>,
) -> Result<(User, bool), UserAdminError> {
    if let Some(external) = &input.external_id {
        if !valid_external_id(external) {
            return Err(UserAdminError::Invalid("invalid externalId"));
        }
    }
    let _guard = config_write_guard();
    // Idempotency wins over every other field: a retried sync returns the
    // existing account instead of a duplicate or a spurious validation error.
    if let Some(external) = &input.external_id {
        if let Some(existing) = app.config.user_by_external_id(external) {
            return Ok((existing, false));
        }
    }
    if !valid_username(&input.username) {
        return Err(UserAdminError::Invalid("invalid username"));
    }
    if app.config.user(&input.username).is_some() {
        return Err(UserAdminError::Conflict("user already exists"));
    }
    let role = input.role.clone().unwrap_or_else(|| "user".to_string());
    if !role_exists(app, &role) {
        return Err(UserAdminError::Invalid("unknown role"));
    }
    let password_hash = match &input.password {
        Some(password) => {
            hash_password(password).map_err(|_| UserAdminError::Invalid("invalid password"))?
        }
        None => random_password_hash()?,
    };
    let user = User {
        username: input.username.clone(),
        password_hash,
        role,
        external_id: input.external_id.clone(),
        disabled: input.disabled,
    };
    let mut root = crate::mcp_admin::load_root_value(&app.config).map_err(|error| match error {
        crate::mcp_admin::AdminWriteError::Unavailable => UserAdminError::Unavailable,
        _ => UserAdminError::Internal,
    })?;
    users_array(&mut root)?.push(user_entry(&user));
    commit(app, root)?;
    app.store
        .audit_best_effort(actor, "user.create", &user.username, ip);
    Ok((user, true))
}

/// Idempotently provision an unknown SSO principal when the operator opted in
/// with `sso.autoCreateUsers`. The forwarded name is already validated by the
/// auth layer, but it is revalidated here before it reaches the config file.
pub fn provision_sso_user(
    app: &App,
    username: &str,
    ip: Option<&str>,
) -> Result<User, UserAdminError> {
    if !app.config.sso.auto_create_users || !valid_username(username) {
        return Err(UserAdminError::Invalid(
            "implicit user creation is disabled",
        ));
    }
    let _guard = config_write_guard();
    if let Some(user) = app.config.user(username) {
        return if user.disabled {
            Err(UserAdminError::Conflict("user is disabled"))
        } else {
            Ok(user)
        };
    }
    let user = User {
        username: username.to_string(),
        password_hash: random_password_hash()?,
        role: "user".to_string(),
        external_id: None,
        disabled: false,
    };
    let mut root = crate::mcp_admin::load_root_value(&app.config).map_err(|error| match error {
        crate::mcp_admin::AdminWriteError::Unavailable => UserAdminError::Unavailable,
        _ => UserAdminError::Internal,
    })?;
    users_array(&mut root)?.push(user_entry(&user));
    commit(app, root)?;
    app.store
        .audit_best_effort(username, "user.auto_create", "sso", ip);
    Ok(user)
}

/// Rename/update one user. Self-protection: the last enabled admin can be
/// neither disabled nor demoted.
pub fn update_user(
    app: &App,
    actor: &str,
    target: &str,
    patch: UserPatch,
    ip: Option<&str>,
) -> Result<User, UserAdminError> {
    if patch.is_empty() {
        return Err(UserAdminError::Invalid("no fields to update"));
    }
    let _guard = config_write_guard();
    let current = app.config.user(target).ok_or(UserAdminError::NotFound)?;
    let users = app.config.user_list();

    let mut updated = current.clone();
    if let Some(name) = &patch.username {
        if !valid_username(name) {
            return Err(UserAdminError::Invalid("invalid username"));
        }
        if name != target && app.config.user(name).is_some() {
            return Err(UserAdminError::Conflict("user already exists"));
        }
        updated.username = name.clone();
    }
    if let Some(external) = &patch.external_id {
        if let Some(external) = external {
            check_external_id_free(app, external, target)?;
        }
        updated.external_id = external.clone();
    }
    if let Some(role) = &patch.role {
        if !role_exists(app, role) {
            return Err(UserAdminError::Invalid("unknown role"));
        }
        updated.role = role.clone();
    }
    if let Some(disabled) = patch.disabled {
        updated.disabled = disabled;
    }
    if let Some(password) = &patch.password {
        updated.password_hash =
            hash_password(password).map_err(|_| UserAdminError::Invalid("invalid password"))?;
    }
    if current.role == "admin" && !current.disabled {
        let still_admin = updated.role == "admin" && !updated.disabled;
        if !still_admin && admin_count(&users, target) == 0 {
            return Err(UserAdminError::Conflict(
                "cannot remove the last enabled admin",
            ));
        }
    }

    let mut root = crate::mcp_admin::load_root_value(&app.config).map_err(|error| match error {
        crate::mcp_admin::AdminWriteError::Unavailable => UserAdminError::Unavailable,
        _ => UserAdminError::Internal,
    })?;
    let entry = entry_for(&mut root, target)?;
    entry.insert("username".to_string(), json!(updated.username));
    entry.insert("role".to_string(), json!(updated.role));
    entry.insert("passwordHash".to_string(), json!(updated.password_hash));
    match &updated.external_id {
        Some(external) => {
            entry.insert("externalId".to_string(), json!(external));
        }
        None => {
            entry.remove("externalId");
        }
    }
    if updated.disabled {
        entry.insert("disabled".to_string(), json!(true));
    } else {
        entry.remove("disabled");
    }
    commit(app, root)?;

    let action = if updated.username != target {
        "user.rename"
    } else if patch.disabled == Some(true) && !current.disabled {
        "user.disable"
    } else if patch.disabled == Some(false) && current.disabled {
        "user.enable"
    } else {
        "user.update"
    };
    let detail = if updated.username != target {
        format!("{target}:{}", updated.username)
    } else {
        target.to_string()
    };
    app.store.audit_best_effort(actor, action, &detail, ip);
    Ok(updated)
}

/// Delete one user and everything they own. The wipe runs first (owner
/// decision: cascade, never a 409 for existing data), then the user entry is
/// removed. A failed wipe aborts without deleting the account.
pub fn delete_user(
    app: &App,
    actor: &str,
    target: &str,
    ip: Option<&str>,
) -> Result<(), UserAdminError> {
    let _guard = config_write_guard();
    let current = app.config.user(target).ok_or(UserAdminError::NotFound)?;
    if current.role == "admin" && !current.disabled {
        let users = app.config.user_list();
        if admin_count(&users, target) == 0 {
            return Err(UserAdminError::Conflict(
                "cannot remove the last enabled admin",
            ));
        }
    }
    app.wipe_user_data(target)
        .map_err(|_| UserAdminError::Internal)?;
    crate::user_wipe::wipe_store(&app.store, target).map_err(|_| UserAdminError::Internal)?;

    let mut root = crate::mcp_admin::load_root_value(&app.config).map_err(|error| match error {
        crate::mcp_admin::AdminWriteError::Unavailable => UserAdminError::Unavailable,
        _ => UserAdminError::Internal,
    })?;
    users_array(&mut root)?
        .retain(|entry| entry.get("username").and_then(Value::as_str) != Some(target));
    commit(app, root)?;
    app.store
        .audit_best_effort(actor, "user.delete", target, ip);
    Ok(())
}

/// Sanitized list for `GET /api/admin/users`.
pub fn list_users(app: &App) -> Value {
    json!({"data": app.config.user_list().iter().map(public_user).collect::<Vec<_>>()})
}
