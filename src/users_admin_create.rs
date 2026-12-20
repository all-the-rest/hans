//! Create and implicit-SSO provisioning (issue #131).

use super::*;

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
    // scrypt is deliberately slow; never run it while holding the shared
    // config write lock that serializes every admin/config mutation.
    let password_hash = match &input.password {
        Some(password) => {
            hash_password(password).map_err(|_| UserAdminError::Invalid("invalid password"))?
        }
        None => random_password_hash()?,
    };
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
    // The account row is gone but its cleanup still runs: reusing the name now
    // would inherit rows that the delete is about to destroy.
    if app.deleting.contains(&input.username) {
        return Err(UserAdminError::Conflict("user is being deleted"));
    }
    // A removed name can leave rows, a workspace or a sandbox binding behind.
    // Creating the name again would silently inherit all of it.
    if has_residual(app, &input.username)? {
        return Err(UserAdminError::Conflict(
            "username still has data from a previous account",
        ));
    }
    let role = input.role.clone().unwrap_or_else(|| "user".to_string());
    if !role_exists(app, &role) {
        return Err(UserAdminError::Invalid("unknown role"));
    }
    let user = User {
        username: input.username.clone(),
        password_hash,
        role,
        external_id: input.external_id.clone(),
        disabled: input.disabled,
    };
    let mut root = load_root(app)?;
    users_array(&mut root)?.push(user_entry(&user));
    commit(app, root)?;
    refresh_operator_owner(app);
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
    if app.deleting.contains(username) {
        return Err(UserAdminError::Conflict("user is being deleted"));
    }
    // The common path is an existing SSO user: return before hashing. Only a
    // genuinely new account pays scrypt, and never while holding the lock.
    drop(_guard);
    let password_hash = random_password_hash()?;
    let _guard = config_write_guard();
    // Re-check after reacquiring: a concurrent provision may have won.
    if let Some(user) = app.config.user(username) {
        return if user.disabled {
            Err(UserAdminError::Conflict("user is disabled"))
        } else {
            Ok(user)
        };
    }
    if app.deleting.contains(username) {
        return Err(UserAdminError::Conflict("user is being deleted"));
    }
    if has_residual(app, username)? {
        return Err(UserAdminError::Conflict(
            "username still has data from a previous account",
        ));
    }
    let user = User {
        username: username.to_string(),
        password_hash,
        role: "user".to_string(),
        external_id: None,
        disabled: false,
    };
    let mut root = load_root(app)?;
    users_array(&mut root)?.push(user_entry(&user));
    commit(app, root)?;
    app.store
        .audit_best_effort(username, "user.auto_create", "sso", ip);
    Ok(user)
}
