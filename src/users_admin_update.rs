//! Rename/role/password/disable updates (issue #131).

use super::*;

/// Rename/update one user. Self-protection: the last enabled admin can be
/// neither disabled nor demoted.
///
/// Revocation is non-destructive: disable and password changes are covered by
/// the cookie fingerprint plus `active_user`, so no conversation is deleted.
/// Disable additionally pauses the owner's automations and stops their user
/// MCP servers. Rename is only allowed for an identity without data.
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
    // scrypt is deliberately slow; never run it while holding the shared
    // config write lock that serializes every admin/config mutation.
    let password_hash = match &patch.password {
        Some(password) => {
            Some(hash_password(password).map_err(|_| UserAdminError::Invalid("invalid password"))?)
        }
        None => None,
    };
    let _guard = config_write_guard();
    let current = app.config.user(target).ok_or(UserAdminError::NotFound)?;
    let users = app.config.user_list();
    let mut root = load_root(app)?;

    let mut updated = current.clone();
    let mut renamed = false;
    if let Some(name) = &patch.username {
        if !valid_username(name) {
            return Err(UserAdminError::Invalid("invalid username"));
        }
        if name != target {
            if app.config.user(name).is_some() {
                return Err(UserAdminError::Conflict("user already exists"));
            }
            if app.deleting.contains(name) {
                return Err(UserAdminError::Conflict("user is being deleted"));
            }
            // No silent inheritance in either direction: the new name must be
            // clean, and the old identity must not keep data that would be
            // stranded (and inherited by a later account of the same name).
            if has_residual(app, name)? {
                return Err(UserAdminError::Conflict(
                    "target username still has data from a previous account",
                ));
            }
            if has_residual(app, target)? {
                return Err(UserAdminError::Conflict(
                    "rename requires an identity without data; delete the old account instead",
                ));
            }
            // Allowlists are name-bound and their live copies are not
            // refreshed by a rename: reject instead of leaving a stale grant.
            if references_allowlist(&root, target) {
                return Err(UserAdminError::Conflict(
                    "user is referenced by an allowlist; remove the reference first",
                ));
            }
            renamed = true;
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
    if let Some(password_hash) = password_hash {
        updated.password_hash = password_hash;
    }
    if current.role == "admin" && !current.disabled {
        let still_admin = updated.role == "admin" && !updated.disabled;
        if !still_admin && admin_count(&users, target) == 0 {
            return Err(UserAdminError::Conflict(
                "cannot remove the last enabled admin",
            ));
        }
    }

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

    // The mutation is durable: audit it immediately, before any best-effort
    // live effect below can fail. Rename also drops the in-memory state of
    // both names: an open SSE subscriber or replay ring must neither follow
    // the identity to its new name nor leak into a re-created old one.
    let action = if renamed {
        "user.rename"
    } else if patch.disabled == Some(true) && !current.disabled {
        "user.disable"
    } else if patch.disabled == Some(false) && current.disabled {
        "user.enable"
    } else {
        "user.update"
    };
    let detail = if renamed {
        format!("{target}:{}", updated.username)
    } else {
        target.to_string()
    };
    app.store.audit_best_effort(actor, action, &detail, ip);
    if renamed {
        purge_runtime_state(app, target);
        purge_runtime_state(app, &updated.username);
    }

    // Live effects after the durable write. Cookies are already invalidated by
    // the fingerprint/`active_user` checks; nothing here deletes user data.
    let disabling = updated.disabled && !current.disabled;
    let mut effects = if disabling {
        pause_automations(app, target)
    } else {
        Ok(())
    };
    refresh_operator_owner(app);
    let reenabled = current.disabled && !updated.disabled;
    // Detach the owner's runtime entries while the config write lock is still
    // held: a concurrent enable that reconciles the persisted rows after the
    // release must not be stopped by this disable's deferred drop. Stopping
    // them can wait for an in-flight RPC (`mcp.timeoutMs`), so the returned
    // guards are dropped only after the lock, like the reload path's retired
    // connections.
    let retired = (disabling && effects.is_ok()).then(|| app.mcp.take_user_servers(target));
    drop(_guard);
    drop(retired);
    if reenabled {
        // Disable removed the runtime entries; re-register the persisted rows.
        effects = effects.and(
            app.reconcile_user_servers()
                .map_err(|_| UserAdminError::Internal),
        );
    }
    if effects.is_err() {
        // The account change itself succeeded; only a runtime effect failed.
        app.store.audit_best_effort(
            actor,
            "user.update.cleanup",
            &format!("{target}:failed"),
            ip,
        );
    }
    effects?;
    Ok(updated)
}
