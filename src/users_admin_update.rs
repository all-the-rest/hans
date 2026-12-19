//! Rename/role/password/disable updates (issue #131).

use super::*;

/// Keep `sharing.allowedUsers` valid across a rename instead of letting the
/// next full validation fail with a 500 (`allowedUsers` must name users).
fn rewrite_sharing_reference(root: &mut Value, old: &str, new: &str) {
    let Some(allowed) = root
        .get_mut("sharing")
        .and_then(Value::as_object_mut)
        .and_then(|sharing| sharing.get_mut("allowedUsers"))
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    let was_listed = allowed.iter().any(|value| value.as_str() == Some(old));
    allowed.retain(|value| value.as_str() != Some(old));
    if was_listed && !allowed.iter().any(|value| value.as_str() == Some(new)) {
        allowed.push(json!(new));
    }
}

/// Rename/update one user. Self-protection: the last enabled admin can be
/// neither disabled nor demoted. Disable and password changes also revoke
/// live credentials; disable pauses the owner's background work.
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
    let mut renamed = false;
    if let Some(name) = &patch.username {
        if !valid_username(name) {
            return Err(UserAdminError::Invalid("invalid username"));
        }
        if name != target {
            if app.config.user(name).is_some() {
                return Err(UserAdminError::Conflict("user already exists"));
            }
            // No silent inheritance in either direction: the new name must be
            // clean, and the old identity must not keep data that would be
            // stranded (and inherited by a later account of the same name).
            if has_residual(app, name, false)? {
                return Err(UserAdminError::Conflict(
                    "target username still has data from a previous account",
                ));
            }
            if has_residual(app, target, true)? {
                return Err(UserAdminError::Conflict(
                    "rename requires an identity without data; delete the old account instead",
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

    let mut root = load_root(app)?;
    if renamed {
        rewrite_sharing_reference(&mut root, target, &updated.username);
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

    // Live effects after the durable write. Cookies are already bound to the
    // password hash, so these deletions are cleanup, not the security gate.
    if renamed || patch.password.is_some() {
        let _ = crate::user_wipe::revoke_sessions(&app.store, target);
    }
    if updated.disabled && !current.disabled {
        let _ = crate::user_wipe::revoke_sessions(&app.store, target);
        pause_automations(app, target);
        let _ = app.mcp.remove_user_servers(target);
    }
    refresh_operator_owner(app);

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
    let reenabled = current.disabled && !updated.disabled;
    drop(_guard);
    if reenabled {
        // Disable removed the runtime entries; re-register the persisted rows.
        let _ = app.reconcile_user_servers();
    }
    Ok(updated)
}
