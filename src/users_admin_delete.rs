//! Cascading user deletion (issue #131).

use super::*;

/// Delete one user and everything they own.
///
/// Ordering is deliberate: the post-delete document (user removed and every
/// name-bound allowlist rewritten) is validated, operator-global MCP policy is
/// handed to the successor and the account is removed *before* the wipe, so a
/// failure can never leave an active account with destroyed data. In-flight
/// turns or shell jobs cannot be interrupted: whatever they write after the
/// wipe is caught by the post-wipe residual re-check (the delete reports
/// `500`) and keeps the name blocked until an operator cleans it up.
pub fn delete_user(
    app: &App,
    actor: &str,
    target: &str,
    ip: Option<&str>,
) -> Result<(), UserAdminError> {
    let _guard = config_write_guard();
    let current = app.config.user(target).ok_or(UserAdminError::NotFound)?;
    if current.role == "admin"
        && !current.disabled
        && admin_count(&app.config.user_list(), target) == 0
    {
        return Err(UserAdminError::Conflict(
            "cannot remove the last enabled admin",
        ));
    }
    // Fail before destructive work when the config is unavailable, unreadable
    // or the resulting document would be invalid.
    let mut root = load_root(app)?;
    users_array(&mut root)?
        .retain(|entry| entry.get("username").and_then(Value::as_str) != Some(target));
    strip_allowlist_reference(&mut root, target);
    let parsed = crate::config::validate_config(&root, "user-admin-delete")
        .map_err(|_| UserAdminError::Internal)?;
    let successor = crate::mcp_policy_store::operator_owner_from(&parsed.user_list());
    // `mcp_tool_servers`/`mcp_tools` are operator-global, sealed to the
    // operator owner: re-seal them to the successor instead of letting the
    // tenant wipe destroy global server policy, tool modes and payloads.
    crate::mcp_operator_handover::handover_operator_rows(&app.store, target, &successor)
        .map_err(|_| UserAdminError::Internal)?;
    commit(app, root)?;
    refresh_operator_owner(app);
    // Rebuild only the model registry's allowlists in place: the live sharing
    // vector is restart-only but every use is gated by `active_user`, while a
    // model entry would otherwise keep granting a re-created name.
    app.models
        .apply_config(&parsed)
        .map_err(|_| UserAdminError::Internal)?;
    pause_automations(app, target)?;

    app.wipe_user_data(target)
        .map_err(|_| UserAdminError::Internal)?;
    crate::user_wipe::wipe_store(&app.store, target).map_err(|_| UserAdminError::Internal)?;
    purge_runtime_state(app, target);
    if crate::user_wipe::residual_state(&app.store, target, &app.config.sandbox.data_dir)
        .map_err(|_| UserAdminError::Internal)?
    {
        // A surviving in-flight writer re-created owner rows. The account is
        // gone and the name stays blocked (create/rename see the residual).
        return Err(UserAdminError::Internal);
    }
    app.store
        .audit_best_effort(actor, "user.delete", target, ip);
    Ok(())
}
