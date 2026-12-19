//! Cascading user deletion (issue #131).

use super::*;

/// Delete one user and everything they own.
///
/// Ordering is deliberate: the post-delete document is built and validated
/// (dropping the name from `sharing.allowedUsers`) and operator-global MCP
/// policy is handed to the successor *before* anything destructive. The
/// account is removed before the wipe, so a failed wipe can never leave an
/// active account whose data is already gone; the residual rows then keep the
/// name from being reused (create/rename refuse it) until an operator cleans
/// up. In-flight turns and jobs cannot be interrupted; see the ADR.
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
    if let Some(allowed) = root
        .get_mut("sharing")
        .and_then(Value::as_object_mut)
        .and_then(|sharing| sharing.get_mut("allowedUsers"))
        .and_then(Value::as_array_mut)
    {
        allowed.retain(|value| value.as_str() != Some(target));
    }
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
    pause_automations(app, target);
    app.wipe_user_data(target)
        .map_err(|_| UserAdminError::Internal)?;
    crate::user_wipe::wipe_store(&app.store, target).map_err(|_| UserAdminError::Internal)?;
    app.store
        .audit_best_effort(actor, "user.delete", target, ip);
    Ok(())
}
