//! Cascading user deletion (issue #131).

use super::*;

/// Delete one user and everything they own.
///
/// Ordering is deliberate: the post-delete document (user removed and every
/// name-bound allowlist rewritten) is validated, operator-global MCP policy is
/// handed to the successor and the account is removed *before* the wipe, so a
/// failure can never leave an active account with destroyed data.
///
/// In-flight turns or shell jobs cannot be interrupted. The post-wipe residual
/// re-check is best effort: it catches rows that exist at that moment and the
/// delete reports `500`, but a writer that commits afterwards re-opens the
/// window, because the data key is derived from the name. The name stays
/// blocked while residual rows exist; an operator must clean them up.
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
    // An emptied provider/model allowlist means "everyone": refuse instead of
    // silently widening access.
    if widens_allowlist(&root, target, false) {
        return Err(UserAdminError::Conflict(
            "user is the only allowed user of a model or provider; update that allowlist first",
        ));
    }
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

    // The account is gone from the durable document: audit the mutation now,
    // before any best-effort runtime or wipe step can fail.
    app.store
        .audit_best_effort(actor, "user.delete", target, ip);
    refresh_operator_owner(app);
    // Rebuild only the model registry's allowlists in place: the live sharing
    // vector is restart-only but every use is gated by `active_user`, while a
    // model entry would otherwise keep granting a re-created name.
    let mut failed = app.models.apply_config(&parsed).is_err();
    failed |= pause_automations(app, target).is_err();
    failed |= app.wipe_user_data(target).is_err();
    failed |= crate::user_wipe::wipe_store(&app.store, target).is_err();
    purge_runtime_state(app, target);
    let residual =
        crate::user_wipe::residual_state(&app.store, target, &app.config.sandbox.data_dir)
            .unwrap_or(true);
    if failed || residual {
        // The wipe outcome is separate from the committed deletion above.
        let detail = if residual {
            format!("{target}:residual")
        } else {
            format!("{target}:failed")
        };
        app.store
            .audit_best_effort(actor, "user.delete.cleanup", &detail, ip);
        return Err(UserAdminError::Internal);
    }
    Ok(())
}
