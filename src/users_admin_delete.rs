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
    let guard = config_write_guard();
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
    // Only a document whose allowlists actually named the user can change the
    // model catalogue: otherwise the provider registry (and its live runtime
    // state) is left untouched.
    let touches_allowlist = references_allowlist(&root, target);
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
    // Only when the departing user actually holds that role - the handover
    // moves every row owned by its `old` argument, so an unguarded rollback
    // could steal the live operator's rows for an unrelated account.
    let departing_operator = crate::mcp_policy_store::operator_owner(&app.config) == target;
    if departing_operator {
        crate::mcp_operator_handover::handover_operator_rows(&app.store, target, &successor)
            .map_err(|_| UserAdminError::Internal)?;
    }
    if let Err(error) = commit(app, root) {
        // The handover is a separate transaction from the config write. If the
        // write fails, the target is still the live owner, so re-seal the rows
        // back instead of leaving them readable only by the successor. A
        // failed rollback is audited as a separate cleanup row (the account
        // and its data are untouched; operator MCP rows may be mis-sealed).
        if departing_operator
            && crate::mcp_operator_handover::handover_operator_rows(&app.store, &successor, target)
                .is_err()
        {
            app.store.audit_best_effort(
                actor,
                "user.delete.cleanup",
                &format!("{target}:handover"),
                ip,
            );
            return Err(UserAdminError::Internal);
        }
        return Err(error);
    }

    // The account is gone from the durable document: audit the mutation now,
    // before any best-effort runtime or wipe step can fail.
    app.store
        .audit_best_effort(actor, "user.delete", target, ip);
    // Rebuild only the model registry's allowlists in place: the live sharing
    // vector is restart-only but every use is gated by `active_user`, while a
    // model entry would otherwise keep granting a re-created name.
    let mut failed = touches_allowlist && app.models.apply_config(&parsed).is_err();
    refresh_operator_owner(app);
    // Teardown (MCP stop_all can wait `mcp.timeoutMs`, browser/sandbox work,
    // file tree) must not hold the config write lock: the reload path releases
    // it for the same reason. The durable account change above is complete.
    drop(guard);
    failed |= pause_automations(app, target).is_err();
    failed |= app.wipe_user_data(target).is_err();
    failed |= crate::user_wipe::wipe_store(&app.store, target).is_err();
    purge_runtime_state(app, target);
    let residual =
        crate::user_wipe::residual_state(&app.store, target, &app.config.sandbox.data_dir);
    let Some(detail) = cleanup_detail(target, residual, failed) else {
        return Ok(());
    };
    app.store
        .audit_best_effort(actor, "user.delete.cleanup", &detail, ip);
    Err(UserAdminError::Internal)
}

/// Audit detail for a post-commit cleanup problem, or `None` when clean.
/// The wipe outcome is separate from the committed deletion: a check error is
/// not evidence of residual rows and gets its own `:unknown` label instead of
/// winning as `:residual`.
fn cleanup_detail(target: &str, residual: Result<bool, String>, failed: bool) -> Option<String> {
    match residual {
        Ok(false) if !failed => None,
        Ok(false) => Some(format!("{target}:failed")),
        Ok(true) => Some(format!("{target}:residual")),
        Err(_) => Some(format!("{target}:unknown")),
    }
}

#[cfg(test)]
mod tests {
    use super::cleanup_detail;

    #[test]
    fn cleanup_outcomes_keep_unknown_distinct_from_residual() {
        assert_eq!(cleanup_detail("u", Ok(false), false), None);
        assert_eq!(
            cleanup_detail("u", Ok(false), true).as_deref(),
            Some("u:failed")
        );
        assert_eq!(
            cleanup_detail("u", Ok(true), false).as_deref(),
            Some("u:residual")
        );
        assert_eq!(
            cleanup_detail("u", Err("locked".to_string()), false).as_deref(),
            Some("u:unknown")
        );
        assert_eq!(
            cleanup_detail("u", Err("locked".to_string()), true).as_deref(),
            Some("u:unknown")
        );
    }
}
