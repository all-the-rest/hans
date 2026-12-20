use crate::http::App;

/// Post-commit browser cleanup for a deleted session tree: drop every
/// in-memory #92 artifact, lease and pump entry for the deleted ids. A
/// recreated session with the same id is a new owner and keeps all of its
/// fresh state. Contexts are forgotten *again* here, after the delete: a
/// start that reserved between the pre-delete forget and the commit saw the
/// row still present at its existence check and could install a context
/// afterwards; this second bump invalidates it (the install re-check), so no
/// context for a deleted session survives. The recreated check is advisory
/// (check-then-act): a recreate committing after it can still lose ephemeral
/// browser state (context, lease, frames), but that is availability only -
/// the session row and other stored data are untouched, and the next start
/// reinstalls it. Returns whether the artifact
/// removal failed (the caller still audits and announces the committed
/// delete).
pub(crate) fn cleanup_deleted_browser_state(
    app: &App,
    username: &str,
    deleted_ids: &[String],
) -> bool {
    let mut artifacts_failed = false;
    for tree_id in deleted_ids {
        let recreated = app
            .store
            .get_session(tree_id, username)
            .map(|session| session.is_some());
        if !forget_deleted_session(&app.browser, username, tree_id, recreated) {
            continue;
        }
        if app
            .browser_artifacts
            .remove_session(username, tree_id)
            .is_err()
        {
            artifacts_failed = true;
        }
        app.browser_control.remove_session(username, tree_id);
        app.browser_frames.remove_session(username, tree_id);
    }
    artifacts_failed
}

/// One id of [`cleanup_deleted_browser_state`]. `recreated` is the store
/// lookup after the tree delete: `Ok(true)` means a new session already owns
/// the id, so its fresh browser state must all survive (`false` is returned
/// and the caller skips every removal). `Ok(false)` forgets, and a lookup
/// error forgets too: the anti-TOCTOU bump wins over availability, because a
/// stale start must never resurrect a deleted session's context. Returns
/// whether the destructive cleanup may run.
pub(crate) fn forget_deleted_session(
    browser: &crate::browser::manager::BrowserManager,
    username: &str,
    tree_id: &str,
    recreated: Result<bool, String>,
) -> bool {
    if matches!(recreated, Ok(true)) {
        return false;
    }
    browser.forget_session(username, tree_id);
    true
}
