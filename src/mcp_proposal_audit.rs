//! Exactly-once per-resource audit rows for confirmed MCP proposals (#93).
//!
//! A confirmed proposal writes the same per-resource row as the direct
//! admin/#103 route. Retries may converge on a resource that an earlier
//! attempt - or another write path - already changed, so the row must be
//! written once per real change: the dedupe is anchored to the proposal (its
//! creation time, and for a create the last delete of the same resource), not
//! to a name/time window that a later admin create-then-delete could poison.
//! The insert is one `INSERT ... WHERE NOT EXISTS` statement, atomic under
//! SQLite's write lock, so two applies cannot both insert.
//!
//! The anchor is clock-safe: the inserted timestamp is clamped to it, so a
//! clock that jumped backwards cannot make a retry's own row older than the
//! anchor (and therefore invisible to its dedupe), and a create only counts
//! as post-delete when it is strictly newer than the delete row.

use crate::http::App;
use crate::mcp_proposals::{McpProposal, ProposalAction, ProposalTarget};
use rusqlite::params;

/// The per-resource audit action, identical to the direct write route.
fn action(proposal: &McpProposal) -> &'static str {
    match (proposal.target, proposal.action) {
        (ProposalTarget::Operator, ProposalAction::Create) => crate::mcp_admin::AUDIT_CREATE,
        // Operator updates are never applied (the tool refuses them), so the
        // delete mapping is only a total-function fallback.
        (ProposalTarget::Operator, _) => crate::mcp_admin::AUDIT_DELETE,
        (ProposalTarget::User, ProposalAction::Create) => crate::user_mcp_http::AUDIT_CREATE,
        (ProposalTarget::User, ProposalAction::Update) => crate::user_mcp_http::AUDIT_UPDATE,
        (ProposalTarget::User, ProposalAction::Delete) => crate::user_mcp_http::AUDIT_DELETE,
    }
}

/// The delete action of the same resource kind, the re-create anchor.
fn delete_action(proposal: &McpProposal) -> &'static str {
    match proposal.target {
        ProposalTarget::Operator => crate::mcp_admin::AUDIT_DELETE,
        ProposalTarget::User => crate::user_mcp_http::AUDIT_DELETE,
    }
}

/// Write the per-resource audit row at most once per proposal, even when a
/// retry converges on state that an earlier attempt (or another write path,
/// e.g. the admin route) already produced.
///
/// The lookup is owner-scoped only for user-target rows: those share a detail
/// (the server name) across owners, while an operator row is global and must
/// dedupe across whichever admin retries it. A create additionally ignores
/// rows older than the last delete of the same resource: after an admin
/// create-then-delete, a genuine re-create is a new change and gets its row.
/// The anchor is `max(proposal creation, last delete + 1)` and the inserted
/// timestamp is clamped to it: a create row in the delete's millisecond is
/// not mistaken for a post-delete one, and a backwards clock cannot hide a
/// retry's own row from its dedupe.
///
/// A failed insert is reported to the caller: the proposal must not be
/// recorded as applied while its per-resource row is missing.
pub(super) fn audit_once(
    app: &App,
    proposal: &McpProposal,
    username: &str,
    ip: Option<&str>,
) -> Result<(), ()> {
    let action = action(proposal);
    let owner = match proposal.target {
        ProposalTarget::User => Some(proposal.owner.as_str()),
        ProposalTarget::Operator => None,
    };
    let conn = app.store.lock();
    let user = username.chars().take(64).collect::<String>();
    let detail = proposal.name.chars().take(1000).collect::<String>();
    let now = crate::db::now_ms();
    // The anchor lookup is part of the inserting statement, never a separate
    // read: a concurrent delete cannot slip between the two.
    let inserted = if proposal.action == ProposalAction::Create {
        conn.execute(
            "INSERT INTO audit_log (username, action, detail, ip, created_at)
             SELECT ?1, ?2, ?3, ?4,
                    MAX(?5, ?6, COALESCE((
                      SELECT MAX(created_at) FROM audit_log
                       WHERE action = ?8 AND detail = ?3
                         AND (?7 IS NULL OR username = ?7)
                    ), 0) + 1)
              WHERE NOT EXISTS (
                SELECT 1 FROM audit_log
                 WHERE action = ?2 AND detail = ?3
                   AND (?7 IS NULL OR username = ?7)
                   AND created_at >= MAX(?6, COALESCE((
                         SELECT MAX(created_at) FROM audit_log
                          WHERE action = ?8 AND detail = ?3
                            AND (?7 IS NULL OR username = ?7)
                       ), 0) + 1)
              )",
            params![
                user,
                action,
                detail,
                ip,
                now,
                proposal.created_at,
                owner,
                delete_action(proposal)
            ],
        )
    } else {
        conn.execute(
            "INSERT INTO audit_log (username, action, detail, ip, created_at)
             SELECT ?1, ?2, ?3, ?4, MAX(?5, ?6)
              WHERE NOT EXISTS (
                SELECT 1 FROM audit_log
                 WHERE action = ?2 AND detail = ?3 AND created_at >= ?6
                   AND (?7 IS NULL OR username = ?7)
              )",
            params![user, action, detail, ip, now, proposal.created_at, owner],
        )
    };
    match inserted {
        Ok(_) => Ok(()),
        Err(error) => {
            eprintln!("hans: cannot write audit record: {error}");
            Err(())
        }
    }
}
