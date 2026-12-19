//! Shared validation for per-session and per-automation MCP subsets (#106).
//!
//! A subset only ever narrows: every name must be a known server the owner may
//! use (an operator server with the owner's role permission, or one of the
//! owner's own user servers). Lookups are owner-scoped, so a foreign user
//! server name is exactly an unknown server. Nothing here touches a browser or
//! opens a connection.

use crate::mcp::McpManager;
use serde_json::Value;
use std::collections::HashSet;

/// Maximum size of one stored subset (after de-duplication).
pub const MAX_MCP_SERVERS: usize = 64;

/// Strict parse of an `mcpServers` value: an array of strings, de-duplicated
/// in first-seen order. `None`/absent is `Ok(None)`; every other shape is a
/// fixed error. Callers decide whether `None` means "no selection" or "no
/// change".
pub fn parse_names(value: Option<&Value>) -> Result<Option<Vec<String>>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut seen = HashSet::with_capacity(items.len());
            let mut names: Vec<String> = Vec::with_capacity(items.len());
            for item in items {
                let Some(name) = item.as_str() else {
                    return Err("mcpServers must be an array of strings".to_string());
                };
                if seen.insert(name) {
                    names.push(name.to_string());
                }
            }
            if names.len() > MAX_MCP_SERVERS {
                return Err("mcpServers has too many entries".to_string());
            }
            Ok(Some(names))
        }
        Some(_) => Err("mcpServers must be an array of strings".to_string()),
    }
}

/// Like [`parse_names`] for a field that must be an array: `null` is rejected
/// instead of meaning "no selection".
pub fn parse_required_names(value: &Value) -> Result<Vec<String>, String> {
    parse_names(Some(value))?.ok_or_else(|| "mcpServers must be an array of strings".to_string())
}

/// Effective MCP subset for one step: the session's stored subset is a hard
/// cap and a run pin narrows further. `None` means "no stored restriction"
/// (unrestricted within the agent allowlist), while an empty list means "no
/// MCP servers". Intersection order follows the pin so a pinned run is
/// deterministic; without a pin the session order is preserved.
pub fn effective(pin: Option<&[String]>, session: Option<&[String]>) -> Option<Vec<String>> {
    match (pin, session) {
        (None, None) => None,
        (Some(pin), None) => Some(pin.to_vec()),
        (None, Some(session)) => Some(session.to_vec()),
        (Some(pin), Some(session)) => {
            let cap: HashSet<&str> = session.iter().map(String::as_str).collect();
            Some(
                pin.iter()
                    .filter(|name| cap.contains(name.as_str()))
                    .cloned()
                    .collect(),
            )
        }
    }
}

/// Owner-scoped existence and permission check for every requested name.
/// Operator servers keep the role gate; user servers are implicit for their
/// owner and need no permission.
pub fn validate_selection(
    mcp: &McpManager,
    permissions: &[String],
    username: &str,
    names: &[String],
) -> Result<(), String> {
    for name in names {
        let operator_server = mcp.server_config(name).is_some();
        let own_server = mcp.user_server_config(username, name).is_some();
        if !operator_server && !own_server {
            return Err(format!("unknown MCP server: {name}"));
        }
        if operator_server && mcp.permission_allows(name, permissions) != Some(true) {
            return Err(format!("MCP server not permitted: {name}"));
        }
    }
    Ok(())
}

/// Run-time resolution of a stored subset: keep only names that are still
/// known and permitted for the owner, in stored order, capped. A deleted or
/// revoked server silently drops out (fail closed), never widening the set.
pub fn resolve_for_owner(
    mcp: &McpManager,
    permissions: &[String],
    username: &str,
    names: &[String],
) -> Vec<String> {
    names
        .iter()
        .filter(|name| validate_selection(mcp, permissions, username, &[(*name).clone()]).is_ok())
        .take(MAX_MCP_SERVERS)
        .cloned()
        .collect()
}

/// Whether a requested session subset differs from the stored one. Compared
/// as sets, so a permutation of the same names is no change. `None` (no cap)
/// differs from an empty stored list: `[]` narrows to "no MCP servers".
pub fn changed(stored: Option<&[String]>, requested: &[String]) -> bool {
    let Some(stored) = stored else {
        return true;
    };
    let stored: HashSet<&str> = stored.iter().map(String::as_str).collect();
    let requested: HashSet<&str> = requested.iter().map(String::as_str).collect();
    stored != requested
}

/// What a fresh session read produced for the per-step MCP cap.
pub enum SessionRead {
    /// The row exists: use its stored selection (possibly `None` = no cap).
    Stored(Option<Vec<String>>),
    /// The row is gone: fail closed like a failed read. A session deleted
    /// mid-run must never keep (or widen back to) the turn snapshot.
    Missing,
    /// The read failed: fail closed, never fall back to a possibly wider
    /// snapshot.
    Failed,
}

impl SessionRead {
    /// Whether this read may freeze a pinned run's offer. Only a read of an
    /// existing row captures the tool definitions: a failed read fails closed
    /// for the step, and a vanished row is not a successful read either (even
    /// though a deleted row cannot reappear today, only `Stored` is
    /// authoritative for the frozen offer).
    pub fn may_freeze(&self) -> bool {
        matches!(self, Self::Stored(_))
    }
}

/// Session cap for one step from a fresh read. A failed read and a vanished
/// row both return an empty restriction (no MCP servers), so neither a
/// transient read error nor a concurrent delete can widen the cap.
pub fn cap_after_read(read: SessionRead) -> Option<Vec<String>> {
    match read {
        SessionRead::Stored(stored) => stored,
        SessionRead::Missing | SessionRead::Failed => Some(Vec::new()),
    }
}

/// A session subset may only narrow what is already stored. A session without
/// a stored subset starts from "everything permitted", so any validated list is
/// a narrowing; a stored list can never be widened or cleared. One shared
/// implementation for the HTTP pre-check and the store's in-transaction guard.
pub fn ensure_narrowing(current: Option<&[String]>, requested: &[String]) -> Result<(), String> {
    let Some(current) = current else {
        return Ok(());
    };
    let cap: HashSet<&str> = current.iter().map(String::as_str).collect();
    if let Some(name) = requested.iter().find(|name| !cap.contains(name.as_str())) {
        return Err(format!(
            "mcpServers can only narrow: {name} is not in the stored selection"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn names_are_strict_deduped_and_capped() {
        assert_eq!(parse_names(None).unwrap(), None);
        assert_eq!(parse_names(Some(&json!(null))).unwrap(), None);
        assert_eq!(
            parse_names(Some(&json!(["a", "a", "b"]))).unwrap(),
            Some(vec!["a".to_string(), "b".to_string()])
        );
        assert!(parse_names(Some(&json!("a"))).is_err());
        assert!(parse_names(Some(&json!([1]))).is_err());
        let many: Vec<String> = (0..65).map(|index| format!("s{index}")).collect();
        assert!(parse_names(Some(&json!(many)))
            .unwrap_err()
            .contains("too many"));
    }

    #[test]
    fn effective_is_cap_intersect_pin_never_or() {
        let names = |items: &[&str]| {
            items
                .iter()
                .map(|item| item.to_string())
                .collect::<Vec<_>>()
        };
        // No stored restriction on either side stays unrestricted.
        assert_eq!(effective(None, None), None);
        assert_eq!(
            effective(Some(&names(&["a", "b"])), None),
            Some(names(&["a", "b"]))
        );
        assert_eq!(
            effective(None, Some(&names(&["b", "c"]))),
            Some(names(&["b", "c"]))
        );
        // Both sides present: only the intersection survives, never the union.
        assert_eq!(
            effective(Some(&names(&["a", "b"])), Some(&names(&["b", "c"]))),
            Some(names(&["b"]))
        );
        // An empty stored subset is "no MCP servers", not "unrestricted":
        // a non-empty pin cannot bring a server back.
        assert_eq!(
            effective(Some(&names(&["a"])), Some(&names(&[]))),
            Some(Vec::new())
        );
        // An empty pin stays empty even with a non-empty session subset.
        assert_eq!(
            effective(Some(&names(&[])), Some(&names(&["a"]))),
            Some(Vec::new())
        );
    }

    #[test]
    fn required_names_reject_null_and_bad_shapes() {
        assert_eq!(
            parse_required_names(&json!(["a"])).unwrap(),
            vec!["a".to_string()]
        );
        for bad in [json!(null), json!("a"), json!([1]), json!({})] {
            assert!(parse_required_names(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn narrowing_never_widens_or_clears() {
        ensure_narrowing(None, &["a".to_string()]).unwrap();
        let current = vec!["a".to_string(), "b".to_string()];
        ensure_narrowing(Some(&current), &["a".to_string()]).unwrap();
        ensure_narrowing(Some(&current), &[]).unwrap();
        assert!(ensure_narrowing(Some(&current), &["c".to_string()]).is_err());
    }

    #[test]
    fn change_detection_is_set_based_but_none_differs_from_empty() {
        let names = |items: &[&str]| {
            items
                .iter()
                .map(|item| item.to_string())
                .collect::<Vec<_>>()
        };
        // A permutation is the same selection: no event, no write.
        assert!(!changed(Some(&names(&["a", "b"])), &names(&["b", "a"])));
        assert!(!changed(Some(&names(&["a", "a"])), &names(&["a"])));
        assert!(changed(Some(&names(&["a"])), &names(&["a", "b"])));
        assert!(changed(Some(&names(&[])), &names(&["a"])));
        // No stored cap is not the same as an empty stored list: setting `[]`
        // narrows from "everything" and must be announced.
        assert!(changed(None, &names(&[])));
        assert!(changed(None, &names(&["a"])));
    }

    #[test]
    fn a_failed_or_missing_session_read_fails_closed_instead_of_reusing_the_snapshot() {
        let names = |items: &[&str]| {
            items
                .iter()
                .map(|item| item.to_string())
                .collect::<Vec<_>>()
        };
        // The fresh row wins over the (possibly older, wider) snapshot.
        assert_eq!(
            cap_after_read(SessionRead::Stored(Some(Vec::new()))),
            Some(Vec::new())
        );
        assert_eq!(
            cap_after_read(SessionRead::Stored(Some(names(&["a"])))),
            Some(names(&["a"]))
        );
        // A vanished row fails closed too: a session deleted mid-run must not
        // keep the turn snapshot.
        assert_eq!(cap_after_read(SessionRead::Missing), Some(Vec::new()));
        // A failed read denies everything instead of falling back.
        assert_eq!(cap_after_read(SessionRead::Failed), Some(Vec::new()));
        // Only a successful read may freeze a pinned offer.
        assert!(SessionRead::Stored(None).may_freeze());
        assert!(!SessionRead::Missing.may_freeze());
        assert!(!SessionRead::Failed.may_freeze());
    }
}
