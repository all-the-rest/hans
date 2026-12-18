//! Shared validation for per-session and per-automation MCP subsets (#106).
//!
//! A subset only ever narrows: every name must be a known server the owner may
//! use (an operator server with the owner's role permission, or one of the
//! owner's own user servers). Lookups are owner-scoped, so a foreign user
//! server name is exactly an unknown server. Nothing here touches a browser or
//! opens a connection.

use crate::mcp::McpManager;
use serde_json::Value;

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
            let mut names: Vec<String> = Vec::with_capacity(items.len());
            for item in items {
                let Some(name) = item.as_str() else {
                    return Err("mcpServers must be an array of strings".to_string());
                };
                if !names.iter().any(|existing| existing == name) {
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

/// A session subset may only narrow what is already stored. A session without
/// a stored subset starts from "everything permitted", so any validated list is
/// a narrowing; a stored list can never be widened or cleared.
pub fn ensure_narrowing(current: Option<&[String]>, requested: &[String]) -> Result<(), String> {
    if let Some(current) = current {
        if requested
            .iter()
            .any(|name| !current.iter().any(|existing| existing == name))
        {
            return Err("mcpServers can only narrow the session selection".to_string());
        }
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
    fn narrowing_never_widens_or_clears() {
        ensure_narrowing(None, &["a".to_string()]).unwrap();
        let current = vec!["a".to_string(), "b".to_string()];
        ensure_narrowing(Some(&current), &["a".to_string()]).unwrap();
        ensure_narrowing(Some(&current), &[]).unwrap();
        assert!(ensure_narrowing(Some(&current), &["c".to_string()]).is_err());
    }
}
