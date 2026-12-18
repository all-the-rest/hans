//! One shared source for the sanitizers used by both MCP HTTP surfaces:
//! operator admin routes (#62, `mcp_admin`) and per-user routes (#103,
//! `user_mcp_http`). Keeping them here means both surfaces scrub or bound a
//! hostile upstream's tool names and status classes identically.
//!
//! `sanitize_tool_name` replaces configured secrets in the name;
//! `sanitized_protocol` only bounds the shape and length of the version
//! string (it does NOT scrub secrets), and `probe_status` maps an error class
//! to a fixed status.

use serde_json::{json, Value};

/// Fixed inventory status for a probe error class (never upstream text).
pub(crate) fn probe_status(code: &str) -> &'static str {
    if code == "authentication_failed" {
        "needs_auth"
    } else {
        "unavailable"
    }
}

/// A protocol version is upstream content: accept only the bounded shape,
/// otherwise report `null`.
pub(crate) fn sanitized_protocol(version: &str) -> Value {
    if !version.is_empty()
        && version.len() <= 64
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        json!(version)
    } else {
        Value::Null
    }
}

/// Tool names are upstream content too: replace every configured secret,
/// map anything outside the safe tool-name alphabet (including control
/// characters and the `[redacted]` brackets) to `_`, and bound the length.
pub(crate) fn sanitize_tool_name(name: &str, secrets: &[String]) -> String {
    crate::mcp_policy_store::scrub_text(name, secrets)
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .take(128)
        .collect()
}

/// Bounded list form for inventory/probe responses.
pub(crate) fn sanitize_tool_names(names: Vec<String>, secrets: &[String]) -> Vec<String> {
    names
        .into_iter()
        .take(100)
        .map(|name| sanitize_tool_name(&name, secrets))
        .filter(|name| !name.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_names_never_carry_a_secret_or_control_characters() {
        let marker = "MARKER-tool-name-4d2e";
        let secrets = vec![marker.to_string()];
        let cleaned = sanitize_tool_name(&format!("echo_{marker}\nmore"), &secrets);
        assert!(!cleaned.contains(marker), "{cleaned}");
        assert!(!cleaned.chars().any(char::is_control), "{cleaned}");
        assert!(cleaned.len() <= 128);
        let list =
            sanitize_tool_names(vec![format!("{marker}-one"), "plain".to_string()], &secrets);
        assert_eq!(list.len(), 2);
        assert!(!list.iter().any(|name| name.contains(marker)));
    }

    #[test]
    fn protocol_versions_and_probe_status_are_fixed() {
        assert_eq!(sanitized_protocol("2024-11-05"), json!("2024-11-05"));
        assert_eq!(sanitized_protocol(""), Value::Null);
        assert_eq!(sanitized_protocol("bad version\r\n"), Value::Null);
        assert_eq!(probe_status("authentication_failed"), "needs_auth");
        assert_eq!(probe_status("timeout"), "unavailable");
        assert_eq!(probe_status("unavailable"), "unavailable");
    }
}
