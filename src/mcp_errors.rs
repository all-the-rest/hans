//! Fixed, sanitized MCP wire-error classification (#62).
//!
//! Extracted from `mcp.rs` (ratchet line ceiling). HTTP statuses collapse
//! to a code (or the auth sentinel) so upstream bodies — which may echo
//! request headers such as the configured credential — never propagate
//! into logs, audit rows, agent tool results or HTTP responses.

/// Internal sentinel for an HTTP 401/403 handshake failure. Callers map it
/// to the sanitized `needs_auth` inventory status / `authentication_failed`
/// error code; it must never reach an HTTP response or the agent verbatim.
pub const AUTH_REQUIRED: &str = "MCP_AUTH_REQUIRED";

/// Fixed tool-result code prefix an MCP server uses to say its *upstream*
/// account is not signed in (#161): the transport handshake succeeded, but
/// every tool needs an authorization the server does not currently hold.
/// Servers emit it as the first text of an `isError` result
/// (`needs_auth: <fixed guidance>`); Hans matches the prefix only, never
/// free text, so arbitrary tool output cannot trip the classification.
pub(crate) const NEEDS_AUTH_RESULT_PREFIX: &str = "needs_auth:";

/// True when a `tools/call` result value is an auth-required failure by the
/// fixed prefix convention above. Only the FIRST text item counts: the code
/// is the result's headline, so `needs_auth:` echoed in a later item of an
/// ordinary error result must not trip the classification (#161 review).
pub fn auth_required_result(value: &serde_json::Value) -> bool {
    if value.get("isError").and_then(serde_json::Value::as_bool) != Some(true) {
        return false;
    }
    value
        .get("content")
        .and_then(serde_json::Value::as_array)
        .and_then(|items| {
            items
                .iter()
                .find(|item| item.get("type").and_then(serde_json::Value::as_str) == Some("text"))
        })
        .and_then(|item| item.get("text"))
        .and_then(serde_json::Value::as_str)
        .is_some_and(|text| text.starts_with(NEEDS_AUTH_RESULT_PREFIX))
}

/// True when a transport/call error string is an HTTP 401/403 auth failure
/// (#161). Upstream JSON-RPC error messages (`MCP error: …`) are excluded:
/// their free text could merely contain the sentinel word, and they must
/// never flip inventory state.
pub fn is_auth_failure(error: &str) -> bool {
    !error.starts_with("MCP error:") && sanitized_wire_error(error) == AUTH_REQUIRED
}

/// Map a ureq send failure to a fixed internal error string.
///
/// `ureq::Error`'s `Display` embeds the full request URL. A user-owned server
/// may legitimately carry a marker token in its path/query, so that text must
/// never reach a tool error, audit row or stderr. Only the timeout class is
/// preserved (it is meaningful to callers and to `classify_probe_error`).
pub(crate) fn map_send_error(method: &str, error: ureq::Error) -> String {
    match error {
        ureq::Error::Status(401 | 403, _) => AUTH_REQUIRED.to_string(),
        ureq::Error::Status(code, _) => format!("MCP {method} failed: HTTP {code}"),
        other => {
            let text = other.to_string();
            let class = if text.contains("timed out") || text.contains("timeout") {
                "timed out"
            } else {
                "transport error"
            };
            format!("MCP {method} failed: {class}")
        }
    }
}

/// Collapse an already-stringified MCP wire error to a fixed class before it
/// is interpolated into a connection-start message. Upstream JSON-RPC error
/// messages and body-read errors can both carry request text; neither is
/// echoed. The auth sentinel and timeout class survive for classification.
pub(crate) fn sanitized_wire_error(error: &str) -> &'static str {
    if error.contains(AUTH_REQUIRED) {
        AUTH_REQUIRED
    } else if error.contains("timed out") || error.contains("timeout") {
        "timed out"
    } else if error.starts_with("MCP error:") {
        "upstream error"
    } else {
        "transport error"
    }
}

/// Fixed sanitized error-code classification shared by the #62 test and
/// reconnect endpoints: `authentication_failed`, `timeout` or `unavailable`.
pub fn classify_probe_error(error: &str) -> &'static str {
    if error.contains(AUTH_REQUIRED) {
        "authentication_failed"
    } else if error.contains("timed out") || error.contains("timeout") {
        "timeout"
    } else {
        "unavailable"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_errors_never_echo_the_request_url() {
        let marker = "MARKER-errors-4c8a";
        let url = format!("https://mcp.invalid:9/mcp?token={marker}");
        let error = ureq::get(&url).call().unwrap_err();
        let mapped = map_send_error("tools/call", error);
        assert!(!mapped.contains(marker), "URL token leaked: {mapped}");
        assert!(!mapped.contains("https://"), "raw URL leaked: {mapped}");
        assert!(mapped.starts_with("MCP tools/call failed: "));
    }

    #[test]
    fn wire_errors_collapse_to_fixed_classes() {
        let marker = "MARKER-errors-4c8a";
        assert_eq!(
            sanitized_wire_error(&format!("MCP error: https://x/{marker}")),
            "upstream error"
        );
        assert_eq!(
            sanitized_wire_error(&format!("error for https://x/{marker}: timed out")),
            "timed out"
        );
        assert_eq!(
            sanitized_wire_error(&format!("connection to https://x/{marker} refused")),
            "transport error"
        );
        assert_eq!(sanitized_wire_error(AUTH_REQUIRED), AUTH_REQUIRED);
    }

    #[test]
    fn auth_required_result_matches_only_the_fixed_iserror_prefix() {
        let flagged = serde_json::json!({
            "content": [{"type": "text", "text": "needs_auth: Google authorization is required"}],
            "isError": true,
        });
        assert!(auth_required_result(&flagged));
        // Same text without the isError flag is ordinary tool output.
        let unflagged = serde_json::json!({
            "content": [{"type": "text", "text": "needs_auth: looks like one"}],
        });
        assert!(!auth_required_result(&unflagged));
        // A different fixed code, non-text content, and shapeless values never match.
        let other_code = serde_json::json!({
            "content": [{"type": "text", "text": "invalid_request: needs_auth: quoted"}],
            "isError": true,
        });
        assert!(!auth_required_result(&other_code));
        let image = serde_json::json!({
            "content": [{"type": "image", "data": "needs_auth: x"}],
            "isError": true,
        });
        assert!(!auth_required_result(&image));
        assert!(!auth_required_result(&serde_json::json!({})));
        assert!(!auth_required_result(&serde_json::Value::Null));
        // Only the FIRST text item is the headline: a later item echoing the
        // prefix is ordinary output, not a classification.
        let second_item = serde_json::json!({
            "content": [
                {"type": "text", "text": "invalid_request: bad field"},
                {"type": "text", "text": "needs_auth: quoted from the user"},
            ],
            "isError": true,
        });
        assert!(!auth_required_result(&second_item));
        // A leading non-text item does not shift the first TEXT item.
        let leading_image = serde_json::json!({
            "content": [
                {"type": "image", "data": "x"},
                {"type": "text", "text": "needs_auth: sign in first"},
            ],
            "isError": true,
        });
        assert!(auth_required_result(&leading_image));
    }

    #[test]
    fn is_auth_failure_needs_the_sanitized_sentinel_not_upstream_text() {
        assert!(is_auth_failure(AUTH_REQUIRED));
        assert!(is_auth_failure(
            "MCP web initialize failed: MCP_AUTH_REQUIRED"
        ));
        assert!(is_auth_failure(
            "MCP web tools/call failed: MCP_AUTH_REQUIRED"
        ));
        // Upstream JSON-RPC free text merely containing the sentinel never flips state.
        assert!(!is_auth_failure(
            "MCP error: upstream said MCP_AUTH_REQUIRED"
        ));
        assert!(!is_auth_failure("MCP web tools/call failed: HTTP 500"));
        assert!(!is_auth_failure("MCP call aborted"));
    }
}
