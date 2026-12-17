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
}
