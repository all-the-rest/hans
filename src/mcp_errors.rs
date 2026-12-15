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
pub(crate) fn map_send_error(method: &str, error: ureq::Error) -> String {
    match error {
        ureq::Error::Status(401 | 403, _) => AUTH_REQUIRED.to_string(),
        ureq::Error::Status(code, _) => format!("MCP {method} failed: HTTP {code}"),
        other => format!("MCP {method} failed: {other}"),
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
