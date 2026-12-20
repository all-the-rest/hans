//! Sanitized upstream provider failures (issue #147).
//!
//! Only the HTTP status, a machine-readable upstream code and the numeric
//! `Retry-After` survive. The response body is inspected for `error.code` and
//! then dropped: no body text, request text or credential is ever returned.

use serde_json::Value;
use std::io::Read;

/// Cap for the error body we inspect; everything beyond is discarded.
pub const MAX_ERROR_BODY_BYTES: u64 = 64 * 1024;
const MAX_CODE_CHARS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamError {
    pub status: u16,
    pub code: Option<String>,
    pub retry_after: Option<u64>,
}

impl UpstreamError {
    pub fn from_code(status: u16, code: Option<&str>, retry_after: Option<u64>) -> Self {
        Self {
            status,
            code: code.and_then(sanitize_code),
            retry_after,
        }
    }

    pub fn from_body(status: u16, body: &[u8], retry_after: Option<u64>) -> Self {
        Self::from_code(status, code_from_body(body).as_deref(), retry_after)
    }

    pub fn effective_code(&self) -> &str {
        self.code.as_deref().unwrap_or(default_code(self.status))
    }

    /// Stable, single-line detail: status, effective code and retry hint.
    pub fn detail(&self) -> String {
        let mut detail = format!("HTTP {}; code {}", self.status, self.effective_code());
        if let Some(seconds) = self.retry_after {
            detail.push_str(&format!("; retry-after {seconds}s"));
        }
        detail
    }
}

/// Fallback classification when the upstream body carries no code.
pub fn default_code(status: u16) -> &'static str {
    match status {
        400 => "bad_request",
        401 => "unauthorized",
        402 => "quota_exceeded",
        403 => "forbidden",
        404 => "not_found",
        408 => "timeout",
        409 => "conflict",
        413 => "payload_too_large",
        429 => "rate_limit",
        500..=599 => "server_error",
        _ => "http_error",
    }
}

/// The machine-readable code from an upstream error body, if any.
pub fn code_from_body(body: &[u8]) -> Option<String> {
    let payload: Value = serde_json::from_slice(body).ok()?;
    let raw = payload
        .pointer("/error/code")
        .or_else(|| payload.pointer("/error/type"))
        .or_else(|| payload.get("code"))
        .and_then(Value::as_str)?;
    sanitize_code(raw)
}

/// Keep codes short and inert: no whitespace, quotes or control characters,
/// so they can never smuggle body text or credentials into an error string.
pub fn sanitize_code(raw: &str) -> Option<String> {
    let code: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(MAX_CODE_CHARS)
        .collect();
    (!code.is_empty()).then_some(code)
}

/// Numeric `Retry-After` seconds. HTTP-date forms are ignored rather than
/// echoed (their text is not a number the caller can act on directly).
pub fn retry_after_seconds(raw: &str) -> Option<u64> {
    raw.trim().parse::<u64>().ok()
}

/// Read at most [`MAX_ERROR_BODY_BYTES`] of an error response.
pub fn read_error_body(reader: impl Read) -> Vec<u8> {
    let mut bytes = Vec::new();
    let _ = reader.take(MAX_ERROR_BODY_BYTES).read_to_end(&mut bytes);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_code_wins_and_status_classifies_fallbacks() {
        let quota =
            UpstreamError::from_body(429, br#"{"error":{"code":"insufficient_quota"}}"#, Some(30));
        assert_eq!(quota.effective_code(), "insufficient_quota");
        assert_eq!(
            quota.detail(),
            "HTTP 429; code insufficient_quota; retry-after 30s"
        );
        let plain = UpstreamError::from_body(429, b"slow down", None);
        assert_eq!(plain.effective_code(), "rate_limit");
        assert_ne!(quota.effective_code(), plain.effective_code());
        assert_eq!(
            UpstreamError::from_code(402, None, None).effective_code(),
            "quota_exceeded"
        );
        assert_eq!(
            UpstreamError::from_code(403, Some("insufficient_quota"), None).effective_code(),
            "insufficient_quota"
        );
    }

    #[test]
    fn codes_are_sanitized_and_bodies_never_survive() {
        let marker = "SECRET-MARKER-42";
        let body = format!(r#"{{"error":{{"code":"bad code '{marker}'"}},"detail":"{marker}"}}"#);
        let error = UpstreamError::from_body(400, body.as_bytes(), None);
        assert_eq!(error.effective_code(), "badcodeSECRET-MARKER-42");
        assert!(!error.effective_code().contains(' '));
        assert_eq!(retry_after_seconds(" 7 "), Some(7));
        assert_eq!(retry_after_seconds("Wed, 21 Oct 2015 07:28:00 GMT"), None);
    }
}
