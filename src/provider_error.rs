//! Sanitized upstream provider failures (issue #147).
//!
//! Only the HTTP status, a classified machine-readable code and the numeric
//! `Retry-After` survive. The response body is inspected for `error.code` and
//! then dropped: no body text, request text or credential is ever returned.

use serde_json::Value;
use std::fmt;
use std::io::{ErrorKind, Read};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

/// Cap for the error body we inspect; everything beyond is discarded.
pub const MAX_ERROR_BODY_BYTES: u64 = 64 * 1024;
const MAX_RAW_CODE_CHARS: usize = 128;
/// How often a cancellable error-body read checks the cancel flag.
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// A sanitized upstream failure. Fields are private: the only code that can
/// leave this type is the fixed vocabulary below, never the raw upstream text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamError {
    status: u16,
    code: Option<String>,
    retry_after: Option<u64>,
    native_context_rejection: bool,
}

impl UpstreamError {
    pub fn from_code(status: u16, code: Option<&str>, retry_after: Option<u64>) -> Self {
        Self {
            status,
            code: code.and_then(classify_code).map(str::to_string),
            retry_after,
            // Exact machine-readable codes only. In particular a generic
            // 413, quota/rate-limit response, Retry-After, or free-form body
            // text must not become an automatic recovery candidate.
            native_context_rejection: matches!(status, 400 | 413)
                && retry_after.is_none()
                && matches!(
                    code,
                    Some(
                        "context_length_exceeded"
                            | "context_limit_exceeded"
                            | "context_window_exceeded"
                    )
                ),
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
        self.to_string()
    }
}

impl fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HTTP {}; code {}", self.status, self.effective_code())?;
        if let Some(seconds) = self.retry_after {
            write!(f, "; retry-after {seconds}s")?;
        }
        Ok(())
    }
}

impl std::error::Error for UpstreamError {}

/// Typed classification for a provider request failure. The error display is
/// still the existing sanitized message. Only a native initial HTTP rejection
/// can set the context-candidate bit. This is classification, not authorization
/// to retry, auto-compact, or execute any tool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderFailure {
    message: String,
    native_context_rejection: bool,
}

impl ProviderFailure {
    pub(crate) fn from_native_http_rejection(
        upstream: UpstreamError,
        retry_hint_present: bool,
        body_complete: bool,
    ) -> Self {
        Self {
            message: format!("provider request failed ({})", upstream.detail()),
            native_context_rejection: upstream.native_context_rejection
                && !retry_hint_present
                && body_complete,
        }
    }

    /// True only for an allowlisted context code on the initial native HTTP
    /// status rejection with a complete, bounded error body, before an SSE
    /// stream was accepted.
    /// Callers must still enforce user opt-in, cancellation, no deltas/side
    /// effects, model budget, and the one-retry boundary independently.
    pub fn is_native_context_rejection(&self) -> bool {
        self.native_context_rejection
    }
}

impl From<String> for ProviderFailure {
    fn from(message: String) -> Self {
        Self {
            message,
            native_context_rejection: false,
        }
    }
}

impl fmt::Display for ProviderFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ProviderFailure {}

/// Fallback classification when the upstream body carries no recognized code.
pub fn default_code(status: u16) -> &'static str {
    match status {
        401 | 403 => "auth",
        402 => "billing",
        429 => "rate_limited",
        500..=599 => "server_error",
        _ => "other",
    }
}

/// The raw machine-readable code from an upstream error body, if any.
///
/// A present-but-non-string `error.code` (for example `null`) must not defeat
/// the fallback chain, so each step filters to a usable string before the next
/// one is tried.
pub fn code_from_body(body: &[u8]) -> Option<String> {
    let payload: Value = serde_json::from_slice(body).ok()?;
    fn nonempty(value: Option<&Value>) -> Option<&str> {
        value
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
    }
    let raw = nonempty(payload.pointer("/error/code"))
        .or_else(|| nonempty(payload.pointer("/error/type")))
        .or_else(|| nonempty(payload.get("code")))?;
    Some(raw.chars().take(MAX_RAW_CODE_CHARS).collect())
}

/// Fold a free-form upstream code into the fixed vocabulary.
///
/// Matching is per token, never per substring, and the raw code is discarded:
/// a credential embedded in `error.code` can neither select a category by
/// accident nor survive into an error string.
pub fn classify_code(raw: &str) -> Option<&'static str> {
    let lower = raw.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .collect();
    let has = |needles: &[&str]| tokens.iter().any(|token| needles.contains(token));
    // Quota only on explicit exhaustion signals: `resource_exhausted` is a
    // resource limit, not an exhausted quota.
    let quota = (has(&["quota"]) && has(&["insufficient", "exceeded", "exhausted", "hard"]))
        || (has(&["credit", "credits"]) && has(&["balance", "low", "exhausted", "insufficient"]))
        || (has(&["billing"])
            && has(&["hard"])
            && has(&["limit"])
            && has(&["reached", "exceeded"]));
    if quota {
        return Some("quota_exhausted");
    }
    if has(&["rate", "ratelimit", "throttle", "throttled", "throttling"])
        || (has(&["too"]) && has(&["many"]))
    {
        return Some("rate_limited");
    }
    if has(&[
        "auth",
        "authentication",
        "authorization",
        "unauthorized",
        "forbidden",
        "permission",
        "key",
        "apikey",
        "credential",
        "credentials",
    ]) {
        return Some("auth");
    }
    if has(&[
        "billing",
        "payment",
        "invoice",
        "subscription",
        "plan",
        "charge",
    ]) {
        return Some("billing");
    }
    if has(&[
        "server",
        "internal",
        "unavailable",
        "overloaded",
        "upstream",
        "timeout",
        "gateway",
    ]) {
        return Some("server_error");
    }
    None
}

/// Numeric `Retry-After` seconds. HTTP-date forms are ignored rather than
/// echoed (their text is not a number the caller can act on directly).
pub fn retry_after_seconds(raw: &str) -> Option<u64> {
    raw.trim().parse::<u64>().ok()
}

/// Cancellable error-body read for a transport whose blocking read cannot be
/// interrupted: the reader runs on a detached thread while the caller polls
/// `cancelled` every [`CANCEL_POLL_INTERVAL`]. Returns `None` on cancellation;
/// the receiver is dropped and the thread ends at its own transport deadline
/// (never joined, and its result never reaches an error string).
pub fn read_error_body_cancellable(
    reader: impl Read + Send + 'static,
    deadline: Instant,
    cancelled: impl Fn() -> bool,
) -> Option<Vec<u8>> {
    let (sender, receiver) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("hans-provider-error-body".to_string())
        .spawn(move || {
            let _ = sender.send(read_error_body_until(reader, deadline, || false));
        });
    if spawned.is_err() {
        // No thread available: keep the status classification with an empty
        // body instead of panicking or pretending the turn was cancelled.
        return Some(Vec::new());
    }
    loop {
        if cancelled() {
            return None;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        match receiver.recv_timeout(remaining.min(CANCEL_POLL_INTERVAL)) {
            Ok(bytes) => return Some(bytes),
            Err(RecvTimeoutError::Timeout) => {
                if Instant::now() >= deadline {
                    // The reader thread is bounded by the same deadline; give
                    // it one poll interval to hand over what it read. `None`
                    // stays reserved for observed cancellation, so a reader
                    // that is still blocked must not erase the HTTP status.
                    let bytes = receiver
                        .recv_timeout(CANCEL_POLL_INTERVAL)
                        .unwrap_or_default();
                    return if cancelled() { None } else { Some(bytes) };
                }
            }
            Err(RecvTimeoutError::Disconnected) => return Some(Vec::new()),
        }
    }
}

/// Deadline- and cancellation-bounded error-body read: timeout/would-block
/// reads are retried only while the wall-clock deadline has not expired and
/// `cancelled` is false, then whatever was read so far is returned.
pub fn read_error_body_until(
    reader: impl Read,
    deadline: Instant,
    cancelled: impl FnMut() -> bool,
) -> Vec<u8> {
    read_error_body_with_completion(reader, deadline, cancelled).bytes
}

/// The ordinary diagnostic path still gets partial bytes. The typed native
/// rejection path separately requires a clean EOF before any read cap,
/// timeout, interruption or transport error, and validates HTTP framing.
pub(crate) struct ErrorBodyRead {
    pub bytes: Vec<u8>,
    pub complete: bool,
}

pub(crate) fn read_error_body_with_completion(
    mut reader: impl Read,
    deadline: Instant,
    mut cancelled: impl FnMut() -> bool,
) -> ErrorBodyRead {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut complete = false;
    while (bytes.len() as u64) < MAX_ERROR_BODY_BYTES {
        if Instant::now() >= deadline || cancelled() {
            break;
        }
        match reader.read(&mut chunk) {
            Ok(0) => {
                complete = Instant::now() < deadline && !cancelled();
                break;
            }
            Ok(count) => {
                let remaining = MAX_ERROR_BODY_BYTES as usize - bytes.len();
                bytes.extend_from_slice(&chunk[..count.min(remaining)]);
            }
            Err(error) if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                if Instant::now() >= deadline || cancelled() {
                    break;
                }
                continue;
            }
            Err(_) => break,
        }
    }
    ErrorBodyRead { bytes, complete }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn type_fallback_when_code_is_present_but_not_a_string() {
        let body = br#"{"error":{"code":null,"type":"insufficient_quota"}}"#;
        assert_eq!(code_from_body(body).as_deref(), Some("insufficient_quota"));
        let error = UpstreamError::from_body(429, body, None);
        assert_eq!(error.effective_code(), "quota_exhausted");
    }

    #[test]
    fn upstream_codes_map_to_the_fixed_vocabulary() {
        let code = |status: u16, body: &[u8]| {
            UpstreamError::from_body(status, body, None)
                .effective_code()
                .to_string()
        };
        assert_eq!(
            code(429, br#"{"error":{"code":"insufficient_quota"}}"#),
            "quota_exhausted"
        );
        assert_eq!(code(429, b"slow down"), "rate_limited");
        assert_eq!(
            code(401, br#"{"error":{"code":"invalid_api_key"}}"#),
            "auth"
        );
        assert_eq!(
            code(402, br#"{"error":{"code":"payment_required"}}"#),
            "billing"
        );
        assert_eq!(
            code(503, br#"{"error":{"code":"server_error"}}"#),
            "server_error"
        );
        assert_eq!(code(400, br#"{"error":{"code":"weird_code"}}"#), "other");
        assert_eq!(
            code(403, br#"{"error":{"code":"insufficient_quota"}}"#),
            "quota_exhausted"
        );
        assert_eq!(code(402, b"{}"), "billing");
        // Ambiguous resource limits are not exhausted quota.
        assert_eq!(
            code(429, br#"{"error":{"code":"resource_exhausted"}}"#),
            "rate_limited"
        );
        assert_eq!(
            code(400, br#"{"error":{"code":"context_limit_exceeded"}}"#),
            "other"
        );
        assert_ne!(
            code(429, br#"{"error":{"code":"context_limit_exceeded"}}"#),
            "quota_exhausted"
        );
        // Positive quota fixtures, including billing/credit exhaustion.
        assert_eq!(
            code(429, br#"{"error":{"code":"quota_exceeded"}}"#),
            "quota_exhausted"
        );
        assert_eq!(
            code(429, br#"{"error":{"code":"billing_hard_limit_reached"}}"#),
            "quota_exhausted"
        );
        assert_eq!(
            code(429, br#"{"error":{"code":"credit_balance_too_low"}}"#),
            "quota_exhausted"
        );
        // Soft limits and warnings do not establish exhaustion.
        assert_eq!(
            code(402, br#"{"error":{"code":"billing_soft_limit_reached"}}"#),
            "billing"
        );
        assert_eq!(
            code(402, br#"{"error":{"code":"billing_limit_warning"}}"#),
            "billing"
        );
        let quota =
            UpstreamError::from_body(429, br#"{"error":{"code":"insufficient_quota"}}"#, Some(30));
        assert_eq!(
            quota.detail(),
            "HTTP 429; code quota_exhausted; retry-after 30s"
        );
        assert_eq!(quota.detail(), quota.to_string());
    }

    #[test]
    fn codes_are_restricted_to_the_fixed_vocabulary() {
        let marker = "SECRET-MARKER-42";
        let body = format!(r#"{{"error":{{"code":"bad code '{marker}'"}},"detail":"{marker}"}}"#);
        let error = UpstreamError::from_body(400, body.as_bytes(), None);
        assert_eq!(error.effective_code(), "other");
        assert!(!error.detail().contains(marker));
        let keyed = format!(r#"{{"error":{{"code":"sk-{marker}"}}}}"#);
        assert!(!UpstreamError::from_body(401, keyed.as_bytes(), None)
            .detail()
            .contains(marker));
        assert_eq!(retry_after_seconds(" 7 "), Some(7));
        assert_eq!(retry_after_seconds("Wed, 21 Oct 2015 07:28:00 GMT"), None);
        // Whitespace-only nested fields must not suppress a later candidate.
        assert_eq!(
            code_from_body(br#"{"error":{"code":"   ","type":"\t"},"code":"rate_limit"}"#)
                .as_deref(),
            Some("rate_limit")
        );
        assert_eq!(
            code_from_body(br#"{"error":{"code":null,"type":"   "},"code":"top_code"}"#).as_deref(),
            Some("top_code")
        );
    }

    struct Stalled;
    impl Read for Stalled {
        fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(ErrorKind::WouldBlock))
        }
    }

    #[test]
    fn error_body_read_stops_at_deadline() {
        let started = Instant::now();
        let bytes = read_error_body_until(Stalled, started + Duration::from_millis(20), || false);
        assert!(bytes.is_empty());
        assert!(started.elapsed() >= Duration::from_millis(20));
    }

    #[test]
    fn error_body_read_stops_on_cancellation() {
        let started = Instant::now();
        let bytes = read_error_body_until(Stalled, started + Duration::from_secs(5), || {
            started.elapsed() >= Duration::from_millis(10)
        });
        assert!(bytes.is_empty());
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn cancellable_error_body_read_keeps_result_after_deadline_without_cancel() {
        struct Slow(Duration);
        impl Read for Slow {
            fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
                std::thread::sleep(self.0);
                Ok(0)
            }
        }
        let started = Instant::now();
        let outcome = read_error_body_cancellable(
            Slow(Duration::from_millis(300)),
            started + Duration::from_millis(20),
            || false,
        );
        assert!(
            outcome.is_some(),
            "a non-cancelled read must keep a result for status classification"
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn cancellable_error_body_read_returns_promptly() {
        struct Sleeper(Duration);
        impl Read for Sleeper {
            fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
                std::thread::sleep(self.0);
                Ok(0)
            }
        }
        let started = Instant::now();
        let outcome = read_error_body_cancellable(
            Sleeper(Duration::from_secs(2)),
            started + Duration::from_secs(2),
            || started.elapsed() >= Duration::from_millis(10),
        );
        assert!(outcome.is_none());
        assert!(started.elapsed() < Duration::from_millis(500));
    }
}
