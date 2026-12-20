//! Rate-limit responses and the bounded audit write (#129), split out of
//! `http_io.rs` for the ratchet paydown.

use super::{response_headers, HttpError};
use crate::http::App;
use serde_json::{json, Value};
use std::io::Write;
use std::net::TcpStream;

/// The one `429` body. `send_rate_limited` and handlers that return a
/// rate-limit `Reply` share it, so tests assert exactly what production sends.
pub(crate) fn rate_limited_body() -> Value {
    json!({"_tag": "RateLimited", "message": "too many requests"})
}

/// At most one audit row per dedupe key and minute for a rate-limited
/// request, shared by the login path and the message/command/browser/
/// attachment/session routes: a rejected request must not grow the audit
/// table (each insert takes the store lock). `key` names the bucket scope
/// (the address for login, the action plus user elsewhere); `actor` and
/// `action` are the values a served request would audit.
///
/// Known limits, pre-existing and accepted: the login key is the client
/// address alone, so from one address only the first attempted username per
/// minute is audited; and the dedupe bucket lives in the in-memory limiter,
/// so a restart can add one extra row for the same minute.
pub(crate) fn audit_rate_limited(
    app: &App,
    key: &str,
    actor: &str,
    action: &str,
    ip: Option<&str>,
) {
    let key = format!("audit-rate-limited:{key}");
    if app
        .limiter
        .check(&key, 1, 60_000, crate::db::now_ms().max(0) as u64)
        .is_ok()
    {
        app.store
            .audit_best_effort(actor, action, "rate-limited", ip);
    }
}

pub(crate) fn send_rate_limited(
    stream: &mut TcpStream,
    retry_after_ms: u64,
    cookie: Option<&str>,
) -> Result<(), HttpError> {
    let text = rate_limited_body().to_string();
    let seconds = retry_after_ms.div_ceil(1000).max(1);
    let mut headers = response_headers(429, "application/json; charset=utf-8", text.len(), cookie);
    headers = headers.replace(
        "cache-control: no-store\r\n",
        &format!("cache-control: no-store\r\nretry-after: {seconds}\r\n"),
    );
    stream
        .write_all(headers.as_bytes())
        .and_then(|_| stream.write_all(text.as_bytes()))
        .map_err(|e| HttpError::new(500, e.to_string()))
}
