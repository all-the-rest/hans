//! `GET /api/events`: per-owner SSE stream over the in-memory event bus.
//! Authenticated by the `http.rs` dispatcher; rate-limited per user.

use crate::db::now_ms;
use crate::http::{send_rate_limited, App, HttpError};
use std::io::Write;
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

/// Connections per user per minute for `GET /api/events` (token bucket).
pub const EVENTS_PER_MINUTE: u32 = 30;
/// Refill window of the `GET /api/events` token bucket: one token every
/// `EVENTS_WINDOW_MS / EVENTS_PER_MINUTE` milliseconds.
pub const EVENTS_WINDOW_MS: u64 = 60_000;
/// Quiet interval after which the stream writes a `: ping` comment frame, so
/// a client's read timeout stays bounded between events.
pub const PING_INTERVAL: Duration = Duration::from_secs(15);

#[allow(clippy::too_many_arguments)]
pub(crate) fn handle(
    app: &App,
    stream: &mut TcpStream,
    username: &str,
    since: Option<u64>,
    cookie: Option<&str>,
) -> Result<(), HttpError> {
    if let Err(retry_after_ms) = app.limiter.check(
        &format!("events:{username}"),
        EVENTS_PER_MINUTE,
        EVENTS_WINDOW_MS,
        now_ms().max(0) as u64,
    ) {
        return send_rate_limited(stream, retry_after_ms, cookie);
    }
    let subscription = match app.events.try_subscribe(username, since) {
        Ok(subscription) => subscription,
        Err(_) => return send_rate_limited(stream, 60_000, cookie),
    };
    let mut out = stream
        .try_clone()
        .map_err(|e| HttpError::new(500, e.to_string()))?;
    let mut headers = String::from(
        "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream; charset=utf-8\r\ncache-control: no-store, no-transform\r\nconnection: keep-alive\r\nx-accel-buffering: no\r\nx-content-type-options: nosniff\r\n",
    );
    if let Some(cookie) = cookie {
        headers.push_str(&format!("set-cookie: {cookie}\r\n"));
    }
    headers.push_str(&crate::http::cors_headers());
    headers.push_str("\r\n: hans events\n\n");
    if out.write_all(headers.as_bytes()).is_err() {
        return Ok(());
    }
    loop {
        match subscription.rx.recv_timeout(PING_INTERVAL) {
            Ok(event) => {
                let seq = event
                    .get("seq")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let frame = format!("id: {seq}\ndata: {}\n\n", event.as_ref());
                if out.write_all(frame.as_bytes()).is_err() {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if out.write_all(b": ping\n\n").is_err() {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let _ = out.shutdown(Shutdown::Read);
    let _ = out.flush();
    Ok(())
}
