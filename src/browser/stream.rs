//! Attachment-bound live browser transport (#149).
//!
//! One authenticated WebSocket per client: the server pushes bounded JPEG
//! frames produced by the #92 pump and accepts the same whitelisted actions
//! and control transitions as the HTTP routes. A ticket is short-lived,
//! single-use and bound to `(owner, session, attachment)`; it travels in the
//! first WebSocket message, never in a URL or query string. Frames, events
//! and errors stay owner-scoped and carry no page content.

use crate::attachment::AttachmentRole;
use crate::browser::actions::parse_action;
use crate::browser::cdp::{encode_ws_frame, parse_ws_frame, websocket_accept, WsFrame};
use crate::db::now_ms;
use crate::http::{App, HttpError};
use crate::http_io::Request;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::{mpsc::TryRecvError, Arc, Mutex};
use std::time::{Duration, Instant};

/// A ticket is valid for one connect attempt and at most this long.
pub const TICKET_TTL_MS: i64 = 30_000;
/// Pending tickets across all owners; minting fails beyond it.
pub const MAX_TICKETS: usize = 64;
/// One owner cannot occupy the whole global ticket pool.
pub const MAX_TICKETS_PER_OWNER: usize = 8;
/// Bound on one client message (actions are already capped at 4 KiB).
const MAX_CLIENT_MESSAGE: usize = 16 * 1024;
const READ_TIMEOUT_MS: u64 = 100;
const TICKET_WAIT: Duration = Duration::from_secs(10);
const PING_INTERVAL_MS: i64 = 15_000;

const ERR_ATTACHMENT: &str = "browser attachment unavailable";
const ERR_ACTION: &str = "browser action failed";
const ERR_CONTROL: &str = "browser control is owner-only";
const ERR_PLAN: &str = "plan sessions cannot drive the browser";

struct StreamTicket {
    owner: String,
    session_id: String,
    attachment_id: String,
    expires_at: i64,
}

/// In-memory single-use tickets for the browser WebSocket. The clock is
/// injectable so expiry is testable without waiting.
pub struct StreamTickets {
    tickets: Mutex<BTreeMap<String, StreamTicket>>,
    streams: Mutex<BTreeMap<String, usize>>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl StreamTickets {
    pub fn new(clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        Self {
            tickets: Mutex::new(BTreeMap::new()),
            streams: Mutex::new(BTreeMap::new()),
            clock,
        }
    }

    fn streams_lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, usize>> {
        self.streams
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    pub fn stream_started(&self, attachment_id: &str) {
        let mut streams = self.streams_lock();
        *streams.entry(attachment_id.to_string()).or_insert(0) += 1;
    }

    /// Returns how many streams for this attachment are still open.
    pub fn stream_finished(&self, attachment_id: &str) -> usize {
        let mut streams = self.streams_lock();
        let remaining = streams
            .get(attachment_id)
            .copied()
            .unwrap_or(0)
            .saturating_sub(1);
        if remaining == 0 {
            streams.remove(attachment_id);
        } else {
            streams.insert(attachment_id.to_string(), remaining);
        }
        remaining
    }

    fn now(&self) -> i64 {
        (self.clock)()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, StreamTicket>> {
        self.tickets
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    /// Mint a ticket for an already validated owner/session/attachment.
    pub fn mint(
        &self,
        owner: &str,
        session_id: &str,
        attachment_id: &str,
    ) -> Result<(String, i64), String> {
        let now = self.now();
        let expires_at = now.saturating_add(TICKET_TTL_MS);
        let mut tickets = self.lock();
        tickets.retain(|_, ticket| ticket.expires_at > now);
        if tickets.len() >= MAX_TICKETS
            || tickets
                .values()
                .filter(|entry| entry.owner == owner)
                .count()
                >= MAX_TICKETS_PER_OWNER
        {
            return Err("too many pending browser stream tickets".to_string());
        }
        let ticket = crate::db::random_id("bst_");
        tickets.insert(
            ticket.clone(),
            StreamTicket {
                owner: owner.to_string(),
                session_id: session_id.to_string(),
                attachment_id: attachment_id.to_string(),
                expires_at,
            },
        );
        Ok((ticket, expires_at))
    }

    /// Redeem exactly once; unknown, used or expired tickets are `None`.
    pub fn redeem(&self, ticket: &str) -> Option<(String, String, String)> {
        let now = self.now();
        let mut tickets = self.lock();
        tickets.retain(|_, entry| entry.expires_at > now);
        tickets
            .remove(ticket)
            .map(|entry| (entry.owner, entry.session_id, entry.attachment_id))
    }

    pub fn remove_user(&self, owner: &str) {
        self.lock().retain(|_, ticket| ticket.owner != owner);
    }

    #[cfg(test)]
    pub fn pending(&self) -> usize {
        self.lock().len()
    }
}

pub(crate) fn handle(
    app: &App,
    stream: &mut TcpStream,
    _cookie: Option<&str>,
    session_id: &str,
    username: &str,
    request: &Request,
) -> Result<(), HttpError> {
    let Some(key) = request.header("sec-websocket-key") else {
        return Err(HttpError::new(400, "missing Sec-WebSocket-Key"));
    };
    if !request
        .header("upgrade")
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
    {
        return Err(HttpError::new(400, "expected a WebSocket upgrade"));
    }
    if request.header("sec-websocket-version") != Some("13") {
        return Err(HttpError::new(400, "unsupported WebSocket version"));
    }
    let accept = websocket_accept(key);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream
        .write_all(response.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|error| HttpError::new(500, error.to_string()))?;
    stream
        .set_read_timeout(Some(Duration::from_millis(READ_TIMEOUT_MS)))
        .map_err(|error| HttpError::new(500, error.to_string()))?;
    let _ = stream.set_nodelay(true);

    let mut buffer = Vec::new();
    let ticket = match await_ticket(stream, &mut buffer) {
        Ok(ticket) => ticket,
        Err(()) => {
            close(stream, 4001, "ticket required");
            return Ok(());
        }
    };
    let Some((owner, session, attachment_id)) = app.browser_frames.stream_tickets().redeem(&ticket)
    else {
        close(stream, 4001, "invalid ticket");
        return Ok(());
    };
    if owner != username || session != session_id {
        close(stream, 4001, "invalid ticket");
        return Ok(());
    }
    let Ok(active) =
        app.attachments
            .require_owned_attachment(username, session_id, "browser", &attachment_id)
    else {
        close(stream, 4002, "attachment unavailable");
        return Ok(());
    };
    let Ok(subscription) = app.events.try_subscribe(username, None) else {
        close(stream, 4002, "event stream unavailable");
        return Ok(());
    };
    if send_json(
        stream,
        &json!({
            "type": "ready",
            "protocol": crate::browser::CLIENT_PROTOCOL,
            "attachmentID": attachment_id,
            "role": active.role.as_str(),
            "control": app.browser_control.view(username, session_id).to_json()["control"],
        }),
    )
    .is_err()
    {
        return Ok(());
    }

    let mut role = active.role;
    // Keep the connection alive inside any legal idle TTL (1 s is legal).
    let ping_interval_ms = (app.attachments.idle_ttl_ms() as i64 / 2).clamp(1, PING_INTERVAL_MS);
    app.browser_frames
        .stream_tickets()
        .stream_started(&attachment_id);
    let _stream_guard = StreamGuard {
        app,
        username,
        session_id,
        attachment_id: attachment_id.clone(),
    };
    let mut last_ping = now_ms();
    loop {
        loop {
            match subscription.rx.try_recv() {
                Ok(event) => {
                    if event["data"]["sessionId"] != session_id {
                        continue;
                    }
                    match event["type"].as_str() {
                        Some("browser.frame") => {
                            let Some(frame_id) = event["data"]["frameID"].as_str() else {
                                continue;
                            };
                            let Ok(Some((_meta, jpeg))) = app
                                .browser_artifacts
                                .get_frame(username, session_id, frame_id)
                            else {
                                continue;
                            };
                            // Metadata first: external clients need the tab
                            // id and viewport size to map pointer input.
                            if send_json(
                                stream,
                                &json!({
                                    "type": "frame",
                                    "frameID": frame_id,
                                    "tabID": event["data"]["tabID"],
                                    "width": event["data"]["width"],
                                    "height": event["data"]["height"],
                                }),
                            )
                            .is_err()
                            {
                                return Ok(());
                            }
                            if send_frame(stream, 0x2, &jpeg).is_err() {
                                return Ok(());
                            }
                        }
                        Some("browser.control")
                            if send_json(
                                stream,
                                &json!({
                                    "type": "control",
                                    "control": event["data"]["control"],
                                }),
                            )
                            .is_err() =>
                        {
                            return Ok(());
                        }
                        _ => {}
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return Ok(()),
            }
        }
        if now_ms().saturating_sub(last_ping) >= ping_interval_ms {
            last_ping = now_ms();
            // Revalidate and count as activity: a detached, replaced or
            // expired attachment must not keep a server thread alive.
            if app
                .attachments
                .require_owned_attachment(username, session_id, "browser", &attachment_id)
                .is_err()
            {
                close(stream, 4002, "attachment unavailable");
                return Ok(());
            }
            if send_frame(stream, 0x9, b"").is_err() {
                return Ok(());
            }
        }
        match read_message(stream, &mut buffer) {
            Ok(Some(message)) => {
                if !handle_message(
                    app,
                    stream,
                    username,
                    session_id,
                    &attachment_id,
                    &mut role,
                    &message,
                ) {
                    break;
                }
            }
            Ok(None) => {}
            Err(()) => break,
        }
    }
    close(stream, 1000, "bye");
    Ok(())
}

fn await_ticket(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> Result<String, ()> {
    let deadline = Instant::now() + TICKET_WAIT;
    loop {
        if Instant::now() >= deadline {
            return Err(());
        }
        let Some(message) = read_message(stream, buffer)? else {
            continue;
        };
        let value: Value = serde_json::from_slice(&message).map_err(|_| ())?;
        let ticket = value.get("ticket").and_then(Value::as_str).ok_or(())?;
        if ticket.len() > 128
            || !ticket
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        {
            return Err(());
        }
        return Ok(ticket.to_string());
    }
}

/// One message from the client, or `None` on a read timeout. Enforces masked
/// client frames, no fragmentation and a bounded buffer.
fn read_message(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> Result<Option<Vec<u8>>, ()> {
    let mut chunk = [0u8; 8192];
    match stream.read(&mut chunk) {
        Ok(0) => return Err(()),
        Ok(read) => buffer.extend_from_slice(&chunk[..read]),
        Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
        Err(_) => return Err(()),
    }
    if buffer.len() > MAX_CLIENT_MESSAGE + 64 {
        return Err(());
    }
    loop {
        if buffer.len() >= 2 && buffer[1] & 0x80 == 0 {
            return Err(()); // client frames must be masked
        }
        match parse_ws_frame(buffer, false) {
            Ok(Some((frame, used))) => {
                buffer.drain(..used);
                if !frame.fin {
                    return Err(());
                }
                match frame.opcode {
                    0x1 | 0x2 => return Ok(Some(frame.payload)),
                    0x8 => return Err(()),
                    0x9 => send_frame(stream, 0xA, &frame.payload)?,
                    0xA => {}
                    _ => return Err(()),
                }
            }
            Ok(None) => return Ok(None),
            Err(_) => return Err(()),
        }
    }
}

fn handle_message(
    app: &App,
    stream: &mut TcpStream,
    username: &str,
    session_id: &str,
    attachment_id: &str,
    role: &mut AttachmentRole,
    message: &[u8],
) -> bool {
    if message.len() > MAX_CLIENT_MESSAGE {
        let _ = send_json(
            stream,
            &json!({"type": "error", "message": "message too large"}),
        );
        return true;
    }
    let Ok(value) = serde_json::from_slice::<Value>(message) else {
        let _ = send_json(
            stream,
            &json!({"type": "error", "message": "invalid message"}),
        );
        return true;
    };
    if value.get("type").and_then(Value::as_str) == Some("ping") {
        let _ = send_json(stream, &json!({"type": "pong"}));
        return true;
    }
    if value.get("control").is_some() {
        return handle_control(
            app,
            stream,
            username,
            session_id,
            attachment_id,
            *role,
            &value,
        );
    }
    if value.get("action").is_some() {
        return handle_action(
            app,
            stream,
            username,
            session_id,
            attachment_id,
            role,
            &value,
        );
    }
    let _ = send_json(
        stream,
        &json!({"type": "error", "message": "unknown message"}),
    );
    true
}

fn handle_action(
    app: &App,
    stream: &mut TcpStream,
    username: &str,
    session_id: &str,
    attachment_id: &str,
    role: &AttachmentRole,
    value: &Value,
) -> bool {
    let (Some(action), Some(tab_id)) = (
        value.get("action").and_then(Value::as_str),
        value.get("tabID").and_then(Value::as_str),
    ) else {
        let _ = send_json(stream, &json!({"type": "error", "message": ERR_ACTION}));
        return true;
    };
    let args = value.get("args").cloned().unwrap_or_else(|| json!({}));
    if parse_action(action, &args).is_err() {
        let _ = send_json(stream, &json!({"type": "error", "message": ERR_ACTION}));
        return true;
    }
    let Ok(active) = app
        .attachments
        .require_attachment(username, session_id, "browser")
    else {
        let _ = send_json(stream, &json!({"type": "error", "message": ERR_ATTACHMENT}));
        return true;
    };
    if active.id != attachment_id || *role != AttachmentRole::Controller {
        let _ = send_json(stream, &json!({"type": "error", "message": ERR_ATTACHMENT}));
        return true;
    }
    let Ok(Some(session)) = app.store.get_session(session_id, username) else {
        let _ = send_json(stream, &json!({"type": "error", "message": ERR_ACTION}));
        return true;
    };
    if session.agent == "plan" {
        let _ = send_json(stream, &json!({"type": "error", "message": ERR_PLAN}));
        return true;
    }
    if app
        .browser_control
        .authorize_owner(username, session_id, attachment_id)
        .is_err()
    {
        let _ = send_json(stream, &json!({"type": "error", "message": ERR_CONTROL}));
        return true;
    }
    match app
        .browser
        .owner_action(username, session_id, &session.agent, tab_id, action, &args)
    {
        Ok(_) => {
            app.store.audit_best_effort(
                username,
                "browser.action",
                &format!("{session_id}:{attachment_id}:{action}:ok"),
                None,
            );
            let _ = send_json(
                stream,
                &json!({"type": "action", "action": action, "ok": true}),
            );
        }
        Err(_) => {
            app.store.audit_best_effort(
                username,
                "browser.action",
                &format!("{session_id}:{attachment_id}:{action}:failed"),
                None,
            );
            let _ = send_json(stream, &json!({"type": "error", "message": ERR_ACTION}));
        }
    }
    true
}

fn handle_control(
    app: &App,
    stream: &mut TcpStream,
    username: &str,
    session_id: &str,
    attachment_id: &str,
    role: AttachmentRole,
    value: &Value,
) -> bool {
    let control = value.get("control").and_then(Value::as_str).unwrap_or("");
    let release = value
        .get("release")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !matches!(control, "agent" | "owner") {
        let _ = send_json(stream, &json!({"type": "error", "message": ERR_CONTROL}));
        return true;
    }
    let Ok(Some(session)) = app.store.get_session(session_id, username) else {
        let _ = send_json(stream, &json!({"type": "error", "message": ERR_CONTROL}));
        return true;
    };
    if session.agent == "plan" {
        let _ = send_json(stream, &json!({"type": "error", "message": ERR_PLAN}));
        return true;
    }
    // Every control transition, including release, belongs to the active
    // controller: a read-only viewer must not yank the owner's lease.
    let Ok(active) = app
        .attachments
        .require_attachment(username, session_id, "browser")
    else {
        let _ = send_json(stream, &json!({"type": "error", "message": ERR_ATTACHMENT}));
        return true;
    };
    if role != AttachmentRole::Controller || active.id != attachment_id {
        let _ = send_json(stream, &json!({"type": "error", "message": ERR_CONTROL}));
        return true;
    }
    let view = if control == "agent" || release {
        app.browser_control.release(username, session_id)
    } else {
        match app
            .browser_control
            .takeover(username, session_id, attachment_id, &session.agent)
        {
            Ok(view) => view,
            Err(_) => {
                let _ = send_json(stream, &json!({"type": "error", "message": ERR_CONTROL}));
                return true;
            }
        }
    };
    app.store.audit_best_effort(
        username,
        "browser.control",
        &format!("{session_id}:{control}"),
        None,
    );
    let _ = send_json(
        stream,
        &json!({"type": "control", "control": view.to_json()["control"]}),
    );
    true
}

fn send_json(stream: &mut TcpStream, value: &Value) -> Result<(), ()> {
    let payload = serde_json::to_vec(value).map_err(|_| ())?;
    send_frame(stream, 0x1, &payload)
}

fn send_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) -> Result<(), ()> {
    let frame = WsFrame {
        fin: true,
        opcode,
        payload: payload.to_vec(),
    };
    let bytes = encode_ws_frame(&frame, None).map_err(|_| ())?;
    stream
        .write_all(&bytes)
        .and_then(|_| stream.flush())
        .map_err(|_| ())
}

fn close(stream: &mut TcpStream, code: u16, reason: &str) {
    let mut payload = code.to_be_bytes().to_vec();
    payload.extend_from_slice(reason.as_bytes());
    let _ = send_frame(stream, 0x8, &payload);
}

/// Marks the attachment disconnected when the last live stream for it ends,
/// so a closed viewer does not hold a slot until the idle TTL. A client that
/// mixes this stream with HTTP calls on the same attachment counts as
/// disconnected when its last stream ends; the HTTP token keeps working
/// during the disconnect grace.
struct StreamGuard<'a> {
    app: &'a App,
    username: &'a str,
    session_id: &'a str,
    attachment_id: String,
}

impl Drop for StreamGuard<'_> {
    fn drop(&mut self) {
        let remaining = self
            .app
            .browser_frames
            .stream_tickets()
            .stream_finished(&self.attachment_id);
        if remaining == 0 {
            let _ = self.app.attachments.disconnect(
                self.username,
                self.session_id,
                &self.attachment_id,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, Ordering};

    fn registry(now: Arc<AtomicI64>) -> StreamTickets {
        StreamTickets::new(Arc::new(move || now.load(Ordering::SeqCst)))
    }

    #[test]
    fn tickets_are_single_use_and_expire() {
        let now = Arc::new(AtomicI64::new(1_000));
        let tickets = registry(now.clone());
        let (ticket, expires_at) = tickets.mint("alice", "ses_1", "att_1").unwrap();
        assert_eq!(expires_at, 31_000);
        assert_eq!(tickets.pending(), 1);
        assert_eq!(
            tickets.redeem(&ticket),
            Some((
                "alice".to_string(),
                "ses_1".to_string(),
                "att_1".to_string()
            ))
        );
        assert_eq!(tickets.redeem(&ticket), None, "a ticket works exactly once");

        let (expiring, _) = tickets.mint("alice", "ses_1", "att_1").unwrap();
        now.store(31_001, Ordering::SeqCst);
        assert_eq!(tickets.redeem(&expiring), None);
        assert_eq!(tickets.pending(), 0, "expired tickets are pruned");
    }

    #[test]
    fn tickets_are_owner_scoped_and_capped() {
        let now = Arc::new(AtomicI64::new(0));
        let tickets = registry(now);
        for index in 0..MAX_TICKETS_PER_OWNER {
            tickets
                .mint("alice", "ses_1", &format!("att_{index}"))
                .unwrap();
        }
        assert!(
            tickets.mint("alice", "ses_1", "att_over").is_err(),
            "one owner cannot occupy the whole pool"
        );
        tickets.remove_user("alice");
        assert_eq!(tickets.pending(), 0);

        // The global cap still applies across owners.
        for owner in 0..(MAX_TICKETS / MAX_TICKETS_PER_OWNER) {
            for index in 0..MAX_TICKETS_PER_OWNER {
                tickets
                    .mint(&format!("user{owner}"), "ses_1", &format!("att_{index}"))
                    .unwrap();
            }
        }
        assert_eq!(tickets.pending(), MAX_TICKETS);
        assert!(tickets.mint("late", "ses_1", "att_late").is_err());
    }
}
