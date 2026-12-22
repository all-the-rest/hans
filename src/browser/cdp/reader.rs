//! CDP reader threads and the shared frame/message writer.
//!
//! Two transports share one reader state: the legacy RFC 6455 WebSocket over
//! the profile's `AF_UNIX` socket and Chromium's `--remote-debugging-pipe`
//! (NUL-delimited JSON on fd 3/fd 4). Both end in the same pending-call map
//! and event callback.

use super::framing::{
    encode_ws_frame, parse_ws_frame, random_mask, take_nul_message, WsFrame, MAX_FRAME_BYTES,
};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::fd::RawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub type EventCallback = Arc<dyn Fn(&Value) + Send + Sync>;
pub(super) type PendingCalls = Arc<Mutex<HashMap<u64, mpsc::Sender<Result<Value, String>>>>>;

/// Upper bound for one CDP command write on the pipe transport. A browser
/// that stops reading fd 3 must not hold the per-owner writer mutex forever;
/// on expiry the write fails with [`PIPE_WRITE_TIMEOUT_ERROR`], the pipe is
/// dropped (EOF to Chromium) and the caller closes the client.
pub(super) const PIPE_WRITE_TIMEOUT: Duration = Duration::from_secs(3);
pub(super) const PIPE_WRITE_TIMEOUT_ERROR: &str = "browser CDP write timed out";

/// One caller waiting for a CDP event instead of (or in addition to) the
/// command reply. Chrome's headless shell emits `Target.attachedToTarget` but
/// sends no reply for `Target.attachToTarget`; a real socket server may send
/// both. The waiter shares the pending-call channel, so whichever arrives
/// first completes the call.
pub(super) struct EventWaiter {
    pub(super) event: String,
    pub(super) matcher: Box<dyn Fn(&Value) -> bool + Send>,
    pub(super) sender: mpsc::Sender<Result<Value, String>>,
}

pub(super) type EventWaiters = Arc<Mutex<HashMap<u64, EventWaiter>>>;

/// One pipe write side: the fd is kept for poll-based bounded writes and the
/// deadline bounds a browser that stops reading.
pub(super) struct PipeSink {
    writer: Box<dyn Write + Send>,
    fd: RawFd,
    timeout: Duration,
}

/// One write side for either transport. The pipe variant is an `Option` so
/// `close` (or a timed-out write) can drop the write end (Chromium reads EOF
/// and shuts down); the WebSocket variant keeps the socket for the RFC 6455
/// close frame.
pub(super) enum WriterKind {
    WebSocket(UnixStream),
    Pipe(Option<PipeSink>),
}

pub(super) struct Writer {
    kind: Mutex<WriterKind>,
}

impl Writer {
    pub(super) fn websocket(stream: UnixStream) -> Self {
        Self {
            kind: Mutex::new(WriterKind::WebSocket(stream)),
        }
    }

    /// Wrap a pipe write end. The descriptor is switched to non-blocking so a
    /// full pipe returns `EAGAIN` and [`write_all_bounded`] can enforce the
    /// timeout with `poll` instead of blocking while holding the mutex.
    pub(super) fn pipe(
        writer: Box<dyn Write + Send>,
        fd: RawFd,
        timeout: Duration,
    ) -> Result<Self, String> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err("browser CDP pipe setup failed".to_string());
        }
        Ok(Self {
            kind: Mutex::new(WriterKind::Pipe(Some(PipeSink {
                writer,
                fd,
                timeout,
            }))),
        })
    }

    /// Write one CDP request: a masked WebSocket text frame on the socket
    /// transport, or JSON plus the NUL terminator on the pipe transport.
    pub(super) fn write_message(&self, text: &str) -> Result<(), String> {
        let mut guard = self.kind.lock().unwrap_or_else(|e| e.into_inner());
        match &mut *guard {
            WriterKind::WebSocket(stream) => {
                let mask = random_mask()?;
                let encoded = encode_ws_frame(
                    &WsFrame {
                        fin: true,
                        opcode: 0x1,
                        payload: text.as_bytes().to_vec(),
                    },
                    Some(mask),
                )?;
                stream
                    .write_all(&encoded)
                    .map_err(|_| "browser CDP write failed".to_string())?;
                stream
                    .flush()
                    .map_err(|_| "browser CDP write failed".to_string())
            }
            WriterKind::Pipe(slot) => {
                let Some(sink) = slot.as_mut() else {
                    return Err("browser CDP connection closed".to_string());
                };
                let result = write_all_bounded(sink, text.as_bytes())
                    .and_then(|_| write_all_bounded(sink, &[0]))
                    .and_then(|_| {
                        sink.writer
                            .flush()
                            .map_err(|_| "browser CDP write failed".to_string())
                    });
                if result.is_err() {
                    // A timed-out or failed pipe is unusable: dropping the
                    // write end gives Chromium EOF, and later writes report
                    // the closed connection instead of blocking again.
                    slot.take();
                }
                result
            }
        }
    }

    /// Answer a WebSocket ping. The pipe transport has no control frames.
    fn write_pong(&self, payload: &[u8]) -> Result<(), String> {
        let mut guard = self.kind.lock().unwrap_or_else(|e| e.into_inner());
        match &mut *guard {
            WriterKind::WebSocket(stream) => {
                let mask = random_mask()?;
                let encoded = encode_ws_frame(
                    &WsFrame {
                        fin: true,
                        opcode: 0xA,
                        payload: payload.to_vec(),
                    },
                    Some(mask),
                )?;
                stream
                    .write_all(&encoded)
                    .map_err(|_| "browser CDP write failed".to_string())
            }
            WriterKind::Pipe(_) => Ok(()),
        }
    }

    pub(super) fn close(&self) {
        let mut guard = self.kind.lock().unwrap_or_else(|e| e.into_inner());
        match &mut *guard {
            WriterKind::WebSocket(stream) => {
                let _ = encode_ws_frame(
                    &WsFrame {
                        fin: true,
                        opcode: 0x8,
                        payload: Vec::new(),
                    },
                    Some([0, 0, 0, 0]),
                )
                .map(|encoded| stream.write_all(&encoded));
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
            WriterKind::Pipe(sink) => {
                // Dropping the child's stdin closes the command pipe; Chromium
                // treats EOF as browser shutdown.
                sink.take();
            }
        }
    }
}

/// Write `bytes` completely, waiting at most the sink's timeout for a full
/// pipe. The descriptor is non-blocking, so a browser that stops reading
/// returns `EAGAIN`; `poll(POLLOUT)` then waits for the remaining budget.
fn write_all_bounded(sink: &mut PipeSink, mut bytes: &[u8]) -> Result<(), String> {
    let deadline = Instant::now() + sink.timeout;
    while !bytes.is_empty() {
        match sink.writer.write(bytes) {
            Ok(0) => return Err("browser CDP write failed".to_string()),
            Ok(written) => bytes = &bytes[written..],
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() || !wait_writable(sink.fd, remaining)? {
                    return Err(PIPE_WRITE_TIMEOUT_ERROR.to_string());
                }
            }
            Err(_) => return Err("browser CDP write failed".to_string()),
        }
    }
    Ok(())
}

/// Wait until `fd` accepts more bytes or the timeout expires. Returns whether
/// it became writable; an interrupted poll retries through the caller's loop.
fn wait_writable(fd: RawFd, timeout: Duration) -> Result<bool, String> {
    let mut pollfd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    let millis = timeout.as_millis().min(i32::MAX as u128) as i32;
    let ready = unsafe { libc::poll(&mut pollfd, 1, millis) };
    if ready < 0 {
        if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            return Ok(true);
        }
        return Err("browser CDP write failed".to_string());
    }
    Ok(ready > 0)
}

pub(super) struct ReaderState {
    pub(super) pending: PendingCalls,
    pub(super) event_waiters: EventWaiters,
    pub(super) closed: Arc<AtomicBool>,
    pub(super) on_event: EventCallback,
    /// Shared write side: RFC 6455 pong replies on the socket transport.
    pub(super) writer: Arc<Writer>,
}

impl ReaderState {
    fn fail_pending(&self, message: &str) {
        let senders: Vec<_> = {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            pending.drain().map(|(_, sender)| sender).collect()
        };
        for sender in senders {
            let _ = sender.send(Err(message.to_string()));
        }
        let waiters: Vec<_> = {
            let mut waiters = self.event_waiters.lock().unwrap_or_else(|e| e.into_inner());
            waiters.drain().map(|(_, waiter)| waiter.sender).collect()
        };
        for sender in waiters {
            let _ = sender.send(Err(message.to_string()));
        }
    }

    fn handle_message(&self, value: Value) {
        if let Some(id) = value.get("id").and_then(Value::as_u64) {
            let sender = {
                let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                pending.remove(&id)
            };
            if let Some(sender) = sender {
                let outcome = if let Some(error) = value.get("error") {
                    let message = error
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("CDP error");
                    Err(format!("browser CDP error: {message}"))
                } else {
                    Ok(value.get("result").cloned().unwrap_or(Value::Null))
                };
                let _ = sender.send(outcome);
            }
            return;
        }
        if value.get("method").is_some() {
            let method = value.get("method").and_then(Value::as_str).unwrap_or("");
            let matched: Vec<_> = {
                let mut waiters = self.event_waiters.lock().unwrap_or_else(|e| e.into_inner());
                let ids: Vec<u64> = waiters
                    .iter()
                    .filter(|(_, waiter)| waiter.event == method && (waiter.matcher)(&value))
                    .map(|(id, _)| *id)
                    .collect();
                ids.into_iter()
                    .filter_map(|id| waiters.remove(&id))
                    .collect()
            };
            for waiter in matched {
                let _ = waiter.sender.send(Ok(value.clone()));
            }
            (self.on_event)(&value);
        }
    }

    fn handle_complete_message(&self, payload: &[u8]) {
        let Ok(value) = serde_json::from_slice::<Value>(payload) else {
            return;
        };
        self.handle_message(value);
    }

    /// Event callbacks consume untrusted page data. A panic there must not
    /// kill the reader thread and silently strand pending calls: close the
    /// connection and fail everything in flight instead.
    pub(super) fn dispatch_message(&self, payload: &[u8]) {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.handle_complete_message(payload)
        }))
        .is_err()
        {
            self.closed.store(true, Ordering::SeqCst);
            self.fail_pending("browser CDP event handler failed");
        }
    }

    fn finish(&self, message: &str) {
        self.closed.store(true, Ordering::SeqCst);
        self.fail_pending(message);
    }
}

pub(super) fn reader_loop(mut stream: UnixStream, state: Arc<ReaderState>) {
    let mut buffer: Vec<u8> = Vec::new();
    let mut fragmented_opcode: Option<u8> = None;
    let mut fragmented_payload: Vec<u8> = Vec::new();
    let mut temp = [0u8; 8192];
    while !state.closed.load(Ordering::SeqCst) {
        match parse_ws_frame(&buffer, true) {
            Ok(Some((frame, consumed))) => {
                buffer.drain(..consumed);
                match frame.opcode {
                    0x1 | 0x2 => {
                        if fragmented_opcode.is_some() {
                            state.finish("browser CDP protocol error");
                            return;
                        }
                        if frame.fin {
                            if frame.opcode == 0x1 {
                                state.dispatch_message(&frame.payload);
                            }
                        } else {
                            fragmented_opcode = Some(frame.opcode);
                            fragmented_payload = frame.payload;
                        }
                    }
                    0x0 => {
                        let Some(opcode) = fragmented_opcode else {
                            state.finish("browser CDP protocol error");
                            return;
                        };
                        if fragmented_payload.len() + frame.payload.len() > MAX_FRAME_BYTES {
                            state.finish("browser CDP message too large");
                            return;
                        }
                        fragmented_payload.extend_from_slice(&frame.payload);
                        if frame.fin {
                            if opcode == 0x1 {
                                state.dispatch_message(&fragmented_payload);
                            }
                            fragmented_opcode = None;
                            fragmented_payload.clear();
                        }
                    }
                    0x8 => {
                        state.finish("browser CDP connection closed");
                        return;
                    }
                    0x9 => {
                        if let Err(error) = state.writer.write_pong(&frame.payload) {
                            state.finish(&format!("browser CDP pong failed: {error}"));
                            return;
                        }
                    }
                    0xA => {}
                    _ => {}
                }
                continue;
            }
            Ok(None) => {
                if buffer.len() > MAX_FRAME_BYTES + 14 {
                    state.finish("browser CDP frame too large");
                    return;
                }
            }
            Err(_) => {
                state.finish("browser CDP protocol error");
                return;
            }
        }
        match stream.read(&mut temp) {
            Ok(0) => break,
            Ok(n) => buffer.extend_from_slice(&temp[..n]),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
    state.finish("browser CDP connection closed");
}

/// Reader for the pipe transport: NUL-delimited JSON, no handshake and no
/// control frames. The cap (same as a WebSocket frame) bounds memory even
/// when the peer never sends a terminator.
pub(super) fn pipe_reader_loop<R: Read>(mut reader: R, state: Arc<ReaderState>) {
    let mut buffer: Vec<u8> = Vec::new();
    let mut temp = [0u8; 8192];
    loop {
        loop {
            match take_nul_message(&mut buffer, MAX_FRAME_BYTES) {
                Ok(Some(message)) => state.dispatch_message(&message),
                Ok(None) => break,
                Err(error) => {
                    state.finish(&error);
                    return;
                }
            }
        }
        match reader.read(&mut temp) {
            Ok(0) => break,
            Ok(n) => buffer.extend_from_slice(&temp[..n]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    state.finish("browser CDP connection closed");
}

#[cfg(test)]
#[path = "reader_tests.rs"]
mod tests;
