//! CDP client: WebSocket handshake over the profile's `AF_UNIX` socket.

use super::connect::connect_with_timeout;
use super::framing::{websocket_accept, WsFrame};
use super::peer::{check_peer_uid, check_socket_path};
use super::reader::{reader_loop, write_frame, EventCallback, PendingCalls, ReaderState};
use base64::Engine;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_HANDSHAKE_BYTES: usize = 16 * 1024;

pub struct CdpClient {
    writer: Arc<Mutex<UnixStream>>,
    pending: PendingCalls,
    next_id: AtomicU64,
    closed: Arc<AtomicBool>,
}

impl CdpClient {
    pub fn connect(
        path: &Path,
        expected_uid: u32,
        timeout: Duration,
        on_event: EventCallback,
    ) -> Result<Self, String> {
        Self::connect_expecting(path, expected_uid, expected_uid, timeout, on_event)
    }

    /// Shared body of [`Self::connect`]. `lstat_uid` guards the path before it
    /// is contacted; `peer_uid` is the mandatory `SO_PEERCRED` expectation
    /// after connecting. Production passes the same profile UID for both; the
    /// split exists so a unit test can prove that the peer check rejects when
    /// the pre-connect check passed (the real cross-UID boundary needs root).
    fn connect_expecting(
        path: &Path,
        lstat_uid: u32,
        peer_uid: u32,
        timeout: Duration,
        on_event: EventCallback,
    ) -> Result<Self, String> {
        // Pre-connect check: never even contact a socket that lstat says is
        // not the expected owner's socket (for example a planted symlink).
        // The connect itself is bounded by `connect_with_timeout`: a socket
        // with a full backlog cannot stall this thread indefinitely before
        // SO_PEERCRED runs.
        check_socket_path(path, lstat_uid)?;
        let mut stream = connect_with_timeout(path, timeout)?;
        check_peer_uid(&stream, peer_uid)?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|_| "browser CDP socket timeout setup failed".to_string())?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|_| "browser CDP socket timeout setup failed".to_string())?;
        let mut key_bytes = [0u8; 16];
        getrandom::fill(&mut key_bytes)
            .map_err(|_| "no entropy for WebSocket handshake".to_string())?;
        let key = base64::engine::general_purpose::STANDARD.encode(key_bytes);
        let request = format!(
            "GET /devtools/browser HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|_| "browser CDP handshake write failed".to_string())?;
        stream
            .flush()
            .map_err(|_| "browser CDP handshake write failed".to_string())?;
        let mut handshake = Vec::new();
        let mut byte = [0u8; 1];
        while !handshake.ends_with(b"\r\n\r\n") {
            if handshake.len() > MAX_HANDSHAKE_BYTES {
                return Err("browser CDP handshake response too large".to_string());
            }
            match stream.read(&mut byte) {
                Ok(1) => handshake.push(byte[0]),
                Ok(_) => return Err("browser CDP handshake closed".to_string()),
                Err(_) => return Err("browser CDP handshake timed out".to_string()),
            }
        }
        let header = String::from_utf8(handshake)
            .map_err(|_| "browser CDP handshake is not valid UTF-8".to_string())?;
        let mut lines = header.split("\r\n");
        let status = lines.next().unwrap_or("");
        if !status.contains(" 101 ") {
            return Err("browser CDP WebSocket upgrade refused".to_string());
        }
        let expected = websocket_accept(&key);
        let mut accept = None;
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("sec-websocket-accept") {
                    accept = Some(value.trim().to_string());
                }
            }
        }
        if accept.as_deref() != Some(expected.as_str()) {
            return Err("browser CDP WebSocket accept mismatch".to_string());
        }
        stream
            .set_read_timeout(Some(Duration::from_millis(250)))
            .map_err(|_| "browser CDP socket timeout setup failed".to_string())?;
        let reader_stream = stream
            .try_clone()
            .map_err(|_| "browser CDP socket clone failed".to_string())?;
        let writer = Arc::new(Mutex::new(stream));
        let pending = Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let state = Arc::new(ReaderState {
            pending: pending.clone(),
            closed: closed.clone(),
            on_event,
            writer: writer.clone(),
        });
        let reader_state = state.clone();
        let _ = std::thread::Builder::new()
            .name("hans-cdp-reader".to_string())
            .spawn(move || reader_loop(reader_stream, reader_state))
            .map_err(|_| "cannot start browser CDP reader".to_string())?;
        Ok(Self {
            writer,
            pending,
            next_id: AtomicU64::new(1),
            closed,
        })
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub fn request(
        &self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
        timeout: Duration,
        cancel: &Arc<AtomicBool>,
    ) -> Result<Value, String> {
        if self.closed.load(Ordering::SeqCst) {
            return Err("browser CDP connection closed".to_string());
        }
        if cancel.load(Ordering::Relaxed) {
            return Err("browser call aborted".to_string());
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (sender, receiver) = mpsc::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, sender);
        let mut message = json!({"id": id, "method": method, "params": params});
        if let Some(session_id) = session_id {
            message["sessionId"] = json!(session_id);
        }
        let encoded = message.to_string();
        if let Err(error) = write_frame(
            &self.writer,
            &WsFrame {
                fin: true,
                opcode: 0x1,
                payload: encoded.into_bytes(),
            },
        ) {
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
            return Err(error);
        }
        let deadline = Instant::now() + timeout;
        loop {
            if cancel.load(Ordering::Relaxed) {
                self.pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
                return Err("browser call aborted".to_string());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
                return Err("browser CDP request timed out".to_string());
            }
            match receiver.recv_timeout(remaining.min(Duration::from_millis(100))) {
                Ok(result) => return result,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    self.pending
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&id);
                    return Err("browser CDP connection closed".to_string());
                }
            }
        }
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            let _ = write_frame(
                &self.writer,
                &WsFrame {
                    fin: true,
                    opcode: 0x8,
                    payload: Vec::new(),
                },
            );
        }
        if let Ok(stream) = self.writer.lock() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        let senders: Vec<_> = {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            pending.drain().map(|(_, sender)| sender).collect()
        };
        for sender in senders {
            let _ = sender.send(Err("browser CDP connection closed".to_string()));
        }
    }

    /// Test-only handle with no browser behind it. `closed` starts false and
    /// no reader thread is installed, so `is_closed()` (which only reads that
    /// flag) stays false and fast-path tests can install a Ready CDP context
    /// without a real CDP server. The socketpair writer only satisfies the
    /// field: the peer end is dropped immediately, so a real request would
    /// fail - the stub is for state checks, never for traffic.
    #[cfg(test)]
    pub(crate) fn stub() -> Self {
        let (stream, _peer) = UnixStream::pair().expect("CDP stub socketpair");
        Self {
            writer: Arc::new(Mutex::new(stream)),
            pending: Arc::new(Mutex::new(HashMap::new())),
            next_id: AtomicU64::new(1),
            closed: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl Drop for CdpClient {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;
