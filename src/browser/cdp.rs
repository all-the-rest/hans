//! Minimal Chrome DevTools Protocol WebSocket client over an `AF_UNIX`
//! socket. No TCP loopback, no external WebSocket crate, no auto-discovery:
//! the caller always supplies the derived socket path of the per-user profile.

use base64::Engine;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_HANDSHAKE_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsFrame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

/// Encode one RFC 6455 frame. Client frames MUST be masked; server frames in
/// tests are unmasked (`mask: None`). Rejects reserved opcodes and oversized
/// payloads so hostile lengths cannot allocate unbounded memory.
pub fn encode_ws_frame(frame: &WsFrame, mask: Option<[u8; 4]>) -> Result<Vec<u8>, String> {
    if frame.payload.len() > MAX_FRAME_BYTES {
        return Err("WebSocket frame too large".to_string());
    }
    if !matches!(frame.opcode, 0x0..=0x2 | 0x8..=0xA) {
        return Err("invalid WebSocket opcode".to_string());
    }
    let mut out = Vec::with_capacity(frame.payload.len() + 14);
    out.push(if frame.fin { 0x80 } else { 0x00 } | (frame.opcode & 0x0f));
    let masked = mask.is_some();
    let mask_bit = if masked { 0x80 } else { 0x00 };
    let len = frame.payload.len();
    if len < 126 {
        out.push(mask_bit | len as u8);
    } else if len <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if let Some(key) = mask {
        out.extend_from_slice(&key);
        out.extend(
            frame
                .payload
                .iter()
                .enumerate()
                .map(|(index, byte)| byte ^ key[index % 4]),
        );
    } else {
        out.extend_from_slice(&frame.payload);
    }
    Ok(out)
}

/// Parse one frame from `data`. Returns `Ok(None)` when more bytes are needed.
/// `require_unmasked` enforces the RFC 6455 server->client direction; when
/// false, masked client frames are unmasked as well (used by tests/PBT).
pub fn parse_ws_frame(
    data: &[u8],
    require_unmasked: bool,
) -> Result<Option<(WsFrame, usize)>, String> {
    if data.len() < 2 {
        return Ok(None);
    }
    let first = data[0];
    let second = data[1];
    if first & 0x70 != 0 {
        return Err("WebSocket RSV bits must be zero".to_string());
    }
    let fin = first & 0x80 != 0;
    let opcode = first & 0x0f;
    if !matches!(opcode, 0x0..=0x2 | 0x8..=0xA) {
        return Err("invalid WebSocket opcode".to_string());
    }
    let masked = second & 0x80 != 0;
    if require_unmasked && masked {
        return Err("server WebSocket frames must not be masked".to_string());
    }
    if !fin && matches!(opcode, 0x8..=0xA) {
        return Err("control frames must not be fragmented".to_string());
    }
    let short_len = second & 0x7f;
    let (len, mut offset) = match short_len {
        0..=125 => (short_len as usize, 2usize),
        126 => {
            if data.len() < 4 {
                return Ok(None);
            }
            let len = u16::from_be_bytes([data[2], data[3]]) as usize;
            if len < 126 {
                return Err("non-minimal WebSocket length encoding".to_string());
            }
            (len, 4usize)
        }
        128..=u8::MAX => {
            return Err("invalid WebSocket length encoding".to_string());
        }
        127 => {
            if data.len() < 10 {
                return Ok(None);
            }
            let value = u64::from_be_bytes([
                data[2], data[3], data[4], data[5], data[6], data[7], data[8], data[9],
            ]);
            if value < 65536 {
                return Err("non-minimal WebSocket length encoding".to_string());
            }
            let len = usize::try_from(value)
                .map_err(|_| "WebSocket frame length overflow".to_string())?;
            (len, 10usize)
        }
    };
    if len > MAX_FRAME_BYTES {
        return Err("WebSocket frame too large".to_string());
    }
    if matches!(opcode, 0x8..=0xA) && (!fin || len > 125) {
        return Err("invalid WebSocket control frame".to_string());
    }
    let mask_key = if masked {
        if data.len() < offset + 4 {
            return Ok(None);
        }
        let key = [
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ];
        offset += 4;
        Some(key)
    } else {
        None
    };
    let total = offset
        .checked_add(len)
        .ok_or_else(|| "WebSocket frame length overflow".to_string())?;
    if data.len() < total {
        return Ok(None);
    }
    let mut payload = data[offset..total].to_vec();
    if let Some(key) = mask_key {
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= key[index % 4];
        }
    }
    Ok(Some((
        WsFrame {
            fin,
            opcode,
            payload,
        },
        total,
    )))
}

fn sha1(input: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut data = input.to_vec();
    data.push(0x80);
    while !(data.len() + 8).is_multiple_of(64) {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in data.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (index, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[index] = u32::from_be_bytes(*word);
        }
        for index in 16..80 {
            w[index] = (w[index - 3] ^ w[index - 8] ^ w[index - 14] ^ w[index - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (index, word) in w.iter().enumerate() {
            let (f, k) = match index {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu32),
                _ => (b ^ c ^ d, 0xca62c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (index, word) in h.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn websocket_accept(key: &str) -> String {
    let mut input = key.as_bytes().to_vec();
    input.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(sha1(&input))
}

fn random_mask() -> Result<[u8; 4], String> {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).map_err(|_| "no entropy for WebSocket mask".to_string())?;
    Ok(bytes)
}

pub type EventCallback = Arc<dyn Fn(&Value) + Send + Sync>;
type PendingCalls = Arc<Mutex<HashMap<u64, mpsc::Sender<Result<Value, String>>>>>;

struct ReaderState {
    pending: PendingCalls,
    closed: Arc<AtomicBool>,
    on_event: EventCallback,
    /// Separate clone of the socket for RFC 6455 control frames (pong), so a
    /// strict peer never has to time out waiting for a ping reply.
    writer: Arc<Mutex<UnixStream>>,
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
    fn dispatch_message(&self, payload: &[u8]) {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.handle_complete_message(payload)
        }))
        .is_err()
        {
            self.closed.store(true, Ordering::SeqCst);
            self.fail_pending("browser CDP event handler failed");
        }
    }
}

fn write_frame(stream: &Mutex<UnixStream>, frame: &WsFrame) -> Result<(), String> {
    let mask = random_mask()?;
    let encoded = encode_ws_frame(frame, Some(mask))?;
    let mut guard = stream.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .write_all(&encoded)
        .map_err(|_| "browser CDP write failed".to_string())?;
    guard
        .flush()
        .map_err(|_| "browser CDP write failed".to_string())
}

fn reader_loop(mut stream: UnixStream, state: Arc<ReaderState>) {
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
                            state.closed.store(true, Ordering::SeqCst);
                            state.fail_pending("browser CDP protocol error");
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
                            state.closed.store(true, Ordering::SeqCst);
                            state.fail_pending("browser CDP protocol error");
                            return;
                        };
                        if fragmented_payload.len() + frame.payload.len() > MAX_FRAME_BYTES {
                            state.closed.store(true, Ordering::SeqCst);
                            state.fail_pending("browser CDP message too large");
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
                        state.closed.store(true, Ordering::SeqCst);
                        state.fail_pending("browser CDP connection closed");
                        return;
                    }
                    0x9 => {
                        let pong = WsFrame {
                            fin: true,
                            opcode: 0xA,
                            payload: frame.payload.clone(),
                        };
                        if let Err(error) = write_frame(&state.writer, &pong) {
                            state.closed.store(true, Ordering::SeqCst);
                            state.fail_pending(&format!("browser CDP pong failed: {error}"));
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
                    state.closed.store(true, Ordering::SeqCst);
                    state.fail_pending("browser CDP frame too large");
                    return;
                }
            }
            Err(_) => {
                state.closed.store(true, Ordering::SeqCst);
                state.fail_pending("browser CDP protocol error");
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
    state.closed.store(true, Ordering::SeqCst);
    state.fail_pending("browser CDP connection closed");
}

/// Pure acceptance rule for the peer-owner check, kept separate so it can be
/// property-tested. `None` (skip) exists only in this rule's property test;
/// every connection path passes a mandatory expected UID.
fn peer_uid_allowed(peer_uid: u32, expected_uid: Option<u32>) -> bool {
    expected_uid.is_none_or(|expected| peer_uid == expected)
}

/// Reject a `cdp.sock` that is not a real socket of the expected owner before
/// connecting to it. `lstat` (never following links) keeps a symlink planted
/// by the profile owner from making the root server contact a foreign socket
/// at all. This is defense in depth, not the trust boundary: the path can be
/// swapped between this check and `connect`, so `SO_PEERCRED` below remains
/// authoritative. The error text is fixed and never echoes the path.
fn check_socket_path(path: &Path, expected_uid: u32) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|_| "browser CDP socket unavailable".to_string())?;
    if !metadata.file_type().is_socket() || metadata.uid() != expected_uid {
        return Err("browser CDP socket rejected".to_string());
    }
    Ok(())
}

/// Enforce the expected owner of a connected `AF_UNIX` peer via
/// `SO_PEERCRED`, before any bytes are written. The profile directory is
/// writable by the sandbox UID, so the socket path alone is not a trust
/// boundary: a compromised browser could point `cdp.sock` at another user's
/// CDP socket or a root-accessible `AF_UNIX` socket. The error text is fixed
/// and never echoes the path or the observed credentials.
fn check_peer_uid(stream: &UnixStream, expected_uid: u32) -> Result<(), String> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `stream` owns a live AF_UNIX fd; `credentials` and `len` are
    // valid writable storage of the size passed to `getsockopt`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::addr_of_mut!(credentials).cast(),
            &mut len,
        )
    };
    if rc != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
        return Err("browser CDP peer credentials unavailable".to_string());
    }
    if !peer_uid_allowed(credentials.uid, Some(expected_uid)) {
        return Err("browser CDP peer rejected".to_string());
    }
    Ok(())
}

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
        // Pre-connect check: never even contact a socket that lstat says is
        // not the expected owner's socket (for example a planted symlink).
        // The connect itself is blocking and has no timeout of its own: a
        // socket with a full backlog can still stall this thread before
        // SO_PEERCRED runs. A non-blocking connect + poll would close that,
        // but it needs raw socket setup and is not exercised by tests here.
        check_socket_path(path, expected_uid)?;
        let mut stream = UnixStream::connect(path)
            .map_err(|error| format!("browser CDP socket unavailable: {error}"))?;
        check_peer_uid(&stream, expected_uid)?;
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
}

impl Drop for CdpClient {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use tear_pbt::prelude::*;

    fn current_uid() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn socket_dir(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("{name}-{}", std::process::id()))
    }

    /// A non-blocking listener lets a rejection test prove that no
    /// connection was made at all, without a server thread that could block
    /// forever in `accept`.
    fn no_pending_connection(listener: &std::os::unix::net::UnixListener) {
        match listener.accept() {
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock),
            Ok(_) => panic!("the client must not contact a rejected socket"),
        }
    }

    #[test]
    fn peer_uid_is_accepted_iff_it_matches_the_expected_uid() {
        use std::os::unix::net::UnixListener;
        let dir = socket_dir("hans-cdp-peer");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("cdp.sock");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let client = UnixStream::connect(&path).unwrap();
        let (_server, _) = listener.accept().unwrap();
        let uid = current_uid();
        check_peer_uid(&client, uid).expect("the current uid must be accepted");
        assert_eq!(
            check_peer_uid(&client, uid.wrapping_add(1)),
            Err("browser CDP peer rejected".to_string())
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn connect_rejects_a_foreign_owned_socket_before_contacting_it() {
        use std::os::unix::net::UnixListener;
        let dir = socket_dir("hans-cdp-reject");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("cdp.sock");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let outcome = CdpClient::connect(
            &path,
            current_uid().wrapping_add(1),
            Duration::from_millis(500),
            Arc::new(|_| {}),
        );
        match outcome {
            Err(error) => assert_eq!(error, "browser CDP socket rejected"),
            Ok(_) => panic!("a foreign-owned socket must be rejected"),
        }
        no_pending_connection(&listener);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn connect_rejects_a_symlinked_socket_before_contacting_it() {
        use std::os::unix::net::UnixListener;
        let dir = socket_dir("hans-cdp-symlink");
        let _ = std::fs::create_dir_all(&dir);
        let target = dir.join("foreign.sock");
        let path = dir.join("cdp.sock");
        let _ = std::fs::remove_file(&target);
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&target).unwrap();
        listener.set_nonblocking(true).unwrap();
        // Same UID as the client: SO_PEERCRED alone would accept this peer.
        // Only the pre-connect lstat check rejects the planted symlink.
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let outcome = CdpClient::connect(
            &path,
            current_uid(),
            Duration::from_millis(500),
            Arc::new(|_| {}),
        );
        match outcome {
            Err(error) => assert_eq!(error, "browser CDP socket rejected"),
            Ok(_) => panic!("a symlinked socket must be rejected"),
        }
        no_pending_connection(&listener);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tear_pbt::test]
    fn peer_uid_acceptance_requires_an_exact_match() {
        property(
            (
                gens::u32_range(0..=1_000_000),
                gens::u32_range(0..=1_000_000),
                gens::bool(),
            ),
            |cx, (peer, expected, skip)| {
                cx.collect("peer-uid");
                let expected = if skip { None } else { Some(expected) };
                let allowed = peer_uid_allowed(peer, expected);
                match expected {
                    None => prop_assert!(allowed, "None must skip the check"),
                    Some(expected) => prop_assert_eq!(
                        allowed,
                        peer == expected,
                        "peer {} expected {}",
                        peer,
                        expected
                    ),
                }
            },
        )
        .check();
    }

    #[test]
    fn callback_panic_closes_reader_and_fails_pending_calls() {
        let (left, right) = UnixStream::pair().unwrap();
        let pending: PendingCalls = Arc::new(Mutex::new(HashMap::new()));
        let (sender, receiver) = mpsc::channel();
        pending.lock().unwrap().insert(7, sender);
        let closed = Arc::new(AtomicBool::new(false));
        let state = ReaderState {
            pending,
            closed: closed.clone(),
            on_event: Arc::new(|_event| panic!("hostile callback")),
            writer: Arc::new(Mutex::new(left)),
        };
        state.dispatch_message(br#"{"method":"Runtime.consoleAPICalled"}"#);
        assert!(closed.load(Ordering::SeqCst));
        let outcome = receiver.try_recv().expect("pending call must be failed");
        assert!(outcome.is_err());
        drop(right);
    }

    #[test]
    fn ping_is_answered_with_pong() {
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("hans-cdp-pong-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("cdp.sock");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                assert_eq!(stream.read(&mut byte).unwrap(), 1, "handshake closed");
                head.push(byte[0]);
            }
            let head = String::from_utf8(head).unwrap();
            let key = head
                .lines()
                .find_map(|line| {
                    line.split_once(':')
                        .filter(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key"))
                        .map(|(_, value)| value.trim())
                })
                .unwrap();
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                websocket_accept(key)
            );
            stream.write_all(response.as_bytes()).unwrap();
            let payload = b"ping-payload".to_vec();
            let ping = encode_ws_frame(
                &WsFrame {
                    fin: true,
                    opcode: 0x9,
                    payload: payload.clone(),
                },
                None,
            )
            .unwrap();
            stream.write_all(&ping).unwrap();
            let mut data = Vec::new();
            let mut chunk = [0u8; 64];
            loop {
                if let Ok(Some((frame, _))) = parse_ws_frame(&data, false) {
                    assert_eq!(frame.opcode, 0xA);
                    assert_eq!(frame.payload, payload);
                    return;
                }
                let n = stream.read(&mut chunk).unwrap_or(0);
                assert!(n > 0, "no pong answer");
                data.extend_from_slice(&chunk[..n]);
            }
        });
        let client = CdpClient::connect(
            &path,
            current_uid(),
            Duration::from_millis(500),
            Arc::new(|_| {}),
        )
        .unwrap();
        server.join().unwrap();
        drop(client);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rfc6455_accept_vector_matches() {
        assert_eq!(
            websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn frames_roundtrip_masked_and_unmasked() {
        let frame = WsFrame {
            fin: true,
            opcode: 0x1,
            payload: b"hello world".to_vec(),
        };
        let masked = encode_ws_frame(&frame, Some([1, 2, 3, 4])).unwrap();
        let (parsed, used) = parse_ws_frame(&masked, false).unwrap().unwrap();
        assert_eq!(used, masked.len());
        assert_eq!(parsed, frame);
        assert!(parse_ws_frame(&masked, true).is_err());
        let plain = encode_ws_frame(&frame, None).unwrap();
        assert_eq!(parse_ws_frame(&plain, true).unwrap().unwrap().0, frame);
        assert!(parse_ws_frame(&plain[..3], true).unwrap().is_none());
    }

    #[test]
    fn hostile_frames_are_rejected_before_allocation() {
        let mut rsv = [0x80, 0x00];
        rsv[0] |= 0x40;
        assert!(parse_ws_frame(&rsv, false).is_err());
        assert!(parse_ws_frame(&[0x08, 0x80], false).is_err()); // fragmented close
        assert!(parse_ws_frame(&[0x82, 126, 0, 125], true).is_err()); // non-minimal
        assert!(parse_ws_frame(&[0x82, 127, 0, 0, 0, 0, 0, 0, 0, 0], true).is_err());
        assert!(parse_ws_frame(&[0x83, 0], true).is_err()); // reserved opcode
        assert!(encode_ws_frame(
            &WsFrame {
                fin: true,
                opcode: 0x1,
                payload: vec![0; MAX_FRAME_BYTES + 1],
            },
            None
        )
        .is_err());
    }

    #[test]
    fn large_payload_length_roundtrips() {
        let payload = vec![7u8; 70_000];
        let frame = WsFrame {
            fin: true,
            opcode: 0x2,
            payload: payload.clone(),
        };
        let encoded = encode_ws_frame(&frame, None).unwrap();
        assert_eq!(encoded[1], 127);
        let (parsed, used) = parse_ws_frame(&encoded, true).unwrap().unwrap();
        assert_eq!(used, encoded.len());
        assert_eq!(parsed.payload, payload);
    }
}
