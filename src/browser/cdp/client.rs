//! CDP client: WebSocket handshake over the profile's `AF_UNIX` socket.

use super::framing::{websocket_accept, WsFrame};
use super::peer::{check_peer_uid, check_socket_path};
use super::reader::{reader_loop, write_frame, EventCallback, PendingCalls, ReaderState};
use base64::Engine;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_HANDSHAKE_BYTES: usize = 16 * 1024;

/// Connect to the CDP `AF_UNIX` socket with a bounded wait. A blocking
/// `connect` has no timeout of its own: a socket whose listen backlog is full
/// stalls the caller - which holds the per-owner drive lock - before
/// `SO_PEERCRED` can run. A non-blocking connect plus `poll(POLLOUT)` closes
/// that gap. The socket is switched back to blocking afterwards because the
/// handshake and request paths rely on the read/write timeouts set by the
/// caller.
fn connect_with_timeout(path: &Path, timeout: Duration) -> Result<UnixStream, String> {
    use std::os::fd::{FromRawFd, RawFd};
    let bytes = path.as_os_str().as_bytes();
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if bytes.is_empty() || bytes.len() >= address.sun_path.len() {
        return Err("browser CDP socket path is invalid".to_string());
    }
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    let length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    // SAFETY: plain socket creation; the fd is owned here and closed on every
    // error path before `UnixStream::from_raw_fd` takes it over.
    let fd: RawFd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return Err(format!(
            "browser CDP socket unavailable: {}",
            std::io::Error::last_os_error()
        ));
    }
    let close = |fd: RawFd| {
        unsafe { libc::close(fd) };
    };
    // SAFETY: `address`/`length` describe a valid `sockaddr_un` for a live fd.
    let rc = unsafe {
        libc::connect(
            fd,
            std::ptr::addr_of!(address).cast(),
            length as libc::socklen_t,
        )
    };
    if rc != 0 {
        let error = std::io::Error::last_os_error();
        // `AF_UNIX` reports `EAGAIN` when the listen backlog is full; other
        // families use `EINPROGRESS`, and an interrupted attempt continues
        // asynchronously. All mean "wait for writability".
        let pending = matches!(
            error.raw_os_error(),
            Some(libc::EINPROGRESS) | Some(libc::EAGAIN) | Some(libc::EINTR)
        );
        if !pending {
            close(fd);
            return Err(format!("browser CDP socket unavailable: {error}"));
        }
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                close(fd);
                return Err("browser CDP socket connect timed out".to_string());
            }
            let mut poll_fd = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            // SAFETY: one valid pollfd for the duration of the call.
            let rc = unsafe {
                libc::poll(
                    &mut poll_fd,
                    1,
                    remaining.as_millis().min(i32::MAX as u128) as libc::c_int,
                )
            };
            if rc == 0 {
                close(fd);
                return Err("browser CDP socket connect timed out".to_string());
            }
            if rc < 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                close(fd);
                return Err(format!("browser CDP socket unavailable: {error}"));
            }
            let mut so_error: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: `so_error`/`len` are valid writable storage.
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    std::ptr::addr_of_mut!(so_error).cast(),
                    &mut len,
                )
            };
            if rc != 0 || so_error != 0 {
                let error = if rc != 0 {
                    std::io::Error::last_os_error()
                } else {
                    std::io::Error::from_raw_os_error(so_error)
                };
                close(fd);
                return Err(format!("browser CDP socket unavailable: {error}"));
            }
            // A full backlog can report `POLLOUT` for a socket that has no
            // peer yet, so the peer address decides whether connect finished.
            let mut peer: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            let mut peer_len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
            // SAFETY: valid writable sockaddr storage for the kernel.
            let rc = unsafe {
                libc::getpeername(fd, std::ptr::addr_of_mut!(peer).cast(), &mut peer_len)
            };
            if rc == 0 {
                break;
            }
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENOTCONN) {
                close(fd);
                return Err(format!("browser CDP socket unavailable: {error}"));
            }
            // Still pending: avoid a busy loop while the backlog stays full.
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        let error = std::io::Error::last_os_error();
        close(fd);
        return Err(format!("browser CDP socket unavailable: {error}"));
    }
    // SAFETY: `fd` is a connected stream socket owned by this function and
    // moved into the `UnixStream` exactly once.
    Ok(unsafe { UnixStream::from_raw_fd(fd) })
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

    /// Test-only handle with no browser behind it: a socketpair end keeps
    /// `is_closed()` false so fast-path tests can install a Ready CDP context
    /// without a real CDP server.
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
