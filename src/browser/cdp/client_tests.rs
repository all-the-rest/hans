use super::super::framing::{encode_ws_frame, parse_ws_frame, WsFrame};
use super::*;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStringExt;

fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// Unique `0700` directory under the temporary directory. `mkdtemp` creates it
/// atomically with a random suffix, so a local user on a shared host cannot
/// pre-create the path as a symlink that the root-only tests would `chown`
/// through (a PID-derived path is predictable). `tests/isolation.rs::temp_dir`
/// is the deliberate integration-suite twin (an integration test cannot reuse
/// this unit-test helper); keep the two in sync.
fn socket_dir(name: &str) -> std::path::PathBuf {
    let template = std::env::temp_dir().join(format!("{name}-XXXXXX"));
    let mut bytes = template.into_os_string().into_vec();
    bytes.push(0);
    let created = unsafe { libc::mkdtemp(bytes.as_mut_ptr().cast()) };
    assert!(
        !created.is_null(),
        "mkdtemp failed: {}",
        std::io::Error::last_os_error()
    );
    bytes.pop();
    std::path::PathBuf::from(std::ffi::OsString::from_vec(bytes))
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

/// The peer of a rejected connection may see the connection itself, but
/// not one WebSocket handshake byte: read until EOF (the client drops the
/// stream on rejection) and require an empty result.
fn assert_no_bytes(mut stream: UnixStream) {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut received = Vec::new();
    let mut chunk = [0u8; 64];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => received.extend_from_slice(&chunk[..n]),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break
            }
            Err(error) => panic!("read from rejected peer failed: {error}"),
        }
    }
    assert!(
        received.is_empty(),
        "no handshake byte may reach a rejected peer: {received:?}"
    );
}

#[test]
fn connect_rejects_a_foreign_owned_socket_before_contacting_it() {
    use std::os::unix::net::UnixListener;
    let dir = socket_dir("hans-cdp-reject");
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

#[test]
fn connect_rejects_a_foreign_peer_uid_after_the_path_check_passes() {
    use std::os::unix::net::UnixListener;
    let dir = socket_dir("hans-cdp-peer-after-lstat");
    let path = dir.join("cdp.sock");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    // The socket really belongs to the current user, so the pre-connect
    // lstat check passes and only SO_PEERCRED can reject the peer.
    let outcome = CdpClient::connect_expecting(
        &path,
        current_uid(),
        current_uid().wrapping_add(1),
        Duration::from_millis(500),
        Arc::new(|_| {}),
    );
    match outcome {
        Err(error) => assert_eq!(error, "browser CDP peer rejected"),
        Ok(_) => panic!("a peer with an unexpected UID must be rejected"),
    }
    let (accepted, _) = listener
        .accept()
        .expect("the path check passed, so the socket was contacted");
    assert_no_bytes(accepted);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn connect_times_out_instead_of_blocking_on_a_full_listen_backlog() {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixListener;
    let dir = socket_dir("hans-cdp-backlog");
    let path = dir.join("cdp.sock");
    let listener = UnixListener::bind(&path).unwrap();
    // A zero backlog admits at most one queued connection; the connect after
    // that stays pending until the listener accepts.
    assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
    // Fill the queue from a thread: a blocking connect would wait here, so the
    // main thread must never hang on it (the listener is dropped at the end).
    let (filler_sender, filler_receiver) = std::sync::mpsc::channel();
    let filler_path = path.clone();
    std::thread::spawn(move || {
        let _ = filler_sender.send(UnixStream::connect(&filler_path).ok());
    });
    // Assert that the queue is really full: with `listen(0)` the first connect
    // is admitted, so a failed or unfinished filler would make the timeout
    // below pass for the wrong reason.
    let _filler = filler_receiver
        .recv_timeout(Duration::from_secs(5))
        .expect("the filler connect must finish")
        .expect("the filler must fill the listen backlog");
    // The measured connect must return from its own timeout instead of
    // blocking until the listener accepts.
    let (sender, receiver) = std::sync::mpsc::channel();
    let connect_path = path.clone();
    std::thread::spawn(move || {
        let outcome = CdpClient::connect(
            &connect_path,
            current_uid(),
            Duration::from_millis(200),
            Arc::new(|_| {}),
        );
        let _ = sender.send(outcome.err());
    });
    let error = receiver
        .recv_timeout(Duration::from_secs(10))
        .expect("connect must be bounded by its timeout");
    assert_eq!(
        error.as_deref(),
        Some("browser CDP socket connect timed out")
    );
    let _ = std::fs::remove_dir_all(dir);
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
    let dir = socket_dir("hans-cdp-pong");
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

#[path = "client_root_tests.rs"]
mod root;
