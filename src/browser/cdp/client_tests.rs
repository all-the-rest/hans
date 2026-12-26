use super::super::framing::{encode_ws_frame, parse_ws_frame, WsFrame};
use super::*;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::net::UnixStream;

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
    use std::os::fd::AsRawFd;
    // Accepted sockets inherit the listener's non-blocking flag on some
    // platforms, and macOS rejects SO_RCVTIMEO changes on a socket already
    // at EOF, so bound the wait with `poll` instead of a read timeout.
    stream.set_nonblocking(false).unwrap();
    let mut received = Vec::new();
    let mut chunk = [0u8; 64];
    loop {
        let mut poll_fd = libc::pollfd {
            fd: stream.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut poll_fd, 1, 2_000) };
        if rc == 0 {
            break;
        }
        if rc < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            panic!("poll on rejected peer failed: {error}");
        }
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
    // Linux reports the full backlog at connect time; macOS may complete
    // the kernel connect and only fail the handshake. Either way the
    // measured attempt must be bounded by its timeout, never block.
    assert!(
        matches!(
            error.as_deref(),
            Some("browser CDP socket connect timed out" | "browser CDP handshake timed out")
        ),
        "bounded timeout expected, got {error:?}"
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
        event_waiters: Arc::new(Mutex::new(HashMap::new())),
        closed: closed.clone(),
        on_event: Arc::new(|_event| panic!("hostile callback")),
        writer: Arc::new(Writer::websocket(left)),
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

#[test]
fn pipe_client_multiplexes_events_and_responses_over_nul_messages() {
    use std::io::{pipe, BufRead, BufReader};

    let (command_reader, command_writer) = pipe().unwrap();
    let (response_reader, mut response_writer) = pipe().unwrap();
    let seen_events = Arc::new(Mutex::new(Vec::new()));
    let sink = seen_events.clone();
    let client = CdpClient::from_pipe(
        response_reader,
        command_writer,
        Arc::new(move |event| sink.lock().unwrap().push(event.clone())),
    )
    .unwrap();

    let peer = std::thread::spawn(move || {
        let mut commands = BufReader::new(command_reader);
        let mut message = Vec::new();
        commands.read_until(0, &mut message).unwrap();
        assert_eq!(message.pop(), Some(0));
        let request: Value = serde_json::from_slice(&message).unwrap();
        assert_eq!(request["method"], "Browser.getVersion");
        assert_eq!(request["params"], json!({}));
        let id = request["id"].as_u64().unwrap();
        // An event and the response: the event is a complete NUL message,
        // the response is deliberately fragmented across two writes.
        response_writer
            .write_all(br#"{"method":"Runtime.consoleAPICalled","params":{"args":[]}}"#)
            .unwrap();
        response_writer.write_all(&[0]).unwrap();
        let response = format!(r#"{{"id":{id},"result":{{"product":"fake"}}}}"#);
        let (head, tail) = response.split_at(7);
        response_writer.write_all(head.as_bytes()).unwrap();
        response_writer.flush().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        response_writer.write_all(tail.as_bytes()).unwrap();
        response_writer.write_all(&[0]).unwrap();
        response_writer.flush().unwrap();
        // Wait for the client to close the command pipe.
        message.clear();
        let _ = commands.read_until(0, &mut message);
    });

    let cancel = Arc::new(AtomicBool::new(false));
    let result = client
        .request(
            "Browser.getVersion",
            json!({}),
            None,
            Duration::from_secs(2),
            &cancel,
        )
        .unwrap();
    assert_eq!(result["product"], "fake");
    {
        let events = seen_events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["method"], "Runtime.consoleAPICalled");
    }
    client.close();
    peer.join().unwrap();
}

#[test]
fn pipe_client_completes_a_command_from_its_event_when_no_reply_arrives() {
    use std::io::{pipe, BufRead, BufReader};

    let (command_reader, command_writer) = pipe().unwrap();
    let (response_reader, mut response_writer) = pipe().unwrap();
    let client = CdpClient::from_pipe(response_reader, command_writer, Arc::new(|_| {})).unwrap();

    let peer = std::thread::spawn(move || {
        let mut commands = BufReader::new(command_reader);
        let mut message = Vec::new();
        commands.read_until(0, &mut message).unwrap();
        assert_eq!(message.pop(), Some(0));
        let request: Value = serde_json::from_slice(&message).unwrap();
        assert_eq!(request["method"], "Target.attachToTarget");
        // Headless Chrome sends no reply for this command, only the event.
        response_writer
            .write_all(
                br#"{"method":"Target.attachedToTarget","params":{"sessionId":"flat-1","targetInfo":{"targetId":"target-1"}}}"#,
            )
            .unwrap();
        response_writer.write_all(&[0]).unwrap();
        response_writer.flush().unwrap();
        message.clear();
        let _ = commands.read_until(0, &mut message);
    });

    let cancel = Arc::new(AtomicBool::new(false));
    let event = client
        .request_with_event(
            "Target.attachToTarget",
            json!({"targetId": "target-1", "flatten": true}),
            None,
            EventWait::new("Target.attachedToTarget", |event| {
                event
                    .pointer("/params/targetInfo/targetId")
                    .and_then(Value::as_str)
                    == Some("target-1")
            }),
            Duration::from_secs(2),
            &cancel,
        )
        .unwrap();
    assert_eq!(
        event.pointer("/params/sessionId").and_then(Value::as_str),
        Some("flat-1")
    );
    client.close();
    peer.join().unwrap();
}

#[test]
fn pipe_write_error_closes_the_client() {
    use std::io::pipe;

    // The command pipe has no reader, so the first write fails with EPIPE.
    let (command_reader, command_writer) = pipe().unwrap();
    drop(command_reader);
    let (response_reader, response_writer) = pipe().unwrap();
    let client = CdpClient::from_pipe(response_reader, command_writer, Arc::new(|_| {})).unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let error = client
        .request(
            "Browser.getVersion",
            json!({}),
            None,
            Duration::from_secs(1),
            &cancel,
        )
        .unwrap_err();
    assert_eq!(error, "browser CDP write failed");
    assert!(
        client.is_closed(),
        "a failed pipe write must close the client instead of leaving it half-open"
    );
    drop(response_writer);
}

#[path = "client_root_tests.rs"]
mod root;
