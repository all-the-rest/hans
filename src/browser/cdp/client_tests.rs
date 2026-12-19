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
/// through (a PID-derived path is predictable).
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

#[test]
fn connect_rejects_a_foreign_peer_uid_after_the_path_check_passes() {
    use std::os::unix::net::UnixListener;
    let dir = socket_dir("hans-cdp-peer-after-lstat");
    let _ = std::fs::create_dir_all(&dir);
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

/// Dedicated sandbox UID shape used by the root-only tests, matching the
/// `uidBase` fixture of the isolation suite.
const SANDBOX_UID: u32 = 20000;
const SANDBOX_GID: u32 = 20000;

#[test]
fn connect_rejects_a_cross_uid_peer_after_lstat_passes_when_root() {
    if current_uid() != 0 {
        eprintln!("skipping cross-UID SO_PEERCRED rejection test: not root");
        return;
    }
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixListener;
    let dir = socket_dir("hans-cdp-cross-uid");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("cdp.sock");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    // lstat must pass: the socket file is handed to the sandbox UID. The
    // listening process is still root, so SO_PEERCRED reports root and
    // the client must reject after contacting it.
    let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(
        unsafe { libc::chown(c_path.as_ptr(), SANDBOX_UID, SANDBOX_GID) },
        0
    );
    let outcome = CdpClient::connect(
        &path,
        SANDBOX_UID,
        Duration::from_millis(500),
        Arc::new(|_| {}),
    );
    match outcome {
        Err(error) => assert_eq!(error, "browser CDP peer rejected"),
        Ok(_) => panic!("a peer with a different UID must be rejected"),
    }
    let (accepted, _) = listener
        .accept()
        .expect("lstat passed, so the socket was contacted");
    assert_no_bytes(accepted);
    let _ = std::fs::remove_dir_all(dir);
}

/// Minimal CDP peer for the root-only accept test: binds `cdp.sock` as the
/// sandbox UID, answers the WebSocket upgrade and exits.
const SECOND_PROCESS_CDP: &str = r#"
import base64, hashlib, socket, sys
path, ready = sys.argv[1], sys.argv[2]
listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
listener.bind(path)
listener.listen(1)
with open(ready, "w") as handle:
    handle.write("ready")
conn, _ = listener.accept()
data = b""
while b"\r\n\r\n" not in data:
    chunk = conn.recv(4096)
    if not chunk:
        sys.exit(1)
    data += chunk
key = ""
for line in data.decode("latin1").split("\r\n"):
    if line.lower().startswith("sec-websocket-key:"):
        key = line.split(":", 1)[1].strip()
accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n").encode())
conn.close()
"#;

#[test]
fn connect_accepts_a_second_process_with_the_expected_uid() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    // As root the second process plays the dedicated sandbox UID (the real
    // production shape: root client, sandbox peer); unprivileged it runs as
    // the current UID, which still exercises the cross-process SO_PEERCRED
    // accept path.
    let is_root = current_uid() == 0;
    let (peer_uid, peer_gid) = if is_root {
        (SANDBOX_UID, SANDBOX_GID)
    } else {
        (current_uid(), unsafe { libc::getegid() })
    };
    let dir = socket_dir("hans-cdp-second-process");
    let path = dir.join("cdp.sock");
    let ready = dir.join("ready");
    // A stale socket from an earlier run would make the child's bind fail.
    let _ = std::fs::remove_file(&path);
    if is_root {
        let c_dir = CString::new(dir.as_os_str().as_bytes()).unwrap();
        assert_eq!(
            unsafe { libc::chown(c_dir.as_ptr(), peer_uid, peer_gid) },
            0
        );
    }
    let mut command = Command::new("python3");
    command
        .arg("-c")
        .arg(SECOND_PROCESS_CDP)
        .arg(&path)
        .arg(&ready)
        .stdin(Stdio::null());
    if is_root {
        unsafe {
            command.pre_exec(|| {
                if libc::setgroups(0, std::ptr::null()) < 0
                    || libc::setgid(SANDBOX_GID) < 0
                    || libc::setuid(SANDBOX_UID) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipping second-process accept test: python3 is not available");
            let _ = std::fs::remove_dir_all(dir);
            return;
        }
        Err(error) => panic!("spawn the second CDP process: {error}"),
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    while !ready.exists() {
        assert!(
            Instant::now() < deadline,
            "the second CDP process did not become ready"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let client = CdpClient::connect(
        &path,
        peer_uid,
        Duration::from_millis(500),
        Arc::new(|_| {}),
    )
    .expect("a peer with the expected UID must be accepted");
    drop(client);
    let status = child.wait().expect("wait for the second CDP process");
    assert!(status.success(), "second CDP process failed: {status}");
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
    // Either the filler filled the queue or the queue was already full: in
    // both cases the next connect cannot complete.
    let _filler = filler_receiver
        .recv_timeout(Duration::from_secs(5))
        .ok()
        .flatten();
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
