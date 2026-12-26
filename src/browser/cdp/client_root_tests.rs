//! Privileged CDP client tests: real cross-UID `SO_PEERCRED` checks and
//! `chown` fixtures. The cross-UID rejection test is root-only; the
//! second-process accept test also runs unprivileged (same UID) and only
//! switches to the sandbox UID as root. Included as a submodule of
//! `client_tests`, so it shares `socket_dir`/`assert_no_bytes`; never
//! contains a production path.

use super::*;

/// Dedicated sandbox UID shape used by the root-only tests, matching the
/// `uidBase` fixture of the isolation suite.
const SANDBOX_UID: u32 = 20000;
const SANDBOX_GID: u32 = 20000;

/// `chown` for a root-only fixture that never follows a symlink:
/// `AT_SYMLINK_NOFOLLOW` applies to the final component, so a link planted in
/// the (random, 0700) parent is chowned itself instead of redirecting the
/// privileged call to a foreign target.
fn chown_nofollow(path: &std::path::Path, uid: u32, gid: u32) {
    use std::os::unix::ffi::OsStrExt;
    let text = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let rc = unsafe {
        libc::fchownat(
            libc::AT_FDCWD,
            text.as_ptr(),
            uid,
            gid,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    assert_eq!(
        rc,
        0,
        "fchownat {}: {}",
        path.display(),
        std::io::Error::last_os_error()
    );
}

#[test]
fn connect_rejects_a_cross_uid_peer_after_lstat_passes_when_root() {
    if current_uid() != 0 {
        eprintln!("skipping cross-UID SO_PEERCRED rejection test: not root");
        return;
    }
    use std::os::unix::net::UnixListener;
    let dir = socket_dir("hans-cdp-cross-uid");
    let path = dir.join("cdp.sock");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    // lstat must pass: the socket file is handed to the sandbox UID. The
    // listening process is still root, so SO_PEERCRED reports root and
    // the client must reject after contacting it.
    chown_nofollow(&path, SANDBOX_UID, SANDBOX_GID);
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
import base64, hashlib, socket, sys, time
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
# Keep the peer open while the client finishes setup (macOS rejects
# SO_RCVTIMEO changes on a socket already at EOF); then close.
time.sleep(2)
conn.close()
"#;

#[test]
fn connect_accepts_a_second_process_with_the_expected_uid() {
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
        chown_nofollow(&dir, peer_uid, peer_gid);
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
        // A PATH entry that the dropped UID cannot execute yields EACCES,
        // not only a missing interpreter yielding NotFound.
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            eprintln!("skipping second-process accept test: python3 is not runnable");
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
