use super::*;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

fn invalid_path_error(path: &Path) -> String {
    connect_with_timeout(path, Duration::from_millis(50))
        .expect_err("an invalid path must be rejected before any syscall")
}

#[test]
fn connect_rejects_an_empty_path() {
    assert_eq!(
        invalid_path_error(Path::new("")),
        "browser CDP socket path is invalid"
    );
}

#[test]
fn connect_rejects_an_interior_nul_instead_of_truncating_the_address() {
    let path = PathBuf::from(OsString::from_vec(b"/tmp/hans-cdp\0socket".to_vec()));
    assert_eq!(
        invalid_path_error(&path),
        "browser CDP socket path is invalid"
    );
}

#[test]
fn connect_rejects_a_path_that_does_not_fit_sockaddr_un() {
    let path = PathBuf::from(OsString::from_vec(vec![b'a'; 200]));
    assert_eq!(
        invalid_path_error(&path),
        "browser CDP socket path is invalid"
    );
}

#[test]
fn a_drained_backlog_lets_the_connect_succeed_instead_of_timing_out() {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixListener;
    let dir = std::env::temp_dir().join(format!(
        "hans-cdp-retry-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("cdp.sock");
    let listener = UnixListener::bind(&path).unwrap();
    assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
    // Fill the single queue slot and keep it queued: this connect returns
    // immediately because the slot is free, the next one would pend.
    let filler = std::thread::spawn({
        let path = path.clone();
        move || std::os::unix::net::UnixStream::connect(&path)
    });
    let _filler = filler
        .join()
        .expect("the filler connect must finish")
        .expect("the filler must fill the backlog");
    // The queue is full, so the measured connect goes pending in the retry
    // loop (re-issuing connect on ENOTCONN).
    let measured = std::thread::spawn({
        let path = path.clone();
        move || connect_with_timeout(&path, Duration::from_secs(2))
    });
    // Let it enter the retry loop, then drain the backlog: the retry must
    // re-issue connect and succeed instead of timing out.
    std::thread::sleep(Duration::from_millis(100));
    let (queued, _) = listener.accept().expect("the filler is queued");
    let stream = measured
        .join()
        .expect("the connect thread must not panic")
        .expect("a drained backlog must let the connect succeed");
    let (peer, _) = listener.accept().expect("the connect must be queued");
    drop(peer);
    drop(queued);
    drop(stream);
    let _ = std::fs::remove_dir_all(dir);
}
