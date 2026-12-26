//! Bounded non-blocking `connect` for the CDP `AF_UNIX` socket.

use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

/// Connect to the CDP `AF_UNIX` socket with a bounded wait. A blocking
/// `connect` has no timeout of its own: a socket whose listen backlog is full
/// stalls the caller - which holds the per-owner drive lock - before
/// `SO_PEERCRED` can run. A non-blocking connect plus `poll(POLLOUT)` closes
/// that gap. The socket is switched back to blocking afterwards because the
/// handshake and request paths rely on the read/write timeouts set by the
/// caller.
///
/// `AF_UNIX` does not queue a connect that reported `EAGAIN` (full backlog), so
/// a pending attempt is re-issued after `poll` until the kernel reports a peer
/// (`getpeername`) or the timeout expires. The timeout is per phase: this
/// connect has its own deadline, and the caller sets separate read/write
/// timeouts for the handshake.
pub(super) fn connect_with_timeout(path: &Path, timeout: Duration) -> Result<UnixStream, String> {
    use std::os::fd::{FromRawFd, RawFd};
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: `sockaddr_un` is plain old data; an all-zero value is a valid
    // empty address that the fields below fill in.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    // An interior NUL would silently cut the address short while the length
    // below still counts the full path. `check_socket_path`'s lstat rejects
    // such a path first, but this function stays correct on its own.
    if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= address.sun_path.len() {
        return Err("browser CDP socket path is invalid".to_string());
    }
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    let length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    // SAFETY: plain socket creation; the fd is owned here and closed on every
    // error path before `UnixStream::from_raw_fd` takes it over.
    #[cfg(target_os = "linux")]
    let socket_type = libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    #[cfg(not(target_os = "linux"))]
    let socket_type = libc::SOCK_STREAM;
    let fd: RawFd = unsafe { libc::socket(libc::AF_UNIX, socket_type, 0) };
    if fd < 0 {
        return Err(format!(
            "browser CDP socket unavailable: {}",
            std::io::Error::last_os_error()
        ));
    }
    #[cfg(not(target_os = "linux"))]
    {
        // No SOCK_CLOEXEC/SOCK_NONBLOCK socket flags on this platform:
        // set the same fd properties right after creation.
        unsafe {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            let flags = libc::fcntl(fd, libc::F_GETFL, 0);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
    }
    // SAFETY: `fd` is a live descriptor owned by this function; every caller
    // closes it exactly once on an error path.
    let close = |fd: RawFd| unsafe { libc::close(fd) };
    // SAFETY: `address`/`length` describe a valid `sockaddr_un` for the live fd.
    let connect = |fd: RawFd| unsafe {
        libc::connect(
            fd,
            std::ptr::addr_of!(address).cast(),
            length as libc::socklen_t,
        )
    };
    if connect(fd) != 0 {
        let error = std::io::Error::last_os_error();
        // `AF_UNIX` reports `EAGAIN` when the listen backlog is full; other
        // families use `EINPROGRESS`/`EALREADY`, and an interrupted attempt
        // continues asynchronously. All mean "wait for writability"; an
        // interrupted `AF_UNIX` attempt is retried in the loop below.
        let pending = matches!(
            error.raw_os_error(),
            Some(libc::EINPROGRESS) | Some(libc::EALREADY) | Some(libc::EAGAIN) | Some(libc::EINTR)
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
            // Round up: `as_millis` truncates, so a sub-millisecond remainder
            // would become `poll(0)` and report a timeout up to 1 ms early.
            let millis = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
            // SAFETY: one valid pollfd for the duration of the call.
            let rc = unsafe { libc::poll(&mut poll_fd, 1, millis) };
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
            // SAFETY: `peer`/`peer_len` are valid writable sockaddr storage.
            let mut peer: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            let mut peer_len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
            // SAFETY: same live fd and valid writable sockaddr storage.
            let rc = unsafe {
                libc::getpeername(fd, std::ptr::addr_of_mut!(peer).cast(), &mut peer_len)
            };
            if rc == 0 {
                break;
            }
            let error = std::io::Error::last_os_error();
            match error.raw_os_error() {
                // Still pending. `AF_UNIX` does not queue the original
                // attempt, so it must be re-issued: it succeeds once the
                // backlog drains and reports `EISCONN` if it completed
                // meanwhile. `EINTR` is retried for the same reason.
                Some(libc::ENOTCONN) | Some(libc::EINTR) => {}
                _ => {
                    close(fd);
                    return Err(format!("browser CDP socket unavailable: {error}"));
                }
            }
            if connect(fd) == 0 {
                break;
            }
            let error = std::io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::EISCONN) => break,
                Some(libc::EAGAIN)
                | Some(libc::EINPROGRESS)
                | Some(libc::EALREADY)
                | Some(libc::EINTR) => {
                    // Avoid a busy loop while the backlog stays full.
                    std::thread::sleep(Duration::from_millis(1));
                }
                _ => {
                    close(fd);
                    return Err(format!("browser CDP socket unavailable: {error}"));
                }
            }
        }
    }
    // SAFETY: fcntl on a live fd owned by this function.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    // SAFETY: same fd; clearing O_NONBLOCK makes the caller's read/write
    // timeouts effective for the handshake and requests.
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        let error = std::io::Error::last_os_error();
        close(fd);
        return Err(format!("browser CDP socket unavailable: {error}"));
    }
    // SAFETY: `fd` is a connected stream socket owned by this function and
    // moved into the `UnixStream` exactly once.
    Ok(unsafe { UnixStream::from_raw_fd(fd) })
}

#[cfg(test)]
#[path = "connect_tests.rs"]
mod tests;
