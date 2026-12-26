//! Peer-owner checks for the CDP socket: pre-connect `lstat` and
//! post-connect `SO_PEERCRED`.

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

/// Pure acceptance rule for the peer-owner check, kept separate so it can be
/// property-tested. The expected UID is mandatory: there is no skip in
/// production code.
fn peer_uid_allowed(peer_uid: u32, expected_uid: u32) -> bool {
    peer_uid == expected_uid
}

/// Test-only historical shape (`None` skips the check), kept so the property
/// test pins that a skip accepts any peer while no production path can reach
/// one. Not compiled into the binary.
#[cfg(test)]
pub(super) fn peer_uid_allowed_or_skipped(peer_uid: u32, expected_uid: Option<u32>) -> bool {
    expected_uid.is_none_or(|expected| peer_uid_allowed(peer_uid, expected))
}

/// Reject a `cdp.sock` that is not a real socket of the expected owner before
/// connecting to it. `lstat` (never following links) keeps a symlink planted
/// by the profile owner from making the root server contact a foreign socket
/// at all. This is defense in depth, not the trust boundary: the path can be
/// swapped between this check and `connect`, so `SO_PEERCRED` below remains
/// authoritative. The error text never echoes the path; a failed `lstat`
/// keeps only the OS reason.
pub(super) fn check_socket_path(path: &Path, expected_uid: u32) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    // Keep the OS reason (ENOENT vs EACCES) for operators: `io::Error`'s
    // Display never contains the path, so the path itself stays secret.
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| format!("browser CDP socket unavailable: {error}"))?;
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
pub(super) fn check_peer_uid(stream: &UnixStream, expected_uid: u32) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    let peer_uid = {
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
        credentials.uid
    };
    #[cfg(not(target_os = "linux"))]
    let peer_uid = {
        // macOS/BSD equivalent: LOCAL_PEERCRED yields an `xucred`.
        let mut credentials: libc::xucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::xucred>() as libc::socklen_t;
        // SAFETY: `stream` owns a live AF_UNIX fd; `credentials` and `len` are
        // valid writable storage of the size passed to `getsockopt`.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERCRED,
                std::ptr::addr_of_mut!(credentials).cast(),
                &mut len,
            )
        };
        if rc != 0 || len as usize != std::mem::size_of::<libc::xucred>() {
            return Err("browser CDP peer credentials unavailable".to_string());
        }
        credentials.cr_uid
    };
    if !peer_uid_allowed(peer_uid, expected_uid) {
        return Err("browser CDP peer rejected".to_string());
    }
    Ok(())
}

#[cfg(test)]
#[path = "peer_tests.rs"]
mod tests;
