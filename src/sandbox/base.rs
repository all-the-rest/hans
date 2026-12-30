//! Base-directory ownership helpers for per-user sandbox isolation (#90).

use std::ffi::{CStr, CString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Create the per-user base as a real root-owned directory (`0710`, group =
/// the user's dedicated sandbox GID) so the user can traverse into its own
/// workspace/tmp but cannot rename or replace sibling entries such as the
/// root-managed `browser` directory.
pub(super) fn make_secure_base_dir(path: &Path, gid: u32) -> Result<(), String> {
    std::fs::create_dir_all(path)
        .map_err(|e| format!("cannot prepare sandbox base {}: {e}", path.display()))?;
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("path contains a NUL byte: {}", path.display()))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot prepare sandbox base {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } < 0 {
        let error = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!(
            "cannot stat sandbox base {}: {error}",
            path.display()
        ));
    }
    if stat.st_uid == 0 && stat.st_gid == gid && (stat.st_mode & 0o7777) == 0o710 {
        unsafe { libc::close(fd) };
        return Ok(());
    }
    // Lock the base down completely on its open fd first: a legacy user-owned
    // base must not keep owner/world write access while ownership and mode are
    // being migrated (no rename/plant of `browser` or child swap window).
    let lock_down = unsafe { libc::fchmod(fd, 0o000) };
    if lock_down < 0 {
        let error = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!(
            "cannot protect sandbox base {}: {error}",
            path.display()
        ));
    }
    let chown = unsafe { libc::fchown(fd, 0, gid) };
    if chown < 0 {
        let error = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!(
            "cannot chown sandbox base {}: {error}",
            path.display()
        ));
    }
    let chmod = unsafe { libc::fchmod(fd, 0o710) };
    unsafe { libc::close(fd) };
    if chmod < 0 {
        return Err(format!(
            "cannot chmod sandbox base {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn chown_dir_children(parent_fd: i32, uid: u32, gid: u32, skip_browser: bool) {
    let dup = unsafe { libc::dup(parent_fd) };
    if dup < 0 {
        return;
    }
    let directory = unsafe { libc::fdopendir(dup) };
    if directory.is_null() {
        unsafe { libc::close(dup) };
        return;
    }
    let mut names: Vec<CString> = Vec::new();
    loop {
        let entry = unsafe { libc::readdir(directory) };
        if entry.is_null() {
            break;
        }
        let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        if skip_browser && bytes == b"browser" {
            continue;
        }
        if let Ok(name) = CString::new(bytes) {
            names.push(name);
        }
    }
    unsafe { libc::closedir(directory) };

    for name in names {
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                parent_fd,
                name.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } < 0
        {
            continue;
        }
        let is_dir = (stat.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        if is_dir {
            let child_fd = unsafe {
                libc::openat(
                    parent_fd,
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if child_fd >= 0 {
                chown_dir_children(child_fd, uid, gid, false);
                if stat.st_uid != uid || stat.st_gid != gid {
                    unsafe { libc::fchown(child_fd, uid, gid) };
                }
                unsafe { libc::close(child_fd) };
            } else if stat.st_uid != uid || stat.st_gid != gid {
                // The entry changed between fstatat and openat (or is not
                // readable); never follow it. AT_SYMLINK_NOFOLLOW only changes
                // the entry itself, never a symlink target.
                unsafe {
                    libc::fchownat(
                        parent_fd,
                        name.as_ptr(),
                        uid,
                        gid,
                        libc::AT_SYMLINK_NOFOLLOW,
                    );
                }
            }
        } else if stat.st_uid != uid || stat.st_gid != gid {
            unsafe {
                libc::fchownat(
                    parent_fd,
                    name.as_ptr(),
                    uid,
                    gid,
                    libc::AT_SYMLINK_NOFOLLOW,
                );
            }
        }
    }
}

/// Recursively hand a workspace's children to its sandbox UID using only
/// FD-relative `*at` calls with `O_NOFOLLOW` / `AT_SYMLINK_NOFOLLOW`: symlinks
/// are never followed and intermediate path components are never re-resolved.
/// The per-user base itself stays root-owned (0710 group uid) so the sandbox
/// UID cannot rename `browser`; its `browser` child is skipped and managed
/// separately. Children go first so a partially migrated tree never looks
/// finished at the top; `ensure` re-walks whenever the base is not secured.
pub(super) fn chown_tree(path: &Path, uid: u32, gid: u32, direct_base_child: bool) {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return;
    }
    if direct_base_child {
        chown_dir_children(fd, uid, gid, true);
    } else {
        chown_dir_children(fd, uid, gid, false);
        unsafe { libc::fchown(fd, uid, gid) };
    }
    unsafe { libc::close(fd) };
}

/// Create a real directory (never a symlink) and make it private. Opening with
/// O_NOFOLLOW closes the window where a planted symlink could redirect a
/// privileged chmod/chown to another path.
pub(super) fn make_private_dir(
    path: &Path,
    uid: Option<u32>,
    gid: Option<u32>,
) -> Result<(), String> {
    std::fs::create_dir_all(path)
        .map_err(|e| format!("cannot prepare sandbox directory {}: {e}", path.display()))?;
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("path contains a NUL byte: {}", path.display()))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot prepare sandbox directory {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    let chmod = unsafe { libc::fchmod(fd, 0o700) };
    let chown = match (uid, gid) {
        (Some(uid), Some(gid)) => unsafe { libc::fchown(fd, uid, gid) },
        _ => 0,
    };
    unsafe { libc::close(fd) };
    if chmod < 0 {
        return Err(format!(
            "cannot chmod {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    if chown < 0 {
        return Err(format!(
            "cannot chown {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}
