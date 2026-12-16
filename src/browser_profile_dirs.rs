//! Browser profile directory setup and verification (#90).

use crate::browser_paths::{remove_entry_at, remove_profile_in_base};
use crate::sandbox::BROWSER_TRAVERSAL_GID;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Serializes browser parent/profile directory creation across concurrent
/// starts (also for different sessions of the same user). Without this, a
/// second start can observe a just-created `browser/` parent before the
/// creator chowns/chmods it and wrongly reject it as planted.
static PROFILE_SETUP_LOCK: Mutex<()> = Mutex::new(());

fn current_ids() -> (u32, u32) {
    unsafe { (libc::geteuid(), libc::getegid()) }
}

fn open_dir_no_follow(path: &Path) -> Result<i32, String> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("browser path contains a NUL byte: {}", path.display()))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot open browser directory {} without following symlinks: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(fd)
}

fn secure_dir_fd(fd: i32, owner: Option<(u32, u32)>, label: &str) -> Result<(), String> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } < 0 {
        return Err(format!(
            "cannot stat browser {label}: {}",
            std::io::Error::last_os_error()
        ));
    }
    if (stat.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(format!("browser {label} is not a directory"));
    }
    let expected = owner.map(|(uid, _)| uid).unwrap_or_else(|| current_ids().0);
    if owner.is_some() && stat.st_uid != 0 && stat.st_uid != expected {
        return Err(format!(
            "browser {label} is owned by unexpected UID {} (expected {expected})",
            stat.st_uid
        ));
    }
    if unsafe { libc::fchmod(fd, 0o700) } < 0 {
        return Err(format!(
            "cannot chmod browser {label} to 0700: {}",
            std::io::Error::last_os_error()
        ));
    }
    if let Some((uid, gid)) = owner {
        if unsafe { libc::fchown(fd, uid, gid) } < 0 {
            return Err(format!(
                "cannot chown browser {label} to {uid}:{gid}: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

/// The shared `browser/` parent is traversable only by the root server and
/// browser processes carrying the reserved supplementary group. It is
/// deliberately not readable by the sandbox UID, so a same-UID shell cannot
/// traverse it or connect to a profile's AF_UNIX CDP socket.
fn open_or_create_browser_parent(parent_fd: i32, root_owned: bool) -> Result<i32, String> {
    let c_name = CString::new("browser").map_err(|_| "invalid browser parent name")?;
    let created = match unsafe { libc::mkdirat(parent_fd, c_name.as_ptr(), 0o710) } {
        0 => true,
        _ => {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EEXIST) {
                return Err(format!("cannot create browser parent: {error}"));
            }
            false
        }
    };
    let fd = unsafe {
        libc::openat(
            parent_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot open browser parent without following symlinks: {}",
            std::io::Error::last_os_error()
        ));
    }
    let result = (|| {
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut stat) } < 0 {
            return Err(format!(
                "cannot stat browser parent: {}",
                std::io::Error::last_os_error()
            ));
        }
        if (stat.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err("browser parent is not a directory".to_string());
        }
        if root_owned {
            if created {
                if unsafe { libc::fchown(fd, 0, BROWSER_TRAVERSAL_GID) } < 0 {
                    return Err(format!(
                        "cannot secure browser parent ownership: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                if unsafe { libc::fchmod(fd, 0o710) } < 0 {
                    return Err(format!(
                        "cannot chmod browser parent to 0710: {}",
                        std::io::Error::last_os_error()
                    ));
                }
            } else {
                // Never adopt a pre-existing/planted browser parent. Only the
                // server-created root:999 mode-0710 directory is trusted.
                let mode = stat.st_mode & 0o7777;
                if stat.st_uid != 0 || stat.st_gid != BROWSER_TRAVERSAL_GID || mode != 0o710 {
                    return Err(format!(
                        "existing browser parent has unexpected owner UID {}:GID {} or mode {:o}; refusing to adopt it",
                        stat.st_uid, stat.st_gid, mode
                    ));
                }
            }
        } else {
            if stat.st_uid != current_ids().0 {
                return Err(format!(
                    "browser parent is owned by unexpected UID {} (expected {})",
                    stat.st_uid,
                    current_ids().0
                ));
            }
            if unsafe { libc::fchmod(fd, 0o710) } < 0 {
                return Err(format!(
                    "cannot chmod browser parent to 0710: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        Ok(())
    })();
    if let Err(error) = result {
        unsafe { libc::close(fd) };
        return Err(error);
    }
    Ok(fd)
}

fn open_or_create_child_dir(
    parent_fd: i32,
    name: &str,
    owner: Option<(u32, u32)>,
    label: &str,
) -> Result<i32, String> {
    let c_name = CString::new(name).map_err(|_| format!("invalid browser {label} name"))?;
    if unsafe { libc::mkdirat(parent_fd, c_name.as_ptr(), 0o700) } < 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EEXIST) {
            return Err(format!("cannot create browser {label}: {error}"));
        }
    }
    let fd = unsafe {
        libc::openat(
            parent_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot open browser {label} without following symlinks: {}",
            std::io::Error::last_os_error()
        ));
    }
    if let Err(error) = secure_dir_fd(fd, owner, label) {
        unsafe { libc::close(fd) };
        return Err(error);
    }
    Ok(fd)
}

pub(crate) fn ensure_profile_dirs(
    base: &Path,
    session_id: &str,
    owner: Option<(u32, u32)>,
) -> Result<PathBuf, String> {
    let _serialized = PROFILE_SETUP_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let meta = std::fs::symlink_metadata(base)
        .map_err(|error| format!("cannot inspect browser base {}: {error}", base.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "browser base must be a real directory (no symlink): {}",
            base.display()
        ));
    }
    let canonical = std::fs::canonicalize(base)
        .map_err(|error| format!("cannot resolve browser base {}: {error}", base.display()))?;
    if canonical != base {
        return Err(format!(
            "browser base must be canonical without symlinks: {}",
            base.display()
        ));
    }
    let base_fd = open_dir_no_follow(base)?;
    let result = (|| {
        let browser_fd = open_or_create_browser_parent(base_fd, owner.is_some())?;
        let profile_path = base.join("browser").join(session_id);
        let c_name =
            CString::new(session_id).map_err(|_| "invalid browser session id".to_string())?;
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        let existing = unsafe {
            libc::fstatat(
                browser_fd,
                c_name.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if existing == 0 {
            if (stat.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                unsafe { libc::close(browser_fd) };
                return Err(format!(
                    "stale browser profile path is not a real directory: {}",
                    profile_path.display()
                ));
            }
            let expected = owner.map(|(uid, _)| uid).unwrap_or_else(|| current_ids().0);
            if stat.st_uid != 0 && stat.st_uid != expected {
                unsafe { libc::close(browser_fd) };
                return Err(format!(
                    "stale browser profile {} is owned by unexpected UID {} (expected {expected})",
                    profile_path.display(),
                    stat.st_uid
                ));
            }
            if let Err(error) = remove_entry_at(browser_fd, &c_name) {
                unsafe { libc::close(browser_fd) };
                return Err(format!(
                    "cannot clean stale browser profile {}: {error}",
                    profile_path.display()
                ));
            }
        } else {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENOENT) {
                unsafe { libc::close(browser_fd) };
                return Err(format!(
                    "cannot inspect browser profile {}: {error}",
                    profile_path.display()
                ));
            }
        }
        if unsafe { libc::mkdirat(browser_fd, c_name.as_ptr(), 0o700) } < 0 {
            let error = std::io::Error::last_os_error();
            unsafe { libc::close(browser_fd) };
            return Err(format!(
                "cannot create browser profile {}: {error}",
                profile_path.display()
            ));
        }
        let profile_fd = unsafe {
            libc::openat(
                browser_fd,
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if profile_fd < 0 {
            let error = std::io::Error::last_os_error();
            unsafe { libc::close(browser_fd) };
            return Err(format!(
                "cannot open browser profile {}: {error}",
                profile_path.display()
            ));
        }
        unsafe { libc::close(browser_fd) };
        if let Err(error) = secure_dir_fd(profile_fd, owner, "profile") {
            unsafe {
                libc::close(profile_fd);
            }
            return Err(error);
        }
        // Verify the lexical profile path independently resolves without
        // symlinks to the exact directory we just opened/secured.
        let mut opened_stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(profile_fd, &mut opened_stat) } < 0 {
            let error = std::io::Error::last_os_error();
            unsafe {
                libc::close(profile_fd);
            }
            return Err(format!("cannot stat opened browser profile: {error}"));
        }
        let c_profile = match CString::new(profile_path.as_os_str().as_bytes()) {
            Ok(path) => path,
            Err(_) => {
                unsafe {
                    libc::close(profile_fd);
                }
                return Err("invalid browser profile path".to_string());
            }
        };
        let mut path_stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::lstat(c_profile.as_ptr(), &mut path_stat) } < 0 {
            let error = std::io::Error::last_os_error();
            unsafe {
                libc::close(profile_fd);
            }
            return Err(format!(
                "cannot inspect browser profile path {}: {error}",
                profile_path.display()
            ));
        }
        if (path_stat.st_mode & libc::S_IFMT) != libc::S_IFDIR
            || path_stat.st_dev != opened_stat.st_dev
            || path_stat.st_ino != opened_stat.st_ino
        {
            unsafe {
                libc::close(profile_fd);
            }
            return Err(format!(
                "browser profile path {} does not refer to the opened directory",
                profile_path.display()
            ));
        }
        match std::fs::canonicalize(&profile_path) {
            Ok(canonical) if canonical == profile_path => {}
            Ok(_) => {
                unsafe {
                    libc::close(profile_fd);
                }
                return Err(format!(
                    "browser profile path is not canonical: {}",
                    profile_path.display()
                ));
            }
            Err(error) => {
                unsafe {
                    libc::close(profile_fd);
                }
                return Err(format!(
                    "cannot canonicalize browser profile path {}: {error}",
                    profile_path.display()
                ));
            }
        }
        let tmp_fd = match open_or_create_child_dir(profile_fd, "tmp", owner, "tmp") {
            Ok(fd) => fd,
            Err(error) => {
                unsafe {
                    libc::close(profile_fd);
                }
                let _ = remove_profile_in_base(base, session_id);
                return Err(error);
            }
        };
        unsafe {
            libc::close(tmp_fd);
            libc::close(profile_fd);
        }
        Ok(profile_path)
    })();
    unsafe { libc::close(base_fd) };
    result
}
