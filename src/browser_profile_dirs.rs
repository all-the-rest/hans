//! Browser profile directory setup and verification (#90/#105).
//!
//! There is exactly one persistent profile directory per user:
//! `<sandbox.dataDir>/<username>/browser/profile`. It is created once and
//! reused across sessions, idle reaps and server restarts; only an owner
//! deletion or a user wipe removes it.

use crate::browser_paths::{
    open_dir_nofollow, remove_entry_at_bounded, DirNames, BROWSER_TREE_MAX_DEPTH,
    BROWSER_TREE_MAX_ENTRIES,
};
use crate::sandbox::BROWSER_TRAVERSAL_GID;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Fixed profile directory name below the per-user `browser/` parent. It is a
/// constant, never derived from a tool argument or session id.
pub const BROWSER_PROFILE_DIR_NAME: &str = "profile";

/// Serializes browser parent/profile directory creation across concurrent
/// starts. Without this, a second start can observe a just-created
/// `browser/` parent before the creator chowns/chmods it and wrongly reject
/// it as planted.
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

/// Legacy pruning repeats passes because unlinking while a `readdir` stream
/// is open can skip names. Under a quiescent directory every pass strictly
/// shrinks the set, but a hostile browser process can keep creating
/// legacy-named directories: bound the passes (and the shared entry budget)
/// so the start path cannot spin under `PROFILE_SETUP_LOCK` forever.
const LEGACY_PRUNE_MAX_PASSES: usize = 32;

/// Remove pre-#105 per-session profile directories (`browser/<session_id>`)
/// so they neither count against the disk cap forever nor lock the owner out.
/// Runs under the owner lifecycle lock with the `browser/` parent already
/// validated, on every start (idempotent). The current `profile/` entry is
/// skipped, only real directories with a valid session-id name are removed,
/// and deletion is FD-relative with `O_NOFOLLOW` (symlinks and other entries
/// are left untouched). Entries are streamed one name at a time instead of
/// buffering the whole directory. Per-entry removal is best effort: a
/// cap/hostile-tree error is logged and the leftover still counts toward the
/// cap until the owner deletion endpoint removes it.
/// Enumeration/inspection errors fail the start (fail-closed).
///
/// Worst case this is O(N^2) in the number of legacy entries, bounded by
/// [`LEGACY_PRUNE_MAX_PASSES`] and one shared
/// [`BROWSER_TREE_MAX_ENTRIES`] budget: a pass unlinks while its readdir
/// stream is open, which can skip names, so passes repeat until one removes
/// nothing. Legacy directories only exist after the pre-#105 upgrade and
/// every pass strictly shrinks the set under a quiescent directory.
fn prune_legacy_session_dirs(browser_fd: i32) -> Result<usize, String> {
    let mut removed = 0usize;
    // One budget for all passes: a hostile directory cannot reset the cap by
    // forcing another pass.
    let mut budget = BROWSER_TREE_MAX_ENTRIES;
    for _ in 0..LEGACY_PRUNE_MAX_PASSES {
        let removed_pass = prune_legacy_session_dirs_pass(browser_fd, &mut budget)?;
        removed += removed_pass;
        // Unlinking during a readdir stream can skip entries: repeat until a
        // pass removes nothing so every legacy directory is eventually seen.
        if removed_pass == 0 || budget == 0 {
            return Ok(removed);
        }
    }
    eprintln!(
        "hans: legacy browser directory cleanup stopped after {LEGACY_PRUNE_MAX_PASSES} passes; the remaining entries count against the disk cap until the owner deletes the browser profile"
    );
    Ok(removed)
}

fn prune_legacy_session_dirs_pass(browser_fd: i32, budget: &mut u64) -> Result<usize, String> {
    // One fresh stream per pass: the shared `DirNames` primitive owns the
    // FD-relative open/readdir error handling, so this loop cannot silently
    // stop on a read error or share an offset with the caller.
    let mut entries = DirNames::open(browser_fd)?;
    let mut removed = 0usize;
    while let Some(name) = entries.next_name()? {
        let bytes = name.as_bytes();
        if bytes == BROWSER_PROFILE_DIR_NAME.as_bytes() {
            continue;
        }
        let Ok(text) = std::str::from_utf8(bytes) else {
            continue;
        };
        if !crate::browser_sandbox::valid_session_id(text) {
            continue;
        }
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                browser_fd,
                name.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } < 0
        {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOENT) {
                continue;
            }
            return Err(format!("cannot inspect legacy browser directory: {error}"));
        }
        if (stat.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            continue;
        }
        match remove_entry_at_bounded(browser_fd, &name, 0, BROWSER_TREE_MAX_DEPTH, budget) {
            Ok(true) => removed += 1,
            Ok(false) => {}
            Err(error) => {
                // Best effort, but never silent: an over-budget or hostile
                // legacy tree stays behind (and keeps counting against the
                // disk cap) until the owner deletes the browser profile.
                eprintln!("hans: cannot remove legacy browser directory: {error}");
                if *budget == 0 {
                    return Ok(removed);
                }
            }
        }
    }
    Ok(removed)
}

/// Ensure the one persistent per-user profile directory exists, is a real
/// directory owned by the sandbox UID/GID, and has mode `0700` plus a secured
/// `tmp/`. An existing profile is adopted (after owner/type checks) instead
/// of being deleted: cookies, logins and storage survive restarts.
pub(crate) fn ensure_profile_dir(
    base: &Path,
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
        // Upgrade path from pre-#105 per-session profiles: remove stale
        // `<session_id>` directories on every start (idempotent), keeping
        // `profile/` and never following symlinks. They would otherwise count
        // against the disk cap forever.
        if let Err(error) = prune_legacy_session_dirs(browser_fd) {
            unsafe { libc::close(browser_fd) };
            return Err(error);
        }
        let profile_path = base.join("browser").join(BROWSER_PROFILE_DIR_NAME);
        let c_name = match CString::new(BROWSER_PROFILE_DIR_NAME) {
            Ok(name) => name,
            Err(_) => {
                unsafe { libc::close(browser_fd) };
                return Err("invalid browser profile name".to_string());
            }
        };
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
            // Persistent profile from an earlier session/server run: never
            // delete it. Validate its type and owner, then re-secure it.
            if (stat.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                unsafe { libc::close(browser_fd) };
                return Err(format!(
                    "browser profile path is not a real directory: {}",
                    profile_path.display()
                ));
            }
            let expected = owner.map(|(uid, _)| uid).unwrap_or_else(|| current_ids().0);
            if stat.st_uid != 0 && stat.st_uid != expected {
                unsafe { libc::close(browser_fd) };
                return Err(format!(
                    "browser profile {} is owned by unexpected UID {} (expected {expected})",
                    profile_path.display(),
                    stat.st_uid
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
            if unsafe { libc::mkdirat(browser_fd, c_name.as_ptr(), 0o700) } < 0 {
                let error = std::io::Error::last_os_error();
                unsafe { libc::close(browser_fd) };
                return Err(format!(
                    "cannot create browser profile {}: {error}",
                    profile_path.display()
                ));
            }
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

/// Remove a stale CDP socket left behind by a terminated browser process.
/// The path is a fixed direct child of the profile: a symlink, directory or
/// regular file there is refused (never unlinked) so a planted entry cannot be
/// used to remove unrelated data. A missing socket is fine.
pub(crate) fn remove_stale_socket(profile: &Path, socket_name: &str) -> Result<(), String> {
    let profile_fd = open_dir_no_follow(profile)?;
    let result = (|| {
        let c_name = CString::new(socket_name).map_err(|_| "invalid browser socket name")?;
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                profile_fd,
                c_name.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } < 0
        {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            return Err(format!("cannot inspect stale browser socket: {error}"));
        }
        if (stat.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
            return Err(
                "stale browser socket path exists but is not a socket; refusing to remove it"
                    .to_string(),
            );
        }
        if unsafe { libc::unlinkat(profile_fd, c_name.as_ptr(), 0) } < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENOENT) {
                return Err(format!("cannot remove stale browser socket: {error}"));
            }
        }
        Ok(())
    })();
    unsafe { libc::close(profile_fd) };
    result
}

/// A disk-usage walk failure. `transient` is true only for errno values a
/// retry can plausibly absorb (`EMFILE`, `ENFILE`, `EIO`); depth, budget,
/// validation and permission errors are permanent and must fail closed
/// immediately instead of repeating the same walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WalkError {
    message: String,
    transient: bool,
}

impl WalkError {
    pub(crate) fn permanent(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            transient: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn transient(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            transient: true,
        }
    }

    fn from_io(context: &str, error: std::io::Error) -> Self {
        let transient = matches!(
            error.raw_os_error(),
            Some(code) if code == libc::EMFILE || code == libc::ENFILE || code == libc::EIO
        );
        Self {
            message: format!("{context}: {error}"),
            transient,
        }
    }

    pub(crate) fn is_transient(&self) -> bool {
        self.transient
    }
}

impl std::fmt::Display for WalkError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

/// Recursively sum the allocated on-disk bytes (`st_blocks * 512`) of every
/// entry below `dir_fd`, including directory blocks, using only `*at`
/// syscalls with `O_NOFOLLOW`: a planted symlink is skipped and never
/// traversed, and no path component is re-resolved between the check and the
/// use. Hard links are counted once per name (like `du` without inode
/// deduplication). `depth` and `budget` bound the recursion: exceeding either
/// returns a permanent error instead of silently reporting a partial total.
/// The production bounds are the shared
/// [`BROWSER_TREE_MAX_DEPTH`]/[`BROWSER_TREE_MAX_ENTRIES`] in `browser_paths`.
fn usage_at_dir_fd(
    dir_fd: i32,
    depth: usize,
    max_depth: usize,
    budget: &mut u64,
    total: &mut u64,
) -> Result<(), WalkError> {
    if depth > max_depth {
        // The removal endpoint shares this depth bound, so it cannot delete a
        // tree that fails here either: only manual cleanup helps.
        return Err(WalkError::permanent(format!(
            "browser profile tree exceeds the maximum walk depth ({max_depth}); clean up the browser profile directory manually"
        )));
    }
    // Shared FD-relative enumeration (the same primitive the removal and
    // legacy-prune paths use), keeping the raw errno for transient
    // classification below.
    let mut entries = DirNames::open_io(dir_fd)
        .map_err(|error| WalkError::from_io("cannot enumerate browser directory", error))?;
    let mut result = Ok(());
    loop {
        let name = match entries.next_name_io() {
            Ok(Some(name)) => name,
            Ok(None) => break,
            Err(error) => {
                let classified = match error.kind() {
                    std::io::ErrorKind::InvalidData => WalkError::permanent(error.to_string()),
                    _ => WalkError::from_io("cannot read browser directory entry", error),
                };
                result = Err(classified);
                break;
            }
        };
        if *budget == 0 {
            result = Err(WalkError::permanent(
                "browser profile tree exceeds the walk entry budget; delete stored browser data (DELETE /api/sessions/:id/browser/profile) to continue",
            ));
            break;
        }
        *budget -= 1;
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir_fd, name.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW) } < 0
        {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOENT) {
                continue;
            }
            result = Err(WalkError::from_io(
                "cannot inspect browser profile entry",
                error,
            ));
            break;
        }
        let blocks = stat.st_blocks.max(0) as u64;
        match stat.st_mode & libc::S_IFMT {
            libc::S_IFDIR => {
                // Count the directory inode itself as well: a tree of empty
                // directories must not dodge the cap.
                *total = total.saturating_add(blocks.saturating_mul(512));
                let child = unsafe {
                    libc::openat(
                        dir_fd,
                        name.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if child < 0 {
                    let error = std::io::Error::last_os_error();
                    if error.raw_os_error() == Some(libc::ENOENT) {
                        continue;
                    }
                    result = Err(WalkError::from_io(
                        "cannot open browser profile subdirectory without following symlinks",
                        error,
                    ));
                    break;
                }
                let nested = usage_at_dir_fd(child, depth + 1, max_depth, budget, total);
                unsafe { libc::close(child) };
                if let Err(error) = nested {
                    result = Err(error);
                    break;
                }
            }
            libc::S_IFLNK => continue,
            _ => {
                *total = total.saturating_add(blocks.saturating_mul(512));
            }
        }
    }
    result
}

/// Sum the allocated on-disk bytes below `root` without following symlinks,
/// using the production depth/entry bounds. Missing entries are treated as
/// zero; any other error fails closed. Callers retry only
/// [`WalkError::is_transient`] errors.
pub(crate) fn tree_disk_usage(root: &Path) -> Result<u64, WalkError> {
    tree_disk_usage_with_limits(root, BROWSER_TREE_MAX_DEPTH, BROWSER_TREE_MAX_ENTRIES)
}

/// [`tree_disk_usage`] with explicit bounds, so tests can prove the caps
/// without building a hundred-thousand-entry tree.
pub(crate) fn tree_disk_usage_with_limits(
    root: &Path,
    max_depth: usize,
    max_entries: u64,
) -> Result<u64, WalkError> {
    let Some(root_fd) = open_dir_nofollow(root).map_err(|error| {
        WalkError::from_io(
            &format!(
                "cannot open browser directory {} without following symlinks",
                root.display()
            ),
            error,
        )
    })?
    else {
        return Ok(0);
    };
    let mut total = 0u64;
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(root_fd, &mut stat) } < 0 {
        let error = std::io::Error::last_os_error();
        unsafe { libc::close(root_fd) };
        return Err(WalkError::from_io(
            "cannot stat browser profile root",
            error,
        ));
    }
    total = total.saturating_add((stat.st_blocks.max(0) as u64).saturating_mul(512));
    let mut budget = max_entries;
    let result = usage_at_dir_fd(root_fd, 0, max_depth, &mut budget, &mut total);
    unsafe { libc::close(root_fd) };
    result.map(|_| total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hans-profile-dirs-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn walk_errno_classification_pins_retryable_and_permanent_errors() {
        for errno in [libc::EMFILE, libc::ENFILE, libc::EIO] {
            let error = WalkError::from_io("root open", std::io::Error::from_raw_os_error(errno));
            assert!(error.is_transient(), "errno {errno} must be retryable");
        }
        for errno in [libc::EACCES, libc::ENOTDIR, libc::ELOOP] {
            let error = WalkError::from_io("root open", std::io::Error::from_raw_os_error(errno));
            assert!(!error.is_transient(), "errno {errno} must not be retried");
        }
        assert!(!WalkError::permanent("depth cap").is_transient());
    }

    #[test]
    fn legacy_prune_shares_one_budget_across_entries() {
        let dir = temp_dir("legacy-budget");
        let legacy = dir.join("ses_legacy");
        std::fs::create_dir_all(&legacy).unwrap();
        for index in 0..3 {
            std::fs::write(legacy.join(format!("file-{index}")), b"x").unwrap();
        }
        let fd = open_dir_nofollow(&dir).unwrap().unwrap();
        // The top-level legacy directory needs three removals; a budget of two
        // stops it halfway instead of resetting per legacy entry.
        let mut budget = 2;
        assert_eq!(prune_legacy_session_dirs_pass(fd, &mut budget).unwrap(), 0);
        assert_eq!(budget, 0);
        assert!(legacy.exists(), "a capped tree stays behind");
        // A fresh budget removes the directory and its remaining entry.
        let mut fresh = BROWSER_TREE_MAX_ENTRIES;
        assert_eq!(prune_legacy_session_dirs_pass(fd, &mut fresh).unwrap(), 1);
        assert!(!legacy.exists());
        unsafe { libc::close(fd) };
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn legacy_prune_survives_a_hostile_deep_tree() {
        let dir = temp_dir("legacy-deep");
        let mut deep = dir.join("ses_legacy");
        for _ in 0..(BROWSER_TREE_MAX_DEPTH + 3) {
            deep = deep.join("d");
        }
        std::fs::create_dir_all(&deep).unwrap();
        let fd = open_dir_nofollow(&dir).unwrap().unwrap();
        // The depth cap error is logged, not propagated: the start stays up
        // and the leftover is left for the owner deletion endpoint.
        assert_eq!(prune_legacy_session_dirs(fd).unwrap(), 0);
        unsafe { libc::close(fd) };
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
