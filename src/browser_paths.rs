//! Symlink-safe browser profile path helpers (#90).
//!
//! All cleanup is FD-relative with `O_NOFOLLOW`; a planted symlink inside an
//! operator-controlled sandbox base is unlinked as a link and never followed.
//! Binary access checks verify execute/traverse permissions for the dropped
//! sandbox UID/GID before the helper spawns.

use crate::sandbox::BROWSER_TRAVERSAL_GID;
use std::ffi::{CStr, CString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

pub(crate) fn open_dir_nofollow(path: &Path) -> Result<Option<i32>, std::io::Error> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("browser path contains a NUL byte: {}", path.display()),
        )
    })?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        return Ok(Some(fd));
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ENOENT) {
        Ok(None)
    } else {
        Err(error)
    }
}

/// Maximum number of entry names held in memory at once during recursive
/// removal. The directory is re-enumerated per batch, so a huge or hostile
/// directory never buffers every name.
const REMOVE_NAME_BATCH: usize = 128;

/// Shared hard bounds for every recursive browser-tree operation (removal and
/// the disk-usage walk in `browser_profile_dirs`). One definition keeps the
/// walk and the removal from drifting apart: the walk must never accept a
/// tree the removal cannot delete. Both descend the same root depth: the walk
/// is rooted at `browser/` (its contents are depth 0) and
/// [`remove_browser_tree_in_base`] removes the `browser` entry with its
/// contents also starting at depth 0. Removal runs while the global browser
/// lifecycle write lock is held, so total progress is bounded; the depth cap
/// also keeps the recursive descent from exhausting the server stack on a
/// hostile tree.
pub(crate) const BROWSER_TREE_MAX_DEPTH: usize = 32;
pub(crate) const BROWSER_TREE_MAX_ENTRIES: u64 = 100_000;

/// One fresh FD-relative directory enumeration. `openat(".")` creates a new
/// open file description, so the stream never shares (or disturbs) the
/// caller's directory offset. Read errors are reported explicitly instead of
/// ending the enumeration silently; `Drop` always closes the stream.
pub(crate) struct DirNames {
    directory: *mut libc::DIR,
}

impl DirNames {
    pub(crate) fn open(dir_fd: i32) -> Result<Self, String> {
        Self::open_io(dir_fd)
            .map_err(|error| format!("cannot enumerate browser directory: {error}"))
    }

    /// [`Self::open`] keeping the raw OS error, so disk-usage walks can
    /// classify transient errno values (EMFILE/ENFILE/EIO) for one retry.
    pub(crate) fn open_io(dir_fd: i32) -> Result<Self, std::io::Error> {
        let dup = unsafe {
            libc::openat(
                dir_fd,
                c".".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if dup < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let directory = unsafe { libc::fdopendir(dup) };
        if directory.is_null() {
            let error = std::io::Error::last_os_error();
            unsafe { libc::close(dup) };
            return Err(error);
        }
        Ok(Self { directory })
    }

    /// Next direct entry name, or `None` at the end of the stream.
    pub(crate) fn next_name(&mut self) -> Result<Option<CString>, String> {
        self.next_name_io().map_err(|error| match error.kind() {
            std::io::ErrorKind::InvalidData => error.to_string(),
            _ => format!("cannot read browser directory entry: {error}"),
        })
    }

    /// [`Self::next_name`] keeping the raw OS error (see [`Self::open_io`]).
    pub(crate) fn next_name_io(&mut self) -> Result<Option<CString>, std::io::Error> {
        loop {
            #[cfg(target_os = "linux")]
            unsafe {
                *libc::__errno_location() = 0
            };
            #[cfg(not(target_os = "linux"))]
            unsafe {
                *libc::__error() = 0
            };
            let entry = unsafe { libc::readdir(self.directory) };
            if entry.is_null() {
                let errno = std::io::Error::last_os_error();
                if errno.raw_os_error().unwrap_or(0) == 0 {
                    return Ok(None);
                }
                return Err(errno);
            }
            let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            return CString::new(bytes).map(Some).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "browser directory contains an invalid entry name",
                )
            });
        }
    }
}

impl Drop for DirNames {
    fn drop(&mut self) {
        unsafe { libc::closedir(self.directory) };
    }
}

/// Read at most `limit` direct entry names from an open directory FD.
fn read_name_batch(dir_fd: i32, limit: usize) -> Result<Vec<CString>, String> {
    let mut stream = DirNames::open(dir_fd)?;
    let mut names: Vec<CString> = Vec::with_capacity(limit);
    while names.len() < limit {
        match stream.next_name()? {
            Some(name) => names.push(name),
            None => break,
        }
    }
    Ok(names)
}

/// Recursively delete every entry below `dir_fd` using only `*at` syscalls
/// with `O_NOFOLLOW`; intermediate path components are never re-resolved.
/// Names are removed in bounded batches: deleting while a `readdir` stream is
/// open can skip entries, so each batch is followed by a fresh enumeration
/// until the directory is empty. Callers run this under the owner/lifecycle
/// serialization; depth and total progress are still bounded (see
/// [`BROWSER_TREE_MAX_DEPTH`]/[`BROWSER_TREE_MAX_ENTRIES`]) because a hostile
/// writer inside the tree must not keep the lifecycle write lock forever, and
/// a write error aborts instead of looping.
#[cfg(test)]
pub(crate) fn remove_dir_contents_fd(dir_fd: i32) -> Result<(), String> {
    let mut budget = BROWSER_TREE_MAX_ENTRIES;
    remove_dir_contents_bounded(dir_fd, 0, BROWSER_TREE_MAX_DEPTH, &mut budget)
}

fn remove_dir_contents_bounded(
    dir_fd: i32,
    depth: usize,
    max_depth: usize,
    budget: &mut u64,
) -> Result<(), String> {
    if depth > max_depth {
        return Err(removal_depth_error(max_depth));
    }
    loop {
        let names = read_name_batch(dir_fd, REMOVE_NAME_BATCH)?;
        if names.is_empty() {
            return Ok(());
        }
        for name in names {
            if *budget == 0 {
                return Err(removal_budget_error());
            }
            *budget -= 1;
            remove_entry_at_bounded(dir_fd, &name, depth, max_depth, budget)?;
        }
    }
}

fn removal_depth_error(max_depth: usize) -> String {
    // Retrying the DELETE endpoint cannot help here: every run hits the same
    // depth cap. Only the entry budget is retryable.
    format!(
        "browser tree removal exceeded the maximum depth ({max_depth}); the profile cannot be removed automatically, clean up the browser profile directory manually"
    )
}

fn removal_budget_error() -> String {
    // Each run removes up to one budget, so retrying the deletion makes
    // progress; manual cleanup of the profile directory also works.
    "browser tree removal exceeded the entry budget; retry the owner deletion (each run removes up to the budget) or clean up the browser profile directory manually".to_string()
}

/// Delete one direct child entry without following symlinks. Directories are
/// removed recursively through directory FDs; symlinks are unlinked as links
/// and their targets are never touched. The entry's contents are depth 1
/// relative to the parent; [`remove_entry_at_rooted`] is the walk-aligned
/// variant used for the whole `browser/` tree.
///
/// Caller-owned depth and entry budget, so a
/// caller that repeats removals (the legacy prune) shares one bound across
/// all of them instead of resetting it per entry.
pub(crate) fn remove_entry_at_bounded(
    parent_fd: i32,
    name: &CStr,
    depth: usize,
    max_depth: usize,
    budget: &mut u64,
) -> Result<bool, String> {
    remove_entry_at_inner(parent_fd, name, depth, depth + 1, max_depth, budget)
}

/// Remove one entry whose directory contents are the root of a bounded walk
/// (contents depth 0), matching [`BROWSER_TREE_MAX_DEPTH`]'s definition for
/// `tree_disk_usage` rooted at the same directory: a tree the walk accepts is
/// removable.
fn remove_entry_at_rooted(
    parent_fd: i32,
    name: &CStr,
    max_depth: usize,
    budget: &mut u64,
) -> Result<bool, String> {
    remove_entry_at_inner(parent_fd, name, 0, 0, max_depth, budget)
}

/// `depth` bounds the named entry itself; `contents_depth` is the depth of
/// its direct children. They differ because callers root their walk either at
/// the parent (contents are one level deeper) or at the entry (contents are
/// depth 0).
fn remove_entry_at_inner(
    parent_fd: i32,
    name: &CStr,
    depth: usize,
    contents_depth: usize,
    max_depth: usize,
    budget: &mut u64,
) -> Result<bool, String> {
    if depth > max_depth {
        return Err(removal_depth_error(max_depth));
    }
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
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            return Ok(false);
        }
        return Err(format!("cannot inspect browser entry: {error}"));
    }
    if (stat.st_mode & libc::S_IFMT) == libc::S_IFDIR {
        let child = unsafe {
            libc::openat(
                parent_fd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if child < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(format!(
                "cannot open browser subdirectory without following symlinks: {error}"
            ));
        }
        let result = remove_dir_contents_bounded(child, contents_depth, max_depth, budget);
        unsafe { libc::close(child) };
        result?;
        if unsafe { libc::unlinkat(parent_fd, name.as_ptr(), libc::AT_REMOVEDIR) } < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(format!("cannot remove browser subdirectory: {error}"));
        }
    } else if unsafe { libc::unlinkat(parent_fd, name.as_ptr(), 0) } < 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            return Ok(false);
        }
        return Err(format!("cannot remove browser entry: {error}"));
    }
    Ok(true)
}

/// Delete the whole `<base>/browser` tree safely through the base directory
/// FD (a planted symlink at `browser` is unlinked as a link, never followed).
pub(crate) fn remove_browser_tree_in_base(base: &Path) -> Result<bool, String> {
    let Some(base_fd) = open_dir_nofollow(base).map_err(|error| {
        format!(
            "cannot open browser directory {} without following symlinks: {error}",
            base.display()
        )
    })?
    else {
        return Ok(false);
    };
    let name = CString::new("browser").map_err(|_| "invalid browser parent name")?;
    let mut budget = BROWSER_TREE_MAX_ENTRIES;
    let removed = remove_entry_at_rooted(base_fd, &name, BROWSER_TREE_MAX_DEPTH, &mut budget);
    unsafe { libc::close(base_fd) };
    removed
}

fn path_writable_by_sandbox(
    metadata: &std::fs::Metadata,
    uid: u32,
    gid: u32,
    is_dir: bool,
) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mode = metadata.permissions().mode();
    // Owner UID/GID matching the target sandbox IDs can chmod/replace even
    // when the current mode lacks a write bit; refuse them outright.
    if metadata.uid() == uid || metadata.uid() == gid {
        return true;
    }
    // A root-owned sticky directory like /tmp cannot have its entries
    // renamed/replaced by an unprivileged sandbox UID.
    let sticky_root_dir = is_dir && mode & 0o1000 != 0 && metadata.uid() == 0;
    if sticky_root_dir {
        return false;
    }
    if metadata.gid() == gid || metadata.gid() == BROWSER_TRAVERSAL_GID {
        // The browser process carries the profile GID plus the reserved
        // traversal GID (999) as supplementary group.
        if mode & 0o020 != 0 {
            return true;
        }
    }
    // Config validation rejects group-writable paths unconditionally; enforce
    // the same strictness at spawn time.
    if mode & 0o020 != 0 {
        return true;
    }
    if mode & 0o002 != 0 {
        return true;
    }
    false
}

pub(crate) fn binary_class_can(metadata: &std::fs::Metadata, uid: u32, gid: u32, bit: u32) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mode = metadata.permissions().mode();
    if metadata.uid() == uid {
        mode & (bit << 6) != 0
    } else if metadata.gid() == gid || metadata.gid() == BROWSER_TRAVERSAL_GID {
        mode & (bit << 3) != 0
    } else {
        mode & bit != 0
    }
}

/// Validate that the pinned binary and every ancestor directory can actually
/// be traversed/executed by the dropped sandbox UID/GID and cannot be modified
/// by that UID/GID (or the reserved traversal GID).
pub(crate) fn binary_accessible_for_ids(binary: &Path, uid: u32, gid: u32) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let metadata = std::fs::symlink_metadata(binary).map_err(|error| {
        format!(
            "cannot inspect browser binary {}: {error}",
            binary.display()
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "browser binary is not a regular file: {}",
            binary.display()
        ));
    }
    if !binary_class_can(&metadata, uid, gid, 0o1) {
        return Err(format!(
            "browser binary is not executable by sandbox UID {uid} (mode {:o}, owner {}:{}): {}",
            metadata.permissions().mode() & 0o777,
            metadata.uid(),
            metadata.gid(),
            binary.display()
        ));
    }
    if path_writable_by_sandbox(&metadata, uid, gid, false) {
        return Err(format!(
            "browser binary is writable by sandbox UID {uid}/GID {gid} (or world-writable): {}",
            binary.display()
        ));
    }
    let mut directory = binary.parent();
    let mut read_granted = true;
    while let Some(dir) = directory {
        let metadata = std::fs::symlink_metadata(dir).map_err(|error| {
            format!(
                "cannot inspect browser directory {}: {error}",
                dir.display()
            )
        })?;
        if !metadata.is_dir() {
            return Err(format!(
                "browser binary parent is not a directory: {}",
                dir.display()
            ));
        }
        if !binary_class_can(&metadata, uid, gid, 0o1) {
            return Err(format!(
                "browser binary directory is not traversable by sandbox UID {uid}: {}",
                dir.display()
            ));
        }
        let writable = path_writable_by_sandbox(&metadata, uid, gid, true);
        // The helper grants the first ancestor recursively read-only. Sticky
        // only protects entries from replacement, not from reading, so the
        // /tmp exception that is acceptable for pure traversal does not apply
        // to the granted directory itself.
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            metadata.permissions().mode()
        };
        if (read_granted && crate::config_browser::read_grant_dir_refused(writable, mode))
            || writable
        {
            return Err(format!(
                "browser binary directory is writable by sandbox UID {uid}/GID {gid} (or world-writable/sticky): {}",
                dir.display()
            ));
        }
        if dir == Path::new("/") {
            break;
        }
        read_granted = false;
        directory = dir.parent();
    }
    Ok(())
}

#[cfg(test)]
#[path = "browser_paths_tests.rs"]
mod tests;
