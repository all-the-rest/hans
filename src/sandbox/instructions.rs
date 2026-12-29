//! Bounded AGENTS.md reads through the actual sandbox helper.
//! The caller supplies an explicit project root and discovered relative dirs;
//! no shell arguments or arbitrary filenames are interpreted here.

use super::{kill_group, read_capped, Dirs, Sandbox, SandboxKind, HELPER_COMMAND};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub(super) const INTERNAL_READER: &str = "__hans_instruction_reader_v1";
pub(super) const LOCAL_READER: &str = "--instruction-reader-local";
pub const MAX_INSTRUCTION_FILES: usize = 32;
pub const MAX_INSTRUCTION_FILE_BYTES: usize = 16 * 1024;
pub const MAX_INSTRUCTION_TOTAL_BYTES: usize = 128 * 1024;
const MAX_WIRE_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum InstructionFile {
    Present { body: String },
    Absent,
    Denied,
    Transient,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstructionFileRead {
    pub directory: String,
    pub result: InstructionFile,
}

// Treat all noncanonical forms as invalid, instead of normalizing a model
// controlled path containing ".." or following symlinks while resolving it.
fn relative_parts(raw: &str) -> Option<Vec<&str>> {
    if raw == "." || raw.is_empty() {
        return Some(Vec::new());
    }
    if raw.len() > 1024 || raw.starts_with('/') || raw.contains('\0') {
        return None;
    }
    let parts: Vec<_> = raw.split('/').collect();
    if parts.len() > 32
        || parts.iter().any(|part| {
            part.is_empty()
                || *part == "."
                || *part == ".."
                || part.contains('\\')
                || part.contains(':')
                || part.chars().any(char::is_control)
        })
    {
        return None;
    }
    Some(parts)
}

fn project_parts(root: &str) -> Option<Vec<&str>> {
    if root == "/workspace" {
        return Some(Vec::new());
    }
    let inner = root.strip_prefix("/workspace/")?;
    if inner.is_empty() || inner == "." {
        return None;
    }
    relative_parts(inner)
}

fn validate(root: &str, dirs: &[String]) -> bool {
    project_parts(root).is_some()
        && !dirs.is_empty()
        && dirs.len() <= MAX_INSTRUCTION_FILES
        && dirs
            .iter()
            .all(|dir| !dir.is_empty() && relative_parts(dir).is_some())
        && dirs.iter().collect::<BTreeSet<_>>().len() == dirs.len()
}

fn directory(path: &Path) -> io::Result<Metadata> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_dir() {
        return Err(io::Error::other("not a real directory"));
    }
    Ok(metadata)
}

impl Sandbox {
    /// Initialize only a genuinely missing owner workspace; ordinary
    /// runtime-root validation and refresh must not recursively re-walk an
    /// established workspace. Verify the same UID and base inode binding
    /// before returning paths, then the actual reader independently checks
    /// the workspace inode after dropping privileges.
    pub(crate) fn prepare_instruction_workspace(&self, username: &str) -> Result<Dirs, String> {
        let denied = || "instruction workspace unavailable or unauthorized".to_string();
        if !crate::config::valid_username(username) {
            return Err(denied());
        }
        let mut dirs = self.paths(username);
        let euid = unsafe { libc::geteuid() };
        let uid = if euid == 0 {
            if self.kind != SandboxKind::Landlock {
                return Err(denied());
            }
            self.uid_for.as_ref().ok_or_else(denied)?(username).map_err(|_| denied())?
        } else {
            euid
        };
        if uid == 0 {
            return Err(denied());
        }
        match std::fs::symlink_metadata(&dirs.workspace) {
            Ok(metadata) if metadata.is_dir() => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.ensure(username).map_err(|_| denied())?;
            }
            _ => return Err(denied()),
        }
        let mut base = directory(&dirs.base).map_err(|_| denied())?;
        if euid == 0 && base.uid() == uid {
            // Legacy user-owned base migration is the one existing
            // initialization path that needs ensure. Verify the durable
            // owner/inode binding first; established secure roots never
            // perform this recursive migration during refresh.
            let binding = self.binding.as_ref().ok_or_else(denied)?;
            binding(username, uid, base.dev(), base.ino()).map_err(|_| denied())?;
            self.ensure(username).map_err(|_| denied())?;
            base = directory(&dirs.base).map_err(|_| denied())?;
        }
        let workspace = directory(&dirs.workspace).map_err(|_| denied())?;
        let tmp = directory(&dirs.tmp).map_err(|_| denied())?;
        if workspace.uid() != uid
            || tmp.uid() != uid
            || workspace.mode() & 0o7777 != 0o700
            || tmp.mode() & 0o7777 != 0o700
        {
            return Err(denied());
        }
        if euid == 0 {
            if base.uid() != 0 || base.gid() != uid || base.mode() & 0o7777 != 0o710 {
                return Err(denied());
            }
            let binding = self.binding.as_ref().ok_or_else(denied)?;
            binding(username, uid, base.dev(), base.ino()).map_err(|_| denied())?;
        } else if base.uid() != euid || base.mode() & 0o7777 != 0o700 {
            return Err(denied());
        }
        dirs.uid = uid;
        dirs.gid = uid;
        Ok(dirs)
    }

    /// The caller supplies only the explicit currently authorized project
    /// root and discovered relative directories. Errors are denials, not
    /// transient observations preserving an older authority.
    pub fn read_scoped_instructions(
        &self,
        username: &str,
        project_root: &str,
        directories: &[String],
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<InstructionFileRead>, String> {
        let denied = || "instruction read unavailable or unauthorized".to_string();
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
            || !validate(project_root, directories)
        {
            return Err(denied());
        }
        let dirs = self.prepare_instruction_workspace(username)?;
        let workspace = directory(&dirs.workspace).map_err(|_| denied())?;
        let uid = dirs.uid;
        let euid = unsafe { libc::geteuid() };
        if workspace.uid() != uid {
            return Err(denied());
        }

        let mut process = Command::new(&self.helper);
        process.arg(HELPER_COMMAND);
        if self.kind == SandboxKind::Landlock {
            process
                .arg("--workspace")
                .arg(&dirs.workspace)
                .arg("--tmp")
                .arg(&dirs.tmp)
                .arg("--parent-pid")
                .arg(std::process::id().to_string());
            if euid == 0 {
                process.arg("--uid").arg(uid.to_string());
                process.arg("--gid").arg(uid.to_string());
            }
            if let Some(root) = &self.config.cgroup_root {
                process.arg("--cgroup-root").arg(root);
                if let Some(bytes) = self.config.cgroup_memory_max_bytes {
                    process.arg("--memory-max").arg(bytes.to_string());
                }
                if let Some(pids) = self.config.cgroup_pids_max {
                    process.arg("--pids-max").arg(pids.to_string());
                }
            }
            // No --shared, no --allow-network. The internal reader runs
            // after the normal helper's UID, Landlock and seccomp setup.
            process.arg("--").arg(INTERNAL_READER);
        } else {
            process.arg(LOCAL_READER);
        }
        process
            .arg(workspace.dev().to_string())
            .arg(workspace.ino().to_string())
            .arg(uid.to_string())
            .arg(project_root)
            .args(directories)
            .current_dir(&dirs.workspace)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0);
        let mut child = process.spawn().map_err(|_| denied())?;
        let pid = child.id() as i32;
        let stdout = child.stdout.take();
        let reader = std::thread::spawn(move || read_capped(stdout, MAX_WIRE_BYTES));
        let deadline = Instant::now() + Duration::from_secs(3);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {}
                Err(_) => {
                    kill_group(pid, &mut child);
                    break None;
                }
            }
            if Instant::now() >= deadline || cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
            {
                kill_group(pid, &mut child);
                break None;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let _ = child.wait();
        let (raw, truncated) = reader.join().map_err(|_| denied())?;
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
            || truncated
            || !status.is_some_and(|status| status.success())
        {
            return Err(denied());
        }
        let reads: Vec<InstructionFileRead> = serde_json::from_slice(&raw).map_err(|_| denied())?;
        if reads.len() != directories.len()
            || reads.iter().zip(directories).any(|(read, dir)| &read.directory != dir)
            || reads.iter().any(|read| matches!(&read.result, InstructionFile::Present { body } if body.len() > MAX_INSTRUCTION_FILE_BYTES))
            || reads
                .iter()
                .map(|read| match &read.result { InstructionFile::Present { body } => body.len(), _ => 0 })
                .sum::<usize>() > MAX_INSTRUCTION_TOTAL_BYTES
        {
            return Err(denied());
        }
        Ok(reads)
    }
}

fn open_at(dir: &File, name: &str, flags: i32) -> io::Result<File> {
    let name = CString::new(name).map_err(|_| io::Error::other("invalid component"))?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

fn walk(mut dir: File, parts: &[&str], uid: u32) -> io::Result<File> {
    for name in parts {
        dir = open_at(&dir, name, libc::O_RDONLY | libc::O_DIRECTORY)?;
        let metadata = dir.metadata()?;
        if metadata.uid() != uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "owner mismatch",
            ));
        }
    }
    Ok(dir)
}

fn stable(before: &Metadata, after: &Metadata) -> bool {
    before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.len() == after.len()
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
}

fn observe(
    workspace: &File,
    project: &[&str],
    directory: &str,
    uid: u32,
    budget: &mut usize,
) -> InstructionFile {
    let mut parts = project.to_vec();
    parts.extend(relative_parts(directory).unwrap_or_default());
    let dir = match workspace.try_clone().and_then(|fd| walk(fd, &parts, uid)) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return InstructionFile::Absent,
        Err(_) => return InstructionFile::Denied,
    };
    let Ok(dir_stat) = dir.metadata() else {
        return InstructionFile::Denied;
    };
    // Reject known non-regular objects before opening; the actual opened
    // descriptor is independently verified below to close replacement races.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            c"AGENTS.md".as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } < 0
    {
        return if io::Error::last_os_error().kind() == io::ErrorKind::NotFound {
            InstructionFile::Absent
        } else {
            InstructionFile::Denied
        };
    }
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || stat.st_uid != uid
        || stat.st_nlink != 1
        || stat.st_mode & 0o400 == 0
        || stat.st_size < 0
    {
        return InstructionFile::Denied;
    }
    let mut file = match open_at(&dir, "AGENTS.md", libc::O_RDONLY) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return InstructionFile::Absent,
        Err(_) => return InstructionFile::Denied,
    };
    // O_NONBLOCK + regular-file/owner/link checks avoid reading FIFOs,
    // devices, or hardlink aliases. Never read first and validate later.
    let Ok(before) = file.metadata() else {
        return InstructionFile::Denied;
    };
    let limit = MAX_INSTRUCTION_FILE_BYTES.min(*budget);
    if !before.is_file()
        || before.uid() != uid
        || before.nlink() != 1
        || before.mode() & 0o400 == 0
        || before.len() > limit as u64
    {
        return InstructionFile::Denied;
    }
    let mut bytes = Vec::new();
    let read = (&mut file).take(limit as u64 + 1).read_to_end(&mut bytes);
    let Ok(after) = file.metadata() else {
        return InstructionFile::Denied;
    };
    if after.uid() != uid
        || !after.is_file()
        || after.nlink() != 1
        || after.mode() & 0o400 == 0
        || bytes.len() > limit
    {
        return InstructionFile::Denied;
    }
    // The currently named source must still be the authorized file, not
    // merely an older descriptor that survived an unlink/rename/chmod.
    let current_dir = match workspace.try_clone().and_then(|fd| walk(fd, &parts, uid)) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return InstructionFile::Absent,
        Err(_) => return InstructionFile::Denied,
    };
    let Ok(current_dir_stat) = current_dir.metadata() else {
        return InstructionFile::Denied;
    };
    if current_dir_stat.dev() != dir_stat.dev() || current_dir_stat.ino() != dir_stat.ino() {
        return InstructionFile::Denied;
    }
    let mut current: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            current_dir.as_raw_fd(),
            c"AGENTS.md".as_ptr(),
            &mut current,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } < 0
    {
        return if io::Error::last_os_error().kind() == io::ErrorKind::NotFound {
            InstructionFile::Absent
        } else {
            InstructionFile::Denied
        };
    }
    // libc device/inode widths differ across supported Unix targets.
    #[allow(clippy::unnecessary_cast)]
    if current.st_mode & libc::S_IFMT != libc::S_IFREG
        || current.st_uid != uid
        || current.st_nlink != 1
        || current.st_mode & 0o400 == 0
        || current.st_dev as u64 != after.dev()
        || current.st_ino as u64 != after.ino()
    {
        return InstructionFile::Denied;
    }
    if let Err(error) = read {
        // Retain old text only after checking the actual current locator
        // and the same authorized inode again, never on a permission error.
        return if matches!(
            error.raw_os_error(),
            Some(libc::EIO | libc::ESTALE | libc::EINTR | libc::EAGAIN)
        ) {
            InstructionFile::Transient
        } else {
            InstructionFile::Denied
        };
    }
    if !stable(&before, &after) {
        return InstructionFile::Transient;
    }
    match String::from_utf8(bytes) {
        Ok(body) => {
            *budget -= body.len();
            InstructionFile::Present { body }
        }
        Err(_) => InstructionFile::Denied,
    }
}

/// Internal helper entry exclusively after sandbox enforcement, or local
/// mode under the same unprivileged user. The cwd inode is checked against
/// the parent's verified workspace before resolving any project component.
pub(super) fn reader_main(args: &[String]) -> i32 {
    let Some((head, dirs)) = args.get(..4).zip(args.get(4..)) else {
        return 125;
    };
    let (Ok(dev), Ok(ino), Ok(uid)) = (
        head[0].parse::<u64>(),
        head[1].parse::<u64>(),
        head[2].parse::<u32>(),
    ) else {
        return 125;
    };
    if uid == 0 || unsafe { libc::geteuid() } != uid || !validate(&head[3], dirs) {
        return 125;
    }
    let Ok(cwd) = File::open(".") else { return 125 };
    let Ok(metadata) = cwd.metadata() else {
        return 125;
    };
    if !metadata.is_dir() || metadata.dev() != dev || metadata.ino() != ino || metadata.uid() != uid
    {
        return 125;
    }
    let project = project_parts(&head[3]).unwrap_or_default();
    if cwd
        .try_clone()
        .and_then(|fd| walk(fd, &project, uid))
        .is_err()
    {
        return 125;
    }
    let mut budget = MAX_INSTRUCTION_TOTAL_BYTES;
    let reads: Vec<_> = dirs
        .iter()
        .map(|directory| InstructionFileRead {
            directory: directory.clone(),
            result: observe(&cwd, &project, directory, uid, &mut budget),
        })
        .collect();
    if serde_json::to_writer(io::stdout().lock(), &reads).is_ok() {
        0
    } else {
        125
    }
}
