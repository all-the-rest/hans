//! Fixed one-shot materialization of approved retained originals. The worker
//! is entered only after the existing native sandbox setup, with no shell,
//! new writable scope, network, caller path or unconfined fallback.
use super::Sandbox;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

pub(super) const INTERNAL_WRITER: &str = "hans-internal-asset-writer";
const ASSET_DIR: &str = ".hans-assets";
const MAX_COPY_BYTES: usize = 16 * 1024 * 1024;
// One in-process operation at a time; no unbounded materialization queue.
// Actual admission across server/owner lifecycle still requires the reviewed
// asset-service caller before exposing this private operation.
static MATERIALIZATION: Mutex<()> = Mutex::new(());

fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn valid_digest(digest: &[u8]) -> bool {
    digest.len() == 64
        && digest
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn name(value: &str) -> io::Result<CString> {
    CString::new(value).map_err(|_| io::ErrorKind::InvalidInput.into())
}

fn open_at(dir: &File, filename: &CString, flags: i32, mode: libc::mode_t) -> io::Result<File> {
    // Fixed names in the confined worker's already selected workspace.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), filename.as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn unlink_at(dir: &File, filename: &CString) -> io::Result<()> {
    if unsafe { libc::unlinkat(dir.as_raw_fd(), filename.as_ptr(), 0) } == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::NotFound {
        Ok(())
    } else {
        Err(error)
    }
}

fn asset_directory() -> io::Result<File> {
    // Current directory has already been selected by the established helper
    // after dropping privileges and applying the existing native confinement.
    let workspace = File::open(".")?;
    let directory = name(ASSET_DIR)?;
    if unsafe { libc::mkdirat(workspace.as_raw_fd(), directory.as_ptr(), 0o700) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error);
        }
    }
    let dir = open_at(
        &workspace,
        &directory,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    )?;
    let meta = dir.metadata()?;
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(dir)
}

struct Pending<'a> {
    dir: &'a File,
    filename: CString,
    active: bool,
}
impl Pending<'_> {
    fn finish(mut self) -> io::Result<()> {
        self.active = false;
        unlink_at(self.dir, &self.filename)
    }
}
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = unlink_at(self.dir, &self.filename);
        }
    }
}

#[derive(PartialEq, Eq)]
enum CopyOutcome {
    Published,
    AlreadyPresent,
    Conflict,
}

fn bounded_read(input: impl Read, expected: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input.take((expected + 1) as u64).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn publish(dir: &File, id: &str, bytes: &[u8]) -> io::Result<CopyOutcome> {
    let final_name = name(&format!("{id}.bin"))?;
    match open_at(
        dir,
        &final_name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    ) {
        Ok(existing) => {
            if !existing.metadata()?.is_file() {
                return Ok(CopyOutcome::Conflict);
            }
            return Ok(if bounded_read(existing, bytes.len())? == bytes {
                CopyOutcome::AlreadyPresent
            } else {
                CopyOutcome::Conflict
            });
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    // One deterministic pending name per immutable original; exclusive staging
    // never replaces an existing ordinary file or another pending operation.
    let staging = name(&format!("{id}.pending"))?;
    let mut output = match open_at(
        dir,
        &staging,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0o600,
    ) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return Ok(CopyOutcome::Conflict);
        }
        Err(error) => return Err(error),
    };
    // Created exclusively by this worker; no cleanup guard is ever installed
    // for a pre-existing staging name.
    let pending = Pending {
        dir,
        filename: staging,
        active: true,
    };
    output.write_all(bytes)?;
    output.sync_all()?;
    drop(output);
    // Atomic same-directory no-replace publication inside confinement. No
    // fallback if the platform or existing policy does not allow this operation.
    if unsafe {
        libc::linkat(
            dir.as_raw_fd(),
            pending.filename.as_ptr(),
            dir.as_raw_fd(),
            final_name.as_ptr(),
            0,
        )
    } != 0
    {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::AlreadyExists {
            return Ok(CopyOutcome::Conflict);
        }
        return Err(error);
    }
    pending.finish()?;
    dir.sync_all()?;
    // Confirm the ordinary published copy before claiming completion. A
    // conflicting concurrent ordinary edit is not overwritten or removed.
    let published = open_at(
        dir,
        &final_name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    )?;
    if !published.metadata()?.is_file() || bounded_read(published, bytes.len())? != bytes {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(CopyOutcome::Published)
}

/// Invoked by the fixed internal branch of sandbox_exec_main only after the
/// existing UID, filesystem, network and process restrictions are applied.
/// No byte contents, metadata or filesystem paths are printed by this worker.
pub(super) fn writer_main(args: &[String]) -> i32 {
    let Some(mode) = args.first().map(String::as_str) else {
        return 2;
    };
    let Some(id) = args.get(1).filter(|id| valid_id(id)) else {
        return 2;
    };
    if mode != "write" || args.len() != 3 {
        return 2;
    }
    let Some(expected) = args
        .get(2)
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|size| *size <= MAX_COPY_BYTES)
    else {
        return 2;
    };
    let mut input = io::stdin().lock();
    let mut digest = [0; 64];
    if input.read_exact(&mut digest).is_err() || !valid_digest(&digest) {
        return 2;
    }
    let Ok(bytes) = bounded_read(input, expected) else {
        return 2;
    };
    if bytes.len() != expected || hash(&bytes).as_bytes() != digest.as_slice() {
        return 2;
    }
    match asset_directory().and_then(|dir| publish(&dir, id, &bytes)) {
        Ok(CopyOutcome::Published | CopyOutcome::AlreadyPresent) => 0,
        Ok(CopyOutcome::Conflict) => 3,
        Err(_) => 2,
    }
}

impl Sandbox {
    /// Only the internal retained-original consumer supplies these bytes and
    /// immutable server identity. No user-controlled destination or command.
    pub(crate) fn materialize_asset_bytes(
        &self,
        owner: &str,
        id: &str,
        digest: String,
        bytes: Vec<u8>,
        cancel: Option<&AtomicBool>,
    ) -> Result<String, String> {
        if !valid_id(id) || !valid_digest(digest.as_bytes()) || bytes.len() > MAX_COPY_BYTES {
            return Err("invalid retained original".into());
        }
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err("materialization cancelled".into());
        }
        let _operation = MATERIALIZATION
            .try_lock()
            .map_err(|_| "materialization busy")?;
        let timeout = Duration::from_millis(self.config.command_timeout_ms.min(10_000));
        let args = vec![
            INTERNAL_WRITER.into(),
            "write".into(),
            id.into(),
            bytes.len().to_string(),
        ];
        let mut child = self.spawn_sandboxed(owner, &args, &BTreeMap::new(), &[], false)?;
        let mut pipe = child
            .take_stdin()
            .ok_or("cannot open confined asset pipe")?;
        drop(child.take_stdout());
        let writer = std::thread::spawn(move || {
            pipe.write_all(digest.as_bytes())?;
            pipe.write_all(&bytes)
        });
        let result = child.finish_bounded(timeout, cancel);
        // On interruption the existing child lifecycle terminates/reaps the
        // fixed process, closing the pipe before the bounded writer joins.
        let wrote = writer.join().is_ok_and(|result| result.is_ok());
        match result {
            Ok(status) if status.success() && wrote => Ok(format!("{ASSET_DIR}/{id}.bin")),
            Ok(status) if status.code() == Some(3) => {
                Err("workspace copy or pending operation conflicts with retained original".into())
            }
            _ => {
                // No parent-driven deletion: an interrupted worker may have
                // published or left its pending name, and a pre-existing
                // ordinary file must never be treated as ours to clean.
                Err("materialization result uncertain; retry explicitly to reconcile; pending cleanup not confirmed".into())
            }
        }
    }
}
