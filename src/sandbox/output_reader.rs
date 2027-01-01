//! Explicit publication reads within the existing kernel-confined owner workspace.
//! No shell, external command, unconfined fallback, or parent file access.
use super::{read_capped, Sandbox};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

pub(super) const INTERNAL_READER: &str = "hans-internal-output-reader";
const MAX_BYTES: usize = crate::asset_store::MAX_ASSET;
static READER: Mutex<()> = Mutex::new(());

pub(crate) fn file_parts(path: &str) -> Option<Vec<&str>> {
    let path = path.strip_prefix("/workspace/").unwrap_or(path);
    if path.len() > 1024 || path.starts_with('/') {
        return None;
    }
    let parts: Vec<_> = path.split('/').collect();
    if parts.len() > 32
        || parts.iter().any(|part| {
            part.is_empty()
                || matches!(*part, "." | ".." | ".hans-assets")
                || part
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '\\' | ':'))
        })
    {
        return None;
    }
    Some(parts)
}

fn open_at(dir: &File, component: &str, directory: bool) -> io::Result<File> {
    let name = CString::new(component).map_err(|_| io::ErrorKind::InvalidInput)?;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | if directory { libc::O_DIRECTORY } else { 0 },
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn read_from(root: File, path: &str) -> io::Result<Vec<u8>> {
    let parts = file_parts(path).ok_or(io::ErrorKind::InvalidInput)?;
    let mut dir = root;
    let (last, parents) = parts.split_last().ok_or(io::ErrorKind::InvalidInput)?;
    for component in parents {
        dir = open_at(&dir, component, true)?;
    }
    let mut file = open_at(&dir, last, false)?;
    let before = file.metadata()?;
    if !before.is_file() || before.len() > MAX_BYTES as u64 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if bytes.len() > MAX_BYTES
        || bytes.len() as u64 != before.len()
        || before.len() != after.len()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

pub(super) fn reader_main(args: &[String]) -> i32 {
    if args.len() != 1 {
        return 2;
    }
    match File::open(".")
        .and_then(|root| read_from(root, &args[0]))
        .and_then(|bytes| {
            let mut out = std::io::stdout().lock();
            out.write_all(&(bytes.len() as u64).to_le_bytes())?;
            out.write_all(&bytes)
        }) {
        Ok(()) => 0,
        Err(_) => 2,
    }
}

impl Sandbox {
    pub(crate) fn read_output_bytes(
        &self,
        owner: &str,
        path: &str,
        cancel: &AtomicBool,
    ) -> Result<Vec<u8>, String> {
        file_parts(path).ok_or("invalid workspace publication path")?;
        let _reader = READER.try_lock().map_err(|_| "file publication busy")?;
        if cancel.load(Ordering::Relaxed) {
            return Err("file publication cancelled".into());
        }
        let args = vec![INTERNAL_READER.into(), path.into()];
        let mut child = self.spawn_sandboxed(owner, &args, &BTreeMap::new(), &[], false)?;
        drop(child.take_stdin());
        let pipe = child.take_stdout();
        let reader = std::thread::spawn(move || read_capped(pipe, MAX_BYTES + 8 + 1));
        let result = child.finish_bounded(
            Duration::from_millis(self.config.command_timeout_ms.min(10_000)),
            Some(cancel),
        );
        let (bytes, truncated) = reader.join().map_err(|_| "file publication unavailable")?;
        if cancel.load(Ordering::Relaxed)
            || !result.is_ok_and(|status| status.success())
            || truncated
            || bytes.len() < 8
            || bytes.len() > MAX_BYTES + 8
        {
            return Err("file publication unavailable".into());
        }
        let declared = u64::from_le_bytes(
            bytes[..8]
                .try_into()
                .map_err(|_| "file publication unavailable")?,
        );
        if declared != (bytes.len() - 8) as u64 {
            return Err("file publication unavailable".into());
        }
        Ok(bytes[8..].to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn synthetic_binary_read_preserves_bytes() {
        let dir = std::env::temp_dir().join(format!(
            "hans-output-reader-{}-{}",
            std::process::id(),
            crate::db::now_ms()
        ));
        std::fs::create_dir(&dir).unwrap();
        let bytes = b"%PDF-1.7\n\x00\xff\n%%EOF";
        std::fs::write(dir.join("output.pdf"), bytes).unwrap();
        assert_eq!(
            read_from(File::open(&dir).unwrap(), "output.pdf").unwrap(),
            bytes
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
