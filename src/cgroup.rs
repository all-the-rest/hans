//! Optional per-user cgroup v2 limits.
//!
//! The server passes `--cgroup-root/--memory-max/--pids-max` to the sandbox
//! helper. The helper (still root, before it drops to the user UID) creates
//! `<root>/hans-<uid>`, writes the limits and moves itself into the group.
//! Browser profiles use a sibling `<root>/hans-browser-<uid>` group so their
//! `maxMemory`/`maxProcesses` values never overwrite the shell command limits
//! configured for the same UID. Without a configured root nothing changes; the
//! existing RLIMITs remain the per-process backstop.

use std::io::Write;
use std::path::{Path, PathBuf};

pub fn group_path(root: &Path, uid: u32) -> PathBuf {
    root.join(format!("hans-{uid}"))
}

fn write_control(path: &Path, value: &str) -> Result<(), String> {
    // Never create control files: a missing memory.max/pids.max means the
    // controller is not delegated, and creating a plain file there would
    // silently disable the limit instead of failing closed.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    file.write_all(value.as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn apply_dir(dir: &Path, memory_max: Option<u64>, pids_max: Option<u32>) -> Result<(), String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("cannot create cgroup {}: {e}", dir.display()))?;
    if let Some(bytes) = memory_max {
        write_control(&dir.join("memory.max"), &bytes.to_string())?;
    }
    if let Some(pids) = pids_max {
        write_control(&dir.join("pids.max"), &pids.to_string())?;
    }
    Ok(())
}

/// Create the per-user group and write its limits. Safe to call repeatedly:
/// an existing group is reused and its limits are updated.
pub fn apply(
    root: &Path,
    uid: u32,
    memory_max: Option<u64>,
    pids_max: Option<u32>,
) -> Result<PathBuf, String> {
    let dir = group_path(root, uid);
    apply_dir(&dir, memory_max, pids_max)?;
    Ok(dir)
}

/// Create the browser profile group for `uid` without touching the regular
/// shell-command group for that UID.
pub fn apply_browser(
    root: &Path,
    uid: u32,
    memory_max: Option<u64>,
    pids_max: Option<u32>,
) -> Result<PathBuf, String> {
    let dir = root.join(format!("hans-browser-{uid}"));
    apply_dir(&dir, memory_max, pids_max)?;
    Ok(dir)
}

/// Move the current process (and therefore the command it is about to exec)
/// into the group.
pub fn join(dir: &Path) -> Result<(), String> {
    let target = dir.join("cgroup.procs");
    write_control(&target, &format!("{}\n", std::process::id()))
}

/// Best-effort diagnosis for `hans doctor`: is the root present and writable?
pub fn probe(root: &Path) -> (bool, Option<String>) {
    match std::fs::metadata(root) {
        Ok(metadata) if metadata.is_dir() => {
            use std::os::unix::ffi::OsStrExt;
            let writable = unsafe {
                let path = std::ffi::CString::new(root.as_os_str().as_bytes());
                match path {
                    Ok(path) => libc::access(path.as_ptr(), libc::W_OK) == 0,
                    Err(_) => false,
                }
            };
            if writable {
                (true, None)
            } else {
                (
                    false,
                    Some(format!(
                        "{} is not writable by this process",
                        root.display()
                    )),
                )
            }
        }
        Ok(_) => (
            false,
            Some(format!("{} is not a directory", root.display())),
        ),
        Err(error) => (
            false,
            Some(format!("cannot read {}: {error}", root.display())),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "hans-cgroup-{name}-{}-{}",
            std::process::id(),
            crate::db::now_ms()
        ))
    }

    #[test]
    fn limits_are_written_and_reused() {
        let root = temp("limits");
        let dir = group_path(&root, 20000);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("memory.max"), "").unwrap();
        std::fs::write(dir.join("pids.max"), "").unwrap();
        let dir = apply(&root, 20000, Some(268_435_456), Some(64)).unwrap();
        assert_eq!(dir, root.join("hans-20000"));
        assert_eq!(
            std::fs::read_to_string(dir.join("memory.max")).unwrap(),
            "268435456"
        );
        assert_eq!(std::fs::read_to_string(dir.join("pids.max")).unwrap(), "64");
        std::fs::write(dir.join("cgroup.procs"), "").unwrap();
        join(&dir).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("cgroup.procs")).unwrap(),
            format!("{}\n", std::process::id())
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn join_requires_a_real_group_file() {
        let root = temp("missing");
        let dir = apply(&root, 20001, None, None).unwrap();
        assert!(join(&dir).is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn browser_group_does_not_overwrite_shell_limits() {
        let root = temp("browser");
        let shell = group_path(&root, 20000);
        std::fs::create_dir_all(&shell).unwrap();
        std::fs::write(shell.join("memory.max"), "111").unwrap();
        std::fs::write(shell.join("pids.max"), "11").unwrap();
        let browser_dir = root.join("hans-browser-20000");
        std::fs::create_dir_all(&browser_dir).unwrap();
        std::fs::write(browser_dir.join("memory.max"), "").unwrap();
        std::fs::write(browser_dir.join("pids.max"), "").unwrap();
        let browser = apply_browser(&root, 20000, Some(222), Some(22)).unwrap();
        assert_eq!(browser, root.join("hans-browser-20000"));
        assert_eq!(
            std::fs::read_to_string(browser.join("memory.max")).unwrap(),
            "222"
        );
        assert_eq!(
            std::fs::read_to_string(browser.join("pids.max")).unwrap(),
            "22"
        );
        assert_eq!(
            std::fs::read_to_string(shell.join("memory.max")).unwrap(),
            "111"
        );
        assert_eq!(
            std::fs::read_to_string(shell.join("pids.max")).unwrap(),
            "11"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn probe_reports_missing_roots() {
        let root = temp("probe");
        let (ok, reason) = probe(&root);
        assert!(!ok);
        assert!(reason.is_some());
    }
}
