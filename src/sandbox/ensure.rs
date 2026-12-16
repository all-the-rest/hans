//! Per-user serialized sandbox workspace preparation (#90).

use super::*;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub(super) struct EnsureLocks {
    locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl EnsureLocks {
    pub(super) fn new() -> Self {
        Self {
            locks: Mutex::new(HashMap::new()),
        }
    }

    fn for_user(&self, username: &str) -> Arc<Mutex<()>> {
        let mut locks = self.locks.lock().unwrap_or_else(|error| error.into_inner());
        locks
            .entry(username.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }
}

impl Sandbox {
    /// Prepare the user's private workspace. When running as root with UID
    /// isolation, the tree is handed to the sandbox UID children-first, never
    /// following symlinks. Per-user serialization prevents concurrent first
    /// starts from observing the transient root:root base directory created
    /// before make_secure_base_dir chowns/chmods it.
    pub fn ensure(&self, username: &str) -> Result<Dirs, String> {
        let lock = self.ensure_locks.for_user(username);
        let _guard = lock.lock().unwrap_or_else(|error| error.into_inner());
        self.ensure_serialized(username)
    }

    fn ensure_serialized(&self, username: &str) -> Result<Dirs, String> {
        self.ensure_root()?;
        let mut dirs = self.paths(username);
        if self.kind == SandboxKind::Landlock && unsafe { libc::geteuid() } == 0 {
            if let Some(uid_for) = &self.uid_for {
                let uid = uid_for(username)?;
                dirs.uid = uid;
                dirs.gid = uid;
            }
        }
        let target = if dirs.uid > 0 {
            Some((dirs.uid, dirs.gid))
        } else {
            None
        };
        if let Some((uid, gid)) = target {
            use std::os::unix::fs::MetadataExt;
            if let Ok(metadata) = std::fs::symlink_metadata(&dirs.base) {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(format!(
                        "sandbox base {} must be a real directory (no symlink)",
                        dirs.base.display()
                    ));
                }
                let legacy_user_owned = metadata.uid() == uid;
                let secured_root_owned = metadata.uid() == 0 && metadata.gid() == gid;
                if !legacy_user_owned && !secured_root_owned {
                    return Err(format!(
                        "sandbox workspace {} is owned by UID {}:{} but {username} is bound to UID {uid}; refusing to take it over (check the data directory, or run `hans sandbox rebind {username}` only after verifying it belongs to the user)",
                        dirs.base.display(),
                        metadata.uid(),
                        metadata.gid()
                    ));
                }
                if let Some(resolver) = &self.binding {
                    resolver(username, uid, metadata.dev(), metadata.ino())?;
                }
            }
        }
        match target {
            Some((uid, gid)) => {
                make_secure_base_dir(&dirs.base, gid)?;
                chown_tree(&dirs.base, uid, gid, true);
                for dir in [&dirs.workspace, &dirs.tmp] {
                    make_private_dir(dir, Some(uid), Some(gid))?;
                }
            }
            None => {
                for dir in [&dirs.base, &dirs.workspace, &dirs.tmp] {
                    make_private_dir(dir, None, None)?;
                }
            }
        }
        if let Some((uid, _)) = target {
            use std::os::unix::fs::MetadataExt;
            let metadata = std::fs::symlink_metadata(&dirs.base)
                .map_err(|e| format!("cannot stat {}: {e}", dirs.base.display()))?;
            if let Some(resolver) = &self.binding {
                resolver(username, uid, metadata.dev(), metadata.ino())?;
            }
        }
        Ok(dirs)
    }
}
