//! CDP pipe handles and Chromium launch arguments for the browser profile
//! registry, split out of `browser_sandbox.rs` (source-file ratchet).

use super::{lock, validate_owner, BrowserProfileState, BrowserProfiles};
use std::process::Child;

/// Pipe ends of one `--remote-debugging-pipe` browser process: commands are
/// written to `stdin` (Chromium fd 3), replies are read from `stdout`
/// (Chromium fd 4). Taken exactly once per process; every later session of the
/// same owner reuses the shared CDP client.
pub struct CdpPipe {
    pub stdin: std::process::ChildStdin,
    pub stdout: std::process::ChildStdout,
}

impl CdpPipe {
    /// Take both ends from a spawned child exactly once.
    pub(super) fn take(child: &mut Child) -> Option<Self> {
        if child.stdin.is_none() || child.stdout.is_none() {
            return None;
        }
        Some(Self {
            stdin: child.stdin.take()?,
            stdout: child.stdout.take()?,
        })
    }
}

impl BrowserProfiles {
    /// Move the CDP pipe ends of the owner's live browser out exactly once.
    /// `None` when the profile did not start with the pipe transport, when no
    /// ready process exists, or when another session already took it (the CDP
    /// client is shared per owner, so only the first caller gets the handles).
    pub fn take_cdp_pipe(&self, username: &str) -> Option<CdpPipe> {
        if validate_owner(username).is_err() {
            return None;
        }
        let mut inner = lock(&self.inner);
        let entry = inner.profiles.get_mut(username)?;
        if entry.state != BrowserProfileState::Ready {
            return None;
        }
        entry.process.as_mut()?.take_cdp_pipe()
    }
}

/// Chromium arguments for Hans' own pipe-launched browser. They are built in
/// Hans, never taken from tool input; the operator only pins the binary.
/// `--no-sandbox` is required because Chromium's own sandbox cannot set up
/// inside Hans' Landlock/seccomp/UID sandbox - Hans' sandbox replaces it.
pub(super) fn default_browser_args(profile: &std::path::Path) -> Vec<String> {
    vec![
        "--remote-debugging-pipe".to_string(),
        format!("--user-data-dir={}", profile.display()),
        "--headless=new".to_string(),
        "--no-sandbox".to_string(),
        "--disable-dev-shm-usage".to_string(),
        "--disable-gpu".to_string(),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
        // The zygote probes /proc (not exposed by the browser Landlock rules)
        // and dies; running without it keeps renderer creation in the browser
        // process tree that Hans already confines. The GPU process is folded
        // into the browser for the same reason (one less child to sandbox).
        "--no-zygote".to_string(),
        "--in-process-gpu".to_string(),
        // Software GL: without it the confined browser can composite nothing,
        // and `Page.captureScreenshot` answers "Not attached to an active page".
        "--use-gl=swiftshader".to_string(),
    ]
}
