//! Long-lived sandboxed stdio spawn (#77): reuse the `hans sandbox-exec`
//! helper without a shell or timeout kill. The child runs in its own
//! process group and is killed/reaped on drop.

use super::{executable, kill_group, Sandbox, SandboxKind, DEFAULT_PATH, HELPER_COMMAND};
use std::collections::BTreeMap;
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

/// Prefix for every confinement failure that must surface as the fixed
/// `sandbox-unavailable` status. Never includes command or env values.
pub const SANDBOX_UNAVAILABLE_PREFIX: &str = "sandbox unavailable: ";

const FIXED_ENV_NAMES: &[&str] = &[
    "PATH", "HOME", "TMPDIR", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "LC_ALL", "NO_COLOR",
];

pub fn is_sandbox_unavailable_error(error: &str) -> bool {
    error.starts_with(SANDBOX_UNAVAILABLE_PREFIX)
}

/// A live sandboxed child. Dropping it kills the whole process group and
/// reaps the direct child so stopped/idle MCP servers never leak processes.
pub struct SandboxChild {
    child: Child,
    pid: i32,
    terminated: bool,
}

impl SandboxChild {
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.stdin.take()
    }

    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }

    /// Bounded exit confirmation for an internal, fixed one-shot operation.
    /// Callers must never use it to treat the start of a child as success.
    pub(super) fn finish_bounded(
        &mut self,
        timeout: std::time::Duration,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<std::process::ExitStatus, String> {
        use std::sync::atomic::Ordering;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
                || std::time::Instant::now() >= deadline
            {
                self.terminate();
                return Err("one-shot sandbox operation interrupted".into());
            }
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    // The internal one-shot operation has no descendants.
                    // try_wait has reaped the direct child.
                    self.terminated = true;
                    return Ok(status);
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(5)),
                Err(_) => {
                    self.terminate();
                    return Err("cannot confirm one-shot sandbox result".into());
                }
            }
        }
    }

    /// Kill the helper/command process group and reap the child. Idempotent.
    pub fn terminate(&mut self) {
        if self.terminated {
            return;
        }
        self.terminated = true;
        kill_group(self.pid, &mut self.child);
        let _ = self.child.wait();
    }
}

impl Drop for SandboxChild {
    fn drop(&mut self) {
        self.terminate();
    }
}

impl Sandbox {
    /// Why sandboxed stdio confinement is unavailable (fail-closed). Does
    /// not include command, args or env values.
    pub fn confinement_problem(&self) -> Option<String> {
        if self.kind != SandboxKind::Landlock {
            return Some("sandbox runtime is local (no kernel confinement)".to_string());
        }
        if !executable(&self.helper) {
            return Some("sandbox helper is missing or not executable".to_string());
        }
        if unsafe { libc::geteuid() } == 0 && self.uid_for.is_none() {
            return Some(
                "running as root without a per-user UID resolver for sandboxed MCP".to_string(),
            );
        }
        None
    }

    /// Spawn a long-lived stdio process inside the kernel sandbox.
    ///
    /// Mirrors `Sandbox::exec` (same helper argv, Landlock, seccomp,
    /// dedicated UID, workspace/tmp and fixed env allowlist) but runs
    /// `argv` directly without a shell or command timeout. Only names in
    /// `sandbox_env` that exist in `server_env` are passed; fixed names
    /// cannot be overridden. Shared folders are intentionally not handed
    /// to MCP processes (workspace + tmp only). Failures are prefixed
    /// with `SANDBOX_UNAVAILABLE_PREFIX` and callers must never retry
    /// them with a trusted spawn.
    pub fn spawn_sandboxed(
        &self,
        username: &str,
        argv: &[String],
        server_env: &BTreeMap<String, String>,
        sandbox_env: &[String],
        allow_network: bool,
    ) -> Result<SandboxChild, String> {
        if argv.is_empty() || argv[0].trim().is_empty() {
            return Err("sandboxed MCP command must not be empty".to_string());
        }
        if let Some(problem) = self.confinement_problem() {
            return Err(format!("{SANDBOX_UNAVAILABLE_PREFIX}{problem}"));
        }
        let dirs = self
            .ensure(username)
            .map_err(|error| format!("{SANDBOX_UNAVAILABLE_PREFIX}{error}"))?;
        if unsafe { libc::geteuid() } == 0 && dirs.uid == 0 {
            return Err(format!(
                "{SANDBOX_UNAVAILABLE_PREFIX}refusing to run a sandboxed MCP server as root: no per-user UID was allocated"
            ));
        }
        let mut process = Command::new(&self.helper);
        process
            .arg(HELPER_COMMAND)
            .arg("--workspace")
            .arg(&dirs.workspace)
            .arg("--tmp")
            .arg(&dirs.tmp)
            .arg("--parent-pid")
            .arg(std::process::id().to_string());
        if dirs.uid > 0 {
            process.arg("--uid").arg(dirs.uid.to_string());
            process.arg("--gid").arg(dirs.gid.to_string());
        }
        if allow_network {
            process.arg("--allow-network");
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
        process.arg("--");
        for arg in argv {
            process.arg(arg);
        }
        process
            .current_dir(&dirs.workspace)
            .env_clear()
            .env(
                "PATH",
                std::env::var("PATH").unwrap_or_else(|_| DEFAULT_PATH.to_string()),
            )
            .env("HOME", &dirs.workspace)
            .env("TMPDIR", &dirs.tmp)
            .env("USER", format!("hans-{username}"))
            .env("LOGNAME", format!("hans-{username}"))
            .env("SHELL", "/bin/sh")
            .env("TERM", "dumb")
            .env(
                "LANG",
                std::env::var("LANG").unwrap_or_else(|_| "C.UTF-8".to_string()),
            )
            .env(
                "LC_ALL",
                std::env::var("LC_ALL").unwrap_or_else(|_| "C.UTF-8".to_string()),
            )
            .env("NO_COLOR", "1");
        for name in sandbox_env {
            if FIXED_ENV_NAMES.iter().any(|fixed| fixed == name) {
                continue;
            }
            if let Some(value) = server_env.get(name) {
                process.env(name, value);
            }
        }
        process
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        process.process_group(0);
        let child = process.spawn().map_err(|error| {
            format!("{SANDBOX_UNAVAILABLE_PREFIX}cannot start sandbox helper: {error}")
        })?;
        let pid = child.id() as i32;
        Ok(SandboxChild {
            child,
            pid,
            terminated: false,
        })
    }
}
