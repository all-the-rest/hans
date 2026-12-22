//! Reaping of the browser process tree (#159).
//!
//! A browser is a process tree: the helper execs Chromium, which forks
//! renderers, a GPU process and so on. Descendants that outlive their parent
//! are reparented to the nearest ancestor subreaper. Without one they land on
//! PID 1, which may never reap them; their zombies then count against the
//! sandbox UID's `RLIMIT_NPROC` until the browser can no longer start.
//!
//! The subreaper therefore lives in the browser helper, not in the server:
//! after the sandbox setup the helper forks once. The parent supervisor is a
//! child subreaper and drains every adopted descendant with `waitpid(-1,
//! ...)` until `ECHILD`; the child execs the browser. Making the *server* a
//! subreaper would adopt orphans of unrelated server children (sandbox
//! shells, MCP stdio servers, renderers that escaped with `setsid`) that
//! nobody waits for, and matching them by process group races with PID
//! reuse. The supervisor only ever waits for its own descendants.

/// Make this process a child subreaper, so orphaned browser descendants are
/// reparented here instead of a non-reaping PID 1. Called by the browser
/// helper before it forks the supervisor/browser pair.
pub(crate) fn become_subreaper() -> Result<(), String> {
    let rc = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(format!(
            "cannot become a child subreaper: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Supervisor side of the browser fork: close the inherited stdio/CDP pipe
/// ends, wait for the direct browser child, keep its exit status, then drain
/// every adopted descendant until `ECHILD` and return the child's exit code.
///
/// Closing the supervisor's copies of fds 0/1/3/4 is what lets the server see
/// EOF on the CDP pipe exactly when the browser tree closes it. Draining with
/// `waitpid(-1)` (never a process group) is race-free against PID reuse: only
/// this process's own children and adopted descendants are returned. The
/// drain is unbounded on purpose - a descendant that outlives the browser is
/// still killed by the server's process-group stop, which ends the wait.
pub(crate) fn supervise(child: libc::pid_t) -> i32 {
    for fd in [0, 1, 3, 4] {
        unsafe {
            libc::close(fd);
        }
    }
    let mut status = 0;
    loop {
        let reaped = unsafe { libc::waitpid(child, &mut status, 0) };
        if reaped == child {
            break;
        }
        if reaped < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return 1;
    }
    let code = exit_code(status);
    loop {
        let mut ignored = 0;
        let reaped = unsafe { libc::waitpid(-1, &mut ignored, 0) };
        if reaped > 0 {
            continue;
        }
        if reaped < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        // ECHILD: no adopted descendant is left.
        break;
    }
    code
}

/// Shell-style exit code: the exit status, or 128 + signal number when the
/// child was killed by a signal.
fn exit_code(status: i32) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    const FIXTURE_ENV: &str = "HANS_BROWSER_SUPERVISOR_FIXTURE";

    /// The supervisor logic runs in its own child process: it closes stdio and
    /// reaps every child, which must not touch the shared test process.
    #[test]
    fn supervisor_reaps_adopted_descendants_and_passes_the_status() {
        for mode in ["exit", "signal"] {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "browser_reap::tests::supervisor_fixture",
                    "--ignored",
                    "--nocapture",
                ])
                .env(FIXTURE_ENV, mode)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "fixture ({mode}) failed\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    #[ignore = "child-process fixture for supervisor_reaps_adopted_descendants_and_passes_the_status"]
    fn supervisor_fixture() {
        let Ok(mode) = std::env::var(FIXTURE_ENV) else {
            return;
        };
        let expected = if mode == "signal" {
            128 + libc::SIGTERM
        } else {
            7
        };
        become_subreaper().expect("subreaper");
        // The child leaves a grandchild behind: it exits without waiting, so
        // the grandchild is reparented to this subreaper as a zombie.
        // SAFETY: the fixture process is single-threaded and the child only
        // calls async-signal-safe libc functions (`fork`, `nanosleep`,
        // `raise`, `_exit`).
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            let grandchild = unsafe { libc::fork() };
            if grandchild == 0 {
                unsafe { libc::_exit(0) };
            }
            let delay = libc::timespec {
                tv_sec: 0,
                tv_nsec: 100_000_000,
            };
            unsafe { libc::nanosleep(&delay, std::ptr::null_mut()) };
            if mode == "signal" {
                unsafe { libc::raise(libc::SIGTERM) };
            }
            unsafe { libc::_exit(7) };
        }
        // Wait until the orphaned grandchild was adopted here and is a zombie:
        // without a subreaper it would belong to PID 1 instead.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while adopted_zombies() == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "fixture left no adopted zombie"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let code = supervise(child);
        let zombies = adopted_zombies();
        if code != expected || zombies != 0 {
            eprintln!(
                "supervisor returned {code} (expected {expected}) with {zombies} zombies left"
            );
            // `supervise` closed stdout: leave without letting the harness
            // print into a closed descriptor.
            unsafe { libc::_exit(1) };
        }
        unsafe { libc::_exit(0) };
    }

    /// Count zombie children of this process via `/proc/<pid>/stat`.
    fn adopted_zombies() -> usize {
        let parent = std::process::id();
        let mut count = 0;
        for entry in std::fs::read_dir("/proc").unwrap().flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
                continue;
            };
            // The comm field may contain spaces and parentheses: parse the
            // fixed fields after the last ')' as `state ppid ...`.
            let Some((_, rest)) = stat.rsplit_once(')') else {
                continue;
            };
            let mut fields = rest.split_whitespace();
            let state = fields.next().unwrap_or("");
            let ppid = fields
                .next()
                .and_then(|value| value.parse::<u32>().ok())
                .unwrap_or(0);
            if state == "Z" && ppid == parent {
                count += 1;
            }
        }
        count
    }
}
