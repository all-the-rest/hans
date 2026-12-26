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
//! child subreaper and reaps every adopted descendant with `waitpid(-1, ...)`
//! from the start; the child execs the browser. Making the *server* a
//! subreaper would adopt orphans of unrelated server children (sandbox
//! shells, MCP stdio servers, renderers that escaped with `setsid`) that
//! nobody waits for, and matching them by process group races with PID
//! reuse. The supervisor only ever waits for its own descendants.

use std::time::{Duration, Instant};

/// How long the supervisor keeps draining adopted descendants after the
/// direct browser child ended. A descendant that escaped the process group
/// with `setsid` can outlive the browser; the drain is best effort, so the
/// supervisor must not stay alive forever waiting for it (the server's
/// process-group stop handles the rest).
const DRAIN_DEADLINE: Duration = Duration::from_secs(10);

/// Poll interval of the bounded drain: `WNOHANG` plus a short sleep instead
/// of a busy loop.
const DRAIN_POLL: Duration = Duration::from_millis(50);

/// Make this process a child subreaper, so orphaned browser descendants are
/// reparented here instead of a non-reaping PID 1. Called by the browser
/// helper before it forks the supervisor/browser pair.
#[cfg(target_os = "linux")]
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

/// Non-Linux platforms have no child-subreaper concept (the nearest
/// ancestor reaps); the browser helper fails closed earlier on such
/// platforms, so this is unreachable in practice and simply a no-op.
#[cfg(not(target_os = "linux"))]
pub(crate) fn become_subreaper() -> Result<(), String> {
    Ok(())
}

/// Supervisor side of the browser fork: close the inherited stdio/CDP pipe
/// ends, reap from the start, keep the direct browser child's exit status,
/// then drain adopted descendants for a bounded time and return that code.
///
/// Closing the supervisor's copies of fds 0/1/3/4 is what lets the server see
/// EOF on the CDP pipe exactly when the browser tree closes it. Reaping with
/// `waitpid(-1)` (never a process group) is race-free against PID reuse: only
/// this process's own children and adopted descendants are returned.
///
/// Reaping starts before the direct child ends: an orphan adopted mid-life
/// (for example the child of a dead Chromium zygote) is collected immediately
/// instead of lingering as a zombie until the browser exits. Once the direct
/// child is gone the drain is bounded ([`DRAIN_DEADLINE`]): a descendant that
/// escaped the process group with `setsid` is best effort, and the server's
/// process-group stop handles the rest, so the supervisor never stays alive
/// forever.
pub(crate) fn supervise(child: libc::pid_t) -> i32 {
    supervise_with_deadline(child, DRAIN_DEADLINE)
}

/// [`supervise`] with the drain deadline as a parameter, so the bounded drain
/// is testable without waiting the production [`DRAIN_DEADLINE`].
fn supervise_with_deadline(child: libc::pid_t, drain_deadline: Duration) -> i32 {
    for fd in [0, 1, 3, 4] {
        unsafe {
            libc::close(fd);
        }
    }
    let mut child_status = None;
    while child_status.is_none() {
        let mut status = 0;
        let reaped = unsafe { libc::waitpid(-1, &mut status, 0) };
        if reaped == child {
            child_status = Some(status);
        } else if reaped < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)
        {
            // ECHILD: the direct child is gone without a status for us.
            return 1;
        }
    }
    let Some(status) = child_status else {
        return 1;
    };
    let code = exit_code(status);
    // Bounded drain of the descendants that outlived the browser.
    let deadline = Instant::now() + drain_deadline;
    loop {
        let mut ignored = 0;
        let reaped = unsafe { libc::waitpid(-1, &mut ignored, libc::WNOHANG) };
        if reaped > 0 {
            continue;
        }
        if reaped < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            // ECHILD: no adopted descendant is left.
            break;
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(DRAIN_POLL);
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    const FIXTURE_ENV: &str = "HANS_BROWSER_SUPERVISOR_FIXTURE";

    /// The supervisor logic runs in its own child process: it closes stdio and
    /// reaps every child, which must not touch the shared test process.
    #[test]
    fn supervisor_reaps_adopted_descendants_and_passes_the_status() {
        for mode in ["exit", "signal"] {
            run_fixture(mode);
        }
    }

    /// A mid-life orphan (the child of a dead zygote) is reaped while the
    /// direct browser child is still alive, not only once the browser ends.
    #[test]
    fn supervisor_reaps_a_mid_life_orphan_while_the_direct_child_lives() {
        run_fixture("midlife");
    }

    /// The drain after the browser ended is bounded: an escaped descendant
    /// (`setsid`) that outlives it does not keep the supervisor alive.
    #[test]
    fn supervisor_bounds_the_drain_of_an_escaped_descendant() {
        run_fixture("escape");
    }

    fn run_fixture(mode: &str) {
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

    #[test]
    #[ignore = "child-process fixture for the supervisor tests"]
    fn supervisor_fixture() {
        let Ok(mode) = std::env::var(FIXTURE_ENV) else {
            return;
        };
        become_subreaper().expect("subreaper");
        let mut pipe_fds = [-1; 2];
        if mode == "midlife" && unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
            unsafe { libc::_exit(1) };
        }
        // SAFETY: the fixture process is single-threaded and the forked
        // children only call async-signal-safe libc functions (`fork`, `pipe`,
        // `read`, `write`, `waitpid`, `nanosleep`, `setsid`, `kill`, `raise`,
        // `_exit`).
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            match mode.as_str() {
                "midlife" => {
                    // A zygote forks an orphan and dies: the orphan is adopted
                    // by the subreaper while this direct child is still alive.
                    // The orphan reports its PID over the pipe, then exits; the
                    // child waits for the EOF and fails if the zombie is still
                    // there instead of having been reaped mid-life.
                    let zygote = unsafe { libc::fork() };
                    if zygote == 0 {
                        let orphan = unsafe { libc::fork() };
                        if orphan == 0 {
                            let pid = unsafe { libc::getpid() };
                            unsafe {
                                libc::write(
                                    pipe_fds[1],
                                    &pid as *const _ as *const libc::c_void,
                                    std::mem::size_of::<libc::pid_t>(),
                                )
                            };
                            sleep_millis(100);
                            unsafe { libc::_exit(0) };
                        }
                        unsafe { libc::_exit(0) };
                    }
                    // After the fork this child no longer writes: closing its
                    // write end is what turns the orphan's exit into EOF.
                    unsafe { libc::close(pipe_fds[1]) };
                    let mut status = 0;
                    unsafe { libc::waitpid(zygote, &mut status, 0) };
                    let mut orphan: libc::pid_t = 0;
                    let read = unsafe {
                        libc::read(
                            pipe_fds[0],
                            &mut orphan as *mut _ as *mut libc::c_void,
                            std::mem::size_of::<libc::pid_t>(),
                        )
                    };
                    if read as usize != std::mem::size_of::<libc::pid_t>() {
                        unsafe { libc::_exit(8) };
                    }
                    // EOF: every write end is closed, so the orphan exited.
                    let mut byte = 0u8;
                    unsafe { libc::read(pipe_fds[0], &mut byte as *mut _ as *mut libc::c_void, 1) };
                    // Give the supervisor time to reap the adopted zombie.
                    sleep_millis(200);
                    // A zombie still answers signal 0; a reaped PID is gone.
                    if unsafe { libc::kill(orphan, 0) } == 0 {
                        unsafe { libc::_exit(9) };
                    }
                    unsafe { libc::_exit(7) };
                }
                "escape" => {
                    // The grandchild escapes the process group with setsid and
                    // lives longer than the drain deadline.
                    let grandchild = unsafe { libc::fork() };
                    if grandchild == 0 {
                        unsafe { libc::setsid() };
                        sleep_millis(2000);
                        unsafe { libc::_exit(0) };
                    }
                    unsafe { libc::_exit(7) };
                }
                _ => {
                    // The child leaves a grandchild behind: it exits without
                    // waiting, so the grandchild is reparented to this
                    // subreaper as a zombie.
                    let grandchild = unsafe { libc::fork() };
                    if grandchild == 0 {
                        unsafe { libc::_exit(0) };
                    }
                    sleep_millis(100);
                    if mode == "signal" {
                        unsafe { libc::raise(libc::SIGTERM) };
                    }
                    unsafe { libc::_exit(7) };
                }
            }
        }
        if mode == "midlife" {
            // Only the child uses the pipe; keeping the parent's copies open
            // would hide the EOF that marks the orphan's exit.
            unsafe { libc::close(pipe_fds[0]) };
            unsafe { libc::close(pipe_fds[1]) };
        }
        if mode == "escape" {
            // The escaped grandchild sleeps far longer than this short
            // deadline: the supervisor must return at the deadline anyway.
            let start = Instant::now();
            let code = supervise_with_deadline(child, Duration::from_millis(300));
            let elapsed = start.elapsed();
            // Reap the escaped grandchild once it exits (it still is a child
            // of this subreaper), so no process is left behind.
            let mut status = 0;
            let reaped = unsafe { libc::waitpid(-1, &mut status, 0) };
            if code != 7
                || reaped <= 0
                || elapsed < Duration::from_millis(300)
                || elapsed >= Duration::from_millis(1500)
            {
                eprintln!("escape: code {code}, elapsed {elapsed:?}, reaped {reaped}");
                unsafe { libc::_exit(1) };
            }
            unsafe { libc::_exit(0) };
        }
        // Wait until the orphaned grandchild was adopted here and is a zombie:
        // without a subreaper it would belong to PID 1 instead.
        let deadline = Instant::now() + Duration::from_secs(2);
        while adopted_zombies() == 0 {
            assert!(Instant::now() < deadline, "fixture left no adopted zombie");
            std::thread::sleep(Duration::from_millis(10));
        }
        let expected = if mode == "signal" {
            128 + libc::SIGTERM
        } else {
            7
        };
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

    fn sleep_millis(millis: i64) {
        let delay = libc::timespec {
            tv_sec: (millis / 1000) as libc::time_t,
            tv_nsec: ((millis % 1000) * 1_000_000) as libc::c_long,
        };
        unsafe { libc::nanosleep(&delay, std::ptr::null_mut()) };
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
