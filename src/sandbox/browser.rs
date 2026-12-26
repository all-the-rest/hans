//! Browser-process sandbox (#90): dedicated `--browser` helper mode and the
//! server-side spawn path. Long-lived browser trees get their own profile
//! rules (write only the per-user profile, read-only binary/system runtime,
//! no workspace/sharedFolders/dataDir/config/db/`/proc`), dedicated UID/GID
//! drop, seccomp socket families gated by `allowNetwork`, and limits without
//! the short-command `RLIMIT_CPU` kill.

#[cfg(target_os = "linux")]
use super::{
    add_path, fs_rights, limit, RulesetAttr, LANDLOCK_ACCESS_NET_BIND_TCP,
    LANDLOCK_ACCESS_NET_CONNECT_TCP, SYS_LANDLOCK_CREATE_RULESET, SYS_LANDLOCK_RESTRICT_SELF,
};
use super::{
    apply_seccomp, executable, landlock_abi, make_private_dir, parse_number, CommandExt, Sandbox,
    SandboxKind, Stdio, DEFAULT_PATH, HELPER_COMMAND,
};
use crate::config::valid_username;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{mpsc, Mutex, OnceLock};

pub const BROWSER_SOCKET_NAME: &str = "cdp.sock";
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 107;
/// Reserved supplementary GID (below the minimum configurable sandbox UID
/// base of 1000) that browser processes carry so they can traverse the
/// root-owned `browser/` parent directory (mode 0710). Sandboxed shells are
/// started with an empty supplementary group list, so a same-UID shell cannot
/// traverse that directory or reach another profile's CDP socket.
pub const BROWSER_TRAVERSAL_GID: u32 = 999;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const BROWSER_NOFILE: libc::rlim_t = 4096;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const BROWSER_FSIZE: libc::rlim_t = 512 * 1024 * 1024;
const DEFAULT_BROWSER_MEMORY_MAX: u64 = 2 * 1024 * 1024 * 1024;
const DEFAULT_BROWSER_PIDS_MAX: u32 = 512;

/// Finite address-space backstop for the browser helper. Chromium reserves
/// huge virtual ranges (V8 cage, partitioned allocator, GPU mappings) far
/// beyond its resident set, so the old 2 GiB `RLIMIT_AS` killed it; the #157
/// smoke showed 64 GiB still failing. 1 TiB let the pinned
/// `chrome-headless-shell` 159.0.8154.6 start, render and click. This is only
/// a runaway backstop for impossible reservations: the RSS deck is the cgroup
/// `memory.max` (`browser.sandbox.maxMemory`) when `sandbox.cgroupRoot` is
/// configured, and no RLIMIT can replace it without a cgroup.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const BROWSER_RLIMIT_AS: libc::rlim_t = 1 << 40;

/// Server-side launch request for a browser sandbox helper child.
pub struct BrowserLaunch<'a> {
    pub username: &'a str,
    pub uid: u32,
    pub gid: u32,
    pub profile: &'a Path,
    pub socket: &'a Path,
    pub binary: &'a Path,
    pub args: &'a [String],
    pub memory_max_bytes: u64,
    pub max_processes: u32,
    pub env_allowlist: &'a [String],
    /// Hand the browser its CDP connection as Chromium's
    /// `--remote-debugging-pipe` fds (helper stdin/stdout moved to fd 3/fd 4)
    /// instead of expecting it to listen on `$HANS_BROWSER_SOCKET`.
    pub cdp_pipe: bool,
}

fn fail_125(message: impl Into<String>) -> i32 {
    eprintln!("hans-browser: {}", message.into());
    125
}

fn is_plain_absolute(path: &Path) -> bool {
    path.is_absolute()
        && !path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
}

fn validate_profile_path(profile: &Path) -> Result<PathBuf, String> {
    if !is_plain_absolute(profile) {
        return Err(format!(
            "--profile must be an absolute normalized path: {}",
            profile.display()
        ));
    }
    if profile == Path::new("/") || profile.parent() == Some(Path::new("/")) {
        return Err(format!(
            "--profile must not be a top-level directory: {}",
            profile.display()
        ));
    }
    let metadata = std::fs::symlink_metadata(profile).map_err(|error| {
        format!(
            "cannot inspect browser profile {}: {error}",
            profile.display()
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(format!(
            "--profile must be a real directory, not a symlink: {}",
            profile.display()
        ));
    }
    let canonical = std::fs::canonicalize(profile).map_err(|error| {
        format!(
            "cannot resolve browser profile {}: {error}",
            profile.display()
        )
    })?;
    if canonical != profile {
        return Err(format!(
            "--profile must be canonical without symlinks: {}",
            profile.display()
        ));
    }
    Ok(canonical)
}

fn validate_binary_path(binary: &Path) -> Result<PathBuf, String> {
    if !is_plain_absolute(binary) {
        return Err(format!(
            "browser binary must be an absolute normalized path: {}",
            binary.display()
        ));
    }
    let canonical = std::fs::canonicalize(binary)
        .map_err(|error| format!("browser binary {} must exist: {error}", binary.display()))?;
    if canonical != binary {
        return Err(format!(
            "browser binary must be canonical without symlinks: {}",
            binary.display()
        ));
    }
    if !executable(&canonical) {
        return Err(format!(
            "browser binary is not executable: {}",
            canonical.display()
        ));
    }
    Ok(canonical)
}

fn validate_socket_path(profile: &Path, socket: &Path) -> Result<PathBuf, String> {
    if !is_plain_absolute(socket) || socket == profile || socket.parent() != Some(profile) {
        return Err(format!(
            "--socket must be a direct child of --profile (never outside the profile): {}",
            socket.display()
        ));
    }
    if socket.file_name().is_none_or(|name| name.is_empty()) {
        return Err("--socket must name a socket file inside --profile".to_string());
    }
    let bytes = socket.as_os_str().as_bytes();
    if bytes.len() > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(format!(
            "--socket path is too long for AF_UNIX ({} bytes, max {MAX_UNIX_SOCKET_PATH_BYTES}): {}",
            bytes.len(),
            socket.display()
        ));
    }
    match std::fs::symlink_metadata(socket) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(format!(
                    "--socket must not be a symlink: {}",
                    socket.display()
                ));
            }
            return Err(format!(
                "--socket path already exists inside the profile: {}",
                socket.display()
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "cannot inspect browser socket path {}: {error}",
                socket.display()
            ))
        }
    }
    Ok(socket.to_path_buf())
}

fn prepare_profile_dirs(profile: &Path, uid: u32, gid: u32) -> Result<PathBuf, String> {
    use std::os::unix::fs::MetadataExt;
    let before = std::fs::symlink_metadata(profile)
        .map_err(|error| format!("cannot stat browser profile {}: {error}", profile.display()))?;
    if before.file_type().is_symlink() || !before.is_dir() {
        return Err(format!(
            "browser profile must be a real directory: {}",
            profile.display()
        ));
    }
    if before.uid() != 0 && before.uid() != uid {
        return Err(format!(
            "browser profile {} is owned by unexpected UID {} (expected {uid})",
            profile.display(),
            before.uid()
        ));
    }
    let c_path = CString::new(profile.as_os_str().as_bytes())
        .map_err(|_| "browser profile path contains a NUL byte".to_string())?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot open browser profile {}: {}",
            profile.display(),
            std::io::Error::last_os_error()
        ));
    }
    let chmod = unsafe { libc::fchmod(fd, 0o700) };
    let chown = unsafe { libc::fchown(fd, uid, gid) };
    unsafe { libc::close(fd) };
    if chmod < 0 || chown < 0 {
        return Err(format!(
            "cannot secure browser profile {}: {}",
            profile.display(),
            std::io::Error::last_os_error()
        ));
    }
    let tmp = profile.join("tmp");
    if let Ok(metadata) = std::fs::symlink_metadata(&tmp) {
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(format!(
                "browser profile tmp must be a real directory: {}",
                tmp.display()
            ));
        }
        if metadata.uid() != 0 && metadata.uid() != uid {
            return Err(format!(
                "browser profile tmp {} is owned by unexpected UID {} (expected {uid})",
                tmp.display(),
                metadata.uid()
            ));
        }
    }
    make_private_dir(&tmp, Some(uid), Some(gid))?;
    Ok(tmp)
}

fn fixed_browser_env_name(name: &str) -> bool {
    matches!(
        name,
        "PATH" | "HOME" | "TMPDIR" | "USER" | "LANG" | "NO_COLOR"
    )
}

fn validate_env_names(env_names: &[String]) -> Result<(), String> {
    let mut seen: Vec<&str> = Vec::new();
    for name in env_names {
        if !crate::config_browser::valid_env_name(name) {
            return Err(format!(
                "invalid --env name (must match ^[A-Za-z_][A-Za-z0-9_]*$): {name}"
            ));
        }
        if let Some(reason) = crate::config_browser::forbidden_env_name_reason(name) {
            return Err(format!("refusing --env {name}: {reason}"));
        }
        if seen.contains(&name.as_str()) {
            return Err(format!("duplicate --env name: {name}"));
        }
        seen.push(name.as_str());
    }
    Ok(())
}

fn prepare_browser_env(
    env_names: &[String],
    profile: &Path,
    tmp: &Path,
    socket: Option<&Path>,
) -> Result<(), String> {
    validate_env_names(env_names)?;
    let mut allowed: Vec<(String, std::ffi::OsString)> = Vec::new();
    for name in env_names {
        if fixed_browser_env_name(name) {
            continue;
        }
        if let Some(value) = std::env::var_os(name) {
            allowed.push((name.clone(), value));
        }
    }
    let user = match std::env::var("USER") {
        Ok(value) if value.strip_prefix("hans-").is_some_and(valid_username) => value,
        _ => "hans".to_string(),
    };

    let existing: Vec<std::ffi::OsString> = std::env::vars_os().map(|(key, _)| key).collect();
    for key in existing {
        std::env::remove_var(key);
    }
    std::env::set_var("PATH", DEFAULT_PATH);
    std::env::set_var("HOME", profile);
    std::env::set_var("TMPDIR", tmp);
    std::env::set_var("USER", user);
    std::env::set_var("LANG", "C.UTF-8");
    std::env::set_var("NO_COLOR", "1");
    // Only the socket transport has a socket for the browser to listen on;
    // the pipe transport must not point a wrapper at a path that never exists.
    if let Some(socket) = socket {
        std::env::set_var("HANS_BROWSER_SOCKET", socket);
    }
    for (name, value) in allowed {
        std::env::set_var(name, value);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_browser_limits() {
    limit(libc::RLIMIT_CORE, 0);
    limit(libc::RLIMIT_NOFILE, BROWSER_NOFILE);
    limit(libc::RLIMIT_FSIZE, BROWSER_FSIZE);
    // A finite address-space backstop, not a usable memory cap: Chromium
    // reserves huge virtual ranges (V8 cage, partitioned allocator, GPU
    // mappings) far beyond its resident set, so 2 GiB and even 64 GiB killed
    // it (SIGTRAP) while 1 TiB runs. The RSS deck is the cgroup `memory.max`
    // (browser.sandbox.maxMemory) when one is configured; without a cgroup
    // this limit only stops runaway reservations. RLIMIT_NPROC is applied
    // after the UID drop (it is accounted per UID), CORE/NOFILE/FSIZE stay.
    limit(libc::RLIMIT_AS, BROWSER_RLIMIT_AS);
    // No RLIMIT_CPU: a long-lived browser is reaped by the server idle TTL,
    // never by the short-command helper's 300 s CPU kill.
}

#[cfg(not(target_os = "linux"))]
fn apply_browser_limits() {
    // Inert off-Linux (see sandbox::apply_limits): the browser helper fails
    // closed in apply_browser_landlock before any browser starts.
}

/// The binary's whole directory is granted read/execute (Chromium loads
/// `icudtl.dat`, `*.pak` and locales next to the executable), so it must never
/// be `/` or contain the browser profile. Fixed text, no path.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn binary_dir_problem(binary_dir: &Path, profile: &Path) -> Option<&'static str> {
    if binary_dir == Path::new("/") {
        return Some("browser binary must not live directly in /");
    }
    if profile.starts_with(binary_dir) {
        return Some("browser binary directory must not contain the browser profile");
    }
    None
}

/// Whether the directory granted recursively read-only is owned by the
/// sandbox UID/GID itself. An owner can always `chmod` it writable later, so
/// `access(W_OK)` and the current mode bits do not rule out modification.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn read_grant_dir_owned(owner_uid: u32, owner_gid: u32, uid: u32, gid: u32) -> bool {
    owner_uid == uid || owner_gid == gid
}

/// Move the helper's stdin/stdout to Chromium's CDP fds and then point 0/1 at
/// `/dev/null`, so Browser children (renderer, network service, ...) never
/// inherit the reply pipe as their stdout. `dup2` keeps fd 0/1 open, so the
/// pipe ends survive as fd 3/4 across the exec.
fn install_cdp_pipe_fds() -> Result<(), String> {
    install_cdp_pipe_fds_with(
        &mut |from, to| unsafe { libc::dup2(from, to) } >= 0,
        &mut || unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) },
        &mut |fd| {
            unsafe { libc::close(fd) };
        },
    )
}

/// Testable core of [`install_cdp_pipe_fds`]: the exact dup2/close order and
/// error handling without touching the test process's own descriptors.
fn install_cdp_pipe_fds_with(
    dup2: &mut dyn FnMut(libc::c_int, libc::c_int) -> bool,
    open_null: &mut dyn FnMut() -> libc::c_int,
    close: &mut dyn FnMut(libc::c_int),
) -> Result<(), String> {
    if !dup2(0, 3) || !dup2(1, 4) {
        return Err("cannot install CDP pipe descriptors".to_string());
    }
    let null = open_null();
    if null < 0 {
        return Err("cannot open /dev/null for the browser".to_string());
    }
    let redirected = dup2(null, 0) && dup2(null, 1);
    // 0/1 are still the pipe ends when /dev/null is opened, so a real fd is
    // never 0 or 1; the guard keeps the edge case safe anyway.
    if null > 1 {
        close(null);
    }
    if !redirected {
        return Err("cannot redirect the browser stdin/stdout to /dev/null".to_string());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_browser_landlock(
    profile: &Path,
    binary: &Path,
    uid: u32,
    gid: u32,
    allow_network: bool,
) -> Result<(), String> {
    let abi = landlock_abi();
    if abi < 1 {
        return Err("Landlock is unavailable on this kernel".to_string());
    }
    if abi < 4 {
        return Err(format!(
            "browser sandbox requires Landlock ABI >= 4 to deny TCP listeners (kernel has {abi})"
        ));
    }
    let rw = fs_rights(abi, true);
    let ro = fs_rights(abi, false);
    // With allowNetwork, BIND_TCP stays handled (denied: no TCP listener even
    // for CDP), while CONNECT_TCP is unhandled (outbound TCP allowed). Without
    // allowNetwork both TCP accesses are handled and denied.
    let handled_access_net = if allow_network {
        LANDLOCK_ACCESS_NET_BIND_TCP
    } else {
        LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
    };
    let attr = RulesetAttr {
        handled_access_fs: rw,
        handled_access_net,
        scoped: 0,
    };
    let size = 16;
    let ruleset_fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const RulesetAttr,
            size,
            0u32,
        )
    };
    if ruleset_fd < 0 {
        return Err(format!(
            "landlock_create_ruleset failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let ruleset_fd = ruleset_fd as i32;
    let result = (|| {
        // Writable: ONLY the shared per-user profile (including its tmp subdir).
        add_path(ruleset_fd, profile, rw, true)?;
        // Read-only operator-pinned binary plus system runtime paths.
        add_path(ruleset_fd, binary, ro, true)?;
        // Chromium loads data files next to its executable (icudtl.dat,
        // *.pak, locales, ...), so the binary's directory must be readable
        // too - but only when the browser's own sandbox identity cannot write
        // it, or a compromised renderer could rewrite the files it executes.
        // The check runs after the UID drop, so `access(W_OK)` answers for the
        // real sandbox UID/GID (including ACLs). Fixed error texts: the path
        // never appears.
        let binary_dir = binary
            .parent()
            .ok_or_else(|| "browser binary has no parent directory".to_string())?;
        if let Some(problem) = binary_dir_problem(binary_dir, profile) {
            return Err(problem.to_string());
        }
        let dir_metadata = std::fs::symlink_metadata(binary_dir)
            .map_err(|_| "cannot inspect the browser binary directory".to_string())?;
        if dir_metadata.file_type().is_symlink() || !dir_metadata.is_dir() {
            return Err("browser binary directory must be a real directory".to_string());
        }
        let dir_path = CString::new(binary_dir.as_os_str().as_bytes())
            .map_err(|_| "browser binary directory contains a NUL byte".to_string())?;
        let access_writable = unsafe { libc::access(dir_path.as_ptr(), libc::W_OK) } == 0;
        let (mode, owner_uid, owner_gid) = {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            (
                dir_metadata.permissions().mode(),
                dir_metadata.uid(),
                dir_metadata.gid(),
            )
        };
        // The owner can chmod the directory writable at any time, so ownership
        // by the sandbox UID/GID is refused even when access(W_OK) and the
        // current mode bits look harmless (same rule as the server checks).
        if crate::config_browser::read_grant_dir_refused(access_writable, mode)
            || read_grant_dir_owned(owner_uid, owner_gid, uid, gid)
        {
            return Err(
                "browser binary directory is writable, sticky or owned by the browser sandbox UID/GID class"
                    .to_string(),
            );
        }
        add_path(ruleset_fd, binary_dir, ro, true)
            .map_err(|_| "landlock rule for the browser binary directory failed".to_string())?;
        // Note: `/opt` is deliberately not granted: an operator shared folder
        // could live there, and the pinned binary itself is already allowed
        // by its exact canonical path above.
        for path in crate::config_browser::BROWSER_READONLY_ROOTS {
            add_path(ruleset_fd, Path::new(path), ro, false)?;
        }
        for path in ["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"] {
            add_path(
                ruleset_fd,
                Path::new(path),
                super::ACCESS_READ_FILE | super::ACCESS_WRITE_FILE,
                false,
            )?;
        }
        // /proc, /dev/shm, workspaces, sharedFolders, dataDir, hans.json, the
        // database and every secret path are deliberately not exposed.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } < 0 {
            return Err(format!(
                "no_new_privs failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) } < 0 {
            return Err(format!(
                "landlock_restrict_self failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    })();
    unsafe { libc::close(ruleset_fd) };
    result
}

#[cfg(not(target_os = "linux"))]
fn apply_browser_landlock(
    _profile: &Path,
    _binary: &Path,
    _uid: u32,
    _gid: u32,
    _allow_network: bool,
) -> Result<(), String> {
    Err("Landlock is unavailable on this platform".to_string())
}

/// Internal helper mode: `hans sandbox-exec --browser ...`.
pub fn browser_exec_main(args: &[String]) -> i32 {
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut profile: Option<PathBuf> = None;
    let mut socket: Option<PathBuf> = None;
    let mut allow_network = false;
    let mut cgroup_root: Option<PathBuf> = None;
    let mut memory_max: Option<u64> = None;
    let mut pids_max: Option<u32> = None;
    let mut parent_pid: Option<u32> = None;
    let mut env_names: Vec<String> = Vec::new();
    let mut command: Vec<String> = Vec::new();
    let mut cdp_pipe = false;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" {
            index += 1;
            command.extend_from_slice(&args[index..]);
            break;
        }
        if arg == "--allow-network" {
            allow_network = true;
            index += 1;
            continue;
        }
        if arg == "--cdp-pipe" {
            cdp_pipe = true;
            index += 1;
            continue;
        }
        let Some(value) = args.get(index + 1) else {
            return fail_125(format!("missing value for option {arg}"));
        };
        match arg.as_str() {
            "--uid" => match parse_number(value, "--uid") {
                Ok(number) => uid = Some(number),
                Err(error) => return fail_125(error),
            },
            "--gid" => match parse_number(value, "--gid") {
                Ok(number) => gid = Some(number),
                Err(error) => return fail_125(error),
            },
            "--parent-pid" => match parse_number(value, "--parent-pid") {
                Ok(number) => parent_pid = Some(number),
                Err(error) => return fail_125(error),
            },
            "--profile" => profile = Some(PathBuf::from(value)),
            "--socket" => socket = Some(PathBuf::from(value)),
            "--cgroup-root" => cgroup_root = Some(PathBuf::from(value)),
            "--memory-max" => match value.parse::<u64>() {
                Ok(number) if number > 0 => memory_max = Some(number),
                _ => return fail_125(format!("invalid --memory-max {value}")),
            },
            "--pids-max" => match value.parse::<u32>() {
                Ok(number) if number > 0 => pids_max = Some(number),
                _ => return fail_125(format!("invalid --pids-max {value}")),
            },
            "--env" => env_names.push(value.clone()),
            other => return fail_125(format!("unknown option {other}")),
        }
        index += 2;
    }

    let uid = match uid {
        Some(uid) if uid >= 1000 && uid != BROWSER_TRAVERSAL_GID => uid,
        Some(_) => {
            return fail_125(
                "--uid must be a dedicated UID >= 1000 (uid 0, system IDs and reserved traversal group ID are refused)",
            )
        }
        None => return fail_125("--uid is required"),
    };
    let gid = match gid {
        Some(gid) if gid >= 1000 && gid != BROWSER_TRAVERSAL_GID => gid,
        Some(_) => {
            return fail_125(
                "--gid must be a dedicated GID >= 1000 (gid 0, system IDs and reserved traversal group ID are refused)",
            )
        }
        None => return fail_125("--gid is required"),
    };
    let profile = match profile.as_deref().map(validate_profile_path) {
        Some(Ok(path)) => path,
        Some(Err(error)) => return fail_125(error),
        None => return fail_125("--profile is required"),
    };
    // The socket path only exists for the socket transport. With --cdp-pipe
    // the CDP channel is fd 3/4, so neither the AF_UNIX length limit nor a
    // --socket argument applies (a deep dataDir stays usable).
    let socket = match (socket.as_deref(), cdp_pipe) {
        (_, true) => None,
        (Some(path), false) => match validate_socket_path(&profile, path) {
            Ok(path) => Some(path),
            Err(error) => return fail_125(error),
        },
        (None, false) => return fail_125("--socket is required"),
    };
    if command.is_empty() {
        return fail_125("no browser binary given (use -- <binary> args)");
    }
    let binary = match validate_binary_path(Path::new(&command[0])) {
        Ok(path) => path,
        Err(error) => return fail_125(error),
    };
    let memory_max = memory_max.unwrap_or(DEFAULT_BROWSER_MEMORY_MAX);
    let pids_max = pids_max.unwrap_or(DEFAULT_BROWSER_PIDS_MAX);
    if let Err(error) = validate_env_names(&env_names) {
        return fail_125(error);
    }

    // Every browser process runs under its own dedicated UID/GID. Refuse
    // instead of falling back to the server UID when the drop is unavailable.
    if unsafe { libc::geteuid() } != 0 {
        return fail_125(
            "browser helper requires root to drop to a dedicated UID/GID; refusing to run",
        );
    }
    let tmp = match prepare_profile_dirs(&profile, uid, gid) {
        Ok(tmp) => tmp,
        Err(error) => return fail_125(error),
    };
    if let Err(error) = prepare_browser_env(&env_names, &profile, &tmp, socket.as_deref()) {
        return fail_125(error);
    }

    apply_browser_limits();
    if let Some(root) = &cgroup_root {
        let dir = match crate::cgroup::apply_browser(root, uid, Some(memory_max), Some(pids_max)) {
            Ok(dir) => dir,
            Err(error) => return fail_125(error),
        };
        if let Err(error) = crate::cgroup::join(&dir) {
            return fail_125(error);
        }
    }

    let traversal_gid = BROWSER_TRAVERSAL_GID;
    if unsafe { libc::setgroups(1, &traversal_gid) } < 0 {
        return fail_125(format!(
            "setgroups failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    if unsafe { libc::setgid(gid) } < 0 {
        return fail_125(format!(
            "setgid failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    if unsafe { libc::setuid(uid) } < 0 {
        return fail_125(format!(
            "setuid failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    if unsafe { libc::geteuid() } != uid || unsafe { libc::getegid() } != gid {
        return fail_125("UID/GID drop did not take effect");
    }
    #[cfg(target_os = "linux")]
    limit(libc::RLIMIT_NPROC, pids_max as libc::rlim_t);

    // The pre-drop executable check ran as root. Re-check access with the
    // dropped credentials so a root-only binary fails closed with a clear
    // error instead of an indistinguishable EACCES exec failure.
    let binary_c = match CString::new(binary.as_os_str().as_bytes()) {
        Ok(value) => value,
        Err(_) => return fail_125("browser binary path contains a NUL byte"),
    };
    if unsafe { libc::access(binary_c.as_ptr(), libc::X_OK) } != 0 {
        eprintln!(
            "hans-browser: browser binary is not executable after UID drop: {} ({})",
            binary.display(),
            std::io::Error::last_os_error()
        );
        return 126;
    }

    if let Err(error) = std::env::set_current_dir(&profile) {
        return fail_125(format!("chdir {} failed: {error}", profile.display()));
    }
    if let Err(error) = apply_browser_landlock(&profile, &binary, uid, gid, allow_network) {
        eprintln!("hans-browser: {error}");
        return 126;
    }
    if let Err(error) = apply_seccomp(allow_network) {
        eprintln!("hans-browser: {error}");
        return 126;
    }
    unsafe {
        #[cfg(target_os = "linux")]
        libc::prctl(libc::PR_SET_DUMPABLE, 0);
        #[cfg(target_os = "linux")]
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        // The server may legitimately be PID 1 in a container, so compare with
        // the PID it passed rather than treating 1 as "parent died".
        if let Some(expected) = parent_pid {
            if libc::getppid() as u32 != expected {
                return 125;
            }
        }
    }

    // Fork the supervisor/browser pair (#159). The supervisor is a child
    // subreaper and drains every adopted descendant; the browser stays in the
    // same process group, which the server stops. The supervisor is set up
    // *before* the fork so no orphan can escape to PID 1 in between.
    let supervisor = unsafe { libc::getpid() };
    if let Err(error) = crate::browser_reap::become_subreaper() {
        return fail_125(error);
    }
    match unsafe { libc::fork() } {
        -1 => {
            return fail_125(format!(
                "cannot fork the browser supervisor: {}",
                std::io::Error::last_os_error()
            ))
        }
        0 => {
            // Browser child: re-arm the parent-death signal against the
            // supervisor (fork clears it) and close the race where the
            // supervisor already died before this point. A server exit then
            // SIGKILLs the supervisor, which SIGKILLs the browser tree.
            unsafe {
                #[cfg(target_os = "linux")]
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                if libc::getppid() != supervisor {
                    libc::_exit(125);
                }
            }
        }
        child => {
            // The server stops the group with SIGTERM first. The supervisor
            // must survive it to drain the browser's descendants, so it
            // ignores it; the browser child keeps the default disposition
            // and SIGKILL remains the backstop.
            unsafe { libc::signal(libc::SIGTERM, libc::SIG_IGN) };
            return crate::browser_reap::supervise(child);
        }
    }

    if cdp_pipe {
        // Chromium's --remote-debugging-pipe reads CDP commands from fd 3 and
        // writes replies to fd 4. The server spawns this helper with stdin and
        // stdout as the pipe ends; move them into place immediately before
        // exec so helper diagnostics still go to stderr. dup2 clears
        // FD_CLOEXEC on the new descriptors, so they survive the exec. fd 0/1
        // are then pointed at /dev/null: Chromium children must not inherit
        // the CDP reply pipe as their stdout.
        if let Err(error) = install_cdp_pipe_fds() {
            return fail_125(error);
        }
    }

    let error = Command::new(&binary).args(&command[1..]).exec();
    eprintln!("hans-browser: exec {} failed: {error}", binary.display());
    127
}

type SpawnRequest = (Command, mpsc::Sender<Result<Child, String>>);

/// Fixed error text for a spawner thread that is gone for the rest of the
/// process lifetime. The spawner lives in a `OnceLock` that caches only a
/// successfully created thread, so after it dies the channel can never be
/// reconnected: the manager classifies this as sticky instead of retrying.
pub(crate) const BROWSER_SPAWNER_DEAD: &str = "browser spawner thread is dead";

struct BrowserSpawner {
    tx: Mutex<mpsc::Sender<SpawnRequest>>,
}

/// Spawn browser helpers from one dedicated, process-lifetime thread.
///
/// Linux `PR_SET_PDEATHSIG` is tied to the *creating thread*, not the process:
/// spawning directly from a per-connection HTTP handler thread would SIGKILL a
/// long-lived browser as soon as that request finished. This supervisor thread
/// lives for the whole server process, so the parent-death signal fires only
/// when the server process itself exits.
fn browser_spawner() -> Result<&'static BrowserSpawner, String> {
    static SPAWNER: OnceLock<BrowserSpawner> = OnceLock::new();
    // Serializes initialization so a failed thread spawn is not cached: the
    // caller's Failed state retries after the TTL, and a transient resource
    // shortage must not disable browsers for the whole process lifetime.
    static INIT: Mutex<()> = Mutex::new(());
    if let Some(spawner) = SPAWNER.get() {
        return Ok(spawner);
    }
    let _guard = INIT.lock().unwrap_or_else(|error| error.into_inner());
    if let Some(spawner) = SPAWNER.get() {
        return Ok(spawner);
    }
    let (tx, rx) = mpsc::channel::<SpawnRequest>();
    std::thread::Builder::new()
        .name("hans-browser-spawner".to_string())
        .spawn(move || {
            while let Ok((mut command, reply)) = rx.recv() {
                let result = command
                    .spawn()
                    .map_err(|error| format!("cannot start browser sandbox helper: {error}"));
                let _ = reply.send(result);
            }
        })
        .map_err(|error| format!("cannot start browser spawner thread: {error}"))?;
    let _ = SPAWNER.set(BrowserSpawner { tx: Mutex::new(tx) });
    // Unreachable after the set above; classified sticky like every other
    // dead-spawner error instead of the old retryable "unavailable" text.
    SPAWNER
        .get()
        .ok_or_else(|| format!("{BROWSER_SPAWNER_DEAD}; restart the server"))
}

fn spawn_browser_command(process: Command) -> Result<Child, String> {
    let spawner = browser_spawner()?;
    let (reply_tx, reply_rx) = mpsc::channel();
    spawner
        .tx
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .send((process, reply_tx))
        .map_err(|_| format!("{BROWSER_SPAWNER_DEAD}; restart the server"))?;
    reply_rx
        .recv()
        .map_err(|_| format!("{BROWSER_SPAWNER_DEAD} before spawning"))?
}

impl Sandbox {
    /// Why browser confinement is unavailable (fail-closed, fixed text; never
    /// includes binary/env values).
    pub fn browser_confinement_problem(&self) -> Option<String> {
        if !self.config.allow_network {
            return Some(
                "sandbox.allowNetwork is false; browser processes are disabled".to_string(),
            );
        }
        if self.kind != SandboxKind::Landlock {
            return Some("sandbox runtime is local (no kernel confinement)".to_string());
        }
        if landlock_abi() < 4 {
            return Some(
                "browser sandbox requires Landlock ABI >= 4 to deny TCP listeners".to_string(),
            );
        }
        if !executable(&self.helper) {
            return Some("sandbox helper is missing or not executable".to_string());
        }
        if unsafe { libc::geteuid() } != 0 {
            return Some(
                "browser sandbox requires a root supervisor to drop to a dedicated UID/GID"
                    .to_string(),
            );
        }
        if self.uid_for.is_none() {
            return Some(
                "running as root without a per-user UID resolver for the browser sandbox"
                    .to_string(),
            );
        }
        None
    }

    /// Allocate the dedicated sandbox UID/GID for a browser profile. Only a
    /// root supervisor can drop UIDs; anything else refuses.
    pub fn browser_uid_for(&self, username: &str) -> Result<(u32, u32), String> {
        if unsafe { libc::geteuid() } != 0 {
            return Err("browser sandbox requires root to drop to a dedicated UID/GID".to_string());
        }
        let resolver = self.uid_for.as_ref().ok_or_else(|| {
            "running as root without a per-user UID resolver for the browser sandbox".to_string()
        })?;
        let uid = resolver(username)?;
        if uid < 1000 {
            return Err(
                "refusing non-dedicated/system UID (< 1000) for the browser sandbox".to_string(),
            );
        }
        if uid == BROWSER_TRAVERSAL_GID {
            return Err(
                "refusing reserved browser traversal group ID as the profile UID".to_string(),
            );
        }
        Ok((uid, uid))
    }

    /// Start a long-lived browser binary under the dedicated helper profile.
    /// The caller must have created the profile directory and validated the
    /// helper confinement preconditions; this method validates the remaining
    /// launch shape and scrubs the helper environment via `env_clear`.
    pub fn spawn_browser_process(&self, launch: &BrowserLaunch<'_>) -> Result<Child, String> {
        if let Some(problem) = self.browser_confinement_problem() {
            return Err(format!("browser sandbox unavailable: {problem}"));
        }
        if launch.uid < 1000 || launch.gid < 1000 {
            // A permanent configuration gap, not a transient launch failure:
            // the prefix keeps the manager's state sticky (`Unsupported`).
            return Err(crate::browser_sandbox::unavailable(
                "browser sandbox requires dedicated UID/GID >= 1000 (never root/system IDs)",
            ));
        }
        validate_env_names(launch.env_allowlist)?;
        if !crate::config::valid_username(launch.username) {
            return Err("invalid browser sandbox username".to_string());
        }
        if launch.socket.parent() != Some(launch.profile) {
            return Err("browser socket must live directly inside the profile".to_string());
        }
        let mut process = Command::new(&self.helper);
        process
            .arg(HELPER_COMMAND)
            .arg("--browser")
            .arg("--uid")
            .arg(launch.uid.to_string())
            .arg("--gid")
            .arg(launch.gid.to_string())
            .arg("--profile")
            .arg(launch.profile)
            .arg("--parent-pid")
            .arg(std::process::id().to_string());
        if !launch.cdp_pipe {
            // No socket exists for the pipe transport; passing the derived
            // path anyway would only trip the AF_UNIX length validation.
            process.arg("--socket").arg(launch.socket);
        }
        if self.config.allow_network {
            process.arg("--allow-network");
        }
        if launch.cdp_pipe {
            process.arg("--cdp-pipe");
        }
        if let Some(root) = &self.config.cgroup_root {
            process.arg("--cgroup-root").arg(root);
        }
        process
            .arg("--memory-max")
            .arg(launch.memory_max_bytes.to_string())
            .arg("--pids-max")
            .arg(launch.max_processes.to_string());
        let mut selected: Vec<(String, std::ffi::OsString)> = Vec::new();
        for name in launch.env_allowlist {
            if fixed_browser_env_name(name) {
                continue;
            }
            if let Some(reason) = crate::config_browser::forbidden_env_name_reason(name) {
                // A rejected name is a permanent configuration error.
                return Err(crate::browser_sandbox::unavailable(format!(
                    "browser sandbox env allowlist rejects {name}: {reason}"
                )));
            }
            if selected.iter().any(|(seen, _)| seen == name) {
                continue;
            }
            if let Some(value) = std::env::var_os(name) {
                process.arg("--env").arg(name);
                selected.push((name.clone(), value));
            }
        }
        process.arg("--").arg(launch.binary).args(launch.args);
        process
            .current_dir(launch.profile)
            .env_clear()
            .env("PATH", DEFAULT_PATH)
            .env("HOME", launch.profile)
            .env("TMPDIR", launch.profile.join("tmp"))
            .env("USER", format!("hans-{}", launch.username))
            .env("LANG", "C.UTF-8")
            .env("NO_COLOR", "1");
        for (name, value) in selected {
            process.env(name, value);
        }
        if launch.cdp_pipe {
            // The pipe ends are the browser's fd 3 (commands) and fd 4
            // (replies) after the helper's dup2; stderr stays discarded.
            process
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
        } else {
            process
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
        }
        process.process_group(0);
        spawn_browser_command(process)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cdp_pipe_install_moves_pipe_ends_and_nulls_stdio() {
        let mut dup_calls: Vec<(libc::c_int, libc::c_int)> = Vec::new();
        let mut closed: Vec<libc::c_int> = Vec::new();
        let mut dup2 = |from, to| {
            dup_calls.push((from, to));
            true
        };
        let mut open_null = || 5;
        let mut close = |fd| closed.push(fd);
        assert_eq!(
            install_cdp_pipe_fds_with(&mut dup2, &mut open_null, &mut close),
            Ok(())
        );
        // stdin/stdout become Chromium's fd 3/4, then both are /dev/null; the
        // temporary /dev/null fd is closed again (no fd leak).
        assert_eq!(dup_calls, vec![(0, 3), (1, 4), (5, 0), (5, 1)]);
        assert_eq!(closed, vec![5]);
    }

    #[test]
    fn cdp_pipe_install_stops_before_open_when_dup2_fails() {
        let mut calls = 0;
        let mut dup2 = |_, _| {
            calls += 1;
            calls == 1
        };
        let mut opened = false;
        let mut open_null = || {
            opened = true;
            5
        };
        let mut close = |_| panic!("nothing to close");
        assert_eq!(
            install_cdp_pipe_fds_with(&mut dup2, &mut open_null, &mut close),
            Err("cannot install CDP pipe descriptors".to_string())
        );
        assert!(!opened);
    }

    #[test]
    fn cdp_pipe_install_fails_when_dev_null_cannot_be_opened() {
        let mut dup2 = |_, _| true;
        let mut open_null = || -1;
        let mut close = |_| panic!("nothing to close");
        assert_eq!(
            install_cdp_pipe_fds_with(&mut dup2, &mut open_null, &mut close),
            Err("cannot open /dev/null for the browser".to_string())
        );
    }

    #[test]
    fn cdp_pipe_install_closes_dev_null_when_redirect_fails() {
        let mut calls = 0;
        let mut dup2 = |_, _| {
            calls += 1;
            // 0->3, 1->4 and null->0 succeed; null->1 fails.
            calls != 4
        };
        let mut open_null = || 6;
        let mut closed: Vec<libc::c_int> = Vec::new();
        let mut close = |fd| closed.push(fd);
        assert_eq!(
            install_cdp_pipe_fds_with(&mut dup2, &mut open_null, &mut close),
            Err("cannot redirect the browser stdin/stdout to /dev/null".to_string())
        );
        assert_eq!(closed, vec![6], "the temporary fd must not leak");
    }

    #[test]
    fn binary_dir_is_refused_at_root_or_around_the_profile() {
        assert!(binary_dir_problem(Path::new("/"), Path::new("/data/u/browser/profile")).is_some());
        assert!(binary_dir_problem(
            Path::new("/opt/chrome"),
            Path::new("/opt/chrome/data/u/browser/profile")
        )
        .is_some());
        assert_eq!(
            binary_dir_problem(
                Path::new("/opt/chrome"),
                Path::new("/data/u/browser/profile")
            ),
            None
        );
        // Component-wise: a common string prefix is not containment.
        assert_eq!(
            binary_dir_problem(Path::new("/opt/chrome"), Path::new("/opt/chrome2/profile")),
            None
        );
    }

    #[test]
    fn binary_dir_read_grant_refuses_sticky_and_world_writable_directories() {
        use crate::config_browser::read_grant_dir_refused;
        // A dedicated root-owned directory (0755) is accepted.
        assert!(!read_grant_dir_refused(false, 0o755));
        // Sticky only protects against replacement, not reading: /tmp (1777)
        // must never be granted recursively read.
        assert!(read_grant_dir_refused(false, 0o1777));
        assert!(read_grant_dir_refused(false, 0o1755));
        assert!(read_grant_dir_refused(false, 0o775));
        assert!(read_grant_dir_refused(false, 0o777));
        // access(W_OK) after the UID drop still refuses writable dirs even
        // when the mode bits look harmless to another class.
        assert!(read_grant_dir_refused(true, 0o700));
    }

    #[test]
    fn binary_dir_read_grant_refuses_directories_owned_by_the_sandbox_ids() {
        let (uid, gid) = (1500, 1500);
        // The owner can chmod at any time, so a harmless-looking mode is not
        // enough: UID or GID ownership by the sandbox identity is refused.
        assert!(read_grant_dir_owned(uid, 0, uid, gid));
        assert!(read_grant_dir_owned(0, gid, uid, gid));
        assert!(read_grant_dir_owned(uid, gid, uid, gid));
        // Root-owned (the normal operator install) stays accepted.
        assert!(!read_grant_dir_owned(0, 0, uid, gid));
        // A different owner is judged by access/mode, not by ownership.
        assert!(!read_grant_dir_owned(uid + 1, gid + 1, uid, gid));
    }
}
