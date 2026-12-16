//! Kernel-enforced sandbox for one command.
//!
//! Every command runs in its own process with a dedicated UID (when Hans runs
//! as root), Landlock filesystem rules, a seccomp filter that blocks network
//! sockets and dangerous syscalls, and resource limits. The same binary acts as
//! the helper (`hans sandbox-exec ...`), applies the rules in a fresh
//! single-threaded process and then execs the command, so no sandbox setup runs
//! after `fork` in the multi-threaded server.

use crate::config::{SandboxConfig, SandboxRuntime};
use std::ffi::CString;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

mod spawn;
pub use spawn::{is_sandbox_unavailable_error, SandboxChild, SANDBOX_UNAVAILABLE_PREFIX};

pub const WORKSPACE: &str = "/workspace";
pub const MAX_FILE_BYTES: usize = 1024 * 1024;
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const HELPER_COMMAND: &str = "sandbox-exec";

// Landlock syscall numbers are the same on every architecture (generic table).
const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

const ACCESS_EXECUTE: u64 = 1 << 0;
const ACCESS_WRITE_FILE: u64 = 1 << 1;
const ACCESS_READ_FILE: u64 = 1 << 2;
const ACCESS_READ_DIR: u64 = 1 << 3;
const ACCESS_REMOVE_DIR: u64 = 1 << 4;
const ACCESS_REMOVE_FILE: u64 = 1 << 5;
const ACCESS_MAKE_CHAR: u64 = 1 << 6;
const ACCESS_MAKE_DIR: u64 = 1 << 7;
const ACCESS_MAKE_REG: u64 = 1 << 8;
const ACCESS_MAKE_SOCK: u64 = 1 << 9;
const ACCESS_MAKE_FIFO: u64 = 1 << 10;
const ACCESS_MAKE_BLOCK: u64 = 1 << 11;
const ACCESS_MAKE_SYM: u64 = 1 << 12;
const ACCESS_REFER: u64 = 1 << 13;
const ACCESS_TRUNCATE: u64 = 1 << 14;

const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

fn landlock_abi() -> i32 {
    let result = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    result.max(0) as i32
}

fn fs_rights(abi: i32, writable: bool) -> u64 {
    let mut rights = ACCESS_EXECUTE | ACCESS_READ_FILE | ACCESS_READ_DIR;
    if writable {
        rights |= ACCESS_WRITE_FILE
            | ACCESS_REMOVE_DIR
            | ACCESS_REMOVE_FILE
            | ACCESS_MAKE_CHAR
            | ACCESS_MAKE_DIR
            | ACCESS_MAKE_REG
            | ACCESS_MAKE_SOCK
            | ACCESS_MAKE_FIFO
            | ACCESS_MAKE_BLOCK
            | ACCESS_MAKE_SYM;
        if abi >= 2 {
            rights |= ACCESS_REFER;
        }
        if abi >= 3 {
            rights |= ACCESS_TRUNCATE;
        }
    }
    rights
}

fn add_path(ruleset_fd: i32, path: &Path, requested: u64, required: bool) -> Result<(), String> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("path contains a NUL byte: {}", path.display()))?;
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        if required {
            return Err(format!(
                "cannot open {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        return Ok(());
    }
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } < 0 {
        unsafe { libc::close(fd) };
        if required {
            return Err(format!("cannot stat {}", path.display()));
        }
        return Ok(());
    }
    let mut rights = requested;
    if (stat.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        rights &= !ACCESS_READ_DIR;
    }
    let attr = PathBeneathAttr {
        allowed_access: rights,
        parent_fd: fd,
    };
    let result = unsafe {
        libc::syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &attr as *const PathBeneathAttr,
            0u32,
        )
    };
    unsafe { libc::close(fd) };
    if result < 0 && required {
        return Err(format!(
            "landlock rule for {} failed: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn apply_landlock(
    workspace: &Path,
    tmp: &Path,
    shared: &[PathBuf],
    data_dir: &Path,
    allow_network: bool,
) -> Result<i32, String> {
    let abi = landlock_abi();
    if abi < 1 {
        return Err("Landlock is unavailable on this kernel".to_string());
    }
    let rw = fs_rights(abi, true);
    let ro = fs_rights(abi, false);
    // With network access enabled only BIND_TCP is handled: CONNECT_TCP stays
    // unhandled, so outbound TCP is permitted while binding a local port is not.
    let handled_access_net = if abi < 4 {
        0
    } else if allow_network {
        LANDLOCK_ACCESS_NET_BIND_TCP
    } else {
        LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
    };
    let attr = RulesetAttr {
        handled_access_fs: rw,
        handled_access_net,
        scoped: 0,
    };
    let size = if abi >= 4 { 16 } else { 8 };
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
        add_path(ruleset_fd, workspace, rw, true)?;
        add_path(ruleset_fd, tmp, rw, false)?;
        // Re-check after the UID drop: a tampered helper argv must not add a
        // rule for a path the operator never approved. The db/config sentinels
        // live inside dataDir, which a valid shared folder may never overlap.
        let db = data_dir.join("hans.db");
        let config_file = data_dir.join("hans.json");
        crate::config::validate_shared_folders(shared, data_dir, &db, &config_file)?;
        for path in shared {
            add_path(ruleset_fd, path, rw, true)?;
        }
        for path in "/usr /bin /sbin /lib /lib64 /lib32 /opt /etc/ld.so.cache \
                     /etc/ld.so.conf /etc/ld.so.conf.d /etc/passwd /etc/group \
                     /etc/nsswitch.conf /etc/ssl /etc/ca-certificates /etc/pki \
                     /etc/hosts /etc/resolv.conf /etc/localtime /etc/terminfo \
                     /usr/share/terminfo"
            .split_whitespace()
        {
            add_path(ruleset_fd, Path::new(path), ro, false)?;
        }
        for path in [
            "/dev/null",
            "/dev/zero",
            "/dev/urandom",
            "/dev/random",
            "/dev/tty",
        ] {
            add_path(
                ruleset_fd,
                Path::new(path),
                ACCESS_READ_FILE | ACCESS_WRITE_FILE,
                false,
            )?;
        }
        // /proc is deliberately not exposed: its world-readable cmdline and
        // status files leak command lines across tenants even with UIDs.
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
    result?;
    Ok(abi)
}

fn audit_arch() -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        0xc000_003e
    }
    #[cfg(target_arch = "aarch64")]
    {
        0xc000_00b7
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

fn denied_syscalls() -> Vec<libc::c_long> {
    let mut denied: Vec<libc::c_long> = vec![
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_kexec_load,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_open_by_handle_at,
        libc::SYS_name_to_handle_at,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_userfaultfd,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_acct,
        libc::SYS_settimeofday,
        libc::SYS_clock_settime,
        libc::SYS_adjtimex,
        libc::SYS_sethostname,
        libc::SYS_setdomainname,
    ];
    #[cfg(target_arch = "x86_64")]
    {
        denied.push(libc::SYS_kexec_file_load);
        denied.push(libc::SYS_iopl);
        denied.push(libc::SYS_ioperm);
        denied.push(libc::SYS_syslog);
    }
    #[cfg(target_arch = "aarch64")]
    {
        denied.push(libc::SYS_syslog);
    }
    denied
}

fn apply_seccomp(allow_network: bool) -> Result<(), String> {
    let mut filter: Vec<SockFilter> = Vec::with_capacity(512);
    let push = |filter: &mut Vec<SockFilter>, code: u16, k: u32, jt: u8, jf: u8| {
        filter.push(SockFilter { code, jt, jf, k })
    };
    let stmt = |filter: &mut Vec<SockFilter>, code: u16, k: u32| push(filter, code, k, 0, 0);
    stmt(&mut filter, BPF_LD_W_ABS, 4); // seccomp_data.arch
    push(&mut filter, BPF_JMP_JEQ_K, audit_arch(), 1, 0);
    stmt(&mut filter, BPF_RET_K, SECCOMP_RET_KILL_PROCESS);
    stmt(&mut filter, BPF_LD_W_ABS, 0); // seccomp_data.nr

    // AF_UNIX is always allowed; AF_INET/AF_INET6 only when configured.
    // Every other family gets EPERM, so no unknown family slips through.
    let families: &[libc::c_int] = if allow_network {
        &[libc::AF_UNIX, libc::AF_INET, libc::AF_INET6]
    } else {
        &[libc::AF_UNIX]
    };
    let socket_slot = filter.len();
    push(&mut filter, BPF_JMP_JEQ_K, libc::SYS_socket as u32, 0, 0);
    stmt(&mut filter, BPF_LD_W_ABS, 16); // seccomp_data.args[0]
    let first_family = filter.len();
    for family in families {
        push(&mut filter, BPF_JMP_JEQ_K, *family as u32, 0, 0);
    }
    let ld_nr_slot = first_family + families.len() + 1;
    stmt(
        &mut filter,
        BPF_RET_K,
        SECCOMP_RET_ERRNO | (libc::EPERM as u32 & 0xffff),
    );
    stmt(&mut filter, BPF_LD_W_ABS, 0);
    for (index, _) in families.iter().enumerate() {
        filter[first_family + index].jt = (ld_nr_slot - first_family - index - 1) as u8;
    }
    // False branch must land on `LD nr`, not skip past it into the syscall loop.
    filter[socket_slot].jf = (ld_nr_slot - socket_slot - 1) as u8;

    for syscall in denied_syscalls() {
        push(&mut filter, BPF_JMP_JEQ_K, syscall as u32, 0, 1);
        stmt(
            &mut filter,
            BPF_RET_K,
            SECCOMP_RET_ERRNO | (libc::EPERM as u32 & 0xffff),
        );
    }
    stmt(&mut filter, BPF_RET_K, SECCOMP_RET_ALLOW);

    let program = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };
    if unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &program as *const SockFprog,
        )
    } < 0
    {
        return Err(format!(
            "seccomp filter failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn limit(resource: libc::__rlimit_resource_t, value: libc::rlim_t) {
    let limit = libc::rlimit {
        rlim_cur: value,
        rlim_max: value,
    };
    unsafe {
        libc::setrlimit(resource, &limit);
    }
}

fn apply_limits() {
    limit(libc::RLIMIT_CORE, 0);
    limit(libc::RLIMIT_NOFILE, 1024);
    limit(libc::RLIMIT_FSIZE, 256 * 1024 * 1024);
    limit(libc::RLIMIT_CPU, 300);
    limit(libc::RLIMIT_AS, 2 * 1024 * 1024 * 1024);
}

fn parse_number(text: &str, name: &str) -> Result<u32, String> {
    text.parse::<u32>()
        .map_err(|_| format!("invalid {name}: {text}"))
}

/// The helper process: apply the sandbox in a fresh address space, then exec.
/// Returns an exit code only on failure; success replaces the process.
pub fn sandbox_exec_main(args: &[String]) -> i32 {
    let mut workspace: Option<PathBuf> = None;
    let mut tmp: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut shared: Vec<PathBuf> = Vec::new();
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut parent_pid: Option<u32> = None;
    let mut cgroup_root: Option<PathBuf> = None;
    let mut memory_max: Option<u64> = None;
    let mut pids_max: Option<u32> = None;
    let mut probe = false;
    let mut allow_network = false;
    let mut index = 0;
    let mut command: Vec<String> = Vec::new();

    while index < args.len() {
        let arg = &args[index];
        if arg == "--probe" || arg == "--allow-network" {
            probe |= arg == "--probe";
            allow_network |= arg == "--allow-network";
            index += 1;
            continue;
        }
        if arg == "--" {
            index += 1;
            command.extend_from_slice(&args[index..]);
            break;
        }
        let value = match args.get(index + 1) {
            Some(value) => value,
            None => break,
        };
        match arg.as_str() {
            "--workspace" => workspace = Some(PathBuf::from(value)),
            "--tmp" => tmp = Some(PathBuf::from(value)),
            "--data-dir" => data_dir = Some(PathBuf::from(value)),
            "--shared" => shared.push(PathBuf::from(value)),
            "--uid" => match parse_number(value, "--uid") {
                Ok(number) => uid = Some(number),
                Err(error) => {
                    eprintln!("hans-sandbox: {error}");
                    return 125;
                }
            },
            "--gid" => match parse_number(value, "--gid") {
                Ok(number) => gid = Some(number),
                Err(error) => {
                    eprintln!("hans-sandbox: {error}");
                    return 125;
                }
            },
            "--parent-pid" => match parse_number(value, "--parent-pid") {
                Ok(number) => parent_pid = Some(number),
                Err(error) => {
                    eprintln!("hans-sandbox: {error}");
                    return 125;
                }
            },
            "--cgroup-root" => cgroup_root = Some(PathBuf::from(value)),
            "--memory-max" => match value.parse::<u64>() {
                Ok(number) if number > 0 => memory_max = Some(number),
                _ => {
                    eprintln!("hans-sandbox: invalid --memory-max {value}");
                    return 125;
                }
            },
            "--pids-max" => match value.parse::<u32>() {
                Ok(number) if number > 0 => pids_max = Some(number),
                _ => {
                    eprintln!("hans-sandbox: invalid --pids-max {value}");
                    return 125;
                }
            },
            other => {
                eprintln!("hans-sandbox: unknown option {other}");
                return 125;
            }
        }
        index += 2;
    }

    if !shared.is_empty() && data_dir.is_none() {
        eprintln!("hans-sandbox: --data-dir is required with --shared");
        return 125;
    }
    let data_dir = data_dir.unwrap_or_else(|| PathBuf::from("/"));

    if probe {
        let abi = landlock_abi();
        println!("landlock_abi={abi}");
        return if abi >= 1 { 0 } else { 2 };
    }

    let workspace = match workspace {
        Some(path) => path,
        None => {
            eprintln!("hans-sandbox: --workspace and --tmp are required");
            return 125;
        }
    };
    let tmp = match tmp {
        Some(path) => path,
        None => {
            eprintln!("hans-sandbox: --workspace and --tmp are required");
            return 125;
        }
    };
    if command.is_empty() {
        eprintln!("hans-sandbox: no command given (use -- command)");
        return 125;
    }

    for dir in [&workspace, &tmp] {
        if let Err(error) = make_private_dir(dir, None, None) {
            eprintln!("hans-sandbox: {error}");
            return 125;
        }
    }

    apply_limits();

    if let Some(root) = &cgroup_root {
        let cgroup_uid = uid.unwrap_or_else(|| unsafe { libc::geteuid() });
        match crate::cgroup::apply(root, cgroup_uid, memory_max, pids_max) {
            Ok(dir) => {
                if let Err(error) = crate::cgroup::join(&dir) {
                    eprintln!("hans-sandbox: {error}");
                    return 125;
                }
            }
            Err(error) => {
                eprintln!("hans-sandbox: {error}");
                return 125;
            }
        }
    }

    if let Some(uid) = uid {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("hans-sandbox: --uid requires root");
            return 125;
        }
        let gid = gid.unwrap_or(uid);
        if unsafe { libc::setgroups(0, std::ptr::null()) } < 0 {
            eprintln!(
                "hans-sandbox: setgroups failed: {}",
                std::io::Error::last_os_error()
            );
            return 125;
        }
        if unsafe { libc::setgid(gid) } < 0 {
            eprintln!(
                "hans-sandbox: setgid failed: {}",
                std::io::Error::last_os_error()
            );
            return 125;
        }
        if unsafe { libc::setuid(uid) } < 0 {
            eprintln!(
                "hans-sandbox: setuid failed: {}",
                std::io::Error::last_os_error()
            );
            return 125;
        }
        limit(libc::RLIMIT_NPROC, 512);
    }

    if let Err(error) = std::env::set_current_dir(&workspace) {
        eprintln!(
            "hans-sandbox: chdir {} failed: {error}",
            workspace.display()
        );
        return 125;
    }
    std::env::set_var("TMPDIR", &tmp);
    std::env::set_var("HOME", &workspace);

    if let Err(error) = apply_landlock(&workspace, &tmp, &shared, &data_dir, allow_network) {
        eprintln!("hans-sandbox: {error}");
        return 126;
    }
    if let Err(error) = apply_seccomp(allow_network) {
        eprintln!("hans-sandbox: {error}");
        return 126;
    }

    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
        // The server may legitimately be PID 1 in a container, so compare with
        // the PID it passed rather than treating 1 as "parent died".
        if let Some(expected) = parent_pid {
            if libc::getppid() as u32 != expected {
                return 125;
            }
        }
    }

    let error = Command::new(&command[0]).args(&command[1..]).exec();
    eprintln!("hans-sandbox: exec {} failed: {error}", command[0]);
    127
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxKind {
    Landlock,
    Local,
}

impl SandboxKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SandboxKind::Landlock => "landlock",
            SandboxKind::Local => "local",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Probe {
    pub ok: bool,
    pub abi: Option<i32>,
    pub reason: Option<String>,
}

#[derive(Debug)]
pub struct ExecResult {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub struct Dirs {
    pub base: PathBuf,
    pub workspace: PathBuf,
    pub tmp: PathBuf,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Default)]
pub struct ExecOptions<'a> {
    pub input: Option<&'a str>,
    pub timeout_ms: Option<u64>,
    pub cancel: Option<&'a AtomicBool>,
    pub max_bytes: Option<usize>,
    /// Verified directory inside the user's workspace; never taken from raw model input.
    pub workdir: Option<&'a Path>,
}

pub type UidResolver = Arc<dyn Fn(&str) -> Result<u32, String> + Send + Sync>;

/// Records and verifies the workspace inode a username was bound to.
pub type BindingResolver = Arc<dyn Fn(&str, u32, u64, u64) -> Result<(), String> + Send + Sync>;

pub struct Sandbox {
    kind: SandboxKind,
    config: SandboxConfig,
    helper: PathBuf,
    uid_for: Option<UidResolver>,
    binding: Option<BindingResolver>,
}

impl Sandbox {
    pub fn create(
        config: SandboxConfig,
        uid_for: Option<UidResolver>,
        warn: &mut dyn FnMut(&str),
    ) -> Result<Self, String> {
        if !config.shared_folders.is_empty() && config.runtime == SandboxRuntime::Local {
            return Err("sandbox.sharedFolders require Landlock; runtime=local cannot restrict filesystem access".to_string());
        }
        let helper = resolve_helper()?;
        let sandbox = Self {
            kind: SandboxKind::Landlock,
            config,
            helper,
            uid_for,
            binding: None,
        };
        if sandbox.config.runtime == SandboxRuntime::Local {
            if unsafe { libc::geteuid() } == 0 {
                return Err(
                    "sandbox.runtime=local refuses to run as root; use landlock or run as an unprivileged user"
                        .to_string(),
                );
            }
            return Ok(Self {
                kind: SandboxKind::Local,
                ..sandbox
            });
        }
        let abi = landlock_abi();
        if abi < 1 {
            if sandbox.config.runtime == SandboxRuntime::Landlock {
                return Err(
                    "Landlock sandbox unavailable: this kernel has no Landlock support".to_string(),
                );
            }
            if !sandbox.config.shared_folders.is_empty() {
                return Err(
                    "sandbox.sharedFolders require Landlock; this kernel has no Landlock support"
                        .to_string(),
                );
            }
            warn("hans: Landlock sandbox unavailable — using filesystem-only local mode");
            return Ok(Self {
                kind: SandboxKind::Local,
                ..sandbox
            });
        }
        Ok(sandbox)
    }

    /// Install the persistence callback that binds a username to the inode of
    /// its workspace. Without it (tests, `hans doctor`) only the UID check runs.
    pub fn set_binding_resolver(&mut self, resolver: BindingResolver) {
        self.binding = Some(resolver);
    }

    pub fn kind(&self) -> SandboxKind {
        self.kind
    }

    pub fn kind_str(&self) -> &'static str {
        self.kind.as_str()
    }

    pub fn config(&self) -> &SandboxConfig {
        &self.config
    }

    /// Check that the helper really applies Landlock and seccomp by running a
    /// command through it.
    pub fn probe(&self) -> Probe {
        if self.kind == SandboxKind::Local {
            return Probe {
                ok: true,
                abi: None,
                reason: None,
            };
        }
        let abi = landlock_abi();
        if abi < 1 {
            return Probe {
                ok: false,
                abi: None,
                reason: Some("Landlock is unavailable on this kernel".to_string()),
            };
        }
        let base = std::env::temp_dir().join(format!(
            "hans-probe-{}-{}",
            std::process::id(),
            crate::db::now_ms()
        ));
        let workspace = base.join("workspace");
        let tmp = base.join("tmp");
        if let Err(error) = make_private_dir(&workspace, None, None) {
            return Probe {
                ok: false,
                abi: Some(abi),
                reason: Some(error),
            };
        }
        let _ = make_private_dir(&tmp, None, None);
        let output = Command::new(&self.helper)
            .arg(HELPER_COMMAND)
            .arg("--workspace")
            .arg(&workspace)
            .arg("--tmp")
            .arg(&tmp)
            .arg("--")
            .arg("sh")
            .arg("-c")
            .arg("printf probe-ok")
            .env_clear()
            .env("PATH", DEFAULT_PATH)
            .current_dir(&workspace)
            .stdin(Stdio::null())
            .output();
        let _ = std::fs::remove_dir_all(&base);
        match output {
            Ok(output) => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                if output.status.success() && stdout.contains("probe-ok") {
                    Probe {
                        ok: true,
                        abi: Some(abi),
                        reason: None,
                    }
                } else {
                    Probe {
                        ok: false,
                        abi: Some(abi),
                        reason: Some(format!(
                            "{} {}",
                            stdout.trim(),
                            String::from_utf8_lossy(&output.stderr).trim()
                        )),
                    }
                }
            }
            Err(error) => Probe {
                ok: false,
                abi: Some(abi),
                reason: Some(error.to_string()),
            },
        }
    }

    pub fn paths(&self, username: &str) -> Dirs {
        let base = self.config.data_dir.join(username);
        Dirs {
            workspace: base.join("workspace"),
            tmp: base.join("tmp"),
            base,
            uid: 0,
            gid: 0,
        }
    }

    fn ensure_root(&self) -> Result<(), String> {
        let root = &self.config.data_dir;
        std::fs::create_dir_all(root)
            .map_err(|e| format!("cannot create sandbox root {}: {e}", root.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o711));
        }
        Ok(())
    }

    /// Prepare the user's private workspace. When running as root with UID
    /// isolation, the tree is handed to the sandbox UID children-first, never
    /// following symlinks.
    pub fn ensure(&self, username: &str) -> Result<Dirs, String> {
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
                // Only take over a workspace that already belongs to this
                // user's UID. A different owner means a restored database or a
                // reused username; chowning it here would hand one user's files
                // to another, so refuse and let the operator decide.
                if metadata.uid() != uid {
                    return Err(format!(
                        "sandbox workspace {} is owned by UID {}, but {username} is bound to UID {uid}; refusing to take it over (check the data directory, or run `hans sandbox rebind {username}` only after verifying it belongs to this user)",
                        dirs.base.display(),
                        metadata.uid()
                    ));
                }
                // Check the inode binding *before* the recursive chown: a
                // replaced directory can already carry the right owner, and
                // chowning its contents first would hand over foreign files.
                if let Some(resolver) = &self.binding {
                    resolver(username, uid, metadata.dev(), metadata.ino())?;
                }
                chown_tree(&dirs.base, uid, gid);
            }
        }
        for dir in [&dirs.base, &dirs.workspace, &dirs.tmp] {
            make_private_dir(dir, target.map(|_| dirs.uid), target.map(|_| dirs.gid))?;
        }
        if let Some((uid, _)) = target {
            use std::os::unix::fs::MetadataExt;
            let metadata = std::fs::symlink_metadata(&dirs.base)
                .map_err(|e| format!("cannot stat {}: {e}", dirs.base.display()))?;
            if let Some(resolver) = &self.binding {
                // First use records the binding; later calls verify it.
                resolver(username, uid, metadata.dev(), metadata.ino())?;
            }
        }
        Ok(dirs)
    }

    pub fn host_path(&self, username: &str, input: &str) -> Result<PathBuf, String> {
        let resolved = resolve_in_workspace(input)?;
        let workspace = self.paths(username).workspace;
        if resolved == Path::new(WORKSPACE) {
            return Ok(workspace);
        }
        let relative = resolved
            .strip_prefix(WORKSPACE)
            .map_err(|_| format!("path escapes the sandbox workspace: {input}"))?;
        Ok(workspace.join(relative))
    }

    pub fn exec(
        &self,
        username: &str,
        command: &str,
        options: ExecOptions<'_>,
    ) -> Result<ExecResult, String> {
        if command.is_empty() {
            return Err("command must not be empty".to_string());
        }
        let dirs = self.ensure(username)?;
        if unsafe { libc::geteuid() } == 0 && dirs.uid == 0 {
            return Err(
                "refusing to run a command as root: no per-user UID was allocated".to_string(),
            );
        }
        let mut process = if self.kind == SandboxKind::Landlock {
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
            if self.config.allow_network {
                process.arg("--allow-network");
            }
            if !self.config.shared_folders.is_empty() {
                process.arg("--data-dir").arg(&self.config.data_dir);
                for folder in &self.config.shared_folders {
                    process.arg("--shared").arg(folder);
                }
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
            process.arg("--").arg("sh").arg("-c").arg(command);
            process
        } else {
            let mut process = Command::new("sh");
            process.arg("-c").arg(command);
            process
        };
        let workdir = options.workdir.unwrap_or(&dirs.workspace);
        process
            .current_dir(workdir)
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
            .env("NO_COLOR", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // A fresh process group lets timeout and cancellation kill every child.
        process.process_group(0);
        let mut child = process.spawn().map_err(|e| e.to_string())?;
        let pid = child.id() as i32;
        if let Some(mut stdin) = child.stdin.take() {
            if let Some(input) = options.input {
                let _ = stdin.write_all(input.as_bytes());
            }
            drop(stdin);
        }
        let max_bytes = options.max_bytes.unwrap_or(self.config.max_output_bytes);
        let stdout_handle = child.stdout.take();
        let stderr_handle = child.stderr.take();
        let stdout_reader = std::thread::spawn(move || read_capped(stdout_handle, max_bytes * 2));
        let stderr_reader = std::thread::spawn(move || read_capped(stderr_handle, max_bytes * 2));

        let timeout =
            Duration::from_millis(options.timeout_ms.unwrap_or(self.config.command_timeout_ms));
        let deadline = Instant::now() + timeout;
        let mut timed_out = false;
        let mut aborted = false;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {}
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error.to_string());
                }
            }
            if options
                .cancel
                .map(|cancel| cancel.load(Ordering::Relaxed))
                .unwrap_or(false)
            {
                aborted = true;
                kill_group(pid, &mut child);
                break;
            }
            if Instant::now() >= deadline {
                timed_out = true;
                kill_group(pid, &mut child);
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let status = child.wait().map_err(|e| e.to_string())?;
        let (stdout, stdout_truncated) = stdout_reader.join().unwrap_or_default();
        let (stderr, stderr_truncated) = stderr_reader.join().unwrap_or_default();
        let (stdout, cut_stdout) = truncate_output(&stdout, max_bytes);
        let (stderr, cut_stderr) = truncate_output(&stderr, max_bytes);
        let mut notes = Vec::new();
        if timed_out {
            notes.push(format!("[hans: killed after {} ms]", timeout.as_millis()));
        }
        if aborted {
            notes.push("[hans: aborted]".to_string());
        }
        let code = if aborted {
            130
        } else if timed_out {
            124
        } else {
            status.code().unwrap_or(1)
        };
        let mut stderr = stderr;
        for note in notes {
            if !stderr.is_empty() {
                stderr.push('\n');
            }
            stderr.push_str(&note);
        }
        Ok(ExecResult {
            code,
            stdout,
            stderr,
            truncated: stdout_truncated || stderr_truncated || cut_stdout || cut_stderr,
        })
    }

    pub fn read_file(
        &self,
        username: &str,
        input: &str,
        cancel: Option<&AtomicBool>,
    ) -> Result<String, String> {
        let (content, _) =
            self.read_file_detailed(username, input, self.config.max_output_bytes, cancel)?;
        Ok(content)
    }

    pub fn read_file_detailed(
        &self,
        username: &str,
        input: &str,
        max_bytes: usize,
        cancel: Option<&AtomicBool>,
    ) -> Result<(String, bool), String> {
        let file = self.host_path(username, input)?;
        let result = self.exec(
            username,
            &format!("cat -- {}", shell_quote(&file.to_string_lossy())),
            ExecOptions {
                max_bytes: Some(max_bytes),
                cancel,
                ..Default::default()
            },
        )?;
        command_error(&result, "read", &file)?;
        Ok((result.stdout, result.truncated))
    }

    pub fn write_file(
        &self,
        username: &str,
        input: &str,
        content: &str,
        cancel: Option<&AtomicBool>,
    ) -> Result<(String, usize), String> {
        if content.len() > MAX_FILE_BYTES {
            return Err("file content exceeds 1 MiB".to_string());
        }
        let file = self.host_path(username, input)?;
        let dir = file.parent().unwrap_or(Path::new(WORKSPACE));
        let result = self.exec(
            username,
            &format!(
                "mkdir -p {} && cat > {}",
                shell_quote(&dir.to_string_lossy()),
                shell_quote(&file.to_string_lossy())
            ),
            ExecOptions {
                input: Some(content),
                cancel,
                ..Default::default()
            },
        )?;
        command_error(&result, "write", &file)?;
        Ok((file.to_string_lossy().into_owned(), content.len()))
    }

    pub fn list_files(
        &self,
        username: &str,
        input: &str,
        cancel: Option<&AtomicBool>,
    ) -> Result<String, String> {
        let dir = self.host_path(username, input)?;
        let result = self.exec(
            username,
            &format!("ls -la -- {}", shell_quote(&dir.to_string_lossy())),
            ExecOptions {
                cancel,
                ..Default::default()
            },
        )?;
        command_error(&result, "list", &dir)?;
        Ok(result.stdout)
    }

    pub fn destroy(&self, username: &str) -> Result<(), String> {
        let base = self.paths(username).base;
        std::fs::remove_dir_all(base).map_err(|e| e.to_string())
    }

    pub fn stop_all(&self) {}
}

fn executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// Find the helper binary. In production it is this executable; under
/// `cargo test` the test harness is running, so the sibling `hans` binary is
/// used instead. An explicit `HANS_SANDBOX_HELPER` is authoritative: a typo
/// must fail the probe rather than silently fall back to another path.
fn resolve_helper() -> Result<PathBuf, String> {
    if let Ok(explicit) = std::env::var("HANS_SANDBOX_HELPER") {
        if !explicit.is_empty() {
            let path = crate::config::absolutize(&explicit);
            return Ok(path);
        }
    }
    if let Ok(path) = std::env::var("CARGO_BIN_EXE_hans") {
        let path = PathBuf::from(path);
        if executable(&path) {
            return Ok(path);
        }
    }
    let current =
        std::env::current_exe().map_err(|e| format!("cannot resolve the hans binary: {e}"))?;
    if current
        .file_name()
        .map(|name| name == "hans")
        .unwrap_or(false)
        && executable(&current)
    {
        return Ok(current);
    }
    let mut candidates = Vec::new();
    for ancestor in current.ancestors().skip(1).take(8) {
        candidates.push(ancestor.join("hans"));
    }
    candidates.push(PathBuf::from("/usr/local/bin/hans"));
    candidates.push(PathBuf::from("/usr/bin/hans"));
    for candidate in candidates {
        if executable(&candidate) {
            return Ok(candidate);
        }
    }
    Ok(current)
}

fn kill_group(pid: i32, child: &mut std::process::Child) {
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
    let _ = child.kill();
}

fn read_capped<R: Read>(handle: Option<R>, cap: usize) -> (Vec<u8>, bool) {
    let mut handle = match handle {
        Some(handle) => handle,
        None => return (Vec::new(), false),
    };
    let mut output = Vec::new();
    let mut buffer = [0u8; 8192];
    let mut truncated = false;
    loop {
        match handle.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                let room = cap.saturating_sub(output.len());
                if room == 0 {
                    truncated = true;
                    continue;
                }
                let take = read.min(room);
                output.extend_from_slice(&buffer[..take]);
                if take < read {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (output, truncated)
}

fn truncate_output(bytes: &[u8], max: usize) -> (String, bool) {
    if bytes.len() <= max {
        return (String::from_utf8_lossy(bytes).into_owned(), false);
    }
    let mut text = String::from_utf8_lossy(&bytes[..max]).into_owned();
    text.push_str(&format!("\n[hans: output truncated at {max} bytes]"));
    (text, true)
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn command_error(result: &ExecResult, verb: &str, path: &Path) -> Result<(), String> {
    match result.code {
        0 => Ok(()),
        _ => Err(if result.stderr.trim().is_empty() {
            format!("cannot {verb} {}", path.display())
        } else {
            result.stderr.trim().to_string()
        }),
    }
}

/// Resolve a tool path to the virtual `/workspace` namespace. Absolute paths
/// outside it and `..` escapes are rejected before any syscall.
pub fn resolve_in_workspace(input: &str) -> Result<PathBuf, String> {
    let raw = if input.is_empty() { "." } else { input };
    let mut parts: Vec<&str> = Vec::new();
    let relative = if raw.starts_with('/') {
        raw.trim_start_matches('/')
    } else {
        raw
    };
    let components: Vec<&str> = relative.split('/').collect();
    if raw.starts_with('/') {
        // Reject absolute paths that do not start with the workspace root.
        if components.first().copied() != Some("workspace") {
            return Err(format!("path escapes the sandbox workspace: {raw}"));
        }
        parts.push("workspace");
        for component in &components[1..] {
            match *component {
                "" | "." => {}
                ".." => {
                    if parts.len() <= 1 {
                        return Err(format!("path escapes the sandbox workspace: {raw}"));
                    }
                    parts.pop();
                }
                other => parts.push(other),
            }
        }
    } else {
        parts.push("workspace");
        for component in components {
            match component {
                "" | "." => {}
                ".." => {
                    if parts.len() <= 1 {
                        return Err(format!("path escapes the sandbox workspace: {raw}"));
                    }
                    parts.pop();
                }
                other => parts.push(other),
            }
        }
    }
    Ok(Path::new("/").join(parts.join("/")))
}

/// Create a real directory (never a symlink) and make it private. Opening with
/// O_NOFOLLOW closes the window where a planted symlink could redirect a
/// privileged chmod/chown to another path.
fn make_private_dir(path: &Path, uid: Option<u32>, gid: Option<u32>) -> Result<(), String> {
    std::fs::create_dir_all(path)
        .map_err(|e| format!("cannot prepare sandbox directory {}: {e}", path.display()))?;
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("path contains a NUL byte: {}", path.display()))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot prepare sandbox directory {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    let chmod = unsafe { libc::fchmod(fd, 0o700) };
    let chown = match (uid, gid) {
        (Some(uid), Some(gid)) => unsafe { libc::fchown(fd, uid, gid) },
        _ => 0,
    };
    unsafe { libc::close(fd) };
    if chmod < 0 {
        return Err(format!(
            "cannot chmod {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    if chown < 0 {
        return Err(format!(
            "cannot chown {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Recursively hand a workspace to its sandbox UID without following symlinks.
/// Children go first so a partially migrated tree never looks finished at the
/// top; `ensure` re-walks whenever the root does not yet belong to the UID.
fn chown_tree(path: &Path, uid: u32, gid: u32) {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(_) => return,
    };
    if metadata.is_dir() {
        if let Ok(entries) = std::fs::read_dir(path) {
            for entry in entries.flatten() {
                chown_tree(&entry.path(), uid, gid);
            }
        }
    }
    use std::os::unix::fs::MetadataExt;
    if metadata.uid() != uid || metadata.gid() != gid {
        if let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) {
            unsafe {
                libc::lchown(c_path.as_ptr(), uid, gid);
            }
        }
    }
}

#[cfg(test)]
#[path = "sandbox_tests.rs"]
mod tests;
