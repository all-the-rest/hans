//! Strict shared `browser` config parser (#90, reused by #91).
//!
//! The block is disabled by default. Unknown keys, wrong types and
//! out-of-range values are hard startup errors. Paths are validated whenever
//! they are specified (and are required when the browser feature is enabled):
//! `sandbox.binary` is an absolute canonical executable pinned by the
//! operator (no discovery/auto-install); `sandbox.socketDir` is an absolute
//! canonical writable directory that must not overlap dataDir, workspaces,
//! `sandbox.sharedFolders`, the database or the config file.
//!
//! Only `transport: "socket"` uses a CDP socket: it lives inside the
//! persistent per-user profile at
//! `dataDir/<username>/browser/profile/cdp.sock`. The default
//! `transport: "pipe"` uses Chromium's `--remote-debugging-pipe` on the
//! helper's stdin/stdout and creates no socket at all. `socketDir` is the
//! operator-approved base directory validated for socket artifacts and never
//! accepted from tool input.

use crate::config::{canonicalize_nearest, paths_overlap, valid_mcp_server_name};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub const DEFAULT_IDLE_TTL_SECONDS: u64 = 300;
pub const MIN_IDLE_TTL_SECONDS: u64 = 1;
pub const MAX_IDLE_TTL_SECONDS: u64 = 86_400;

pub const DEFAULT_MAX_TEXT_BYTES: usize = 32_768;
pub const MIN_MAX_TEXT_BYTES: usize = 256;
pub const MAX_MAX_TEXT_BYTES: usize = 256 * 1024;

pub const DEFAULT_MAX_CONCURRENT_PER_USER: usize = 2;
pub const MAX_MAX_CONCURRENT_PER_USER: usize = 64;
pub const DEFAULT_MAX_CONCURRENT_GLOBAL: usize = 8;
pub const MAX_MAX_CONCURRENT_GLOBAL: usize = 512;

pub const DEFAULT_SANDBOX_IDLE_TTL_SECONDS: u64 = 300;
pub const DEFAULT_SANDBOX_MAX_MEMORY_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const DEFAULT_SANDBOX_MAX_PROCESSES: u32 = 64;

/// Read-only system roots the browser helper grants via Landlock. Config
/// validation rejects `sandbox.sharedFolders`, `dataDir`, db and config paths
/// overlapping these roots when the built-in CDP browser is enabled, because
/// Landlock cannot subtract a path from a broader read-only grant.
pub const BROWSER_READONLY_ROOTS: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/lib32",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/pki",
    "/etc/fonts",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/localtime",
    "/etc/nsswitch.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/terminfo",
    "/usr/share/terminfo",
];

fn reject_readonly_root_overlap(path: &Path, label: &str) -> Result<(), String> {
    for root in BROWSER_READONLY_ROOTS {
        // `path` arrives canonicalized (nearest existing ancestor), so
        // compare against the canonical form of the root too: on macOS
        // /etc is a symlink to /private/etc and a purely lexical check
        // would let /private/etc/... slip past the /etc roots.
        let canonical_root =
            canonicalize_nearest(Path::new(root)).unwrap_or_else(|_| PathBuf::from(root));
        if paths_overlap(path, Path::new(root)) || paths_overlap(path, &canonical_root) {
            return fail(format!(
                "{label} must not overlap browser read-only system root {root}: {}",
                path.display()
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserEngine {
    Cdp,
    Mcp,
}

impl BrowserEngine {
    pub fn as_str(self) -> &'static str {
        match self {
            BrowserEngine::Cdp => "cdp",
            BrowserEngine::Mcp => "mcp",
        }
    }
}

/// How the browser gets its CDP connection. `Pipe` (default) uses Chromium's
/// `--remote-debugging-pipe` on fd 3/fd 4, which a stock Chromium/headless
/// shell supports without any wrapper. `Socket` is the legacy/operator path:
/// the pinned binary must itself listen on `$HANS_BROWSER_SOCKET` (a wrapper
/// script or a patched browser), and the server speaks RFC 6455 to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserTransport {
    Pipe,
    Socket,
}

impl BrowserTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            BrowserTransport::Pipe => "pipe",
            BrowserTransport::Socket => "socket",
        }
    }
}

/// Strict `browser.sandbox` block. `enabled` defaults to `true` so enabling
/// the browser cannot accidentally opt out of kernel confinement; a disabled
/// feature does not require `binary`/`socketDir`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserSandboxConfig {
    pub enabled: bool,
    pub transport: BrowserTransport,
    pub binary: Option<PathBuf>,
    pub socket_dir: Option<PathBuf>,
    pub idle_ttl_seconds: u64,
    pub max_memory_bytes: u64,
    pub max_processes: u32,
    pub env_allowlist: Vec<String>,
}

impl Default for BrowserSandboxConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            transport: BrowserTransport::Pipe,
            binary: None,
            socket_dir: None,
            idle_ttl_seconds: DEFAULT_SANDBOX_IDLE_TTL_SECONDS,
            max_memory_bytes: DEFAULT_SANDBOX_MAX_MEMORY_BYTES,
            max_processes: DEFAULT_SANDBOX_MAX_PROCESSES,
            env_allowlist: Vec::new(),
        }
    }
}

impl BrowserSandboxConfig {
    pub fn idle_ttl_ms(&self) -> u64 {
        self.idle_ttl_seconds.saturating_mul(1000)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserConfig {
    pub enabled: bool,
    pub engine: BrowserEngine,
    /// Required iff `engine == "mcp"` and forbidden for `"cdp"`.
    pub server: Option<String>,
    pub max_text_bytes: usize,
    pub idle_ttl_seconds: u64,
    pub max_concurrent_per_user: usize,
    pub max_concurrent_global: usize,
    pub prewarm: bool,
    /// Strict frame artifact retention/limits (#92).
    pub frames: crate::browser::frame_config::FrameConfig,
    pub sandbox: BrowserSandboxConfig,
}

impl Default for BrowserConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            engine: BrowserEngine::Cdp,
            server: None,
            max_text_bytes: DEFAULT_MAX_TEXT_BYTES,
            idle_ttl_seconds: DEFAULT_IDLE_TTL_SECONDS,
            max_concurrent_per_user: DEFAULT_MAX_CONCURRENT_PER_USER,
            max_concurrent_global: DEFAULT_MAX_CONCURRENT_GLOBAL,
            prewarm: false,
            frames: crate::browser::frame_config::FrameConfig::default(),
            sandbox: BrowserSandboxConfig::default(),
        }
    }
}

impl BrowserConfig {
    pub fn idle_ttl_ms(&self) -> u64 {
        self.idle_ttl_seconds.saturating_mul(1000)
    }

    pub fn sandbox_idle_ttl_ms(&self) -> u64 {
        self.sandbox.idle_ttl_ms()
    }
}

/// Validation context supplied by `validate_config` so path checks can use
/// the already-parsed sandbox/users/shared-folder configuration.
pub struct BrowserContext<'a> {
    pub data_dir: &'a Path,
    pub db: &'a Path,
    pub config_source: &'a Path,
    pub users: &'a [String],
    pub shared_folders: &'a [PathBuf],
    pub uid_base: u32,
}

fn fail<T>(message: impl Into<String>) -> Result<T, String> {
    Err(message.into())
}

fn parse_bool(
    object: &serde_json::Map<String, Value>,
    key: &str,
    path: &str,
    default: bool,
) -> Result<bool, String> {
    match object.get(key) {
        None => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => fail(format!("{path}.{key} must be a boolean")),
    }
}

fn parse_bounded_u64(
    object: &serde_json::Map<String, Value>,
    key: &str,
    path: &str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64, String> {
    match object.get(key) {
        None => Ok(default),
        Some(value) => match value.as_u64() {
            Some(number) if (min..=max).contains(&number) => Ok(number),
            _ => fail(format!(
                "{path}.{key} must be an integer between {min} and {max}"
            )),
        },
    }
}

fn reject_unknown_keys(
    object: &serde_json::Map<String, Value>,
    allowed: &[&str],
    path: &str,
) -> Result<(), String> {
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return fail(format!("{path}.{key} is not a known key"));
        }
    }
    Ok(())
}

/// POSIX-style environment name shape.
pub(crate) fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Why an environment variable name is forbidden in `browser.sandbox.envAllowlist`
/// (and rejected again by the helper). The match is case-insensitive and
/// deliberately conservative: all `HANS_*` names, any name ending in
/// `_KEY`/`_SECRET`/`_TOKEN`/`_PASSWORD`/`_PASSWD`/`_CREDENTIAL{,S}`, any name
/// containing those secret words, authentication-session/credential helper
/// variables (`AUTH`, `AGENT`, `COOKIE`, `SESSION`, `NETRC`, `XAUTHORITY`, ...),
/// proxy variables (`*_PROXY`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`,
/// `NO_PROXY`, `*_PROXY_USER`/`*_PROXY_PASSWORD`) and dynamic-loader or
/// interpreter-hook variables (`LD_*`, `GCONV_*`, `GLIBC_*`, `BASH_ENV`, `ENV`,
/// `PYTHON*`, `PERL5*`, `RUBY*`, `NODE_*`, `JAVA_*`, ...), because the server
/// passes allowlisted values into the still-rooted helper environment before it
/// drops privileges.
pub fn forbidden_env_name_reason(name: &str) -> Option<&'static str> {
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("HANS_") {
        return Some("HANS_* server variables are reserved and may contain secrets");
    }
    if upper.starts_with("LD_")
        || upper.starts_with("PYTHON")
        || upper.starts_with("PERL5")
        || upper.starts_with("RUBY")
        || upper.starts_with("NODE_")
        || upper.starts_with("JAVA_")
        || upper.starts_with("GCONV_")
        || upper.starts_with("GLIBC_")
        || upper.starts_with("MALLOC_")
        || upper.starts_with("BASH_FUNC_")
        || matches!(
            upper.as_str(),
            "ENV"
                | "BASH_ENV"
                | "CDPATH"
                | "SHELLOPTS"
                | "BASHOPTS"
                | "PS4"
                | "LOCPATH"
                | "NLSPATH"
                | "HOSTALIASES"
                | "RES_OPTIONS"
        )
    {
        return Some("dynamic-loader/interpreter variables are not allowed");
    }
    if [
        "_KEY",
        "_KEYS",
        "_SECRET",
        "_TOKEN",
        "_PASSWORD",
        "_PASSWD",
        "_PASS",
        "_CREDENTIAL",
        "_CREDENTIALS",
    ]
    .iter()
    .any(|suffix| upper.ends_with(suffix))
    {
        return Some("secret-like variable names are not allowed");
    }
    if [
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "TOKEN",
        "CREDENTIAL",
        "API_KEY",
        "APIKEY",
        "ACCESS_KEY",
        "PRIVATE_KEY",
        "KEYRING",
        "AUTHORITY",
        "OAUTH",
        "ASKPASS",
    ]
    .iter()
    .any(|word| upper.contains(word))
    {
        return Some("secret-like variable names are not allowed");
    }
    if upper.contains("_KEY_") {
        return Some("secret-like variable names are not allowed");
    }
    // Token-wise matches avoid rejecting harmless names such as
    // `GIT_AUTHOR_NAME` while still catching credential helpers.
    if upper
        .split('_')
        .any(|token| matches!(token, "AUTH" | "AGENT" | "COOKIE" | "SESSION" | "NETRC"))
    {
        return Some("secret-like variable names are not allowed");
    }
    if upper.contains("PROXY") {
        return Some("proxy variables are not allowed");
    }
    None
}

pub fn validate_env_name(name: &str) -> Result<(), String> {
    if !valid_env_name(name) {
        return fail(format!(
            "browser.sandbox.envAllowlist entry must match ^[A-Za-z_][A-Za-z0-9_]*$: {name}"
        ));
    }
    if let Some(reason) = forbidden_env_name_reason(name) {
        return fail(format!(
            "browser.sandbox.envAllowlist rejects {name}: {reason}"
        ));
    }
    Ok(())
}

/// Sticky/group/world-write bits that make a directory unsafe as the browser's
/// recursive read-only Landlock grant. Sticky protects entries from being
/// replaced, not from being read: a world-writable sticky directory such as
/// `/tmp` would expose every world-readable file to the browser (and to a
/// compromised renderer), so the granted directory is held to a stricter
/// policy than pure traversal ancestors.
const READ_GRANT_UNSAFE_MODE_BITS: u32 = 0o1022;

/// Whether a directory must be refused as the browser's recursive read grant.
/// `access_writable` is the post-UID-drop `access(W_OK)` answer (helper) or a
/// mode-based check (server validation).
pub(crate) fn read_grant_dir_refused(access_writable: bool, mode: u32) -> bool {
    access_writable || mode & READ_GRANT_UNSAFE_MODE_BITS != 0
}

pub fn validate_browser_binary(candidate: &Path, uid_base: u32) -> Result<PathBuf, String> {
    if !candidate.is_absolute() {
        return fail(format!(
            "browser.sandbox.binary must be an absolute canonical executable path: {}",
            candidate.display()
        ));
    }
    let canonical = std::fs::canonicalize(candidate).map_err(|error| {
        format!(
            "browser.sandbox.binary {} must exist: {error}",
            candidate.display()
        )
    })?;
    if canonical != candidate {
        return fail(format!(
            "browser.sandbox.binary must be a canonical path without symlinks: {}",
            candidate.display()
        ));
    }
    let metadata = std::fs::metadata(&canonical).map_err(|error| {
        format!(
            "cannot stat browser.sandbox.binary {}: {error}",
            canonical.display()
        )
    })?;
    if !metadata.is_file() {
        return fail(format!(
            "browser.sandbox.binary is not a file: {}",
            canonical.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.permissions().mode() & 0o111 == 0 {
            return fail(format!(
                "browser.sandbox.binary is not executable: {}",
                canonical.display()
            ));
        }
        if metadata.permissions().mode() & 0o022 != 0 {
            return fail(format!(
                "browser.sandbox.binary must not be group- or world-writable: {}",
                canonical.display()
            ));
        }
        if metadata.uid() != 0 && metadata.uid() >= uid_base {
            return fail(format!(
                "browser.sandbox.binary must not be owned by a potential sandbox UID {}: {}",
                metadata.uid(),
                canonical.display()
            ));
        }
        let mut ancestor = canonical.parent();
        let mut read_granted = true;
        while let Some(dir) = ancestor {
            let meta = std::fs::symlink_metadata(dir).map_err(|error| {
                format!(
                    "cannot inspect browser.sandbox.binary ancestor {}: {error}",
                    dir.display()
                )
            })?;
            if !meta.is_dir() {
                return fail(format!(
                    "browser.sandbox.binary ancestor is not a directory: {}",
                    dir.display()
                ));
            }
            let mode = meta.permissions().mode();
            let sticky_root_dir = !read_granted && mode & 0o1000 != 0 && meta.uid() == 0;
            if mode & 0o020 != 0 && !sticky_root_dir {
                return fail(format!(
                    "browser.sandbox.binary ancestor must not be group-writable: {}",
                    dir.display()
                ));
            }
            if mode & 0o002 != 0 && !sticky_root_dir {
                return fail(format!(
                    "browser.sandbox.binary ancestor must not be world-writable: {}",
                    dir.display()
                ));
            }
            // The helper grants this first ancestor recursively read-only:
            // sticky does not protect against reading, so /tmp-like modes are
            // refused here even though pure traversal ancestors stay exempt.
            if read_granted && read_grant_dir_refused(false, mode) {
                return fail(format!(
                    "browser.sandbox.binary directory must not be sticky or writable (it is granted recursively read-only): {}",
                    dir.display()
                ));
            }
            if meta.uid() != 0 && meta.uid() >= uid_base {
                return fail(format!(
                    "browser.sandbox.binary ancestor must not be owned by a potential sandbox UID {}: {}",
                    meta.uid(),
                    dir.display()
                ));
            }
            if dir == Path::new("/") {
                break;
            }
            read_granted = false;
            ancestor = dir.parent();
        }
    }
    Ok(canonical)
}

fn reject_binary_overlap(
    binary: &Path,
    socket_dir: Option<&Path>,
    context: &BrowserContext<'_>,
) -> Result<(), String> {
    // The helper grants the whole binary directory read/execute recursively
    // (Chromium loads icudtl.dat, *.pak and locales next to the executable),
    // so validating only the file would leave every protected path that
    // happens to live under that directory readable by the browser.
    let binary_dir = binary
        .parent()
        .ok_or_else(|| "browser.sandbox.binary has no parent directory".to_string())?;
    if binary_dir == Path::new("/") {
        return fail(
            "browser.sandbox.binary must not live directly in / (its whole directory is granted read-only)",
        );
    }
    let data_dir = canonicalize_nearest(context.data_dir)?;
    let mut guarded: Vec<(&str, PathBuf)> = vec![
        ("sandbox.dataDir", data_dir.clone()),
        ("db", canonicalize_nearest(context.db)?),
        ("config file", canonicalize_nearest(context.config_source)?),
    ];
    if let Some(socket_dir) = socket_dir {
        guarded.push(("browser.sandbox.socketDir", socket_dir.to_path_buf()));
    }
    for folder in context.shared_folders {
        guarded.push(("sandbox.sharedFolders", folder.clone()));
    }
    for username in context.users {
        let workspace = canonicalize_nearest(&data_dir.join(username).join("workspace"))?;
        guarded.push(("a user workspace", workspace));
    }
    for (label, guarded_path) in guarded {
        if paths_overlap(binary, &guarded_path) {
            return fail(format!(
                "browser.sandbox.binary must not overlap {label}: {}",
                binary.display()
            ));
        }
        // Fixed text without the path: the directory is what Landlock grants.
        if guarded_path.starts_with(binary_dir) {
            return fail(format!(
                "browser.sandbox.binary directory must not contain {label}"
            ));
        }
    }
    Ok(())
}

pub fn validate_socket_dir(
    candidate: &Path,
    context: &BrowserContext<'_>,
) -> Result<PathBuf, String> {
    if !candidate.is_absolute() {
        return fail(format!(
            "browser.sandbox.socketDir must be an absolute path: {}",
            candidate.display()
        ));
    }
    let canonical = std::fs::canonicalize(candidate).map_err(|error| {
        format!(
            "browser.sandbox.socketDir {} must exist: {error}",
            candidate.display()
        )
    })?;
    if canonical != candidate {
        return fail(format!(
            "browser.sandbox.socketDir must be a canonical path without symlinks: {}",
            candidate.display()
        ));
    }
    if !canonical.is_dir() {
        return fail(format!(
            "browser.sandbox.socketDir is not a directory: {}",
            canonical.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::metadata(&canonical).map_err(|error| {
            format!(
                "cannot stat browser.sandbox.socketDir {}: {error}",
                canonical.display()
            )
        })?;
        if metadata.permissions().mode() & 0o002 != 0 {
            return fail(format!(
                "browser.sandbox.socketDir must not be world-writable: {}",
                canonical.display()
            ));
        }
        let c_path = std::ffi::CString::new(canonical.as_os_str().as_bytes())
            .map_err(|_| "browser.sandbox.socketDir contains a NUL byte".to_string())?;
        if unsafe { libc::access(c_path.as_ptr(), libc::W_OK) } != 0 {
            return fail(format!(
                "browser.sandbox.socketDir must be writable by this process: {}",
                canonical.display()
            ));
        }
    }
    for (label, guarded) in [
        ("sandbox.dataDir", canonicalize_nearest(context.data_dir)?),
        ("db", canonicalize_nearest(context.db)?),
        ("config file", canonicalize_nearest(context.config_source)?),
    ] {
        if paths_overlap(&canonical, &guarded) {
            return fail(format!(
                "browser.sandbox.socketDir must not overlap {label}: {}",
                canonical.display()
            ));
        }
    }
    for folder in context.shared_folders {
        if paths_overlap(&canonical, folder) {
            return fail(format!(
                "browser.sandbox.socketDir must not overlap sandbox.sharedFolders: {}",
                canonical.display()
            ));
        }
    }
    for username in context.users {
        let workspace = canonicalize_nearest(&context.data_dir.join(username).join("workspace"))?;
        if paths_overlap(&canonical, &workspace) {
            return fail(format!(
                "browser.sandbox.socketDir must not overlap user {username} workspace: {}",
                canonical.display()
            ));
        }
    }
    Ok(canonical)
}

/// `needs_local_sandbox` is true only for the built-in `cdp` engine: the
/// external `mcp` backend runs in an operator process and needs no local
/// browser binary or socket directory (#88 inside the shared schema).
fn parse_sandbox(
    value: Option<&Value>,
    needs_local_sandbox: bool,
    context: &BrowserContext<'_>,
) -> Result<BrowserSandboxConfig, String> {
    let mut sandbox = BrowserSandboxConfig::default();
    let Some(value) = value else {
        if needs_local_sandbox {
            return fail(
                "browser.sandbox is required when browser.enabled is true (fail closed: no unsandboxed browser mode)",
            );
        }
        return Ok(sandbox);
    };
    let object = value
        .as_object()
        .ok_or_else(|| "browser.sandbox must be an object".to_string())?;
    reject_unknown_keys(
        object,
        &[
            "enabled",
            "transport",
            "binary",
            "socketDir",
            "idleTTL",
            "maxMemory",
            "maxProcesses",
            "envAllowlist",
        ],
        "browser.sandbox",
    )?;
    sandbox.enabled = parse_bool(object, "enabled", "browser.sandbox", true)?;
    if needs_local_sandbox && !sandbox.enabled {
        return fail(
            "browser.enabled requires browser.sandbox.enabled=true: an unsandboxed browser process is never allowed",
        );
    }
    sandbox.transport = match object.get("transport") {
        None => BrowserTransport::Pipe,
        Some(Value::String(text)) => match text.as_str() {
            "pipe" => BrowserTransport::Pipe,
            "socket" => BrowserTransport::Socket,
            _ => return fail("browser.sandbox.transport must be \"pipe\" or \"socket\""),
        },
        Some(_) => return fail("browser.sandbox.transport must be \"pipe\" or \"socket\""),
    };

    let binary = match object.get("binary") {
        None => None,
        Some(Value::String(text)) if !text.is_empty() && !text.contains('\0') => {
            Some(PathBuf::from(text))
        }
        _ => {
            return fail(
                "browser.sandbox.binary must be an absolute canonical executable path string",
            )
        }
    };
    let socket_dir = match object.get("socketDir") {
        None => None,
        Some(Value::String(text)) if !text.is_empty() && !text.contains('\0') => {
            Some(PathBuf::from(text))
        }
        _ => {
            return fail(
                "browser.sandbox.socketDir must be an absolute canonical directory path string",
            )
        }
    };
    if needs_local_sandbox && binary.is_none() {
        return fail("browser.sandbox.binary is required when browser.enabled is true");
    }
    if needs_local_sandbox && socket_dir.is_none() {
        return fail("browser.sandbox.socketDir is required when browser.enabled is true");
    }
    sandbox.binary = match binary {
        Some(path) => Some(validate_browser_binary(&path, context.uid_base)?),
        None => None,
    };
    sandbox.socket_dir = match socket_dir {
        Some(path) => Some(validate_socket_dir(&path, context)?),
        None => None,
    };

    let idle = parse_bounded_u64(
        object,
        "idleTTL",
        "browser.sandbox",
        DEFAULT_SANDBOX_IDLE_TTL_SECONDS,
        MIN_IDLE_TTL_SECONDS,
        MAX_IDLE_TTL_SECONDS,
    )?;
    sandbox.idle_ttl_seconds = idle;

    let max_memory = parse_bounded_u64(
        object,
        "maxMemory",
        "browser.sandbox",
        DEFAULT_SANDBOX_MAX_MEMORY_BYTES,
        1,
        u64::MAX,
    )?;
    sandbox.max_memory_bytes = max_memory;

    let max_processes = parse_bounded_u64(
        object,
        "maxProcesses",
        "browser.sandbox",
        u64::from(DEFAULT_SANDBOX_MAX_PROCESSES),
        1,
        u64::from(u32::MAX),
    )?;
    sandbox.max_processes = max_processes as u32;

    let allowlist = match object.get("envAllowlist") {
        None => Vec::new(),
        Some(Value::Array(items)) => {
            let mut names: Vec<String> = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                let Some(name) = item.as_str() else {
                    return fail(format!(
                        "browser.sandbox.envAllowlist[{index}] must be a string"
                    ));
                };
                if !valid_env_name(name) {
                    return fail(format!(
                        "browser.sandbox.envAllowlist[{index}] must match ^[A-Za-z_][A-Za-z0-9_]*$: {name}"
                    ));
                }
                if let Some(reason) = forbidden_env_name_reason(name) {
                    return fail(format!(
                        "browser.sandbox.envAllowlist[{index}] rejects {name}: {reason}"
                    ));
                }
                if names.iter().any(|seen| seen == name) {
                    return fail(format!(
                        "browser.sandbox.envAllowlist[{index}] duplicates {name}"
                    ));
                }
                names.push(name.to_string());
            }
            names
        }
        Some(_) => return fail("browser.sandbox.envAllowlist must be an array of env names"),
    };
    sandbox.env_allowlist = allowlist;
    Ok(sandbox)
}

/// Parse the strict top-level `browser` object (absent = disabled defaults).
pub fn parse_config(
    value: Option<&Value>,
    context: &BrowserContext<'_>,
) -> Result<BrowserConfig, String> {
    let mut config = BrowserConfig::default();
    let Some(value) = value else {
        return Ok(config);
    };
    let object = value
        .as_object()
        .ok_or_else(|| "browser must be an object".to_string())?;
    reject_unknown_keys(
        object,
        &[
            "enabled",
            "engine",
            "server",
            "maxTextBytes",
            "idleTTL",
            "maxConcurrentPerUser",
            "maxConcurrentGlobal",
            "prewarm",
            "frameTtlSeconds",
            "frameMaxBytes",
            "frameMaxWidth",
            "frameFps",
            "frameMaxPerSession",
            "frameMaxBytesPerSession",
            "sandbox",
        ],
        "browser",
    )?;
    config.enabled = parse_bool(object, "enabled", "browser", false)?;
    config.engine = match object.get("engine") {
        None => BrowserEngine::Cdp,
        Some(Value::String(text)) => match text.as_str() {
            "cdp" => BrowserEngine::Cdp,
            "mcp" => BrowserEngine::Mcp,
            _ => return fail("browser.engine must be \"cdp\" or \"mcp\""),
        },
        Some(_) => return fail("browser.engine must be \"cdp\" or \"mcp\""),
    };
    config.server = match object.get("server") {
        None => None,
        Some(Value::String(text)) => {
            if !valid_mcp_server_name(text) {
                return fail(format!(
                    "browser.server must name a configured MCP server (got {text:?})"
                ));
            }
            Some(text.clone())
        }
        Some(_) => return fail("browser.server must be a string naming an MCP server"),
    };
    match (config.engine, &config.server) {
        (BrowserEngine::Mcp, None) => {
            return fail("browser.server is required when browser.engine is \"mcp\"")
        }
        (BrowserEngine::Cdp, Some(_)) => {
            return fail("browser.server is only allowed when browser.engine is \"mcp\"")
        }
        _ => {}
    }

    let max_text = parse_bounded_u64(
        object,
        "maxTextBytes",
        "browser",
        DEFAULT_MAX_TEXT_BYTES as u64,
        MIN_MAX_TEXT_BYTES as u64,
        MAX_MAX_TEXT_BYTES as u64,
    )?;
    config.max_text_bytes = max_text as usize;
    config.idle_ttl_seconds = parse_bounded_u64(
        object,
        "idleTTL",
        "browser",
        DEFAULT_IDLE_TTL_SECONDS,
        MIN_IDLE_TTL_SECONDS,
        MAX_IDLE_TTL_SECONDS,
    )?;
    config.max_concurrent_per_user = parse_bounded_u64(
        object,
        "maxConcurrentPerUser",
        "browser",
        DEFAULT_MAX_CONCURRENT_PER_USER as u64,
        1,
        MAX_MAX_CONCURRENT_PER_USER as u64,
    )? as usize;
    config.max_concurrent_global = parse_bounded_u64(
        object,
        "maxConcurrentGlobal",
        "browser",
        DEFAULT_MAX_CONCURRENT_GLOBAL as u64,
        1,
        MAX_MAX_CONCURRENT_GLOBAL as u64,
    )? as usize;
    config.prewarm = parse_bool(object, "prewarm", "browser", false)?;
    config.frames = crate::browser::frame_config::parse(object)?;
    let needs_local_sandbox = config.enabled && config.engine == BrowserEngine::Cdp;
    config.sandbox = parse_sandbox(object.get("sandbox"), needs_local_sandbox, context)?;
    if let Some(binary) = &config.sandbox.binary {
        reject_binary_overlap(binary, config.sandbox.socket_dir.as_deref(), context)?;
    }
    if config.enabled && config.engine == BrowserEngine::Cdp {
        // The sandboxed browser gets read-only Landlock access to system
        // runtime roots; Landlock cannot subtract exceptions, so any operator
        // path under those roots would leak into the browser. Refuse it.
        for folder in context.shared_folders {
            reject_readonly_root_overlap(folder, "sandbox.sharedFolders entry")?;
        }
        reject_readonly_root_overlap(&canonicalize_nearest(context.data_dir)?, "sandbox.dataDir")?;
        reject_readonly_root_overlap(&canonicalize_nearest(context.db)?, "db")?;
        reject_readonly_root_overlap(&canonicalize_nearest(context.config_source)?, "config file")?;
    }
    Ok(config)
}

#[cfg(test)]
#[path = "config_browser_tests.rs"]
mod tests;
