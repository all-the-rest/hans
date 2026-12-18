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
//! The browser profile's CDP socket itself lives inside the persistent
//! per-user profile at `dataDir/<username>/browser/profile/cdp.sock`;
//! `socketDir` is the operator-approved base directory validated for future
//! socket artifacts and never accepted from tool input.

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
        if paths_overlap(path, Path::new(root)) {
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

/// Strict `browser.sandbox` block. `enabled` defaults to `true` so enabling
/// the browser cannot accidentally opt out of kernel confinement; a disabled
/// feature does not require `binary`/`socketDir`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserSandboxConfig {
    pub enabled: bool,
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
            let sticky_root_dir = mode & 0o1000 != 0 && meta.uid() == 0;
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
    let data_dir = canonicalize_nearest(context.data_dir)?;
    let mut guarded: Vec<(&str, PathBuf)> = vec![("sandbox.dataDir", data_dir.clone())];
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
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    fn temp_base(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hans-browser-config-{name}-{}-{}-{}",
            std::process::id(),
            crate::db::now_ms(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct Fixture {
        dir: PathBuf,
        binary: PathBuf,
        socket_dir: PathBuf,
        data_dir: PathBuf,
        db: PathBuf,
        config: PathBuf,
        users: Vec<String>,
        shared_folders: Vec<PathBuf>,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let dir = temp_base(name);
            let binary = dir.join("fake-browser");
            std::fs::write(&binary, "#!/bin/sh\nsleep 30\n").unwrap();
            std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
            let socket_dir = dir.join("run");
            let data_dir = dir.join("sandboxes");
            for path in [&socket_dir, &data_dir] {
                std::fs::create_dir_all(path).unwrap();
            }
            std::fs::set_permissions(&socket_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let db = dir.join("hans.db");
            let config = dir.join("hans.json");
            Self {
                dir,
                binary,
                socket_dir,
                data_dir,
                db,
                config,
                users: vec!["alice".to_string(), "bob".to_string()],
                shared_folders: Vec::new(),
            }
        }

        fn context(&self) -> BrowserContext<'_> {
            BrowserContext {
                data_dir: &self.data_dir,
                db: &self.db,
                config_source: &self.config,
                users: &self.users,
                shared_folders: &self.shared_folders,
                uid_base: 20000,
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn absent_block_defaults_disabled_and_enabled_block_validates() {
        let fixture = Fixture::new("defaults");
        let config = parse_config(None, &fixture.context()).unwrap();
        assert_eq!(config, BrowserConfig::default());
        assert!(!config.enabled);
        assert_eq!(config.engine, BrowserEngine::Cdp);
        assert_eq!(config.max_text_bytes, 32_768);
        assert_eq!(config.idle_ttl_seconds, 300);
        assert_eq!(config.max_concurrent_per_user, 2);
        assert_eq!(config.max_concurrent_global, 8);
        assert!(!config.prewarm);
        assert!(config.sandbox.enabled);
        assert_eq!(config.sandbox.idle_ttl_seconds, 300);
        assert!(config.sandbox.binary.is_none());
        assert!(config.sandbox.socket_dir.is_none());
        assert!(config.sandbox.env_allowlist.is_empty());

        // Disabled browser accepts an empty object without requiring paths.
        let config = parse_config(Some(&json!({})), &fixture.context()).unwrap();
        assert!(!config.enabled);

        let value = json!({
            "enabled": true,
            "engine": "cdp",
            "maxTextBytes": 65536,
            "idleTTL": 60,
            "maxConcurrentPerUser": 1,
            "maxConcurrentGlobal": 4,
            "prewarm": true,
            "sandbox": {
                "enabled": true,
                "binary": fixture.binary,
                "socketDir": fixture.socket_dir,
                "idleTTL": 45,
                "maxMemory": 268435456,
                "maxProcesses": 16,
                "envAllowlist": ["LANG", "TZ", "CUSTOM_SAFE"]
            }
        });
        let config = parse_config(Some(&value), &fixture.context()).unwrap();
        assert!(config.enabled);
        assert_eq!(config.max_text_bytes, 65536);
        assert_eq!(config.idle_ttl_seconds, 60);
        assert_eq!(config.max_concurrent_per_user, 1);
        assert_eq!(config.max_concurrent_global, 4);
        assert!(config.prewarm);
        assert_eq!(config.sandbox.idle_ttl_seconds, 45);
        assert_eq!(config.sandbox.max_memory_bytes, 268_435_456);
        assert_eq!(config.sandbox.max_processes, 16);
        assert_eq!(
            config.sandbox.env_allowlist,
            vec![
                "LANG".to_string(),
                "TZ".to_string(),
                "CUSTOM_SAFE".to_string()
            ]
        );
    }

    #[test]
    fn strict_unknown_keys_and_wrong_types_always_fail() {
        let fixture = Fixture::new("strict");
        for bad in [
            json!(null),
            json!([]),
            json!("browser"),
            json!({"unknown": true}),
            json!({"enabled": "yes"}),
            json!({"enabled": null}),
            json!({"engine": "webkit"}),
            json!({"engine": 1}),
            json!({"server": "mcp"}),
            json!({"server": 3}),
            json!({"engine": "mcp"}),
            json!({"engine": "mcp", "server": "bad name"}),
            json!({"maxTextBytes": 0}),
            json!({"maxTextBytes": 255}),
            json!({"maxTextBytes": 256 * 1024 + 1}),
            json!({"maxTextBytes": "32768"}),
            json!({"maxTextBytes": 32768.0}),
            json!({"idleTTL": 0}),
            json!({"idleTTL": 86401}),
            json!({"idleTTL": -1}),
            json!({"maxConcurrentPerUser": 0}),
            json!({"maxConcurrentPerUser": 65}),
            json!({"maxConcurrentGlobal": 0}),
            json!({"maxConcurrentGlobal": 513}),
            json!({"prewarm": "yes"}),
            json!({"frameTtlSeconds": 0}),
            json!({"frameTtlSeconds": 86401}),
            json!({"frameMaxBytes": 0}),
            json!({"frameMaxBytes": 262145}),
            json!({"frameMaxWidth": 1281}),
            json!({"frameFps": 0}),
            json!({"frameFps": 31}),
            json!({"frameMaxPerSession": 0}),
            json!({"frameMaxBytesPerSession": 1}),
            json!({"sandbox": []}),
            json!({"sandbox": {"bogus": true}}),
            json!({"sandbox": {"enabled": "yes"}}),
            json!({"sandbox": {"idleTTL": 0}}),
            json!({"sandbox": {"maxMemory": 0}}),
            json!({"sandbox": {"maxProcesses": 0}}),
            json!({"sandbox": {"maxProcesses": "64"}}),
            json!({"sandbox": {"binary": 3}}),
            json!({"sandbox": {"binary": ""}}),
            json!({"sandbox": {"socketDir": true}}),
            json!({"sandbox": {"envAllowlist": "PATH"}}),
            json!({"sandbox": {"envAllowlist": [3]}}),
            json!({"sandbox": {"envAllowlist": ["PATH", "PATH"]}}),
            json!({"sandbox": {"envAllowlist": ["1BAD"]}}),
            json!({"sandbox": {"envAllowlist": ["BAD-NAME"]}}),
            json!({"sandbox": {"envAllowlist": ["BAD NAME"]}}),
        ] {
            assert!(
                parse_config(Some(&bad), &fixture.context()).is_err(),
                "must reject {bad}"
            );
        }
    }

    #[test]
    fn frame_limits_are_strict_and_bounded() {
        let fixture = Fixture::new("frame-limits");
        let value = json!({
            "frameTtlSeconds": 120,
            "frameMaxBytes": 65536,
            "frameMaxWidth": 640,
            "frameFps": 2,
            "frameMaxPerSession": 8,
            "frameMaxBytesPerSession": 1048576
        });
        let config = parse_config(Some(&value), &fixture.context()).unwrap();
        assert_eq!(config.frames.ttl_seconds, 120);
        assert_eq!(config.frames.max_bytes, 65536);
        assert_eq!(config.frames.max_width, 640);
        assert_eq!(config.frames.fps, 2);
        assert_eq!(config.frames.max_per_session, 8);
        assert_eq!(config.frames.max_bytes_per_session, 1_048_576);
    }

    #[test]
    fn engine_server_pairing_is_strict() {
        let fixture = Fixture::new("engine");
        let context = fixture.context();
        let base = json!({
            "enabled": true,
            "sandbox": {
                "binary": fixture.binary,
                "socketDir": fixture.socket_dir
            }
        });
        let mut mcp = base.clone();
        mcp["engine"] = json!("mcp");
        mcp["server"] = json!("browser-mcp");
        let parsed = parse_config(Some(&mcp), &context).unwrap();
        assert_eq!(parsed.engine, BrowserEngine::Mcp);
        assert_eq!(parsed.server.as_deref(), Some("browser-mcp"));

        let mut cdp_with_server = base.clone();
        cdp_with_server["server"] = json!("x");
        assert!(parse_config(Some(&cdp_with_server), &context).is_err());

        let mut mcp_without_server = base;
        mcp_without_server["engine"] = json!("mcp");
        assert!(parse_config(Some(&mcp_without_server), &context).is_err());
    }

    #[test]
    fn enabled_browser_requires_sandbox_binary_and_socket_dir() {
        let fixture = Fixture::new("required");
        let context = fixture.context();
        assert!(parse_config(Some(&json!({"enabled": true})), &context).is_err());
        assert!(parse_config(
            Some(&json!({"enabled": true, "sandbox": {"enabled": true}})),
            &context
        )
        .is_err());
        assert!(parse_config(
            Some(&json!({"enabled": true, "sandbox": {"enabled": false}})),
            &context
        )
        .is_err());
        assert!(parse_config(
            Some(&json!({
                "enabled": true,
                "sandbox": {"binary": fixture.binary}
            })),
            &context
        )
        .is_err());
        assert!(parse_config(
            Some(&json!({
                "enabled": true,
                "sandbox": {"socketDir": fixture.socket_dir}
            })),
            &context
        )
        .is_err());
        // Disabled browser still validates explicitly specified paths.
        assert!(parse_config(
            Some(&json!({"sandbox": {"binary": "/does/not/exist"}})),
            &context
        )
        .is_err());
    }

    #[test]
    fn cdp_rejects_shared_and_operator_paths_under_readonly_system_roots() {
        let fixture = Fixture::new("readonly-roots");
        let value = json!({
            "enabled": true,
            "engine": "cdp",
            "sandbox": {
                "binary": fixture.binary.clone(),
                "socketDir": fixture.socket_dir.clone()
            }
        });
        let shared = vec![PathBuf::from("/usr/local/share")];
        let context = BrowserContext {
            data_dir: &fixture.data_dir,
            db: &fixture.db,
            config_source: &fixture.config,
            users: &fixture.users,
            shared_folders: &shared,
            uid_base: 20000,
        };
        let error = parse_config(Some(&value), &context).unwrap_err();
        assert!(error.contains("read-only system root"), "{error}");
        // Disabled or external-MCP browsers do not use the local Landlock
        // roots, so the same folder is accepted there.
        let disabled = json!({
            "enabled": false,
            "sandbox": {
                "binary": fixture.binary.clone(),
                "socketDir": fixture.socket_dir.clone()
            }
        });
        assert!(parse_config(Some(&disabled), &context).is_ok());

        for (data_dir, db, config_source) in [
            (
                PathBuf::from("/usr/local/hans-data"),
                fixture.db.clone(),
                fixture.config.clone(),
            ),
            (
                fixture.data_dir.clone(),
                PathBuf::from("/usr/local/hans.db"),
                fixture.config.clone(),
            ),
            (
                fixture.data_dir.clone(),
                fixture.db.clone(),
                PathBuf::from("/etc/fonts/hans.json"),
            ),
        ] {
            let context = BrowserContext {
                data_dir: &data_dir,
                db: &db,
                config_source: &config_source,
                users: &fixture.users,
                shared_folders: &[],
                uid_base: 20000,
            };
            let error = parse_config(Some(&value), &context).unwrap_err();
            assert!(error.contains("read-only system root"), "{error}");
        }
    }

    #[test]
    fn binary_validation_rejects_relative_missing_symlink_directory_and_nonexec() {
        let fixture = Fixture::new("binary");
        let context = fixture.context();
        let link = fixture.dir.join("link-browser");
        std::os::unix::fs::symlink(&fixture.binary, &link).unwrap();
        let non_exec = fixture.dir.join("non-exec");
        std::fs::write(&non_exec, "x").unwrap();
        std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o644)).unwrap();
        let dir_as_binary = fixture.dir.join("dir-as-binary");
        std::fs::create_dir_all(&dir_as_binary).unwrap();
        for bad in [
            PathBuf::from("relative/browser"),
            fixture.dir.join("missing"),
            link,
            non_exec,
            dir_as_binary,
            fixture.dir.clone(),
        ] {
            let value = json!({"sandbox": {"binary": bad}});
            assert!(
                parse_config(Some(&value), &context).is_err(),
                "must reject binary {bad:?}"
            );
        }
        assert!(parse_config(
            Some(&json!({"sandbox": {"binary": fixture.binary}})),
            &context
        )
        .is_ok());
    }

    #[test]
    fn binary_validation_rejects_writable_paths_and_sandbox_overlaps() {
        let mut fixture = Fixture::new("binary-writable");
        let value = json!({"sandbox": {"binary": fixture.binary}});
        assert!(parse_config(Some(&value), &fixture.context()).is_ok());

        std::fs::set_permissions(&fixture.binary, std::fs::Permissions::from_mode(0o775)).unwrap();
        let error = parse_config(Some(&value), &fixture.context()).unwrap_err();
        assert!(error.contains("group- or world-writable"), "{error}");
        std::fs::set_permissions(&fixture.binary, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(parse_config(Some(&value), &fixture.context()).is_err());
        std::fs::set_permissions(&fixture.binary, std::fs::Permissions::from_mode(0o755)).unwrap();

        let bin_dir = fixture.dir.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let nested = bin_dir.join("browser");
        std::fs::write(&nested, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        let nested_value = json!({"sandbox": {"binary": nested}});
        let error = parse_config(Some(&nested_value), &fixture.context()).unwrap_err();
        assert!(
            error.contains("ancestor must not be group-writable"),
            "{error}"
        );
        std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(parse_config(Some(&nested_value), &fixture.context()).is_ok());

        fixture.shared_folders = vec![fixture.dir.clone()];
        let error = parse_config(Some(&value), &fixture.context()).unwrap_err();
        assert!(error.contains("overlap sandbox.sharedFolders"), "{error}");
        fixture.shared_folders.clear();

        let original_data = fixture.data_dir.clone();
        fixture.data_dir = fixture.dir.clone();
        let error = parse_config(Some(&value), &fixture.context()).unwrap_err();
        assert!(error.contains("overlap sandbox.dataDir"), "{error}");
        fixture.data_dir = original_data;

        let original_binary = fixture.binary.clone();
        let run_binary = fixture.socket_dir.join("browser-in-run");
        std::fs::write(&run_binary, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&run_binary, std::fs::Permissions::from_mode(0o755)).unwrap();
        fixture.binary = run_binary.clone();
        let run_value = json!({"sandbox": {"binary": run_binary, "socketDir": fixture.socket_dir}});
        let error = parse_config(Some(&run_value), &fixture.context()).unwrap_err();
        assert!(
            error.contains("overlap browser.sandbox.socketDir"),
            "{error}"
        );

        let workspace = fixture.data_dir.join("alice").join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let workspace_binary = workspace.join("browser-in-workspace");
        std::fs::write(&workspace_binary, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&workspace_binary, std::fs::Permissions::from_mode(0o755))
            .unwrap();
        fixture.binary = workspace_binary.clone();
        let ws_value = json!({"sandbox": {"binary": workspace_binary}});
        let error = parse_config(Some(&ws_value), &fixture.context()).unwrap_err();
        assert!(error.contains("overlap"), "{error}");
        fixture.binary = original_binary;

        use std::os::unix::fs::MetadataExt;
        let owner = std::fs::metadata(&fixture.binary).unwrap().uid();
        if owner != 0 {
            let mut context = fixture.context();
            context.uid_base = owner;
            let error = parse_config(Some(&value), &context).unwrap_err();
            assert!(error.contains("potential sandbox UID"), "{error}");
        }
    }

    #[test]
    fn socket_dir_validation_rejects_relative_missing_symlink_file_world_writable_and_overlaps() {
        let mut fixture = Fixture::new("socket");
        let link = fixture.dir.join("run-link");
        std::os::unix::fs::symlink(&fixture.socket_dir, &link).unwrap();
        let world = fixture.dir.join("world");
        std::fs::create_dir_all(&world).unwrap();
        std::fs::set_permissions(&world, std::fs::Permissions::from_mode(0o777)).unwrap();
        let file = fixture.dir.join("not-a-dir");
        std::fs::write(&file, "x").unwrap();
        for bad in [
            PathBuf::from("relative/run"),
            fixture.dir.join("missing-run"),
            link,
            file,
            world,
            fixture.data_dir.clone(),
            fixture.dir.clone(),
        ] {
            let value = json!({"sandbox": {"socketDir": bad}});
            assert!(
                parse_config(Some(&value), &fixture.context()).is_err(),
                "must reject socketDir {bad:?}"
            );
        }

        // Overlap with db, config, shared folder, dataDir and a workspace.
        let value = json!({"sandbox": {"socketDir": fixture.socket_dir}});
        fixture.db = fixture.socket_dir.join("hans.db");
        assert!(
            parse_config(Some(&value), &fixture.context()).is_err(),
            "db"
        );
        fixture.db = fixture.dir.join("hans.db");

        fixture.config = fixture.socket_dir.join("hans.json");
        assert!(
            parse_config(Some(&value), &fixture.context()).is_err(),
            "config"
        );
        fixture.config = fixture.dir.join("hans.json");

        fixture.shared_folders = vec![fixture.socket_dir.clone()];
        assert!(
            parse_config(Some(&value), &fixture.context()).is_err(),
            "shared"
        );
        fixture.shared_folders.clear();

        fixture.data_dir = fixture.socket_dir.join("data");
        assert!(
            parse_config(Some(&value), &fixture.context()).is_err(),
            "dataDir"
        );
        fixture.data_dir = fixture.dir.join("sandboxes");

        // Workspace overlap without dataDir overlap is hard to construct with
        // the normal layout, so verify the helper directly.
        let workspace = fixture.socket_dir.join("workspace");
        assert!(paths_overlap(&fixture.socket_dir, &workspace));
    }

    #[test]
    fn env_allowlist_rejects_secret_and_proxy_names() {
        let fixture = Fixture::new("env");
        let context = fixture.context();
        for bad in [
            "HANS_SECRET",
            "HANS_API_KEY",
            "HANS_ENCRYPTION_KEY",
            "HANS_PROVIDER",
            "OPENAI_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "MY_SECRET",
            "SERVICE_TOKEN",
            "DB_PASSWORD",
            "GITHUB_TOKEN",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "NO_PROXY",
            "CUSTOM_PROXY",
            "PROXY_URL",
            "DB_PASS",
            "GITHUB_TOKEN",
            "APIKEY",
            "SSH_AUTH_SOCK",
            "XAUTHORITY",
            "GPG_AGENT_INFO",
            "DOCKER_AUTH_CONFIG",
            "SESSION_COOKIE",
            "AWS_ACCESS_KEY_ID",
            "LD_PRELOAD",
            "LD_AUDIT",
            "LD_LIBRARY_PATH",
            "GCONV_PATH",
            "GLIBC_TUNABLES",
            "BASH_ENV",
            "ENV",
            "PYTHONSTARTUP",
            "NODE_OPTIONS",
            "PERL5OPT",
            "RUBYOPT",
            "JAVA_TOOL_OPTIONS",
        ] {
            let value = json!({"sandbox": {"envAllowlist": [bad]}});
            assert!(
                parse_config(Some(&value), &context).is_err(),
                "must reject secret-like env {bad}"
            );
        }
        let value =
            json!({"sandbox": {"envAllowlist": ["TZ", "LANG", "NO_COLOR", "GIT_AUTHOR_NAME"]}});
        assert!(parse_config(Some(&value), &context).is_ok());
    }
}
