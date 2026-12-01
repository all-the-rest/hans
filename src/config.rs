use crate::sso::IpNet;
use serde_json::Value;
use std::collections::BTreeMap;
use std::env;
use std::path::{Component, Path, PathBuf};

/// Filesystem roots that must never be handed to sandboxed commands.
const FORBIDDEN_SHARED_ROOTS: &[&str] = &["/", "/proc", "/sys", "/dev", "/etc", "/root", "/home"];
use ui_blocks::apps::AppBundle;

pub const DEFAULT_DB: &str = "/var/lib/hans/hans.db";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxRuntime {
    Auto,
    Landlock,
    Local,
}

impl SandboxRuntime {
    pub fn as_str(self) -> &'static str {
        match self {
            SandboxRuntime::Auto => "auto",
            SandboxRuntime::Landlock => "landlock",
            SandboxRuntime::Local => "local",
        }
    }
}

#[derive(Clone, Debug)]
pub struct User {
    pub username: String,
    pub password_hash: String,
    pub role: String,
}

#[derive(Clone, Debug)]
pub struct SandboxConfig {
    pub runtime: SandboxRuntime,
    pub data_dir: PathBuf,
    pub uid_base: u32,
    pub command_timeout_ms: u64,
    pub max_output_bytes: usize,
    pub code_timeout_ms: u64,
    pub code_max_output_bytes: usize,
    pub code_max_heap_bytes: u64,
    /// Optional cgroup v2 root. When set, every user gets `<root>/hans-<uid>`
    /// with the configured limits (requires a writable delegated subtree and a
    /// root supervisor).
    pub cgroup_root: Option<PathBuf>,
    pub cgroup_memory_max_bytes: Option<u64>,
    pub cgroup_pids_max: Option<u32>,
    /// Allow outbound TCP from sandboxed commands. Default off; see the
    /// residual-risk notes in docs/architecture.md before enabling.
    pub allow_network: bool,
    /// Explicit folders shared by *all* sandbox users. Empty by default.
    /// Every folder here is readable AND writable by every user; there is no
    /// per-user or per-content policy. See docs/privacy.md before setting.
    pub shared_folders: Vec<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct ProviderConfig {
    pub kind: String,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    pub model: Option<String>,
    pub temperature: f64,
    pub max_tokens: Option<u64>,
    pub timeout_ms: u64,
    pub script: Vec<Value>,
    /// Typed System One questions; only accepted for `system-one`/`jev`.
    pub questions: Option<Value>,
}

#[derive(Clone, Debug)]
pub struct AgentConfig {
    pub max_steps: u32,
    pub history_messages: u32,
    /// How deep `task` may nest. 0 disables subagents, 1 allows one level.
    pub max_subagent_depth: u32,
    /// Mirror of `web.appBundles` for the tool dispatcher: `Agent::new`
    /// receives `AgentConfig`, not the whole `Config`. Empty means fail closed.
    pub app_bundles: Vec<AppBundle>,
}

#[derive(Clone, Debug)]
pub struct EncryptionConfig {
    pub key: Option<String>,
    pub required: bool,
}

#[derive(Clone, Debug)]
pub struct LimitsConfig {
    pub login_per_minute: u32,
    pub messages_per_minute: u32,
    pub tool_calls_per_minute: u32,
}

#[derive(Clone, Debug)]
pub struct SsoConfig {
    pub mode: String,
    pub header: String,
    pub trusted_proxies: Vec<IpNet>,
    pub allow_basic: bool,
}

#[derive(Clone, Debug)]
pub struct UpdateConfig {
    pub enabled: bool,
    pub repository: String,
    pub api_base: String,
    pub public_key: Option<String>,
}

#[derive(Clone, Debug)]
pub struct McpServerConfig {
    pub name: String,
    /// Stdio transport: executable to spawn.
    pub command: Option<String>,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    /// HTTP transport: JSON-RPC endpoint (response may be JSON or SSE).
    pub url: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct McpConfig {
    pub servers: Vec<McpServerConfig>,
    /// Agent id -> MCP server names. No entry means no MCP tools for that agent.
    pub agents: BTreeMap<String, Vec<String>>,
    pub timeout_ms: u64,
}

/// Per-session sharing gate. Both booleans default to false, and `allowed_users`
/// is empty by default: sharing is inert until an operator opts in explicitly.
#[derive(Clone, Debug)]
pub struct SharingConfig {
    pub enabled: bool,
    pub allow_public: bool,
    pub allowed_users: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct WebConfig {
    /// Exact browser origins allowed to call the API cross-origin (e.g. the
    /// origin serving the optional Rune web client). Empty disables CORS.
    pub cors_origins: Vec<String>,
    /// Admin-vetted bundles the `app_bundle` tool may publish. Empty disables
    /// the tool; there is never an implicit or model-chosen URL.
    pub app_bundles: Vec<AppBundle>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub secret: String,
    pub host: String,
    pub port: u16,
    pub db: PathBuf,
    pub users: Vec<User>,
    pub sandbox: SandboxConfig,
    pub provider: ProviderConfig,
    pub agent: AgentConfig,
    pub encryption: EncryptionConfig,
    pub limits: LimitsConfig,
    pub sso: SsoConfig,
    pub update: UpdateConfig,
    pub mcp: McpConfig,
    pub web: WebConfig,
    pub sharing: SharingConfig,
    pub source: String,
}

impl Config {
    pub fn user(&self, username: &str) -> Option<&User> {
        self.users.iter().find(|user| user.username == username)
    }

    /// The single gate for naming a share target. Self-shares are rejected here
    /// too; request handlers still reject them before touching the database.
    pub fn can_share_with(&self, owner: &str, target: &str) -> bool {
        self.sharing.enabled
            && owner != target
            && self.user(target).is_some()
            && self.sharing.allowed_users.iter().any(|name| name == target)
    }
}

fn fail<T>(message: impl Into<String>) -> Result<T, String> {
    Err(message.into())
}

fn env_string(name: &str) -> Option<String> {
    env::var(name).ok()
}

/// Lexically resolve a path against the process working directory, like
/// `path.resolve` in the v0.1 implementation (no symlink resolution).
pub fn absolutize(input: &str) -> PathBuf {
    let path = Path::new(input);
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut out = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

/// Two paths overlap when either is the other or an ancestor of the other.
/// All inputs must already be canonical (or canonicalized as far as possible).
fn paths_overlap(left: &Path, right: &Path) -> bool {
    left.starts_with(right) || right.starts_with(left)
}

/// Canonicalize `path` as far as it exists. Missing trailing components are
/// appended lexically, so a not-yet-created dataDir can still be compared
/// safely against an existing shared folder.
fn canonicalize_nearest(path: &Path) -> Result<PathBuf, String> {
    let mut probe = path;
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if probe.as_os_str().is_empty() {
            probe = Path::new(".");
        }
        if let Ok(canonical) = std::fs::canonicalize(probe) {
            let mut result = canonical;
            for component in missing.iter().rev() {
                result.push(component);
            }
            return Ok(result);
        }
        let Some(name) = probe.file_name() else {
            return Err(format!(
                "cannot resolve path for overlap check: {}",
                path.display()
            ));
        };
        missing.push(name.to_os_string());
        probe = probe.parent().unwrap_or_else(|| Path::new("/"));
    }
}

/// Validate one operator-configured shared folder. The same check runs when the
/// config is loaded and again in the helper before a Landlock rule is added:
/// any error is a hard failure, never a silent downgrade to "allowed".
pub fn validate_shared_folder(
    candidate: &Path,
    data_dir: &Path,
    db: &Path,
    config_file: &Path,
) -> Result<PathBuf, String> {
    if !candidate.is_absolute() {
        return fail(format!(
            "sandbox.sharedFolders entry must be absolute: {}",
            candidate.display()
        ));
    }
    let canonical = std::fs::canonicalize(candidate).map_err(|error| {
        format!(
            "sandbox.sharedFolders entry {} must exist and be readable: {error}",
            candidate.display()
        )
    })?;
    if canonical != candidate {
        return fail(format!(
            "sandbox.sharedFolders entry must be a canonical path without symlinks: {}",
            candidate.display()
        ));
    }
    if !canonical.is_dir() {
        return fail(format!(
            "sandbox.sharedFolders entry is not a directory: {}",
            candidate.display()
        ));
    }
    if FORBIDDEN_SHARED_ROOTS
        .iter()
        .any(|root| canonical == Path::new(root))
    {
        return fail(format!(
            "sandbox.sharedFolders must not include a system root: {}",
            canonical.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = std::fs::metadata(&canonical)
            .map_err(|error| format!("cannot stat shared folder {}: {error}", canonical.display()))?
            .mode();
        if mode & 0o002 != 0 {
            return fail(format!(
                "sandbox.sharedFolders entry must not be world-writable: {}",
                canonical.display()
            ));
        }
    }
    for (label, guarded) in [
        ("dataDir", canonicalize_nearest(data_dir)?),
        ("db", canonicalize_nearest(db)?),
        ("config file", canonicalize_nearest(config_file)?),
    ] {
        if paths_overlap(&canonical, &guarded) {
            return fail(format!(
                "sandbox.sharedFolders entry must not overlap {label}: {}",
                canonical.display()
            ));
        }
    }
    Ok(canonical)
}

/// Validate a whole list, rejecting duplicate or mutually overlapping entries.
pub fn validate_shared_folders(
    folders: &[PathBuf],
    data_dir: &Path,
    db: &Path,
    config_file: &Path,
) -> Result<Vec<PathBuf>, String> {
    let mut validated: Vec<PathBuf> = Vec::with_capacity(folders.len());
    for candidate in folders {
        let path = validate_shared_folder(candidate, data_dir, db, config_file)?;
        if validated.iter().any(|seen| paths_overlap(seen, &path)) {
            return fail(format!(
                "sandbox.sharedFolders entries must not overlap each other: {}",
                path.display()
            ));
        }
        validated.push(path);
    }
    Ok(validated)
}

fn valid_username(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn parse_user(value: &Value, index: usize) -> Result<User, String> {
    let object = value
        .as_object()
        .ok_or_else(|| format!("users[{index}] must be an object"))?;
    let username = object
        .get("username")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("users[{index}].username must be a string"))?;
    if !valid_username(username) {
        return fail(format!(
            "users[{index}].username must match ^[A-Za-z0-9][A-Za-z0-9_.-]{{0,63}}$"
        ));
    }
    let password_hash = object
        .get("passwordHash")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            format!(
                "users[{index}].passwordHash is missing or not a scrypt hash (use \"hans hash <password>\")"
            )
        })?;
    if !password_hash.starts_with("scrypt$") {
        return fail(format!(
            "users[{index}].passwordHash is missing or not a scrypt hash (use \"hans hash <password>\")"
        ));
    }
    let role = object
        .get("role")
        .and_then(Value::as_str)
        .unwrap_or("user")
        .to_string();
    if role != "user" && role != "admin" {
        return fail(format!("users[{index}].role must be \"user\" or \"admin\""));
    }
    Ok(User {
        username: username.to_string(),
        password_hash: password_hash.to_string(),
        role,
    })
}

fn number(value: Option<&Value>) -> Option<f64> {
    value.and_then(Value::as_f64)
}

fn integer(value: Option<&Value>) -> Option<i64> {
    value.and_then(Value::as_i64)
}

pub fn validate_config(input: &Value, source: &str) -> Result<Config, String> {
    let root = input
        .as_object()
        .ok_or_else(|| format!("{source}: config must be a JSON object"))?;

    let secret = env_string("HANS_SECRET")
        .or_else(|| {
            root.get("secret")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default();
    if secret.chars().count() < 16 {
        return fail("config.secret must be a string with at least 16 characters");
    }

    let users_value = root
        .get("users")
        .and_then(Value::as_array)
        .filter(|users| !users.is_empty())
        .ok_or_else(|| "config.users must not be empty".to_string())?;
    let mut users = Vec::with_capacity(users_value.len());
    for (index, value) in users_value.iter().enumerate() {
        users.push(parse_user(value, index)?);
    }
    let mut seen = std::collections::HashSet::new();
    for user in &users {
        if !seen.insert(user.username.clone()) {
            return fail(format!("duplicate username: {}", user.username));
        }
    }
    if !users.iter().any(|user| user.role == "admin") {
        users[0].role = "admin".to_string();
    }

    // Strict shapes: an absent key is fail-closed, but a present key with the
    // wrong type is a hard error. Targets must be configured users named in
    // the allowlist, so a typo cannot silently widen a grant.
    let sharing_input = root.get("sharing").and_then(Value::as_object);
    let sharing_bool = |key: &str| -> Result<bool, String> {
        match sharing_input.and_then(|s| s.get(key)) {
            None => Ok(false),
            Some(Value::Bool(value)) => Ok(*value),
            Some(_) => fail(format!("sharing.{key} must be a boolean")),
        }
    };
    let sharing_enabled = sharing_bool("enabled")?;
    let allow_public = sharing_bool("allowPublic")?;
    if allow_public && !sharing_enabled {
        return fail("sharing.allowPublic requires sharing.enabled");
    }
    let allowed_users = match sharing_input.and_then(|s| s.get("allowedUsers")) {
        None => Vec::new(),
        Some(Value::Array(values)) => {
            let mut names = Vec::with_capacity(values.len());
            for (index, value) in values.iter().enumerate() {
                let name = value
                    .as_str()
                    .ok_or_else(|| format!("sharing.allowedUsers[{index}] must be a string"))?;
                if !users.iter().any(|user| user.username == name) {
                    return fail(format!(
                        "sharing.allowedUsers[{index}] names unknown user: {name}"
                    ));
                }
                if names.iter().any(|seen| seen == name) {
                    return fail(format!("sharing.allowedUsers[{index}] duplicates {name}"));
                }
                names.push(name.to_string());
            }
            names
        }
        Some(_) => return fail("sharing.allowedUsers must be an array of usernames"),
    };

    let port = match env_string("HANS_PORT") {
        Some(text) => text
            .parse::<i64>()
            .map_err(|_| "config.port must be a valid TCP port".to_string())?,
        None => integer(root.get("port")).unwrap_or(8787),
    };
    if !(1..=65535).contains(&port) {
        return fail("config.port must be a valid TCP port");
    }

    let host = env_string("HANS_HOST")
        .or_else(|| root.get("host").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_else(|| "127.0.0.1".to_string());
    if host.is_empty() {
        return fail("config.host must be a non-empty string");
    }

    let db_text = env_string("HANS_DB")
        .or_else(|| root.get("db").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_else(|| DEFAULT_DB.to_string());
    let db = absolutize(&db_text);

    let sandbox_input = root.get("sandbox").and_then(Value::as_object);
    let runtime_text = env_string("HANS_SANDBOX_RUNTIME")
        .or_else(|| {
            sandbox_input
                .and_then(|s| s.get("runtime"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| "auto".to_string());
    let runtime = match runtime_text.as_str() {
        "auto" => SandboxRuntime::Auto,
        "landlock" => SandboxRuntime::Landlock,
        "local" => SandboxRuntime::Local,
        _ => return fail("sandbox.runtime must be \"auto\", \"landlock\" or \"local\""),
    };

    let data_dir_text = sandbox_input
        .and_then(|s| s.get("dataDir"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| {
            db.parent()
                .unwrap_or_else(|| Path::new("."))
                .join("sandboxes")
                .to_string_lossy()
                .into_owned()
        });
    let data_dir = absolutize(&data_dir_text);

    let uid_base = integer(sandbox_input.and_then(|s| s.get("uidBase"))).unwrap_or(20000);
    if uid_base < 1000 || uid_base > u32::MAX as i64 - 1_000_000 {
        return fail("sandbox.uidBase must be an integer >= 1000");
    }
    let command_timeout_ms =
        integer(sandbox_input.and_then(|s| s.get("commandTimeoutMs"))).unwrap_or(120_000);
    if command_timeout_ms < 1000 {
        return fail("sandbox.commandTimeoutMs must be >= 1000");
    }
    let max_output_bytes =
        integer(sandbox_input.and_then(|s| s.get("maxOutputBytes"))).unwrap_or(64 * 1024);
    if max_output_bytes < 1024 {
        return fail("sandbox.maxOutputBytes must be >= 1024");
    }
    let code_timeout_ms =
        integer(sandbox_input.and_then(|s| s.get("codeTimeoutMs"))).unwrap_or(30_000);
    if code_timeout_ms < 1000 {
        return fail("sandbox.codeTimeoutMs must be >= 1000");
    }
    let code_max_output_bytes =
        integer(sandbox_input.and_then(|s| s.get("codeMaxOutputBytes"))).unwrap_or(256 * 1024);
    if code_max_output_bytes < 1024 {
        return fail("sandbox.codeMaxOutputBytes must be >= 1024");
    }
    let code_max_heap_bytes =
        integer(sandbox_input.and_then(|s| s.get("codeMaxHeapBytes"))).unwrap_or(128 * 1024 * 1024);
    if code_max_heap_bytes < 1024 * 1024 {
        return fail("sandbox.codeMaxHeapBytes must be >= 1 MiB");
    }

    let cgroup_root = sandbox_input
        .and_then(|s| s.get("cgroupRoot"))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(absolutize);
    let cgroup_memory_max_bytes =
        integer(sandbox_input.and_then(|s| s.get("cgroupMemoryMaxBytes")))
            .filter(|value| *value > 0)
            .map(|value| value as u64);
    let cgroup_pids_max = integer(sandbox_input.and_then(|s| s.get("cgroupPidsMax")))
        .filter(|value| *value > 0)
        .map(|value| value as u32);
    if cgroup_root.is_none() && (cgroup_memory_max_bytes.is_some() || cgroup_pids_max.is_some()) {
        return fail(
            "sandbox.cgroupRoot is required when cgroupMemoryMaxBytes or cgroupPidsMax is set",
        );
    }
    let allow_network = match sandbox_input.and_then(|s| s.get("allowNetwork")) {
        Some(Value::Bool(value)) => *value,
        Some(_) => return fail("sandbox.allowNetwork must be a boolean"),
        None => false,
    };

    // Strict shape: a missing key means "no shared folders", but a present key
    // must be an array of canonical absolute strings. Never coerce or skip bad
    // entries — a typo here must not silently become a wider grant.
    let shared_folders = match sandbox_input.and_then(|s| s.get("sharedFolders")) {
        None => Vec::new(),
        Some(Value::Array(values)) => {
            let mut folders = Vec::with_capacity(values.len());
            for (index, value) in values.iter().enumerate() {
                let text = value
                    .as_str()
                    .ok_or_else(|| format!("sandbox.sharedFolders[{index}] must be a string"))?;
                let lexical_ok = !text.is_empty()
                    && text.starts_with('/')
                    && !text.contains("..")
                    && !text.chars().any(|c| {
                        matches!(
                            c,
                            '*' | '?' | '[' | ']' | '$' | '{' | '}' | '~' | '`' | '\\' | '\0'
                        )
                    });
                if !lexical_ok {
                    return fail(format!(
                        "sandbox.sharedFolders[{index}] must be a canonical absolute path without traversal, glob or variable characters: {text}"
                    ));
                }
                folders.push(PathBuf::from(text));
            }
            validate_shared_folders(&folders, &data_dir, &db, Path::new(source))?
        }
        Some(_) => return fail("sandbox.sharedFolders must be an array of absolute paths"),
    };

    if db == data_dir || db.starts_with(&data_dir) {
        return fail("config.db must not be inside sandbox.dataDir — sandboxed commands must not reach the database");
    }

    let provider_input = root.get("provider").and_then(Value::as_object);
    let kind = env_string("HANS_PROVIDER")
        .or_else(|| {
            provider_input
                .and_then(|p| p.get("type"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| "none".to_string());
    if !matches!(
        kind.as_str(),
        "none" | "openai" | "fake" | "anthropic" | "system-one" | "jev"
    ) {
        return fail("provider.type must be \"none\", \"openai\", \"anthropic\", \"system-one\", \"jev\" or \"fake\"");
    }
    let base_url = env_string("HANS_PROVIDER_BASE_URL").or_else(|| {
        provider_input
            .and_then(|p| p.get("baseUrl"))
            .and_then(Value::as_str)
            .map(str::to_string)
    });
    let api_key = env_string("HANS_API_KEY").or_else(|| {
        provider_input
            .and_then(|p| p.get("apiKey"))
            .and_then(Value::as_str)
            .map(str::to_string)
    });
    let model = env_string("HANS_PROVIDER_MODEL").or_else(|| {
        provider_input
            .and_then(|p| p.get("model"))
            .and_then(Value::as_str)
            .map(str::to_string)
    });
    if matches!(kind.as_str(), "openai" | "anthropic" | "system-one" | "jev") {
        let url = base_url.as_deref().unwrap_or("");
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return fail("provider.baseUrl must be an http(s) URL");
        }
        if model.as_deref().unwrap_or("").is_empty() {
            return fail("provider.model is required");
        }
        if api_key.as_deref().unwrap_or("").is_empty() {
            return fail("provider.apiKey is required (or set HANS_API_KEY)");
        }
    }
    let questions = provider_input
        .and_then(|provider| provider.get("questions"))
        .filter(|value| !value.is_null())
        .cloned();
    if let Some(questions) = &questions {
        if !questions.is_object() {
            return fail("provider.questions must be a JSON object");
        }
        if !matches!(kind.as_str(), "system-one" | "jev") {
            return fail("provider.questions is only supported for \"system-one\"/\"jev\"");
        }
    }
    let temperature = number(provider_input.and_then(|p| p.get("temperature"))).unwrap_or(0.2);
    if !temperature.is_finite() {
        return fail("provider.temperature must be a finite number");
    }
    let max_tokens = integer(provider_input.and_then(|p| p.get("maxTokens")))
        .filter(|value| *value > 0)
        .map(|value| value as u64);
    let provider_timeout_ms =
        integer(provider_input.and_then(|p| p.get("timeoutMs"))).unwrap_or(120_000);
    if provider_timeout_ms < 1000 {
        return fail("provider.timeoutMs must be >= 1000");
    }
    let script = provider_input
        .and_then(|p| p.get("script"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let agent_input = root.get("agent").and_then(Value::as_object);
    let max_steps = integer(agent_input.and_then(|a| a.get("maxSteps"))).unwrap_or(16);
    if max_steps < 1 {
        return fail("agent.maxSteps must be >= 1");
    }
    let history_messages =
        integer(agent_input.and_then(|a| a.get("historyMessages"))).unwrap_or(40);
    if history_messages < 2 {
        return fail("agent.historyMessages must be >= 2");
    }
    let max_subagent_depth =
        integer(agent_input.and_then(|a| a.get("maxSubagentDepth"))).unwrap_or(2);
    if !(0..=8).contains(&max_subagent_depth) {
        return fail("agent.maxSubagentDepth must be between 0 and 8");
    }

    let encryption_input = root.get("encryption").and_then(Value::as_object);
    let encryption_key = env_string("HANS_ENCRYPTION_KEY").or_else(|| {
        encryption_input
            .and_then(|e| e.get("key"))
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .map(str::to_string)
    });
    if let Some(key) = &encryption_key {
        crate::crypto::decode_key(key)?;
    }
    let encryption_required = encryption_input
        .and_then(|e| e.get("required"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let limits_input = root.get("limits").and_then(Value::as_object);
    let limit = |name: &str, default: i64| -> Result<i64, String> {
        let value = integer(limits_input.and_then(|l| l.get(name))).unwrap_or(default);
        if !(0..=1_000_000).contains(&value) {
            return fail(format!("limits.{name} must be between 0 and 1000000"));
        }
        Ok(value)
    };
    let limits = LimitsConfig {
        login_per_minute: limit("loginPerMinute", 10)? as u32,
        messages_per_minute: limit("messagesPerMinute", 60)? as u32,
        tool_calls_per_minute: limit("toolCallsPerMinute", 240)? as u32,
    };

    let sso_input = root.get("sso").and_then(Value::as_object);
    let sso_mode = sso_input
        .and_then(|s| s.get("mode"))
        .and_then(Value::as_str)
        .unwrap_or("off")
        .to_string();
    if !matches!(sso_mode.as_str(), "off" | "header") {
        return fail("sso.mode must be \"off\" or \"header\"");
    }
    let sso_header = sso_input
        .and_then(|s| s.get("header"))
        .and_then(Value::as_str)
        .unwrap_or("X-Forwarded-User")
        .to_string();
    if sso_header.is_empty()
        || !sso_header
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return fail("sso.header must be a valid HTTP header name");
    }
    let mut trusted_proxies = Vec::new();
    if let Some(values) = sso_input
        .and_then(|s| s.get("trustedProxies"))
        .and_then(Value::as_array)
    {
        for value in values {
            let text = value
                .as_str()
                .ok_or_else(|| "sso.trustedProxies must be strings".to_string())?;
            trusted_proxies.push(IpNet::parse(text)?);
        }
    }
    if sso_mode == "header" && trusted_proxies.is_empty() {
        return fail("sso.trustedProxies must not be empty when sso.mode is \"header\"");
    }
    let allow_basic = sso_input
        .and_then(|s| s.get("allowBasicAuth"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let update_input = root.get("update").and_then(Value::as_object);
    let update_enabled = update_input
        .and_then(|u| u.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let repository = update_input
        .and_then(|u| u.get("repository"))
        .and_then(Value::as_str)
        .unwrap_or("all-the-rest/hans")
        .to_string();
    let mut parts = repository.split('/');
    let owner = parts.next().unwrap_or("");
    let name = parts.next().unwrap_or("");
    if owner.is_empty()
        || name.is_empty()
        || parts.next().is_some()
        || owner.chars().any(char::is_whitespace)
    {
        return fail("update.repository must look like \"owner/name\"");
    }
    let api_base = update_input
        .and_then(|u| u.get("apiBase"))
        .and_then(Value::as_str)
        .unwrap_or("https://api.github.com")
        .trim_end_matches('/')
        .to_string();
    if !(api_base.starts_with("https://") || api_base.starts_with("http://")) {
        return fail("update.apiBase must be an http(s) URL");
    }
    let public_key = update_input
        .and_then(|u| u.get("publicKey"))
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(str::to_string);
    if let Some(key) = &public_key {
        crate::update::validate_public_key(key)?;
    }

    let mcp_input = root.get("mcp").and_then(Value::as_object);
    let mcp_timeout_ms = integer(mcp_input.and_then(|m| m.get("timeoutMs"))).unwrap_or(30_000);
    if !(1000..=600_000).contains(&mcp_timeout_ms) {
        return fail("mcp.timeoutMs must be between 1000 and 600000");
    }
    let mut servers = Vec::new();
    for entry in mcp_input
        .and_then(|m| m.get("servers"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            return fail("mcp server needs a name");
        };
        if name.is_empty()
            || name.contains("__")
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return fail(format!(
                "invalid MCP server name: {name} (double underscore is reserved)"
            ));
        }
        if servers
            .iter()
            .any(|server: &McpServerConfig| server.name == name)
        {
            return fail(format!("duplicate MCP server: {name}"));
        }
        let command = entry
            .get("command")
            .and_then(Value::as_str)
            .map(str::to_string);
        let url = entry.get("url").and_then(Value::as_str).map(str::to_string);
        match (&command, &url) {
            (Some(_), None) | (None, Some(_)) => {}
            _ => {
                return fail(format!(
                    "mcp server {name} needs exactly one of command or url"
                ))
            }
        }
        if command
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return fail(format!("mcp server {name} has an empty command"));
        }
        if let Some(url) = &url {
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return fail(format!("mcp server {name} url must be http(s)"));
            }
        }
        let args = entry
            .get("args")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|arg| arg.as_str().map(str::to_string))
            .collect();
        let mut env = BTreeMap::new();
        for (key, value) in entry
            .get("env")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            let Some(value) = value.as_str() else {
                return fail(format!("mcp server {name} env {key} must be a string"));
            };
            env.insert(key.clone(), value.to_string());
        }
        servers.push(McpServerConfig {
            name: name.to_string(),
            command,
            args,
            env,
            url,
        });
    }
    let mut mcp_agents = BTreeMap::new();
    for (agent, value) in mcp_input
        .and_then(|m| m.get("agents"))
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if !crate::agents::is_valid(agent) {
            return fail(format!("mcp.agents refers to unknown agent: {agent}"));
        }
        let Some(list) = value.as_array() else {
            return fail(format!("mcp.agents.{agent} must be an array"));
        };
        let mut allowed = Vec::new();
        for entry in list {
            let Some(server) = entry.as_str() else {
                return fail(format!("mcp.agents.{agent} must contain server names"));
            };
            if !servers.iter().any(|configured| configured.name == server) {
                return fail(format!(
                    "mcp.agents.{agent} refers to unknown server: {server}"
                ));
            }
            allowed.push(server.to_string());
        }
        mcp_agents.insert(agent.clone(), allowed);
    }
    let mcp = McpConfig {
        servers,
        agents: mcp_agents,
        timeout_ms: mcp_timeout_ms as u64,
    };

    let web_input = root.get("web").and_then(Value::as_object);
    let app_bundles: Vec<AppBundle> = match web_input.and_then(|web| web.get("appBundles")) {
        Some(value) => serde_json::from_value(value.clone()).map_err(|error| {
            format!("web.appBundles must be a list of {{src,version,sha256}}: {error}")
        })?,
        None => Vec::new(),
    };
    for bundle in &app_bundles {
        bundle
            .validate()
            .map_err(|error| format!("web.appBundles: {error}"))?;
    }

    let cors_origins = web_input
        .and_then(|web| web.get("corsOrigins"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect::<Vec<_>>();
    for origin in &cors_origins {
        let valid = (origin.starts_with("http://") || origin.starts_with("https://"))
            && !origin.contains('*')
            && !origin.chars().any(char::is_whitespace)
            && origin
                .trim_start_matches("http://")
                .trim_start_matches("https://")
                .chars()
                .all(|c| c != '/' && c != '?' && c != '#');
        if !valid {
            return fail(format!(
                "web.corsOrigins entry must be an exact http(s) origin: {origin}"
            ));
        }
    }
    let web = WebConfig {
        cors_origins,
        app_bundles: app_bundles.clone(),
    };

    Ok(Config {
        secret,
        host,
        port: port as u16,
        db,
        users,
        sandbox: SandboxConfig {
            runtime,
            data_dir,
            uid_base: uid_base as u32,
            command_timeout_ms: command_timeout_ms as u64,
            max_output_bytes: max_output_bytes as usize,
            code_timeout_ms: code_timeout_ms as u64,
            code_max_output_bytes: code_max_output_bytes as usize,
            code_max_heap_bytes: code_max_heap_bytes as u64,
            cgroup_root,
            cgroup_memory_max_bytes,
            cgroup_pids_max,
            allow_network,
            shared_folders,
        },
        provider: ProviderConfig {
            kind,
            base_url,
            api_key,
            model,
            temperature,
            max_tokens,
            timeout_ms: provider_timeout_ms as u64,
            script,
            questions,
        },
        agent: AgentConfig {
            max_steps: max_steps as u32,
            history_messages: history_messages as u32,
            max_subagent_depth: max_subagent_depth as u32,
            app_bundles,
        },
        encryption: EncryptionConfig {
            key: encryption_key,
            required: encryption_required,
        },
        limits,
        sso: SsoConfig {
            mode: sso_mode,
            header: sso_header,
            trusted_proxies,
            allow_basic,
        },
        update: UpdateConfig {
            enabled: update_enabled,
            repository,
            api_base,
            public_key,
        },
        mcp,
        web,
        sharing: SharingConfig {
            enabled: sharing_enabled,
            allow_public,
            allowed_users,
        },
        source: source.to_string(),
    })
}

pub fn load_config(path: &Path) -> Result<Config, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read config {}: {error}", path.display()))?;
    let parsed: Value = serde_json::from_str(&raw)
        .map_err(|error| format!("invalid JSON in {}: {error}", path.display()))?;
    validate_config(&parsed, &path.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_config() -> Value {
        serde_json::json!({
            "secret": "0123456789abcdef",
            "db": "/srv/hans/hans.db",
            "users": [{"username": "admin", "passwordHash": "scrypt$16384$abc$def"}],
            "sandbox": {"dataDir": "/srv/hans/sandboxes"}
        })
    }

    #[test]
    fn new_sections_have_safe_defaults() {
        let config = validate_config(&base_config(), "test").unwrap();
        assert_eq!(config.encryption.key, None);
        assert_eq!(config.limits.login_per_minute, 10);
        assert_eq!(config.limits.messages_per_minute, 60);
        assert_eq!(config.limits.tool_calls_per_minute, 240);
        assert_eq!(config.sso.mode, "off");
        assert!(!config.sso.allow_basic);
        assert_eq!(config.update.repository, "all-the-rest/hans");
        assert!(config.update.enabled);
        assert!(config.sandbox.cgroup_root.is_none());
        assert!(!config.sandbox.allow_network);
        assert!(config.mcp.servers.is_empty());
        assert!(config.mcp.agents.is_empty());
        assert_eq!(config.mcp.timeout_ms, 30_000);
    }

    #[test]
    fn sharing_defaults_and_gate_fail_closed() {
        let config = validate_config(&base_config(), "test").unwrap();
        assert!(!config.sharing.enabled);
        assert!(!config.sharing.allow_public);
        assert!(config.sharing.allowed_users.is_empty());
        let mut value = base_config();
        value["sharing"] = serde_json::json!({"allowPublic": true});
        assert!(validate_config(&value, "test").is_err());
        value["sharing"] = serde_json::json!({"enabled": true, "allowedUsers": ["bob"]});
        assert!(validate_config(&value, "test").is_err(), "unknown user");
        value["users"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "username": "bob", "passwordHash": "scrypt$16384$abc$def"
            }));
        let config = validate_config(&value, "test").unwrap();
        assert!(config.can_share_with("admin", "bob"));
        assert!(!config.can_share_with("bob", "admin"));
        assert!(!config.can_share_with("admin", "ghost"));
    }

    #[test]
    fn sharing_rejects_bad_types_and_duplicate_targets() {
        let mut value = base_config();
        for key in ["enabled", "allowPublic", "allowedUsers"] {
            value["sharing"][key] = serde_json::json!("yes");
            assert!(validate_config(&value, "test").is_err(), "{key}");
        }
        value["sharing"] = serde_json::json!({"enabled": true, "allowedUsers": ["admin", "admin"]});
        assert!(validate_config(&value, "test").is_err(), "duplicate");
        value["sharing"]["allowedUsers"] = serde_json::json!([3]);
        assert!(validate_config(&value, "test").is_err(), "non-string");
        value["sharing"]["allowedUsers"] = serde_json::json!(null);
        assert!(validate_config(&value, "test").is_err(), "null");
    }

    #[test]
    fn sandbox_allow_network_is_opt_in_and_strict() {
        let mut value = base_config();
        value["sandbox"]["allowNetwork"] = serde_json::json!(true);
        let config = validate_config(&value, "test").unwrap();
        assert!(config.sandbox.allow_network);

        value["sandbox"]["allowNetwork"] = serde_json::json!("yes");
        let error = validate_config(&value, "test").unwrap_err();
        assert!(
            error.contains("sandbox.allowNetwork must be a boolean"),
            "{error}"
        );

        value["sandbox"]["allowNetwork"] = serde_json::json!(null);
        assert!(validate_config(&value, "test").is_err());
    }

    #[test]
    fn validates_mcp_servers_and_allowlists() {
        let mut value = base_config();
        value["mcp"] = serde_json::json!({
            "servers": [{"name": "echo", "command": "hans", "args": ["mcp-echo"]}],
            "agents": {"general": ["echo"]}
        });
        let config = validate_config(&value, "test").unwrap();
        assert_eq!(config.mcp.servers[0].name, "echo");
        assert_eq!(config.mcp.servers[0].args, vec!["mcp-echo".to_string()]);
        assert_eq!(config.mcp.agents["general"], vec!["echo".to_string()]);

        value["mcp"] = serde_json::json!({
            "servers": [{"name": "remote", "url": "http://127.0.0.1:9000/mcp"}]
        });
        let config = validate_config(&value, "test").unwrap();
        assert_eq!(
            config.mcp.servers[0].url.as_deref(),
            Some("http://127.0.0.1:9000/mcp")
        );

        value["mcp"] = serde_json::json!({
            "servers": [{"name": "both", "command": "x", "url": "http://x"}]
        });
        assert!(
            validate_config(&value, "test").is_err(),
            "one transport only"
        );

        value["mcp"] = serde_json::json!({
            "servers": [{"name": "bad name", "command": "x"}]
        });
        assert!(validate_config(&value, "test").is_err(), "invalid name");

        value["mcp"] = serde_json::json!({
            "servers": [{"name": "a__b", "command": "x"}]
        });
        assert!(
            validate_config(&value, "test").is_err(),
            "reserved separator"
        );

        value["mcp"] = serde_json::json!({
            "servers": [{"name": "echo", "command": " "}]
        });
        assert!(validate_config(&value, "test").is_err(), "empty command");

        value["mcp"] = serde_json::json!({
            "servers": [{"name": "echo", "command": "hans"}],
            "agents": {"plan": ["missing"]}
        });
        assert!(validate_config(&value, "test").is_err(), "unknown server");

        value["mcp"] = serde_json::json!({
            "servers": [{"name": "echo", "command": "hans"}],
            "agents": {"root": []}
        });
        assert!(validate_config(&value, "test").is_err(), "unknown agent");
    }

    #[test]
    fn validates_web_cors_origins() {
        let mut value = base_config();
        value["web"] = serde_json::json!({"corsOrigins": ["http://localhost:8790"]});
        let config = validate_config(&value, "test").unwrap();
        assert_eq!(config.web.cors_origins, vec!["http://localhost:8790"]);

        value["web"] = serde_json::json!({"corsOrigins": ["*"]});
        assert!(validate_config(&value, "test").is_err(), "no wildcard");
        value["web"] = serde_json::json!({"corsOrigins": ["http://x/y"]});
        assert!(validate_config(&value, "test").is_err(), "origin only");
    }

    #[test]
    fn web_app_bundles_default_empty_and_fail_closed() {
        let config = validate_config(&base_config(), "test").unwrap();
        assert!(config.web.app_bundles.is_empty());
        assert!(config.agent.app_bundles.is_empty());

        let hash = "a".repeat(64);
        let mut value = base_config();
        value["web"] = serde_json::json!({"appBundles": [
            {"src": "https://example.test/app.js", "version": "v1.2.3", "sha256": hash}
        ]});
        let config = validate_config(&value, "test").unwrap();
        assert_eq!(config.web.app_bundles.len(), 1);
        assert_eq!(config.agent.app_bundles, config.web.app_bundles);

        for bad in [
            serde_json::json!([{"src": "http://example.test/app.js", "version": "v1", "sha256": hash}]),
            serde_json::json!([{"src": "ftp://example.test/app.js", "version": "v1", "sha256": hash}]),
            serde_json::json!([{"src": "https://example.test/app.js", "version": "", "sha256": hash}]),
            serde_json::json!([{"src": "https://example.test/app.js", "version": "v1", "sha256": "A".repeat(64)}]),
            serde_json::json!([{"src": "https://example.test/app.js", "version": "v1", "sha256": "xyz"}]),
            serde_json::json!([{"src": "https://example.test/app.js", "version": "v1"}]),
        ] {
            value["web"]["appBundles"] = bad;
            assert!(validate_config(&value, "test").is_err());
        }
    }

    #[test]
    fn validates_new_sections() {
        let mut value = base_config();
        value["encryption"] = serde_json::json!({"key": "short"});
        assert!(validate_config(&value, "test").is_err());

        let mut value = base_config();
        value["limits"] = serde_json::json!({"loginPerMinute": -1});
        assert!(validate_config(&value, "test").is_err());

        let mut value = base_config();
        value["sso"] = serde_json::json!({"mode": "header"});
        assert!(
            validate_config(&value, "test").is_err(),
            "trustedProxies required"
        );
        value["sso"] = serde_json::json!({
            "mode": "header",
            "header": "X-Forwarded-User",
            "trustedProxies": ["127.0.0.1/32", "fd00::/8"]
        });
        let config = validate_config(&value, "test").unwrap();
        assert_eq!(config.sso.trusted_proxies.len(), 2);
        value["sso"] = serde_json::json!({"mode": "header", "trustedProxies": ["10.0.0.0/33"]});
        assert!(validate_config(&value, "test").is_err());

        let mut value = base_config();
        value["update"] = serde_json::json!({"repository": "not a repo"});
        assert!(validate_config(&value, "test").is_err());
        value["update"] = serde_json::json!({"apiBase": "ftp://example.com"});
        assert!(validate_config(&value, "test").is_err());

        let mut value = base_config();
        value["sandbox"] = serde_json::json!({"cgroupMemoryMaxBytes": 1024});
        assert!(
            validate_config(&value, "test").is_err(),
            "cgroupRoot is required"
        );
        value["sandbox"] = serde_json::json!({
            "cgroupRoot": "/sys/fs/cgroup/hans",
            "cgroupMemoryMaxBytes": 268435456,
            "cgroupPidsMax": 64
        });
        let config = validate_config(&value, "test").unwrap();
        assert_eq!(config.sandbox.cgroup_pids_max, Some(64));
    }

    #[test]
    fn rejects_db_inside_data_dir() {
        let value = serde_json::json!({
            "secret": "0123456789abcdef",
            "db": "/srv/hans/sandboxes/hans.db",
            "users": [{"username": "admin", "passwordHash": "scrypt$1$x$y"}],
            "sandbox": {"dataDir": "/srv/hans/sandboxes"}
        });
        let error = validate_config(&value, "test").unwrap_err();
        assert!(error.contains("must not be inside"));
    }

    fn shared_tmp(name: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!(
            "hans-shared-{name}-{}-{}",
            std::process::id(),
            crate::db::now_ms()
        ));
        std::fs::create_dir_all(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn shared_folders_default_empty() {
        let config = validate_config(&base_config(), "test").unwrap();
        assert!(config.sandbox.shared_folders.is_empty());
    }

    #[test]
    fn shared_folders_reject_bad_json_shapes() {
        let mut value = base_config();
        for bad in [
            serde_json::Value::Null,
            serde_json::json!("/tmp/shared"),
            serde_json::json!(42),
            serde_json::json!({}),
            serde_json::json!([1]),
            serde_json::json!([null]),
            serde_json::json!([["/tmp/shared"]]),
        ] {
            value["sandbox"]["sharedFolders"] = bad;
            assert!(
                validate_config(&value, "test").is_err(),
                "bad shape must be a hard error: {value}"
            );
        }
    }

    #[test]
    fn shared_folders_accept_a_canonical_directory() {
        let dir = shared_tmp("ok");
        let mut value = base_config();
        value["sandbox"]["sharedFolders"] = serde_json::json!([dir.to_string_lossy()]);
        let config = validate_config(&value, "test").unwrap();
        assert_eq!(config.sandbox.shared_folders, vec![dir.clone()]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn shared_folders_reject_unsafe_entries() {
        use std::os::unix::fs::PermissionsExt;
        let dir = shared_tmp("unsafe");
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let file = dir.join("file.txt");
        std::fs::write(&file, "x").unwrap();
        let world = dir.join("world");
        std::fs::create_dir_all(&world).unwrap();
        std::fs::set_permissions(&world, std::fs::Permissions::from_mode(0o777)).unwrap();

        for bad in [
            "relative/path".to_string(),
            format!("{}/../etc", dir.display()),
            format!("{}/file*", dir.display()),
            format!("$HOME/{}", dir.display()),
            link.to_string_lossy().into_owned(),
            dir.join("missing").to_string_lossy().into_owned(),
            file.to_string_lossy().into_owned(),
            "/proc".to_string(),
            "/etc".to_string(),
            "/".to_string(),
            world.to_string_lossy().into_owned(),
        ] {
            let mut value = base_config();
            value["sandbox"]["sharedFolders"] = serde_json::json!([bad]);
            assert!(
                validate_config(&value, "test").is_err(),
                "must reject shared folder {bad}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn shared_folders_reject_overlaps_and_duplicates() {
        use std::os::unix::fs::PermissionsExt;
        let dir = shared_tmp("overlap");
        let shared = dir.join("shared");
        let nested = shared.join("nested");
        let db_dir = dir.join("hans.db");
        let data_dir = dir.join("sandboxes");
        for path in [&shared, &nested, &db_dir, &data_dir] {
            std::fs::create_dir_all(path).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut value = base_config();
        value["db"] = serde_json::json!(db_dir.to_string_lossy());
        value["sandbox"]["dataDir"] = serde_json::json!(data_dir.to_string_lossy());

        for folders in [
            vec![shared.clone(), shared.clone()],
            vec![shared.clone(), nested.clone()],
            vec![nested.clone(), shared.clone()],
            vec![dir.clone()],
            vec![data_dir.clone()],
            vec![nested.clone(), data_dir.clone()],
            vec![db_dir.clone()],
        ] {
            value["sandbox"]["sharedFolders"] = serde_json::json!(folders);
            assert!(
                validate_config(&value, "test").is_err(),
                "must reject overlapping shared folders: {folders:?}"
            );
        }
        value["sandbox"]["sharedFolders"] = serde_json::json!([shared.to_string_lossy()]);
        assert!(validate_config(&value, "test").is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }
}
