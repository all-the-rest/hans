use crate::automations::AutomationConfig;
pub use crate::config_browser::{
    BrowserConfig, BrowserEngine, BrowserSandboxConfig, BrowserTransport,
};
use crate::config_plugins::PluginsConfig;
pub use crate::config_retention::{
    AuditLogRetention, DisposableRetention, RetentionConfig, SessionRetention,
};
use crate::functions::FunctionsConfig;
use crate::kv_store::StorageConfig;
use crate::sso::IpNet;
use serde_json::Value;
use std::collections::BTreeMap;
use std::env;
use std::path::{Component, Path, PathBuf};

/// Filesystem roots that must never be handed to sandboxed commands.
const FORBIDDEN_SHARED_ROOTS: &[&str] = &["/", "/proc", "/sys", "/dev", "/etc", "/root", "/home"];
use ui_blocks::apps::AppBundle;

#[path = "config_debug.rs"]
mod debug;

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

#[derive(Clone)]
pub struct User {
    pub username: String,
    pub password_hash: String,
    pub role: String,
    /// Stable identity of the upstream account (e.g. a BFF account id).
    /// Optional, but unique across users when present: provisioning retries
    /// with the same id must return the existing user instead of duplicating.
    pub external_id: Option<String>,
    /// Disabled users keep their data but fail every authentication path.
    pub disabled: bool,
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
    /// Allow outbound TCP from sandboxed commands. Code default ON as of
    /// 2026-12-17 (owner decision): an absent `sandbox.allowNetwork` enables
    /// the family-only network policy. Set it explicitly to `false` to deny
    /// all outbound TCP. See the residual-risk notes in docs/architecture.md
    /// before relying on it: seccomp checks only the socket family, never the
    /// destination.
    pub allow_network: bool,
    /// Explicit folders shared by *all* sandbox users. Empty by default.
    /// Every folder here is readable AND writable by every user; there is no
    /// per-user or per-content policy. See docs/privacy.md before setting.
    pub shared_folders: Vec<PathBuf>,
}

pub use crate::provider_config::ProviderConfig;

#[derive(Clone, Debug)]
pub struct AgentConfig {
    pub prompt_profile: crate::prompt_profile::PromptProfile,
    pub max_steps: u32,
    pub history_messages: u32,
    pub auto_compaction: bool,
    pub auto_compaction_soft_percent: u32,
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
    /// Configured proxy header names; a request may carry exactly one of them,
    /// exactly once. The legacy `sso.header` becomes a one-element list.
    pub headers: Vec<String>,
    pub trusted_proxies: Vec<IpNet>,
    pub allow_basic: bool,
    /// Create an unknown forwarded principal on first request. Off by
    /// default: implicit creation leaves users behind after the upstream
    /// account disappears, so deployments should provision explicitly (or
    /// opt in deliberately).
    pub auto_create_users: bool,
}

#[derive(Clone, Debug)]
pub struct UpdateConfig {
    pub enabled: bool,
    pub repository: String,
    pub api_base: String,
    pub public_key: Option<String>,
}

/// HTTP auth for an MCP server (#62). `kind` is `none`, `header` (raw value,
/// optionally under a custom header `name`, default `Authorization`) or
/// `bearer` (`Authorization: Bearer <value>`). The value is stored only in
/// the 0600 operator config and is never returned by any endpoint.
#[derive(Clone, Debug)]
pub struct McpAuthConfig {
    pub kind: String,
    pub name: Option<String>,
    pub value: Option<String>,
}

impl McpAuthConfig {
    /// The `(header name, header value)` pair to send, if any.
    pub fn header(&self) -> Option<(String, String)> {
        let value = self.value.as_deref()?;
        match self.kind.as_str() {
            "bearer" => Some(("Authorization".to_string(), format!("Bearer {value}"))),
            "header" => Some((
                self.name
                    .clone()
                    .unwrap_or_else(|| "Authorization".to_string()),
                value.to_string(),
            )),
            _ => None,
        }
    }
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
    /// Permission the session owner's role must hold. `None` keeps the
    /// pre-issue-#39 behavior (agent allowlist only).
    pub permission: Option<String>,
    /// Optional human-readable note (shown in the sanitized inventory).
    pub description: Option<String>,
    /// `"api"` when created over `POST /api/mcp/servers` (#62); absent for
    /// operator-file servers, which the API treats as read-only.
    pub managed_by: Option<String>,
    /// HTTP auth credential, HTTP transport only.
    pub auth: Option<McpAuthConfig>,
    /// Optional per-call principal assertion secret (#75), HTTP
    /// transport only: when set, `tools/call` requests carry an
    /// HMAC-signed `x-hans-*` header set naming the authenticated
    /// user/session. Absent = feature inert (legacy behaviour).
    pub principal_secret: Option<String>,
    /// Idle lifetime (#79): seconds without use after which the live
    /// connection/process is stopped; `None`/0 = exempt for trusted
    /// singletons. Sandboxed stdio pool entries (#77) default to 3600
    /// seconds (parser fills this in); 0 explicitly exempts them.
    pub idle_ttl_seconds: Option<u64>,
    /// Opt-in per-session sandboxed stdio MCP mode (#77), stdio only.
    /// Never falls back to a trusted spawn when confinement is
    /// unavailable (status `sandbox-unavailable`).
    pub sandbox: bool,
    /// Names from this server's own `env` map that may pass into the
    /// sandboxed process; default empty (fixed sandbox allowlist only).
    pub sandbox_env: Vec<String>,
    /// Opt into AF_INET/AF_INET6 sockets for this sandboxed stdio server
    /// (default false = AF_UNIX only), independent of
    /// `sandbox.allowNetwork`.
    pub sandbox_allow_network: bool,
    /// Internal marker (#103): this config was loaded from a user-owned row,
    /// so HTTP egress must use the SSRF-hardened, IP-pinned transport. Never
    /// accepted from `hans.json` (it is not in `MCP_SERVER_KEYS`).
    pub hardened_egress: bool,
}

#[derive(Clone, Debug)]
pub struct McpConfig {
    pub servers: Vec<McpServerConfig>,
    /// Agent id -> MCP server names. No entry means no MCP tools for that
    /// agent. Controls OPERATOR servers only; a user's own servers are
    /// owner-implicit (issue #103) and never appear here.
    pub agents: BTreeMap<String, Vec<String>>,
    pub timeout_ms: u64,
    /// `mcp.userServers.enabled` (issue #103). Code default ON: an absent
    /// block enables per-user self-service. Set to `false` for a global kill
    /// switch that stops connecting and offering every user-owned server.
    pub user_servers_enabled: bool,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            agents: BTreeMap::new(),
            timeout_ms: 30_000,
            user_servers_enabled: true,
        }
    }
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

#[derive(Clone)]
pub struct Config {
    pub secret: String,
    pub host: String,
    pub port: u16,
    pub db: PathBuf,
    /// Users as parsed from the operator file at load time (seed of the live
    /// directory). Use `user_list`/`user`/`active_user` for runtime lookups:
    /// admin-API provisioning changes the directory without touching this
    /// snapshot field.
    pub(crate) initial_users: Vec<User>,
    /// Live view of the users, shared by every clone of this config.
    pub runtime_users: crate::user_directory::UserDirectory,
    /// Role name -> granted permissions. Built-ins: `user` = [], `admin` = ["*"].
    pub permissions: BTreeMap<String, Vec<String>>,
    pub sandbox: SandboxConfig,
    pub provider: ProviderConfig,
    /// Named providers (`"providers"` map; legacy synthesizes `main`).
    pub providers: BTreeMap<String, ProviderConfig>,
    /// Catalogue entries (`"models"` list; legacy synthesizes one default).
    pub model_entries: Vec<crate::provider_config::ModelEntrySpec>,
    /// `providers.decision` when configured; not a catalogue model unless a
    /// `"models"` entry references it.
    pub decision_provider: Option<ProviderConfig>,
    pub queue_max_depth: u32,
    /// Actual config file path, set by `load_config`; `None` in tests that
    /// call `validate_config` directly.
    pub config_path: Option<PathBuf>,
    pub agent: AgentConfig,
    pub encryption: EncryptionConfig,
    pub limits: LimitsConfig,
    pub sso: SsoConfig,
    pub update: UpdateConfig,
    pub mcp: McpConfig,
    pub web: WebConfig,
    pub sharing: SharingConfig,
    pub automations: AutomationConfig,
    pub functions: FunctionsConfig,
    /// Built-in session plugins (`plugins` block): enable/disable per plugin.
    pub plugins: PluginsConfig,
    /// Persistent KV storage (`storage` block); disabled by default.
    pub storage: StorageConfig,
    /// Retention contract (#76): Ebene 1 disposable sweep (default on),
    /// Ebene 2 archived sessions and Ebene 3 audit truncation (opt-in).
    pub retention: RetentionConfig,
    /// Optional interactive turn gates (`toolGates`); disabled by default.
    pub tool_gates: crate::gates::ToolGatesConfig,
    /// Session-bound client attachment control plane (#89); in-memory only.
    pub attachments: crate::config_attachments::AttachmentsConfig,
    /// Shared browser configuration (#90, extended by #91); disabled by default.
    pub browser: BrowserConfig,
    pub source: String,
    /// Raw JSON of the file that produced this config (`load_config` only).
    /// Used as the ConfigStore diff baseline; never logged or returned.
    pub(crate) raw_json: Option<Value>,
}

impl Config {
    /// Current record for `username`, including disabled users: callers that
    /// authenticate must check `disabled` themselves (see `active_user`).
    pub fn user(&self, username: &str) -> Option<User> {
        self.runtime_users.get(username)
    }

    /// Like [`Self::user`] but only enabled accounts: every authentication
    /// path uses this so a disabled cookie or SSO principal is rejected on
    /// the very next request.
    pub fn active_user(&self, username: &str) -> Option<User> {
        self.user(username).filter(|user| !user.disabled)
    }

    pub fn user_by_external_id(&self, external_id: &str) -> Option<User> {
        self.runtime_users.by_external_id(external_id)
    }

    /// Gate for background automation runs: `Ok(None)` for an enabled owner,
    /// `Ok(Some(reason))` to pause for a disabled one, `Err` for a vanished
    /// owner. Disabled accounts keep their automations and data, but must not
    /// keep running shell/prompt actions in the background.
    pub fn automation_owner_gate(&self, username: &str) -> Result<Option<&'static str>, String> {
        match (self.active_user(username), self.user(username)) {
            (Some(_), _) => Ok(None),
            (None, Some(_)) => Ok(Some("owner is disabled")),
            (None, None) => Err("user not found".to_string()),
        }
    }

    pub fn user_list(&self) -> Vec<User> {
        self.runtime_users.all()
    }

    /// Permissions of the session owner's role. Unknown and disabled users
    /// get none; the caller must treat this as the only source of MCP grants.
    pub fn permissions_for_user(&self, username: &str) -> Vec<String> {
        self.active_user(username)
            .and_then(|user| self.permissions.get(&user.role))
            .cloned()
            .unwrap_or_default()
    }

    /// The single gate for naming a share target. Self-shares are rejected here
    /// too; request handlers still reject them before touching the database.
    pub fn can_share_with(&self, owner: &str, target: &str) -> bool {
        self.sharing.enabled
            && owner != target
            && self.active_user(target).is_some()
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
pub(crate) fn paths_overlap(left: &Path, right: &Path) -> bool {
    left.starts_with(right) || right.starts_with(left)
}

/// Canonicalize `path` as far as it exists. Missing trailing components are
/// appended lexically, so a not-yet-created dataDir can still be compared
/// safely against an existing shared folder.
pub(crate) fn canonicalize_nearest(path: &Path) -> Result<PathBuf, String> {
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

pub fn valid_username(name: &str) -> bool {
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

/// External account ids (BFF account ids) are opaque but bounded and must
/// not carry control characters into logs or audit rows.
pub fn valid_external_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.trim() == id && !id.chars().any(char::is_control)
}

/// Role names use the same lexical rule as usernames: a short, unambigous
/// identifier that cannot smuggle in separators or whitespace.
fn valid_role_name(name: &str) -> bool {
    valid_username(name)
}

/// Permission strings are lowercase identifiers with `:`/`_`/`-` separators.
/// `*` is intentionally not accepted here: it is the built-in admin wildcard.
fn valid_permission(permission: &str) -> bool {
    let bytes = permission.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes.iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b':' | b'_' | b'-')
    })
}

/// MCP server name shape shared by the config parser and the #62 create
/// endpoint: non-empty, ASCII alphanumerics plus `-`/`_`, no `__` (reserved
/// as the tool-name separator in `mcp__<server>__<tool>`).
pub fn valid_mcp_server_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains("__")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// RFC 7230 token check for a custom HTTP header name in `auth.name`.
pub fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn parse_user(
    value: &Value,
    index: usize,
    permissions: &BTreeMap<String, Vec<String>>,
) -> Result<User, String> {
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
    if !permissions.contains_key(&role) {
        return fail(format!(
            "users[{index}].role must name a configured role: {role}"
        ));
    }
    let external_id = match object.get("externalId") {
        None => None,
        Some(value) => {
            let id = value
                .as_str()
                .ok_or_else(|| format!("users[{index}].externalId must be a non-empty string"))?;
            if !valid_external_id(id) {
                return fail(format!(
                    "users[{index}].externalId must be 1..=128 trimmed characters without control characters"
                ));
            }
            Some(id.to_string())
        }
    };
    let disabled = match object.get("disabled") {
        None => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => return fail(format!("users[{index}].disabled must be a boolean")),
    };
    Ok(User {
        username: username.to_string(),
        password_hash: password_hash.to_string(),
        role,
        external_id,
        disabled,
    })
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

    // Roles are parsed before users so `users[].role` can be validated against
    // the real map. The built-ins always exist and cannot be redefined; custom
    // roles only extend the map.
    let mut permissions: BTreeMap<String, Vec<String>> = BTreeMap::new();
    permissions.insert("user".to_string(), Vec::new());
    permissions.insert("admin".to_string(), vec!["*".to_string()]);
    if let Some(roles) = root.get("roles") {
        let roles = roles
            .as_object()
            .ok_or_else(|| "config.roles must be an object".to_string())?;
        for (name, value) in roles {
            if !valid_role_name(name) {
                return fail(format!(
                    "config.roles.{name} must match ^[A-Za-z0-9][A-Za-z0-9_.-]{{0,63}}$"
                ));
            }
            if name == "user" || name == "admin" {
                return fail(format!(
                    "config.roles.{name} is a built-in role and cannot be redefined"
                ));
            }
            let granted = value
                .as_array()
                .ok_or_else(|| format!("config.roles.{name} must be an array of permissions"))?;
            let mut seen = std::collections::HashSet::new();
            let mut entries = Vec::with_capacity(granted.len());
            for (index, entry) in granted.iter().enumerate() {
                let permission = entry.as_str().ok_or_else(|| {
                    format!("config.roles.{name}[{index}] must be a permission string")
                })?;
                if !valid_permission(permission) {
                    return fail(format!(
                        "config.roles.{name}[{index}] must match ^[a-z0-9][a-z0-9:_-]{{0,63}}$"
                    ));
                }
                if !seen.insert(permission) {
                    return fail(format!(
                        "config.roles.{name}[{index}] duplicates permission {permission}"
                    ));
                }
                entries.push(permission.to_string());
            }
            permissions.insert(name.clone(), entries);
        }
    }

    let users_value = root
        .get("users")
        .and_then(Value::as_array)
        .filter(|users| !users.is_empty())
        .ok_or_else(|| "config.users must not be empty".to_string())?;
    let mut users = Vec::with_capacity(users_value.len());
    for (index, value) in users_value.iter().enumerate() {
        users.push(parse_user(value, index, &permissions)?);
    }
    let mut seen = std::collections::HashSet::new();
    let mut seen_external = std::collections::HashSet::new();
    for user in &users {
        if !seen.insert(user.username.clone()) {
            return fail(format!("duplicate username: {}", user.username));
        }
        if let Some(external) = &user.external_id {
            if !seen_external.insert(external.clone()) {
                return fail(format!("duplicate externalId: {external}"));
            }
        }
    }
    if !users.iter().any(|user| user.role == "admin") {
        users[0].role = "admin".to_string();
    }
    if !users
        .iter()
        .any(|user| user.role == "admin" && !user.disabled)
    {
        return fail("config.users must contain at least one enabled admin");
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
    let db = canonicalize_nearest(&absolutize(&db_text))?;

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
    let data_dir = canonicalize_nearest(&absolutize(&data_dir_text))?;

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
        // Owner decision 2026-12-17: network-enabled is the code default;
        // operators opt out explicitly with `false`.
        None => true,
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

    // The real config file carries password hashes, the server secret, the
    // encryption key and MCP env values. The helper only guards the sentinel
    // `dataDir/hans.json`, so validate the actual path here: a sandbox UID
    // must never be able to read it through a shared folder or its workspace.
    let config_path = absolutize(source);
    let config_path = canonicalize_nearest(&config_path)?;
    for folder in &shared_folders {
        if paths_overlap(&config_path, folder) {
            return fail(format!(
                "config file must not be inside a sandbox.sharedFolders entry: {}",
                config_path.display()
            ));
        }
    }
    for user in &users {
        let workspace = canonicalize_nearest(&data_dir.join(&user.username).join("workspace"))?;
        if paths_overlap(&config_path, &workspace) {
            return fail(format!(
                "config file must not be inside user {} workspace: {}",
                user.username,
                config_path.display()
            ));
        }
    }

    if db == data_dir || db.starts_with(&data_dir) {
        return fail("config.db must not be inside sandbox.dataDir — sandboxed commands must not reach the database");
    }

    let browser_user_names: Vec<String> = users.iter().map(|user| user.username.clone()).collect();
    let browser_context = crate::config_browser::BrowserContext {
        data_dir: &data_dir,
        db: &db,
        config_source: &config_path,
        users: &browser_user_names,
        shared_folders: &shared_folders,
        uid_base: uid_base as u32,
    };
    let browser = crate::config_browser::parse_config(root.get("browser"), &browser_context)?;

    // Provider/model catalogue. The legacy `"provider"` block (with env
    // overrides) and the `"providers"`/`"models"` shapes are mutually
    // exclusive ways to describe the same catalogue; see `models.rs`.
    if root.contains_key("provider")
        && (root.contains_key("models") || root.contains_key("providers"))
    {
        return fail("config.provider and config.providers/config.models must not both be present: use providers/models or the legacy provider block");
    }
    let parsed_models = if root.contains_key("models") || root.contains_key("providers") {
        Some(crate::provider_config::parse_models_config(input)?)
    } else {
        None
    };
    let (provider, providers, model_entries, decision_provider) = match parsed_models {
        Some(parsed) => (
            parsed.default_provider,
            parsed.providers,
            parsed.entries,
            parsed.decision_provider,
        ),
        None => {
            // Legacy path: env overrides apply only here. Merge them into the
            // provider object, then run the shared strict parser (which keeps
            // the historical `provider.…` error messages).
            let mut merged = root
                .get("provider")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let env_overrides = [
                ("HANS_PROVIDER", "type"),
                ("HANS_PROVIDER_BASE_URL", "baseUrl"),
                ("HANS_API_KEY", "apiKey"),
                ("HANS_PROVIDER_MODEL", "model"),
            ];
            for (env_name, key) in env_overrides {
                if let Some(value) = env_string(env_name) {
                    merged.insert(key.to_string(), Value::String(value));
                }
            }
            let provider =
                crate::provider_config::parse_provider_config(&Value::Object(merged), None)?;
            let default_id = provider
                .model
                .clone()
                .filter(|model| !model.is_empty())
                .unwrap_or_else(|| "default".to_string());
            let mut providers = BTreeMap::new();
            providers.insert("main".to_string(), provider.clone());
            let entries = vec![crate::provider_config::ModelEntrySpec {
                label: default_id.clone(),
                id: default_id,
                provider_name: "main".to_string(),
                model: None,
                context_limit: None,
                input_modalities: crate::provider_config::InputModalities::TextOnly,
                is_default: true,
                prompt_guidance: None,
            }];
            (provider, providers, entries, None)
        }
    };

    let agent_input = root.get("agent").and_then(Value::as_object);
    let prompt_profile = crate::prompt_profile::PromptProfile::parse(
        agent_input.and_then(|a| a.get("promptProfile")),
    )?;
    let max_steps = integer(agent_input.and_then(|a| a.get("maxSteps"))).unwrap_or(16);
    if max_steps < 1 {
        return fail("agent.maxSteps must be >= 1");
    }
    let history_messages =
        integer(agent_input.and_then(|a| a.get("historyMessages"))).unwrap_or(40);
    if history_messages < 2 {
        return fail("agent.historyMessages must be >= 2");
    }
    let auto_compaction = match agent_input.and_then(|a| a.get("autoCompaction")) {
        None => false,
        Some(value) => value
            .as_bool()
            .ok_or("agent.autoCompaction must be boolean")?,
    };
    let auto_compaction_soft_percent =
        match agent_input.and_then(|a| a.get("autoCompactionSoftPercent")) {
            None => 85,
            Some(value) => value
                .as_u64()
                .filter(|v| (50..=95).contains(v))
                .ok_or("agent.autoCompactionSoftPercent must be an integer between 50 and 95")?
                as u32,
        };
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
    let sso_headers = crate::sso::parse_header_names(sso_input)?;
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
    let auto_create_users = match sso_input.and_then(|s| s.get("autoCreateUsers")) {
        None => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => return fail("sso.autoCreateUsers must be a boolean"),
    };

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

    let mcp = crate::config_mcp::parse_mcp(root.get("mcp").and_then(Value::as_object))?;
    // #88: the external MCP backend must reference a configured HTTP server
    // with a signed-principal secret and an explicit role permission. One
    // shared strict browser schema; no duplicate `browser.server` parser.
    crate::browser::validate_browser_config(&browser, &mcp)?;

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

    let automations = crate::automations::parse_config(&Value::Object(root.clone()))?;
    let functions = crate::functions::parse_config(&Value::Object(root.clone()))?;
    // Operator-installed psychoscript plugins live next to the database, so
    // the whole deployment moves with one directory. The block still only
    // enables/disables; the sources are read at startup (restart-only).
    let plugins_directory = db
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("plugins");
    let plugins = crate::config_plugins::parse_config(
        root.get("plugins"),
        Some(&plugins_directory),
        crate::psycho_plugin::PluginLimits {
            timeout_ms: code_timeout_ms as u64,
            max_heap_bytes: code_max_heap_bytes as u64,
            max_output_bytes: code_max_output_bytes as usize,
            max_value_depth: 32,
        },
    )?;
    let storage = crate::kv_store::parse_config(&Value::Object(root.clone()))?;
    let retention = crate::config_retention::parse_config(input)?;
    let attachments = crate::config_attachments::parse_config(root.get("attachments"))?;
    let tool_gates = crate::gates::parse_tool_gates(root.get("toolGates"))?;

    // Queue depth: strict object/integer shape, default 10, range 1..=100.
    // Unknown keys inside `queue` are ignored for forward compatibility.
    let queue_max_depth = match root.get("queue") {
        None => 10,
        Some(queue) => {
            let queue = queue
                .as_object()
                .ok_or_else(|| "queue must be an object".to_string())?;
            match queue.get("maxDepthPerSession") {
                None => 10,
                Some(value) => {
                    let depth = value.as_i64().ok_or_else(|| {
                        "queue.maxDepthPerSession must be an integer between 1 and 100".to_string()
                    })?;
                    if !(1..=100).contains(&depth) {
                        return fail(
                            "queue.maxDepthPerSession must be an integer between 1 and 100",
                        );
                    }
                    depth as u32
                }
            }
        }
    };

    Ok(Config {
        secret,
        host,
        port: port as u16,
        db,
        runtime_users: crate::user_directory::UserDirectory::new(&users),
        initial_users: users,
        permissions,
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
        provider,
        providers,
        model_entries,
        decision_provider,
        queue_max_depth,
        config_path: None,
        agent: AgentConfig {
            prompt_profile,
            max_steps: max_steps as u32,
            history_messages: history_messages as u32,
            auto_compaction,
            auto_compaction_soft_percent,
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
            headers: sso_headers,
            trusted_proxies,
            allow_basic,
            auto_create_users,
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
        automations,
        functions,
        plugins,
        storage,
        retention,
        tool_gates,
        attachments,
        browser,
        source: source.to_string(),
        raw_json: None,
    })
}

/// Typed, path-free result of reading and parsing the operator config. Used by
/// the hot-reload path so its responses/audits can name a fixed reason without
/// echoing file contents, paths or values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigReadError {
    Stat,
    Private,
    Read,
    Json,
}

/// Read the 0600 operator config and parse its JSON without validating it.
/// The same private-mode check as `load_config` runs first, so callers that
/// only need the raw document (diffing top-level keys on reload) cannot bypass
/// it.
pub fn read_config_value(path: &Path) -> Result<Value, ConfigReadError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|_| ConfigReadError::Stat)?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            // Fail closed: never silently chmod an operator's existing file,
            // because a wider mode may have been deliberate (and too late).
            return Err(ConfigReadError::Private);
        }
    }
    let raw = std::fs::read_to_string(path).map_err(|_| ConfigReadError::Read)?;
    serde_json::from_str(&raw).map_err(|_| ConfigReadError::Json)
}

pub fn load_config(path: &Path) -> Result<Config, String> {
    let parsed = read_config_value(path).map_err(|error| match error {
        ConfigReadError::Stat => format!("cannot stat config {}", path.display()),
        ConfigReadError::Private => {
            format!("config file must be private: chmod 600 {}", path.display())
        }
        ConfigReadError::Read => format!("cannot read config {}", path.display()),
        ConfigReadError::Json => format!("invalid JSON in {}", path.display()),
    })?;
    let mut config = validate_config(&parsed, &path.display().to_string())?;
    config.config_path = Some(path.to_path_buf());
    config.raw_json = Some(parsed);
    Ok(config)
}

#[cfg(test)]
mod tests;
