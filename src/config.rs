use serde_json::Value;
use std::env;
use std::path::{Component, Path, PathBuf};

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
}

#[derive(Clone, Debug)]
pub struct AgentConfig {
    pub max_steps: u32,
    pub history_messages: u32,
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
    pub source: String,
}

impl Config {
    pub fn user(&self, username: &str) -> Option<&User> {
        self.users.iter().find(|user| user.username == username)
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
    if !matches!(kind.as_str(), "none" | "openai" | "fake") {
        return fail("provider.type must be \"none\", \"openai\" or \"fake\"");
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
    if kind == "openai" {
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
        },
        agent: AgentConfig {
            max_steps: max_steps as u32,
            history_messages: history_messages as u32,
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

    #[test]
    fn absolutize_resolves_dots() {
        assert_eq!(absolutize("/a/b/../c"), PathBuf::from("/a/c"));
        assert!(absolutize("relative/dir").is_absolute());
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
}
