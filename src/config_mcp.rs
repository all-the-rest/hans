//! MCP configuration parsing, split out of `config.rs` (ratchet
//! file-size) without behaviour change for trusted servers.

use crate::config::{
    valid_header_name, valid_mcp_server_name, McpAuthConfig, McpConfig, McpServerConfig,
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

pub(crate) fn parse_mcp_auth(name: &str, value: &Value) -> Result<McpAuthConfig, String> {
    let fail = |what: &str| format!("mcp server {name} auth {what}");
    let object = value.as_object().ok_or_else(|| fail("must be an object"))?;
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "kind" | "name" | "value"))
    {
        return Err(fail("has unknown keys"));
    }
    let kind = object
        .get("kind")
        .and_then(Value::as_str)
        .filter(|kind| matches!(*kind, "none" | "header" | "bearer"))
        .ok_or_else(|| fail("kind must be none, header or bearer"))?
        .to_string();
    let present = |key: &str| object.get(key).filter(|v| !v.is_null());
    let read_value = |object: &Map<String, Value>| -> Result<Option<String>, String> {
        match object.get("value").filter(|v| !v.is_null()) {
            None => Ok(None),
            Some(Value::String(v))
                if !v.is_empty() && v.len() <= 4096 && !v.chars().any(char::is_control) =>
            {
                Ok(Some(v.clone()))
            }
            Some(_) => Err(fail(
                "value must be a non-empty string of at most 4096 bytes",
            )),
        }
    };
    let (auth_name, auth_value) = match kind.as_str() {
        "none" => {
            if present("value").is_some() || present("name").is_some() {
                return Err(fail("none must not carry name or value"));
            }
            (None, None)
        }
        "bearer" => {
            if present("name").is_some() {
                return Err(fail("bearer must not carry a header name"));
            }
            match read_value(object)? {
                Some(value) => (None, Some(value)),
                None => return Err(fail("value is required")),
            }
        }
        _ => {
            let header_name = match present("name") {
                None => None,
                Some(Value::String(v)) if valid_header_name(v) => Some(v.clone()),
                Some(_) => return Err(fail("name must be a valid header name")),
            };
            match read_value(object)? {
                Some(value) => (header_name, Some(value)),
                None => return Err(fail("value is required")),
            }
        }
    };
    Ok(McpAuthConfig {
        kind,
        name: auth_name,
        value: auth_value,
    })
}

const MCP_SERVER_KEYS: &[&str] = &[
    "name",
    "command",
    "args",
    "env",
    "url",
    "permission",
    "description",
    "managedBy",
    "auth",
    "principalSecret",
    "idleTtlSeconds",
    "sandbox",
    "sandboxEnv",
    "sandboxAllowNetwork",
];

fn integer(value: Option<&Value>) -> Option<i64> {
    value.and_then(Value::as_i64)
}

fn fail<T>(message: impl Into<String>) -> Result<T, String> {
    Err(message.into())
}

/// Strict POSIX-style environment name used by `sandboxEnv`: this is an
/// operator-facing allowlist key, not an arbitrary kernel env string, so
/// spaces, leading digits/dashes and other non-identifiers are rejected.
fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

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

/// Parse the complete `mcp` config block strictly. New sandbox keys are
/// stdio-only and fail closed on wrong types or unknown names.
pub(crate) fn parse_mcp(mcp_input: Option<&Map<String, Value>>) -> Result<McpConfig, String> {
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
        if !valid_mcp_server_name(name) {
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
        if let Some(object) = entry.as_object() {
            if let Some(key) = object
                .keys()
                .find(|key| !MCP_SERVER_KEYS.contains(&key.as_str()))
            {
                return fail(format!("mcp server {name} has unknown key: {key}"));
            }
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
            if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return fail(format!("mcp server {name} url must not contain whitespace"));
            }
            let authority = url
                .split("://")
                .nth(1)
                .unwrap_or("")
                .split(['/', '?', '#'])
                .next()
                .unwrap_or("");
            if authority.contains('@') {
                return fail(format!(
                    "mcp server {name} url must not contain credentials"
                ));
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
        let permission = match entry.get("permission") {
            None => None,
            Some(Value::String(value)) if valid_permission(value) => Some(value.clone()),
            Some(_) => {
                return fail(format!(
                    "mcp server {name} permission must match ^[a-z0-9][a-z0-9:_-]{{0,63}}$"
                ))
            }
        };
        let description = match entry.get("description") {
            None => None,
            Some(Value::String(value))
                if value.chars().count() <= 512 && !value.chars().any(char::is_control) =>
            {
                Some(value.clone())
            }
            Some(_) => {
                return fail(format!(
                    "mcp server {name} description must be a string of at most 512 characters"
                ))
            }
        };
        let managed_by = match entry.get("managedBy") {
            None => None,
            Some(Value::String(value)) if value == "api" => Some(value.clone()),
            Some(_) => return fail(format!("mcp server {name} managedBy must be \"api\"")),
        };
        let sandbox = match entry.get("sandbox") {
            None => false,
            Some(Value::Bool(value)) => *value,
            Some(_) => return fail(format!("mcp server {name} sandbox must be a boolean")),
        };
        if sandbox && command.is_none() {
            return fail(format!(
                "mcp server {name} sandbox is only supported for stdio command servers"
            ));
        }
        let sandbox_allow_network = match entry.get("sandboxAllowNetwork") {
            None => false,
            Some(Value::Bool(value)) => *value,
            Some(_) => {
                return fail(format!(
                    "mcp server {name} sandboxAllowNetwork must be a boolean"
                ))
            }
        };
        let sandbox_env = match entry.get("sandboxEnv") {
            None => Vec::new(),
            Some(Value::Array(items)) => {
                let mut names: Vec<String> = Vec::with_capacity(items.len());
                for (index, item) in items.iter().enumerate() {
                    let Some(env_name) = item.as_str() else {
                        return fail(format!(
                            "mcp server {name} sandboxEnv[{index}] must be a string"
                        ));
                    };
                    if !valid_env_name(env_name) {
                        return fail(format!(
                            "mcp server {name} sandboxEnv[{index}] is not a valid environment variable name"
                        ));
                    }
                    if names.iter().any(|seen| seen == env_name) {
                        return fail(format!(
                            "mcp server {name} sandboxEnv duplicates {env_name}"
                        ));
                    }
                    if !env.contains_key(env_name) {
                        return fail(format!(
                            "mcp server {name} sandboxEnv names unknown env entry {env_name}"
                        ));
                    }
                    names.push(env_name.to_string());
                }
                names
            }
            Some(_) => {
                return fail(format!(
                    "mcp server {name} sandboxEnv must be an array of strings"
                ))
            }
        };
        let sandbox_env_present = entry.get("sandboxEnv").is_some();
        let sandbox_network_present = entry.get("sandboxAllowNetwork").is_some();
        if !sandbox && (sandbox_env_present || sandbox_network_present) {
            return fail(format!(
                "mcp server {name} sandboxEnv/sandboxAllowNetwork require sandbox: true"
            ));
        }
        let principal_secret = match entry.get("principalSecret") {
            None => None,
            Some(Value::String(value))
                if !value.is_empty()
                    && value.len() <= 512
                    && !value.chars().any(|c| c.is_control() || c.is_whitespace()) =>
            {
                if command.is_some() {
                    return fail(format!(
                        "mcp server {name} principalSecret requires a url transport"
                    ));
                }
                Some(value.clone())
            }
            Some(_) => {
                return fail(format!(
                    "mcp server {name} principalSecret must be a non-empty string of at most 512 bytes without whitespace"
                ))
            }
        };
        let parsed_idle_ttl = match entry.get("idleTtlSeconds") {
            None => None,
            Some(Value::Number(number)) => match number.as_u64() {
                Some(value) if value <= 86_400 => Some(value),
                _ => {
                    return fail(format!(
                        "mcp server {name} idleTtlSeconds must be an integer between 0 and 86400"
                    ))
                }
            },
            Some(_) => {
                return fail(format!(
                    "mcp server {name} idleTtlSeconds must be an integer between 0 and 86400"
                ))
            }
        };
        // D77-5: sandboxed pool entries default to a one-hour idle TTL;
        // explicit idleTtlSeconds (including 0 = exempt) overrides it.
        let idle_ttl_seconds = if sandbox && parsed_idle_ttl.is_none() {
            Some(3600)
        } else {
            parsed_idle_ttl
        };
        let auth = match entry.get("auth") {
            None => None,
            Some(value) => {
                if command.is_some() {
                    return fail(format!("mcp server {name} auth requires a url transport"));
                }
                Some(parse_mcp_auth(name, value)?)
            }
        };
        servers.push(McpServerConfig {
            name: name.to_string(),
            command,
            args,
            env,
            url,
            permission,
            description,
            managed_by,
            auth,
            principal_secret,
            idle_ttl_seconds,
            sandbox,
            sandbox_env,
            sandbox_allow_network,
            hardened_egress: false,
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
    // `mcp.userServers` (issue #103) is a strict, tiny block. Its only key is
    // `enabled`; absent means ON (owner decision 2026-12-17). It is a global
    // kill switch, not a per-user registry — servers persist in SQLite.
    let user_servers_enabled = match mcp_input.and_then(|m| m.get("userServers")) {
        None => true,
        Some(Value::Object(object)) => {
            if let Some(key) = object.keys().find(|key| key.as_str() != "enabled") {
                return fail(format!("mcp.userServers has unknown key: {key}"));
            }
            match object.get("enabled") {
                None => true,
                Some(Value::Bool(value)) => *value,
                Some(_) => return fail("mcp.userServers.enabled must be a boolean"),
            }
        }
        Some(_) => return fail("mcp.userServers must be an object"),
    };
    Ok(McpConfig {
        servers,
        agents: mcp_agents,
        timeout_ms: mcp_timeout_ms as u64,
        user_servers_enabled,
    })
}
