//! Shared browser configuration validation (MCP-server references and role
//! permissions). The schema itself lives in `config_browser.rs` (#90).

use crate::config::{BrowserConfig, BrowserEngine, Config, McpConfig};

use super::tools::{BROWSER_MCP_PERMISSION, BROWSER_PERMISSION};

/// Validate the backend a `browser` block references after the `mcp` block has
/// been parsed. The external MCP backend must point at a configured HTTP MCP
/// server carrying a principal assertion secret and an explicit permission;
/// stdio servers are never accepted as the browser backend.
pub fn validate_browser_config(browser: &BrowserConfig, mcp: &McpConfig) -> Result<(), String> {
    if browser.engine != BrowserEngine::Mcp {
        return Ok(());
    }
    let name = browser
        .server
        .as_deref()
        .ok_or_else(|| "browser.server is required when browser.engine is \"mcp\"".to_string())?;
    let server = mcp
        .servers
        .iter()
        .find(|server| server.name == name)
        .ok_or_else(|| format!("browser.server {name} must name a configured MCP server"))?;
    if server.url.is_none() || server.command.is_some() {
        return Err(format!(
            "browser.server {name} must use an HTTP MCP transport (stdio servers are not allowed)"
        ));
    }
    if server.principal_secret.is_none() {
        return Err(format!(
            "browser.server {name} requires mcp.servers[].principalSecret for signed principal assertions"
        ));
    }
    if server.permission.is_none() {
        return Err(format!(
            "browser.server {name} requires mcp.servers[].permission (for example \"browser\")"
        ));
    }
    Ok(())
}

/// Whether the owner's role grants the browser surface. `"*"` (admin) and
/// both documented spellings `browser` and `mcp:browser` grant access.
pub fn permissions_allow_browser(permissions: &[String]) -> bool {
    permissions.iter().any(|permission| {
        permission == "*"
            || permission == BROWSER_PERMISSION
            || permission == BROWSER_MCP_PERMISSION
    })
}

pub fn role_can_use_browser(config: &Config, username: &str) -> bool {
    permissions_allow_browser(&config.permissions_for_user(username))
}

/// Normalize `browser`/`mcp:browser` as equivalent browser permissions for
/// downstream MCP server permission checks, without widening any other grant.
pub fn effective_browser_permissions(permissions: &[String]) -> Vec<String> {
    let mut out = permissions.to_vec();
    if permissions_allow_browser(permissions) {
        for synonym in [BROWSER_PERMISSION, BROWSER_MCP_PERMISSION] {
            if !out.iter().any(|existing| existing == synonym) {
                out.push(synonym.to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use serde_json::{json, Value};

    fn config_with(browser: Value, servers: Value, agents: Value) -> Result<Config, String> {
        let hash = crate::auth::hash_password("pw").unwrap();
        crate::config::validate_config(
            &json!({
                "secret": "0123456789abcdef0123456789abcdef",
                "db": "/tmp/hans-browser-config-test.db",
                "users": [
                    {"username": "alice", "passwordHash": hash, "role": "admin"},
                    {"username": "bob", "passwordHash": crate::auth::hash_password("pw").unwrap(), "role": "browser-role"}
                ],
                "roles": {"browser-role": ["browser"]},
                "sandbox": {"dataDir": "/tmp/hans-browser-config-sandboxes", "allowNetwork": true},
                "browser": browser,
                "mcp": {"servers": servers, "agents": agents}
            }),
            "browser-config-test",
        )
    }

    fn http_server() -> Value {
        json!({
            "name": "browser", "url": "http://127.0.0.1:9999/mcp",
            "principalSecret": "shared-secret", "permission": "browser"
        })
    }

    #[test]
    fn mcp_backend_requires_configured_signed_http_server() {
        let browser = json!({"enabled": true, "engine": "mcp", "server": "browser"});
        let agents = json!({"general": ["browser"]});
        assert!(config_with(browser.clone(), json!([http_server()]), agents.clone()).is_ok());
        for bad in [
            json!([]),
            json!([{"name": "browser", "command": "browser-mcp", "principalSecret": "s", "permission": "browser"}]),
            json!([{"name": "browser", "url": "http://127.0.0.1:9/mcp", "permission": "browser"}]),
            json!([{"name": "browser", "url": "http://127.0.0.1:9/mcp", "principalSecret": "s"}]),
        ] {
            assert!(
                config_with(browser.clone(), bad, agents.clone()).is_err(),
                "must reject invalid browser server"
            );
        }
        assert!(config_with(
            json!({"enabled": true, "engine": "mcp", "server": "absent"}),
            json!([http_server()]),
            agents
        )
        .is_err());
    }

    #[test]
    fn cdp_backend_does_not_require_a_local_binary_in_config() {
        let config = config_with(
            json!({"enabled": true, "engine": "cdp"}),
            json!([]),
            json!({}),
        );
        // The parser still requires a pinned binary + socketDir for the
        // built-in engine; HTTP MCP does not.
        assert!(config.is_err());
        let mcp = config_with(
            json!({"enabled": true, "engine": "mcp", "server": "browser"}),
            json!([http_server()]),
            json!({}),
        );
        assert!(mcp.is_ok());
    }

    #[test]
    fn role_permissions_grant_browser_exactly_or_via_admin_star() {
        assert!(permissions_allow_browser(&["browser".into()]));
        assert!(permissions_allow_browser(&["mcp:browser".into()]));
        assert!(permissions_allow_browser(&["*".into()]));
        assert!(!permissions_allow_browser(&[]));
        assert!(!permissions_allow_browser(&["mcp:files".into()]));
        let synonyms = effective_browser_permissions(&["browser".into()]);
        assert!(synonyms.iter().any(|value| value == "mcp:browser"));
        let none = effective_browser_permissions(&["mcp:files".into()]);
        assert_eq!(none, vec!["mcp:files".to_string()]);

        let config = config_with(
            json!({"enabled": true, "engine": "mcp", "server": "browser"}),
            json!([http_server()]),
            json!({}),
        )
        .unwrap();
        assert!(role_can_use_browser(&config, "alice"));
        assert!(role_can_use_browser(&config, "bob"));
        assert!(!role_can_use_browser(&config, "unknown"));
    }
}
