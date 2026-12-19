//! Shared fixtures for the #93 proposal tests (split across several files to
//! keep each one reviewable).

use super::*;
use crate::agents;
use crate::config::validate_config;
use serde_json::json;

pub(super) const SECRET: &str = "0123456789abcdef0123456789abcdef";

/// Temp directory that removes itself on drop, so the proposal fixtures do
/// not accumulate under the system temp dir. It dereferences to the fixture's
/// `hans.json` path; bind it (even as `_dir`) for as long as the `App` is
/// used.
pub(super) struct FixtureDir {
    dir: std::path::PathBuf,
    config: std::path::PathBuf,
}

impl std::ops::Deref for FixtureDir {
    type Target = std::path::PathBuf;
    fn deref(&self) -> &Self::Target {
        &self.config
    }
}

impl AsRef<std::path::Path> for FixtureDir {
    fn as_ref(&self) -> &std::path::Path {
        &self.config
    }
}

impl Drop for FixtureDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub(super) fn fixture(name: &str) -> (App, FixtureDir) {
    fixture_with(name, true)
}

pub(super) fn fixture_with(name: &str, user_servers: bool) -> (App, FixtureDir) {
    let dir = std::env::temp_dir().join(format!(
        "hans-mcp-proposal-{name}-{}-{}",
        std::process::id(),
        crate::db::random_id("t")
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hans.json");
    let value = json!({
        "secret": SECRET,
        "host": "127.0.0.1",
        "port": 18790,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice",
             "passwordHash": crate::auth::hash_password("pw").unwrap(), "role": "admin"},
            {"username": "bob",
             "passwordHash": crate::auth::hash_password("pw").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 43000},
        "providers": {"remote": {"type": "openai", "baseUrl": "https://example.invalid/v1",
            "apiKey": "", "model": "stub-model"}},
        "models": [{"id": "m1", "provider": "remote", "default": true}],
        "mcp": {"servers": [], "agents": {}, "timeoutMs": 1000,
                "userServers": {"enabled": user_servers}}
    });
    std::fs::write(&path, serde_json::to_string(&value).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut config = validate_config(&value, &path.display().to_string()).unwrap();
    config.config_path = Some(path.clone());
    config.raw_json = Some(value.clone());
    (
        App::create(config, &mut |_| {}).unwrap(),
        FixtureDir { dir, config: path },
    )
}

/// Call the route without consuming the confirm bucket across tests.
pub(super) fn route(app: &App, method: &str, path: &str, body: Value, user: &str) -> Reply {
    app.limiter.reset(&format!("mcp_proposal_confirm:{user}"));
    handle(app, path, method, &body, user, Some("127.0.0.1"))
}

/// Run the tool as `user` and return `(id, sanitized view, tool text)`.
pub(super) fn propose_full(
    app: &App,
    user: &str,
    args: Value,
) -> Result<(String, Value, String), String> {
    app.limiter.reset(&format!("mcp_proposal_propose:{user}"));
    propose_without_reset_full(app, user, args)
}

pub(super) fn propose(app: &App, user: &str, args: Value) -> Result<(String, Value), String> {
    propose_full(app, user, args).map(|(id, view, _)| (id, view))
}

pub(super) fn propose_without_reset(
    app: &App,
    user: &str,
    args: Value,
) -> Result<(String, Value), String> {
    propose_without_reset_full(app, user, args).map(|(id, view, _)| (id, view))
}

pub(super) fn propose_without_reset_full(
    app: &App,
    user: &str,
    args: Value,
) -> Result<(String, Value, String), String> {
    let session = app.store.create_session(user, "proposal").unwrap();
    let spec = agents::find("general").unwrap();
    let text = app
        .agent
        .mcp_config_propose_tool(&session, user, spec, &args)?;
    let id = text
        .split_whitespace()
        .find(|word| word.starts_with("prop_"))
        .expect("proposal id in the tool result")
        .trim_end_matches('.')
        .to_string();
    let view = app
        .agent
        .mcp_proposals()
        .get(user, &id, crate::db::now_ms())
        .expect("own proposal visible");
    Ok((id, view, text))
}

pub(super) fn hash_of(view: &Value) -> String {
    view["hash"].as_str().unwrap().to_string()
}

pub(super) fn approve_route(app: &App, id: &str, hash: &str) -> Reply {
    route(
        app,
        "POST",
        &format!("{BASE}/{id}/approve"),
        json!({"hash": hash}),
        "alice",
    )
}

pub(super) fn admin_create_locked(app: &App, name: &str, url: &str, description: Option<&str>) {
    let server = crate::mcp_admin::NewServer {
        name: name.to_string(),
        description: description.map(str::to_string),
        url: url.to_string(),
        auth: crate::config::McpAuthConfig {
            kind: "none".to_string(),
            name: None,
            value: None,
        },
    };
    crate::mcp_admin::create_server_locked(app, &server).unwrap();
}

pub(super) fn audit_count(app: &App, action: &str) -> usize {
    app.store
        .list_audit(1000)
        .unwrap()
        .iter()
        .filter(|entry| entry.action == action)
        .count()
}

pub(super) fn audit_text(app: &App) -> String {
    app.store
        .list_audit(1000)
        .unwrap()
        .iter()
        .map(|entry| {
            format!(
                "{} {} {}",
                entry.action,
                entry.detail,
                entry.ip.clone().unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}
