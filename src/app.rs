//! Shared application state and construction, extracted from `http.rs` so
//! the HTTP router stays within the repository size ceiling.

use crate::agent::Agent;
use crate::config::Config;
use crate::config_store::{ConfigSnapshot, ConfigStore, ReloadOutcome};
use crate::crypto::Crypto;
use crate::db::Store;
use crate::ratelimit::RateLimiter;
use crate::sandbox::{Sandbox, UidResolver};
use std::sync::Arc;
#[derive(Clone)]
pub struct App {
    /// Startup-only values: host/port/db/secret/roles/sandbox/SSO and
    /// encryption. Hot values (MCP, tool gates, users) live in `config_store`
    /// and `runtime_users`.
    pub config: Arc<Config>,
    pub config_store: Arc<ConfigStore>,
    pub store: Arc<Store>,
    pub sandbox: Arc<Sandbox>,
    pub agent: Arc<Agent>,
    pub limiter: Arc<RateLimiter>,
    pub mcp: Arc<crate::mcp::McpManager>,
    pub automation: Arc<crate::automations::AutomationRuntime>,
    pub events: Arc<crate::events::EventBus>,
    pub attachments: Arc<crate::attachment::AttachmentRegistry>,
    pub browsers: Arc<crate::browser_sandbox::BrowserProfiles>,
    pub browser: Arc<crate::browser::BrowserManager>,
    /// #92 visible surface: encrypted frames, owner lease, capture pump.
    pub browser_artifacts: Arc<crate::browser::artifacts::BrowserArtifacts>,
    pub browser_control: Arc<crate::browser::control::BrowserControl>,
    pub browser_frames: Arc<crate::browser::frames::FramePump>,
    pub gates: Arc<crate::gates::ConfigGate>,
    pub models: Arc<crate::models::ModelRegistry>,
    pub jobs: Arc<crate::jobs::JobRegistry>,
    /// Session plugins, enabled per the `plugins` config block.
    pub plugins: Arc<crate::plugins::Plugins>,
}

impl App {
    pub fn create(config: Config, warn: &mut dyn FnMut(&str)) -> Result<Self, String> {
        let config = Arc::new(config);
        let config_store = Arc::new(ConfigStore::new(config.clone()));
        let crypto = Crypto::from_config(
            config.encryption.key.as_deref(),
            &config.secret,
            config.encryption.required,
        )?;
        if crypto.source() == crate::crypto::Source::Secret {
            warn("hans: encryption.key is not set — deriving the master key from config.secret (set `hans keys generate` output in encryption.key and run `hans keys rotate` to decouple them)");
        }
        let store = Arc::new(Store::open_with_crypto(&config.db, crypto)?);
        let uid_store = store.clone();
        let uid_base = config.sandbox.uid_base;
        let uid_for: UidResolver =
            Arc::new(move |username| uid_store.allocate_uid(username, uid_base));
        let bind_store = store.clone();
        let binding: crate::sandbox::BindingResolver = Arc::new(move |username, uid, dev, ino| {
            bind_store.check_workspace_binding(username, uid, dev, ino)
        });
        let mut sandbox = Sandbox::create(config.sandbox.clone(), Some(uid_for), warn)?;
        sandbox.set_binding_resolver(binding);
        let sandbox = Arc::new(sandbox);
        let limiter = Arc::new(RateLimiter::new());
        let mcp = Arc::new(crate::mcp::McpManager::with_sandbox(
            &config.mcp,
            config.automations.enabled,
            sandbox.clone(),
        ));
        // Per-tool MCP policy (#63): server-global state sealed to the
        // operator (first admin) owner; bootstrap-syncs connected servers.
        mcp.set_tool_policy(
            store.clone(),
            crate::mcp_policy_store::operator_owner(&config),
        );
        // User-owned servers (#103) are persisted per owner. Load them before
        // any agent turn so the first step already re-resolves the registry.
        // A failed load is reported through the operator warning channel with
        // a fixed message: never URLs, credentials or tool schemas.
        match crate::user_mcp_store::configs(&store) {
            // No lock is held at startup, so retiring stops immediately.
            Ok(rows) => drop(mcp.reconcile_user_servers(rows)),
            Err(_) => warn(
                "hans: could not load user MCP servers; their tools stay unavailable until a successful reconcile",
            ),
        }
        let events = Arc::new(crate::events::EventBus::new());
        let attachments = Arc::new(crate::attachment::AttachmentRegistry::from_config(
            events.clone(),
            &config.attachments,
        ));
        let browsers = Arc::new(crate::browser_sandbox::BrowserProfiles::new(
            config.clone(),
            sandbox.clone(),
        ));
        let control_store = store.clone();
        let browser_control = Arc::new(crate::browser::control::BrowserControl::new(
            events.clone(),
            attachments.clone(),
            control_store,
        ));
        let browser_artifacts = Arc::new(crate::browser::artifacts::BrowserArtifacts::new(
            store.clone(),
            events.clone(),
            &config,
        ));
        let browser = crate::browser::build_manager(
            config.clone(),
            mcp.clone(),
            browsers.clone(),
            browser_control.clone(),
            store.clone(),
        );
        let agent_store = store.clone();
        let browser_frames = Arc::new(crate::browser::frames::FramePump::new(
            browser.clone(),
            browser_artifacts.clone(),
            attachments.clone(),
            browser_control.clone(),
            config.browser.frames.fps,
            Arc::new(move |owner, session| {
                agent_store
                    .get_session(session, owner)
                    .ok()
                    .flatten()
                    .map(|entry| entry.agent)
            }),
        ));
        let models = Arc::new(crate::models::ModelRegistry::from_config(&config)?);
        // One shared default provider instance: the registry owns it, so
        // key rotation and model resolution act on the same provider.
        let provider = models
            .resolve(None)
            .map(|(_, provider)| provider)
            .unwrap_or_else(|| Arc::new(crate::provider::NoProvider));
        let jobs = Arc::new(crate::jobs::JobRegistry::with_events(events.clone()));
        let plugins = Arc::new(crate::plugins::Plugins::from_config(&config.plugins)?);
        let mut agent = Agent::new(
            store.clone(),
            sandbox.clone(),
            provider,
            config.agent.clone(),
            config.clone(),
            config.limits.clone(),
            limiter.clone(),
            mcp.clone(),
        );
        agent.set_models(Some(models.clone()));
        agent.set_events(events.clone());
        agent.set_plugins(plugins.clone());
        agent.set_jobs(Some(jobs.clone()));
        agent.browser = Some(browser.clone());
        let gates = Arc::new(crate::gates::ConfigGate::new(
            store.clone(),
            config.tool_gates.clone(),
        ));
        agent.set_gate(gates.clone());
        agent.set_config_store(config_store.clone());
        let agent = Arc::new(agent);
        let automation = Arc::new(crate::automations::AutomationRuntime {
            store: store.clone(),
            sandbox: sandbox.clone(),
            agent: agent.clone(),
            config: config.clone(),
            limiter: limiter.clone(),
            doorbell: Arc::new(crate::automations::Doorbell::new()),
            mcp: mcp.clone(),
            listeners: crate::automation_events::ListenerRegistry::new(),
            models: Some(models.clone()),
            events: events.clone(),
            jobs: Some(jobs.clone()),
        });
        Ok(Self {
            config,
            config_store,
            store,
            sandbox,
            agent,
            limiter,
            mcp,
            automation,
            events,
            attachments,
            browsers,
            browser,
            browser_artifacts,
            browser_control,
            browser_frames,
            gates,
            models,
            jobs,
            plugins,
        })
    }

    pub fn sandbox_kind(&self) -> &'static str {
        self.sandbox.kind_str()
    }

    pub fn config_snapshot(&self) -> Arc<ConfigSnapshot> {
        self.config_store.current()
    }

    pub fn generation(&self) -> u64 {
        self.config_store.generation()
    }

    /// Explicit reload (admin endpoint). Fail-closed: the store validates and
    /// classifies first; only `mcp`, `models`, `toolGates` and `users` can be
    /// applied.
    /// Runtime services are reconciled under the store's write lock *before*
    /// the new snapshot is published, so steps see a consistent pair.
    pub fn reload_config(&self) -> ReloadOutcome {
        let mcp = self.mcp.clone();
        let models = self.models.clone();
        let gates = self.gates.clone();
        // Retired user servers are only collected inside the hook and stopped
        // after `reload_with` released CONFIG_WRITE_LOCK: `stop_all` waits for
        // an in-flight RPC on the connection mutex (up to `mcp.timeoutMs`) and
        // must not stall the reload or every other user's writes.
        let retired = std::sync::Mutex::new(Vec::new());
        let outcome = self.config_store.reload_with(|config, changed_keys| {
            // #103: read the persisted user rows BEFORE any runtime mutation.
            // If a row is undecryptable, `reload_with` aborts without swapping
            // the snapshot; because the read happens first, no operator MCP
            // or models state was mutated either, so the published config
            // and the runtime cannot desync on a failed reload.
            let rows = crate::user_mcp_store::configs(&self.store)?;
            // #131: a users reload re-adds identities from the file. Refuse a
            // *new* name that still has owner rows/workspace: the name-derived
            // DEK would decrypt the leftovers for the new account. Existing
            // names stay governed by the file (role/disabled/password).
            let live_users = self.config.user_list();
            if changed_keys.iter().any(|key| key == "users") {
                for user in config.user_list() {
                    if live_users.iter().any(|old| old.username == user.username) {
                        continue;
                    }
                    if crate::user_wipe::residual_state(
                        &self.store,
                        &user.username,
                        &config.sandbox.data_dir,
                    )
                    .map_err(|_| "cannot check user residual state".to_string())?
                    {
                        return Err("users reload would inherit residual owner data".to_string());
                    }
                }
            }
            // Rebuilding providers is only needed for catalogue changes; an
            // mcp/toolGates reload keeps existing provider/session state.
            if changed_keys.iter().any(|key| key == "models") {
                models.apply_config(config)?;
            }
            mcp.reconcile(&config.mcp);
            // Apply the rows already read above against the freshly reconciled
            // operator registry, so the bidirectional name reservation holds
            // in both directions. Infallible: no `?` after any mutation.
            let user_retired = mcp.reconcile_user_servers(rows);
            retired
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push(user_retired);
            gates.set_config(config.tool_gates.clone());
            // Users are a hot key: publish the file's directory into the
            // shared handle so auth/permissions see it together with the
            // snapshot swap (admin-API writes update the same handle).
            // Removed names lose their in-memory owner state at this last,
            // infallible point: a re-added name must not replay old events or
            // inherit old jobs, attachments, proposals or rate limits.
            if changed_keys.iter().any(|key| key == "users") {
                let next = config.user_list();
                for old in live_users
                    .iter()
                    .filter(|old| !next.iter().any(|user| user.username == old.username))
                {
                    crate::users_admin::purge_runtime_state(self, &old.username);
                }
            }
            self.config.runtime_users.replace(&config.user_list());
            Ok(())
        });
        // The lock is released here; dropping the guards stops the connections.
        drop(retired);
        // A users reload can change the first enabled admin; the operator-owned
        // tool policy attach must follow the live directory, not the startup
        // owner. Done after the lock release: the attach syncs MCP state.
        if let ReloadOutcome::Applied { changed_keys, .. } = &outcome {
            if changed_keys.iter().any(|key| key == "users") {
                crate::users_admin::refresh_operator_owner(self);
            }
        }
        outcome
    }

    /// Config-update -> reconcile bridge for per-user MCP servers (#103).
    /// `user_mcp_http` calls this after every persisted write; existing
    /// sessions pick the change up at their next step because tool resolution
    /// reads the registry on each turn.
    ///
    /// Serialized against every other config writer (reload, MCP admin,
    /// provider keys): the lock covers BOTH the store snapshot and the runtime
    /// apply, so a reconcile can never overwrite a newer snapshot with a
    /// stale one.
    pub fn reconcile_user_servers(&self) -> Result<(), String> {
        let retired = {
            let _guard = crate::admin_providers::config_write_guard();
            self.reconcile_user_servers_locked()?
        };
        // Stop retired connections only after the lock is released.
        drop(retired);
        Ok(())
    }

    /// Same as [`Self::reconcile_user_servers`] for a caller that already
    /// holds `CONFIG_WRITE_LOCK` (e.g. a handler between its persisted write
    /// and the reconcile). The standard mutex is not reentrant, so this
    /// variant must never take the lock itself, and the returned guard must be
    /// dropped only AFTER the caller releases the lock.
    pub(crate) fn reconcile_user_servers_locked(
        &self,
    ) -> Result<crate::mcp::user_servers::RetiredServers, String> {
        let rows = crate::user_mcp_store::configs(&self.store)?;
        Ok(self.mcp.reconcile_user_servers(rows))
    }

    /// Owner-wipe cleanup hook for future user removal: stop/remove every
    /// browser process/profile first, then remove the user's workspace/base
    /// tree. There is no user-removal HTTP surface yet; any future one MUST
    /// call this instead of deleting only rows or only `sandbox.destroy`.
    pub fn wipe_user_data(&self, username: &str) -> Result<(), String> {
        if !crate::config::valid_username(username) {
            return Err("invalid sandbox username".to_string());
        }
        let mut first_error = None;
        if let Err(error) = self
            .browser
            .remove_user(username)
            .and_then(|_| self.browsers.remove_user(username))
        {
            first_error = Some(error);
        }
        if let Err(error) = self.browser_artifacts.remove_user(username) {
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
        self.browser_control.remove_user(username);
        self.browser_frames.remove_user(username);
        // Stop and remove the user's MCP servers first, then their sealed rows:
        // no live connection or write-only credential outlives the owner.
        self.mcp.remove_user_servers(username);
        if let Err(error) = crate::user_mcp_store::wipe_user(&self.store, username) {
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
        if let Err(error) = self.sandbox.destroy(username) {
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod reload_user_servers_tests {
    use super::*;
    use crate::config::validate_config;
    use crate::user_mcp_store::{self, NewUserServer};

    fn write_private(path: &std::path::Path, value: &serde_json::Value) {
        std::fs::write(path, serde_json::to_string(value).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    fn fixture(name: &str) -> (App, std::path::PathBuf, serde_json::Value) {
        let dir = std::env::temp_dir().join(format!(
            "hans-app-reload-users-{name}-{}-{}",
            std::process::id(),
            crate::db::random_id("t")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hans.json");
        let value = serde_json::json!({
            "secret": "0123456789abcdef0123456789abcdef",
            "host": "127.0.0.1",
            "port": 18788,
            "db": dir.join("hans.db"),
            "users": [{"username": "alice",
                "passwordHash": crate::auth::hash_password("pw").unwrap(), "role": "admin"}],
            "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 43000},
            "providers": {"remote": {"type": "openai", "baseUrl": "https://example.invalid/v1",
                "apiKey": "", "model": "stub-model"}},
            "models": [{"id": "m1", "provider": "remote", "default": true}],
            "mcp": {"servers": [], "agents": {}, "timeoutMs": 10_000}
        });
        write_private(&path, &value);
        let mut config = validate_config(&value, &path.display().to_string()).unwrap();
        config.config_path = Some(path.clone());
        config.raw_json = Some(value.clone());
        let app = App::create(config, &mut |_| {}).unwrap();
        (app, path, value)
    }

    #[test]
    fn config_reload_reconciles_persisted_user_rows() {
        let (app, path, mut value) = fixture("reconcile");
        user_mcp_store::insert(
            &app.store,
            "alice",
            &NewUserServer {
                name: "shared",
                url: "https://example.invalid/mcp",
                description: None,
                enabled: true,
                auth: None,
            },
        )
        .unwrap();
        app.reconcile_user_servers().unwrap();
        assert!(app.mcp.user_server_config("alice", "shared").is_some());

        // A config-file reload that adds an operator server with the same
        // name must retire the colliding user row: the bidirectional name
        // reservation is re-established by the post-reconcile user reload.
        value["mcp"] = serde_json::json!({
            "servers": [{"name": "shared", "url": "http://127.0.0.1:19876/mcp"}],
            "agents": {},
            "timeoutMs": 10_000
        });
        write_private(&path, &value);
        let outcome = app.reload_config();
        assert!(
            matches!(outcome, ReloadOutcome::Applied { .. }),
            "{outcome:?}"
        );
        assert!(app.mcp.server_config("shared").is_some());
        assert!(app.mcp.user_server_config("alice", "shared").is_none());
    }

    #[test]
    fn aborted_config_reload_leaves_operator_runtime_unchanged() {
        let (app, path, mut value) = fixture("abort");
        // An undecryptable row makes `user_mcp_store::configs()` fail. Insert
        // it directly so the failure is deterministic and independent of the
        // (deferred) user-server HTTP API.
        {
            let conn = app.store.lock();
            conn.execute(
                "INSERT INTO user_mcp_servers \
                 (username, name, url, description, auth, enabled, created_at, updated_at) \
                 VALUES ('alice', 'bad', 'hans1:malformed', NULL, NULL, 1, 0, 0)",
                [],
            )
            .unwrap();
        }
        // A hot config change that WOULD add an operator server if the reload
        // got as far as `mcp.reconcile`.
        value["mcp"] = serde_json::json!({
            "servers": [{"name": "newop", "url": "http://127.0.0.1:19877/mcp"}],
            "agents": {},
            "timeoutMs": 10_000
        });
        write_private(&path, &value);
        let generation = app.generation();

        let outcome = app.reload_config();
        assert!(
            matches!(outcome, ReloadOutcome::Invalid { .. }),
            "{outcome:?}"
        );
        assert_eq!(app.generation(), generation, "snapshot must not swap");
        assert!(
            app.config_snapshot().config.mcp.servers.is_empty(),
            "config snapshot must stay at the old mcp settings"
        );
        assert!(
            app.mcp.server_config("newop").is_none(),
            "no partial operator reconcile on an aborted reload"
        );
        assert!(app.mcp.user_server_config("alice", "bad").is_none());
    }
}
