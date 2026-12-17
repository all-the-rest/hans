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
    /// Startup-only values: host/port/db/secret/users/roles/sandbox/SSO and
    /// encryption. Hot values (MCP, tool gates) live in `config_store`.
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
            attachments.clone(),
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
        agent.set_jobs(Some(jobs.clone()));
        agent.set_attachments(attachments.clone());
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
    /// classifies first; only `mcp`, `models` and `toolGates` can be applied.
    /// Runtime services are reconciled under the store's write lock *before*
    /// the new snapshot is published, so steps see a consistent pair.
    pub fn reload_config(&self) -> ReloadOutcome {
        let mcp = self.mcp.clone();
        let models = self.models.clone();
        let gates = self.gates.clone();
        self.config_store.reload_with(|config, changed_keys| {
            // Rebuilding providers is only needed for catalogue changes; an
            // mcp/toolGates reload keeps existing provider/session state.
            if changed_keys.iter().any(|key| key == "models") {
                models.apply_config(config)?;
            }
            mcp.reconcile(&config.mcp);
            gates.set_config(config.tool_gates.clone());
            Ok(())
        })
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
        self.browser_artifacts.remove_user(username);
        self.browser_control.remove_user(username);
        self.browser_frames.remove_user(username);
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
