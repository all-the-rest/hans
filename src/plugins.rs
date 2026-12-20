//! Built-in session plugin API (issue #142).
//!
//! Plugins are Rust modules compiled into the binary and registered in
//! [`builtin`]. There is no dynamic loading, no WASM and no new dependency:
//! the manifest is a declaration, the trait is the public surface, and each
//! capability gates whether a hook can even be reached. Built-in code is
//! trusted code; capabilities are an API contract, not a sandbox between
//! plugins.
//!
//! See `docs/plugins.md` for the manifest, enable/disable config, the
//! capability model, versioning and the state storage contract.

use crate::commands::CommandSpec;
use crate::config_plugins::PluginsConfig;
use crate::db::{Session, Store};
use crate::sandbox::Sandbox;
use serde_json::Value;

/// Version of this plugin API. A breaking change to [`SessionPlugin`],
/// [`PluginManifest`] or the state/HTTP contract bumps this; additive changes
/// keep it. Plugins are compiled in, so there is no ABI negotiation - the
/// constant documents the contract clients and operators can rely on.
pub const PUBLIC_API_VERSION: &str = "1";

/// What a plugin is allowed to expose. Every hook is additionally gated by
/// its capability: a plugin that implements `commands()` without declaring
/// [`Capability::Commands`] never gets a command route.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Capability {
    /// Slash commands on the command endpoint and in `/help`.
    Commands,
    /// Per-session state in `session_plugin_state` (encrypted, owner-bound).
    SessionState,
    /// A labelled section appended to the system prompt.
    PromptSection,
    /// Observation after a successful turn, including emitting client events.
    TurnHook,
    /// Owner-scoped JSON over `GET /api/sessions/:id/plugins/{name}`.
    Rpc,
    /// Running owner commands in the sandbox.
    SandboxExec,
    /// Writing audit rows for plugin actions.
    Audit,
}

impl Capability {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Commands => "commands",
            Self::SessionState => "sessionState",
            Self::PromptSection => "promptSection",
            Self::TurnHook => "turnHook",
            Self::Rpc => "rpc",
            Self::SandboxExec => "sandboxExec",
            Self::Audit => "audit",
        }
    }
}

/// Static description of one plugin. `enabled_by_default` is only the
/// fallback; an operator's `plugins.<name>.enabled` wins.
#[derive(Debug)]
pub struct PluginManifest {
    pub name: &'static str,
    pub version: &'static str,
    pub description: &'static str,
    pub capabilities: &'static [Capability],
    pub enabled_by_default: bool,
}

impl PluginManifest {
    pub fn supports(&self, capability: Capability) -> bool {
        self.capabilities.contains(&capability)
    }
}

/// One labelled block of plugin-provided prompt text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PromptSection {
    pub label: &'static str,
    pub text: String,
}

/// The public surface a session plugin implements. Every method has a safe
/// default, so a plugin only overrides what its manifest declares.
pub trait SessionPlugin: Send + Sync {
    fn manifest(&self) -> &'static PluginManifest;

    fn commands(&self) -> &'static [CommandSpec] {
        &[]
    }

    fn prompt_section(
        &self,
        _session: &PluginSession<'_>,
    ) -> Result<Option<PromptSection>, String> {
        Ok(None)
    }

    fn after_turn(&self, _turn: &mut PluginTurn<'_>) -> Result<(), String> {
        Ok(())
    }

    fn rpc(
        &self,
        _session: &PluginSession<'_>,
        _method: &str,
        _params: &Value,
    ) -> Result<Value, String> {
        Err("unknown rpc method".to_string())
    }
}

pub use crate::plugin_session::{PluginSession, PluginTurn};

struct Entry {
    plugin: &'static dyn SessionPlugin,
    enabled: bool,
}

/// The registry built from the compiled-in plugins and the operator config.
pub struct Plugins {
    entries: Vec<Entry>,
}

impl Plugins {
    /// Built-ins in declaration order, with the config's enabled overrides.
    pub fn from_config(config: &PluginsConfig) -> Result<Self, String> {
        Self::from_builtin(builtin(), config)
    }

    fn from_builtin(
        builtins: &'static [&'static dyn SessionPlugin],
        config: &PluginsConfig,
    ) -> Result<Self, String> {
        let mut entries = Vec::with_capacity(builtins.len());
        for plugin in builtins {
            let manifest = plugin.manifest();
            let enabled = config.is_enabled(manifest.name, manifest.enabled_by_default);
            entries.push(Entry {
                plugin: *plugin,
                enabled,
            });
        }
        for name in config.entries.keys() {
            if !entries
                .iter()
                .any(|entry| entry.plugin.manifest().name == name)
            {
                return Err(format!("plugins.{name} is not a known plugin"));
            }
        }
        Ok(Self { entries })
    }

    /// Every compiled-in plugin, enabled or not.
    pub fn all(&self) -> impl Iterator<Item = &'static dyn SessionPlugin> + '_ {
        self.entries.iter().map(|entry| entry.plugin)
    }

    /// A compiled-in plugin by name, enabled or not. Callers that serve a
    /// request use [`Self::active`].
    pub fn get(&self, name: &str) -> Option<&'static dyn SessionPlugin> {
        self.entries
            .iter()
            .find(|entry| entry.plugin.manifest().name == name)
            .map(|entry| entry.plugin)
    }

    pub fn enabled(&self, name: &str) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.enabled && entry.plugin.manifest().name == name)
    }

    /// Enabled plugin by name: the only lookup that may serve a request.
    pub fn active(&self, name: &str) -> Option<&'static dyn SessionPlugin> {
        self.entries
            .iter()
            .find(|entry| entry.enabled && entry.plugin.manifest().name == name)
            .map(|entry| entry.plugin)
    }

    fn enabled_plugins(&self) -> impl Iterator<Item = &'static dyn SessionPlugin> + '_ {
        self.entries
            .iter()
            .filter(|entry| entry.enabled)
            .map(|entry| entry.plugin)
    }

    /// Slash commands of enabled plugins that declare `Commands`, in
    /// built-in order. Core commands are resolved first by `commands::run`.
    pub fn commands(&self) -> Vec<&'static CommandSpec> {
        self.enabled_plugins()
            .filter(|plugin| plugin.manifest().supports(Capability::Commands))
            .flat_map(|plugin| plugin.commands().iter())
            .collect()
    }

    pub fn command(&self, name: &str) -> Option<&'static CommandSpec> {
        self.commands().into_iter().find(|spec| spec.name == name)
    }

    pub fn prompt_sections(
        &self,
        store: &Store,
        session: &Session,
        username: &str,
    ) -> Result<Vec<PromptSection>, String> {
        let mut sections = Vec::new();
        for plugin in self.enabled_plugins() {
            if !plugin.manifest().supports(Capability::PromptSection) {
                continue;
            }
            let plugin_session = PluginSession::new(store, session, username, plugin);
            match plugin.prompt_section(&plugin_session) {
                Ok(Some(section)) => sections.push(section),
                Ok(None) => {}
                Err(error) => {
                    return Err(format!(
                        "plugin '{}' prompt section failed: {error}",
                        plugin.manifest().name
                    ))
                }
            }
        }
        Ok(sections)
    }

    /// Run every enabled turn hook. Errors are returned as note texts: the
    /// caller writes them to the transcript, the turn stream never fails.
    pub fn after_turn(
        &self,
        store: &Store,
        sandbox: &Sandbox,
        session: &Session,
        username: &str,
        emit: &mut dyn FnMut(&Value) -> bool,
    ) -> Vec<String> {
        let mut notes = Vec::new();
        for plugin in self.enabled_plugins() {
            if !plugin.manifest().supports(Capability::TurnHook) {
                continue;
            }
            let plugin_session = PluginSession::new(store, session, username, plugin);
            let mut turn = PluginTurn::new(plugin_session, sandbox, &mut *emit);
            if let Err(error) = plugin.after_turn(&mut turn) {
                notes.push(format!(
                    "Plugin '{}' failed after the turn: {error}",
                    plugin.manifest().name
                ));
            }
        }
        notes
    }

    pub fn rpc(
        &self,
        store: &Store,
        session: &Session,
        username: &str,
        name: &str,
        method: &str,
        params: &Value,
    ) -> Result<Value, String> {
        let plugin = self
            .active(name)
            .ok_or_else(|| format!("unknown plugin: {name}"))?;
        if !plugin.manifest().supports(Capability::Rpc) {
            return Err(format!("plugin '{name}' does not expose RPC"));
        }
        let plugin_session = PluginSession::new(store, session, username, plugin);
        plugin.rpc(&plugin_session, method, params)
    }
}

impl Default for Plugins {
    fn default() -> Self {
        Self::from_config(&PluginsConfig::default()).unwrap_or_else(|_| Self {
            entries: Vec::new(),
        })
    }
}

/// The compiled-in plugin list. Adding a plugin is one entry here plus its
/// module; the registry order is the order hooks run in.
pub fn builtin() -> &'static [&'static dyn SessionPlugin] {
    &[]
}

/// Manifest of a compiled-in plugin, used by config validation.
pub fn builtin_manifest(name: &str) -> Option<&'static PluginManifest> {
    builtin()
        .iter()
        .find(|plugin| plugin.manifest().name == name)
        .map(|plugin| plugin.manifest())
}

#[cfg(test)]
#[path = "plugins_tests.rs"]
mod tests;
