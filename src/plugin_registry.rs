//! The plugin registry (`plugins.rs` re-exports `Plugins`).
//!
//! Split out of `plugins.rs` to stay under the reviewable-size target.

use super::{
    builtin, validate_manifest, Capability, PluginCommand, PluginSession, PluginTurn,
    PromptSection, SessionPlugin,
};
use crate::commands::{CommandContext, CommandSpec};
use crate::config_plugins::PluginsConfig;
use crate::db::{Session, Store};
use crate::plugin_session::sanitize_note;
use crate::sandbox::Sandbox;
use serde_json::Value;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

struct Entry {
    plugin: Arc<dyn SessionPlugin>,
    enabled: bool,
}

/// Session-view fields plus the per-plugin failures.
pub(crate) type SessionViewResult = (Vec<(String, Value)>, Vec<(String, String)>);

/// The registry built from the compiled-in and operator plugins plus config.
#[derive(Default)]
pub struct Plugins {
    entries: Vec<Entry>,
}

impl Plugins {
    pub fn from_config(config: &PluginsConfig) -> Result<Self, String> {
        let mut plugins: Vec<Arc<dyn SessionPlugin>> = builtin();
        // Disabled plugins are only parsed, never compiled or probed, so no
        // disabled top-level code runs at startup or during retention.
        plugins.extend(crate::psycho_plugin::load_all_with(
            config.directory.as_deref(),
            config.limits,
            &|manifest| config.is_enabled(&manifest.name, manifest.enabled_by_default),
        )?);
        Self::from_plugins(plugins, config)
    }

    pub(crate) fn from_plugins(
        plugins: Vec<Arc<dyn SessionPlugin>>,
        config: &PluginsConfig,
    ) -> Result<Self, String> {
        let mut entries: Vec<Entry> = Vec::with_capacity(plugins.len());
        for plugin in plugins {
            validate_manifest(plugin.manifest())?;
            let name = &plugin.manifest().name;
            if entries
                .iter()
                .any(|entry| entry.plugin.manifest().name == *name)
            {
                return Err(format!("plugin '{name}' is loaded twice"));
            }
            // A dotted name must not shadow another plugin: `foo` and
            // `foo.bar` would share one frame namespace and one lookup.
            if let Some(other) = entries.iter().find(|entry| {
                let other = &entry.plugin.manifest().name;
                name.starts_with(&format!("{other}.")) || other.starts_with(&format!("{name}."))
            }) {
                return Err(format!(
                    "plugin '{name}' overlaps plugin '{}'",
                    other.plugin.manifest().name
                ));
            }
            let enabled = config.is_enabled(
                &plugin.manifest().name,
                plugin.manifest().enabled_by_default,
            );
            entries.push(Entry { plugin, enabled });
        }
        for name in config.entries.keys() {
            if !entries
                .iter()
                .any(|entry| entry.plugin.manifest().name == *name)
            {
                return Err(format!("plugins.{name} is not a known plugin"));
            }
        }
        Ok(Self { entries })
    }

    /// Every loaded plugin, enabled or not.
    pub fn all(&self) -> impl Iterator<Item = &dyn SessionPlugin> + '_ {
        self.entries.iter().map(|entry| entry.plugin.as_ref())
    }

    /// A loaded plugin by name, enabled or not. Request paths use
    /// [`Self::active`].
    pub fn get(&self, name: &str) -> Option<&dyn SessionPlugin> {
        self.entries
            .iter()
            .find(|entry| entry.plugin.manifest().name == name)
            .map(|entry| entry.plugin.as_ref())
    }

    pub fn enabled(&self, name: &str) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.enabled && entry.plugin.manifest().name == name)
    }

    /// Enabled plugin by name: the only lookup that may serve a request.
    pub fn active(&self, name: &str) -> Option<&dyn SessionPlugin> {
        self.entries
            .iter()
            .find(|entry| entry.enabled && entry.plugin.manifest().name == name)
            .map(|entry| entry.plugin.as_ref())
    }

    fn enabled_plugins(&self) -> impl Iterator<Item = &dyn SessionPlugin> + '_ {
        self.entries
            .iter()
            .filter(|entry| entry.enabled)
            .map(|entry| entry.plugin.as_ref())
    }

    /// Slash commands of enabled plugins that declare `Commands`, in
    /// registry order. Core commands are resolved first by `commands::run`.
    pub fn commands(&self) -> Vec<CommandSpec> {
        self.enabled_plugins()
            .filter(|plugin| plugin.manifest().supports(Capability::Commands))
            .flat_map(|plugin| plugin.commands())
            .collect()
    }

    pub fn command(&self, name: &str) -> Option<CommandSpec> {
        self.commands().into_iter().find(|spec| spec.name == name)
    }

    /// The enabled plugin owning a command name, so dispatch can carry the
    /// plugin identity a plain function pointer cannot.
    pub fn command_owner(&self, name: &str) -> Option<&dyn SessionPlugin> {
        self.enabled_plugins().find(|plugin| {
            plugin.manifest().supports(Capability::Commands)
                && plugin.commands().iter().any(|spec| spec.name == name)
        })
    }

    pub fn run_command(
        &self,
        ctx: &mut CommandContext<'_>,
        name: &str,
        args: &str,
    ) -> Result<(), String> {
        let plugin = self
            .command_owner(name)
            .ok_or_else(|| format!("unknown plugin command: /{name}"))?;
        let mut view = PluginCommand::new(
            PluginSession::new(ctx.store, ctx.session, plugin),
            ctx.sandbox,
            ctx.queue_max_depth,
            &mut *ctx.emit,
        );
        plugin.run_command(&mut view, name, args)
    }

    /// Prompt sections of enabled plugins. A failing plugin is skipped, never
    /// fatal: it can neither break the step nor widen tools or permissions.
    pub fn prompt_sections(&self, store: &Arc<Store>, session: &Session) -> Vec<PromptSection> {
        let mut sections = Vec::new();
        for plugin in self.enabled_plugins() {
            if !plugin.manifest().supports(Capability::PromptSection) {
                continue;
            }
            let plugin_session = PluginSession::new(store, session, plugin);
            match plugin.prompt_section(&plugin_session) {
                Ok(Some(section)) => sections.push(section),
                Ok(None) => {}
                Err(error) => eprintln!(
                    "hans: plugin '{}' prompt section failed: {}",
                    plugin.manifest().name,
                    sanitize_note(&error)
                ),
            }
        }
        sections
    }

    /// Run every enabled turn hook. Errors are returned as sanitized note
    /// texts: the caller writes them to the transcript, the turn never fails.
    #[allow(clippy::too_many_arguments)]
    pub fn after_turn(
        &self,
        store: &Arc<Store>,
        sandbox: &Arc<Sandbox>,
        session: &Session,
        emit: &mut dyn FnMut(&Value) -> bool,
        queue_max_depth: u32,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Vec<String> {
        let mut notes = Vec::new();
        for plugin in self.enabled_plugins() {
            if !plugin.manifest().supports(Capability::TurnHook) {
                continue;
            }
            let plugin_session = PluginSession::new(store, session, plugin);
            let mut turn = PluginTurn::new(plugin_session, sandbox, &mut *emit, queue_max_depth)
                .with_cancel(cancel.clone());
            if let Err(error) = plugin.after_turn(&mut turn) {
                notes.push(format!(
                    "Plugin '{}' failed after the turn: {}",
                    plugin.manifest().name,
                    sanitize_note(&error)
                ));
            }
        }
        notes
    }

    pub fn rpc(
        &self,
        store: &Arc<Store>,
        session: &Session,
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
        let plugin_session = PluginSession::new(store, session, plugin);
        plugin.rpc(&plugin_session, method, params)
    }

    /// Owner-only extra session fields. Callers must already have scoped the
    /// session to the authenticated owner; failing plugins are skipped.
    pub fn session_view(&self, store: &Arc<Store>, session: &Session) -> Vec<(String, Value)> {
        let (fields, errors) = self.session_view_with_errors(store, session);
        for (name, error) in errors {
            eprintln!("hans: plugin '{name}' session view failed: {error}");
        }
        fields
    }

    /// [`Self::session_view`] plus the failures. The goal compatibility field
    /// must stay distinguishable from "no goal": its caller turns an error
    /// into a 500, while third-party fields stay fail-soft.
    pub fn session_view_with_errors(
        &self,
        store: &Arc<Store>,
        session: &Session,
    ) -> SessionViewResult {
        let mut fields = Vec::new();
        let mut errors = Vec::new();
        for plugin in self.enabled_plugins() {
            if !plugin.manifest().supports(Capability::SessionView) {
                continue;
            }
            let plugin_session = PluginSession::new(store, session, plugin);
            match plugin.session_view(&plugin_session) {
                Ok(Some(field)) => fields.push(field),
                Ok(None) => {}
                Err(error) => errors.push((plugin.manifest().name.clone(), sanitize_note(&error))),
            }
        }
        (fields, errors)
    }

    /// One named plugin's session-view field. The goal compatibility
    /// projection on shared sessions is the only caller: every other plugin
    /// field stays owner-only.
    pub fn session_view_for(
        &self,
        store: &Arc<Store>,
        session: &Session,
        name: &str,
    ) -> Option<(String, Value)> {
        match self.session_view_for_checked(store, session, name) {
            Ok(field) => field,
            Err(error) => {
                eprintln!("hans: plugin '{name}' session view failed: {error}");
                None
            }
        }
    }

    /// [`Self::session_view_for`] with the plugin error propagated. The goal
    /// compatibility field uses this for shared readers too: a corrupt goal
    /// must stay distinguishable from "no goal".
    pub fn session_view_for_checked(
        &self,
        store: &Arc<Store>,
        session: &Session,
        name: &str,
    ) -> Result<Option<(String, Value)>, String> {
        let Some(plugin) = self.active(name) else {
            return Ok(None);
        };
        if !plugin.manifest().supports(Capability::SessionView) {
            return Ok(None);
        }
        let plugin_session = PluginSession::new(store, session, plugin);
        plugin.session_view(&plugin_session)
    }

    /// Fail closed: unknown plugin state pins the session rather than being
    /// silently discarded by retention. Disabled plugin code is never run for
    /// that decision either: its state pins conservatively, exactly like the
    /// state of a plugin that no longer exists. A plugin without
    /// `SessionState` never pins (it has no state row it may interpret).
    pub fn pins_session(&self, name: &str, state: &Value) -> bool {
        let Some(entry) = self
            .entries
            .iter()
            .find(|entry| entry.plugin.manifest().name == name)
        else {
            return true;
        };
        if !entry.enabled {
            return true;
        }
        entry.plugin.manifest().supports(Capability::SessionState)
            && entry.plugin.pins_session(state)
    }
}
