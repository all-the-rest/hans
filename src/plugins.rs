//! Session plugin API (issues #142, #143).
//!
//! A plugin is either native Rust code compiled into the binary or a
//! psychoscript program run by [`crate::psycho_plugin`]. The manifest is a
//! declaration, the trait is the public surface, and each capability gates
//! whether a hook can even be reached. Owner isolation is enforced by the data
//! model (`session_plugin_state` is sealed to the session owner), not by
//! capabilities alone.
//!
//! See `docs/plugins.md` for the manifest, enable/disable config, the
//! capability model, versioning, the runtime contract and state storage.

use crate::commands::CommandSpec;
use serde_json::Value;
use std::sync::Arc;

/// Version of this plugin API. A breaking change to [`SessionPlugin`],
/// [`PluginManifest`] or the state/HTTP contract bumps this; additive changes
/// keep it. Every manifest carries the version it was written for
/// (`api_version`), and a manifest newer than this constant is refused.
pub const PUBLIC_API_VERSION: &str = "1";

/// Frame `type`s and event namespaces the core host itself emits. A plugin
/// frame may only use one when it is the plugin's own top-level type (see
/// [`is_reserved_frame_type`] and `plugin_frame`).
///
/// A plugin frame type is always `<plugin>` or `<plugin>.<rest>`, so reserving
/// every plain turn-stream type plus the first segment of every core event
/// namespace is enough to make impersonation impossible.
pub const RESERVED_FRAME_TYPES: &[&str] = &[
    // Plain turn-stream frames.
    "done",
    "error",
    "user",
    "assistant",
    "message",
    "step",
    "compaction",
    "context_estimate",
    "tool_call",
    "tool_result",
    "text_delta",
    "reasoning_delta",
    "tool_args_delta",
    "ui",
    "subagent",
    "note",
    "goal",
    "permission_asked",
    "permission_replied",
    "form_asked",
    "form_replied",
    "handoff_requested",
    // First segments of core event namespaces (dotted events).
    "session",
    "queue",
    "automation",
    "job",
    "attachment",
    "mcp",
    "config",
    "provider",
    "run",
    "notification",
    "permission",
    "form",
    "handoff",
    "tool",
    "turn",
];

/// Whether a frame type belongs to the core event vocabulary.
pub fn is_reserved_frame_type(kind: &str) -> bool {
    RESERVED_FRAME_TYPES.contains(&kind)
}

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
    /// Observation after a successful turn, including enqueueing a prompt.
    TurnHook,
    /// Owner-scoped JSON over `GET /api/sessions/:id/plugins/{name}`.
    Rpc,
    /// Running owner commands in the sandbox.
    SandboxExec,
    /// Writing audit rows for plugin actions.
    Audit,
    /// Writing notes to the transcript and emitting client events.
    Emit,
    /// Extra fields in `GET /api/sessions/:id`: owner-only, except the
    /// `goal` compatibility field, which shared readers also get.
    SessionView,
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
            Self::Emit => "emit",
            Self::SessionView => "sessionView",
        }
    }

    /// The manifest name, or `None` for an unknown capability.
    pub fn named(name: &str) -> Option<Self> {
        [
            Self::Commands,
            Self::SessionState,
            Self::PromptSection,
            Self::TurnHook,
            Self::Rpc,
            Self::SandboxExec,
            Self::Audit,
            Self::Emit,
            Self::SessionView,
        ]
        .into_iter()
        .find(|capability| capability.as_str() == name)
    }
}

/// Description of one plugin. `enabled_by_default` is only the fallback; an
/// operator's `plugins.<name>.enabled` wins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginManifest {
    pub name: String,
    pub version: String,
    /// The [`PUBLIC_API_VERSION`] the plugin was written against.
    pub api_version: String,
    pub description: String,
    pub capabilities: Vec<Capability>,
    pub enabled_by_default: bool,
}

impl PluginManifest {
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
            api_version: PUBLIC_API_VERSION.to_string(),
            description: String::new(),
            capabilities: Vec::new(),
            enabled_by_default: false,
        }
    }

    pub fn with_capabilities(mut self, capabilities: impl IntoIterator<Item = Capability>) -> Self {
        self.capabilities = capabilities.into_iter().collect();
        self
    }

    pub fn supports(&self, capability: Capability) -> bool {
        self.capabilities.contains(&capability)
    }
}

/// Fail-closed manifest checks shared by every plugin kind: a stable name,
/// a supported API version and no duplicated capabilities.
pub fn validate_manifest(manifest: &PluginManifest) -> Result<(), String> {
    let name = manifest.name.as_str();
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "plugin name must match [A-Za-z0-9._-]{{1,64}}: {name:?}"
        ));
    }
    // A reserved core frame type would let the plugin impersonate a core
    // event, including through a dotted name (`session.created` starts with
    // the reserved `session` namespace). `goal` is the owner-approved
    // exception: the goal mechanism is the plugin that owns that frame
    // namespace (#144).
    let first_segment = name.split('.').next().unwrap_or(name);
    if is_reserved_frame_type(first_segment) && name != "goal" {
        return Err(format!(
            "plugin name '{name}' starts with a reserved core frame type"
        ));
    }
    if manifest.version.is_empty() || manifest.version.len() > 64 {
        return Err(format!("plugin '{name}' must have a 1..64 byte version"));
    }
    let api: u32 = manifest
        .api_version
        .parse()
        .map_err(|_| format!("plugin '{name}' has an invalid apiVersion"))?;
    let current: u32 = PUBLIC_API_VERSION.parse().unwrap_or(1);
    if api == 0 || api > current {
        return Err(format!(
            "plugin '{name}' requires apiVersion {api}, but this host supports {PUBLIC_API_VERSION}"
        ));
    }
    for (index, capability) in manifest.capabilities.iter().enumerate() {
        if manifest.capabilities[..index].contains(capability) {
            return Err(format!(
                "plugin '{name}' declares '{}' twice",
                capability.as_str()
            ));
        }
    }
    Ok(())
}

/// One labelled block of plugin-provided prompt text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PromptSection {
    pub label: String,
    pub text: String,
}

/// The public surface a session plugin implements. Every method has a safe
/// default, so a plugin only overrides what its manifest declares.
pub trait SessionPlugin: Send + Sync {
    fn manifest(&self) -> &PluginManifest;

    fn commands(&self) -> Vec<CommandSpec> {
        Vec::new()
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

    /// Dispatch one of this plugin's own commands. The spec has already been
    /// resolved to this plugin, so a runtime-backed plugin knows its identity.
    fn run_command(
        &self,
        _view: &mut PluginCommand<'_>,
        _name: &str,
        _args: &str,
    ) -> Result<(), String> {
        Err("plugin command dispatch is not implemented".to_string())
    }

    /// Whether this plugin's stored state must keep the session from being
    /// deleted by retention (an active mechanism, like an active goal).
    fn pins_session(&self, _state: &Value) -> bool {
        false
    }

    /// Extra owner-only fields for `GET /api/sessions/:id`, keyed by field
    /// name. Errors are skipped, never fatal.
    fn session_view(
        &self,
        _session: &PluginSession<'_>,
    ) -> Result<Option<(String, Value)>, String> {
        Ok(None)
    }
}

pub use crate::plugin_session::{PluginCommand, PluginSession, PluginTurn};
pub use plugin_registry::Plugins;

#[path = "plugin_registry.rs"]
mod plugin_registry;

/// The compiled-in native plugins. Psychoscript plugins are loaded by
/// [`crate::psycho_plugin::load_all`] from the embedded sources and the
/// operator directory.
pub fn builtin() -> Vec<Arc<dyn SessionPlugin>> {
    Vec::new()
}

/// Manifest of a compiled-in native plugin, used by config validation.
pub fn builtin_manifest(name: &str) -> Option<PluginManifest> {
    builtin()
        .iter()
        .find(|plugin| plugin.manifest().name == name)
        .map(|plugin| plugin.manifest().clone())
}

#[cfg(test)]
#[path = "plugins_tests.rs"]
mod tests;
