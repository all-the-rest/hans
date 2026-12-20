//! psychoscript plugin runtime (#143).
//!
//! A plugin is a psychoscript source with a `// hans-plugin: {...}` manifest
//! header. The host compiles the source plus a fixed dispatcher once, then
//! runs one entry per event with only the declared capability globals bound.
//! Function values cannot leave a run, so there are no live callbacks across
//! events: state lives in the host store and every invocation starts fresh.
//!
//! Sources are embedded (`plugins/<name>.ps`) or read from the operator
//! directory (`<db dir>/plugins/<name>.ps`). Nothing here can reach the
//! filesystem, network or another owner except through the host functions in
//! [`crate::psycho_plugin_host`].

use crate::commands::CommandSpec;
use crate::plugin_session::{sanitize_note, PluginCommand, PluginSession, PluginTurn};
use crate::plugins::{Capability, PluginManifest, PromptSection, SessionPlugin};
use crate::psycho_plugin_host::{session_facts, Bindings};
use psychoscript::{Clock, Code, Compiled, Limits, Outcome, ProgramOptions, Runtime};
use serde_json::{json, Value};
use std::sync::Arc;

pub use loader::{load_all, load_all_with};

/// Whether a plugin source of this name is embedded in the binary.
pub fn is_embedded(name: &str) -> bool {
    loader::is_embedded(name)
}

pub const HEADER_PREFIX: &str = "// hans-plugin:";

/// Budgets for one plugin invocation, from the sandbox's code limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PluginLimits {
    pub timeout_ms: u64,
    pub max_heap_bytes: u64,
    pub max_output_bytes: usize,
    pub max_value_depth: usize,
}

impl Default for PluginLimits {
    fn default() -> Self {
        Self {
            timeout_ms: 5_000,
            max_heap_bytes: 16 * 1024 * 1024,
            max_output_bytes: 64 * 1024,
            max_value_depth: 32,
        }
    }
}

impl PluginLimits {
    fn vm(self) -> Limits {
        let timeout_ms = self.timeout_ms.max(1);
        Limits {
            timeout_ms: Some(timeout_ms),
            max_output_bytes: Some(self.max_output_bytes.max(1024)),
            max_heap_bytes: Some(self.max_heap_bytes.max(1024 * 1024)),
            max_value_depth: Some(
                self.max_value_depth
                    .clamp(1, psychoscript::MAX_VALUE_DEPTH_LIMIT),
            ),
            clock: Clock::ThreadCpu,
            slice_ms: Some(timeout_ms.min(5_000)),
        }
    }
}

/// Appended to every plugin source before compiling: one dispatcher serves
/// every entry, and the entry and arguments are per-run bindings.
const DISPATCHER: &str = r#"
;(function (__hans_entry, __hans_args, __hans_ctx) {
  if (__hans_entry === "command") { return command(__hans_args, __hans_ctx); }
  if (__hans_entry === "promptSection") { return promptSection(__hans_args); }
  if (__hans_entry === "afterTurn") { return afterTurn(__hans_args); }
  if (__hans_entry === "rpc") { return rpc(__hans_args.method, __hans_args.params); }
  if (__hans_entry === "pinsSession") { return pinsSession(__hans_args); }
  if (__hans_entry === "probe") {
    return {
      command: typeof command,
      promptSection: typeof promptSection,
      afterTurn: typeof afterTurn,
      rpc: typeof rpc,
      pinsSession: typeof pinsSession
    };
  }
  throw new Error("unknown plugin entry: " + __hans_entry);
})(__hans_entry, __hans_args, __hans_ctx);
"#;

/// One psychoscript-backed session plugin.
pub struct PsychoPlugin {
    manifest: PluginManifest,
    /// `None` for a disabled plugin: its manifest and entries are known, but
    /// its program was never compiled or executed.
    compiled: Option<Compiled>,
    entries: Vec<loader::Entry>,
    limits: PluginLimits,
    commands: Vec<CommandSpec>,
}

impl PsychoPlugin {
    fn has(&self, entry: loader::Entry) -> bool {
        self.entries.contains(&entry)
    }

    fn execute(
        &self,
        entry: &str,
        args: Value,
        ctx: Value,
        bindings: Option<&Bindings>,
    ) -> Result<Value, String> {
        let Some(compiled) = &self.compiled else {
            return Err("plugin is disabled".to_string());
        };
        let mut runtime = Runtime::make().limits(self.limits.vm());
        if let Some(bindings) = bindings {
            let globals = bindings.globals();
            runtime = runtime.globals(move |_run| globals.clone());
        }
        let options = ProgramOptions::new().bindings([
            ("__hans_entry", Value::String(entry.to_string())),
            ("__hans_args", args),
            ("__hans_ctx", ctx),
        ]);
        let outcome = runtime.execute_with(Code::Compiled(compiled), &options);
        check_outcome(outcome)
    }

    fn probe(&self) -> Result<(), String> {
        let value = self.execute("probe", Value::Null, Value::Null, None)?;
        let object = value
            .as_object()
            .ok_or_else(|| "plugin probe must return an object".to_string())?;
        for entry in &self.entries {
            let kind = object
                .get(entry.name())
                .and_then(Value::as_str)
                .unwrap_or("undefined");
            if kind != "function" {
                return Err(format!(
                    "plugin entry '{}' is not an exported function",
                    entry.name()
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
fn load_one(source: &str, origin: &str, limits: PluginLimits) -> Result<Arc<PsychoPlugin>, String> {
    load_one_with(source, origin, limits, &|_| true)
}

fn load_one_with(
    source: &str,
    origin: &str,
    limits: PluginLimits,
    enabled: &dyn Fn(&PluginManifest) -> bool,
) -> Result<Arc<PsychoPlugin>, String> {
    let raw = loader::header(source).map_err(|error| format!("plugin {origin}: {error}"))?;
    let manifest =
        loader::manifest_of(&raw).map_err(|error| format!("plugin {origin}: {error}"))?;
    // `goal` owns a reserved core frame and the goal compatibility projection:
    // only the embedded source may use that name, whatever the duplicate
    // detection says and before anything is compiled or probed.
    if manifest.name == "goal" && !origin.starts_with("embedded:") {
        return Err(format!(
            "plugin 'goal' is reserved for the embedded goal plugin ({origin})"
        ));
    }
    let entries = loader::entries_of(&raw.entries, &manifest.capabilities)
        .map_err(|error| format!("plugin '{}': {error}", manifest.name))?;
    let commands = if manifest.supports(Capability::Commands) {
        vec![command_spec(&manifest)]
    } else {
        Vec::new()
    };
    if !enabled(&manifest) {
        // Manifest and entries are validated, but the program never runs:
        // a disabled plugin must not execute its top-level code.
        return Ok(Arc::new(PsychoPlugin {
            manifest,
            compiled: None,
            entries,
            limits,
            commands,
        }));
    }
    let compiled =
        loader::compile(source).map_err(|error| format!("plugin '{}': {error}", manifest.name))?;
    let plugin = PsychoPlugin {
        manifest,
        compiled: Some(compiled),
        entries,
        limits,
        commands,
    };
    plugin
        .probe()
        .map_err(|error| format!("plugin '{}': {error}", plugin.manifest.name))?;
    Ok(Arc::new(plugin))
}

fn check_outcome(outcome: Outcome) -> Result<Value, String> {
    // Console output never reaches the client: forward it to the server log,
    // one bounded printable line each.
    for line in outcome.log_lines() {
        eprintln!("hans: plugin log: {}", sanitize_note(&line));
    }
    match outcome.json() {
        Ok(_) if outcome.truncated => {
            Err("plugin output exceeded the configured limit".to_string())
        }
        Ok(value) => Ok(value),
        Err(diagnostic) => {
            let mut message = format!("{}: {}", diagnostic.kind, diagnostic.message_lossy());
            if let Some((line, column)) = diagnostic.location {
                message.push_str(&format!(" (line {line}:{column})"));
            }
            Err(message)
        }
    }
}

fn expect_null(value: &Value, entry: &str) -> Result<(), String> {
    if value.is_null() {
        Ok(())
    } else {
        Err(format!("{entry} must return null"))
    }
}

fn command_spec(manifest: &PluginManifest) -> CommandSpec {
    CommandSpec {
        name: manifest.name.clone().into(),
        usage: format!("{} [args]", manifest.name).into(),
        summary: if manifest.description.is_empty() {
            "Plugin command".to_string()
        } else {
            manifest.description.clone()
        }
        .into(),
        run: None,
    }
}

impl SessionPlugin for PsychoPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    fn commands(&self) -> Vec<CommandSpec> {
        self.commands.clone()
    }

    fn prompt_section(&self, session: &PluginSession<'_>) -> Result<Option<PromptSection>, String> {
        if !self.has(loader::Entry::PromptSection) {
            return Ok(None);
        }
        let state = if self.manifest.supports(Capability::SessionState) {
            session.load()?
        } else {
            None
        };
        let bindings = Bindings::from_session(session, &self.manifest);
        let value = self.execute(
            "promptSection",
            state.unwrap_or(Value::Null),
            json!({}),
            Some(&bindings),
        )?;
        match value {
            Value::Null => Ok(None),
            Value::String(text) if !text.is_empty() => Ok(Some(PromptSection {
                label: self.manifest.name.clone(),
                text,
            })),
            Value::String(_) => Ok(None),
            _ => Err("promptSection must return null or a string".to_string()),
        }
    }

    fn after_turn(&self, turn: &mut PluginTurn<'_>) -> Result<(), String> {
        if !self.has(loader::Entry::AfterTurn) {
            return Ok(());
        }
        let bindings = Bindings::from_turn(turn, &self.manifest)?;
        let ctx = json!({"session": session_facts(turn.session().session())});
        let result = self.execute("afterTurn", ctx, json!({}), Some(&bindings));
        for event in bindings.take_events() {
            if !turn.raw_emit(&event) {
                break;
            }
        }
        expect_null(&result?, "afterTurn")
    }

    fn rpc(
        &self,
        session: &PluginSession<'_>,
        method: &str,
        params: &Value,
    ) -> Result<Value, String> {
        if !self.has(loader::Entry::Rpc) {
            return Err("unknown rpc method".to_string());
        }
        // `get` is read-only: only state reads and session facts are bound.
        let bindings = Bindings::from_rpc(session, &self.manifest);
        self.execute(
            "rpc",
            json!({"method": method, "params": params}),
            json!({}),
            Some(&bindings),
        )
    }

    fn run_command(
        &self,
        view: &mut PluginCommand<'_>,
        name: &str,
        args: &str,
    ) -> Result<(), String> {
        if !self.has(loader::Entry::Command) {
            return Err(format!(
                "plugin '{}' has no command entry",
                self.manifest.name
            ));
        }
        if name != self.manifest.name {
            return Err(format!("unknown plugin command: /{name}"));
        }
        let bindings = Bindings::from_command(view, &self.manifest)?;
        let ctx = json!({
            "session": session_facts(view.session().session()),
            "command": {"name": name, "args": args},
        });
        let result = self.execute(
            "command",
            Value::String(args.to_string()),
            ctx,
            Some(&bindings),
        );
        for event in bindings.take_events() {
            if !view.raw_emit(&event) {
                break;
            }
        }
        expect_null(&result?, "command")
    }

    fn pins_session(&self, state: &Value) -> bool {
        if !self.has(loader::Entry::PinsSession) {
            return false;
        }
        match self.execute("pinsSession", state.clone(), Value::Null, None) {
            Ok(Value::Bool(pinned)) => pinned,
            // Fail closed: a broken pin check keeps the session.
            _ => true,
        }
    }

    fn session_view(&self, session: &PluginSession<'_>) -> Result<Option<(String, Value)>, String> {
        if !self.manifest.supports(Capability::SessionView) {
            return Ok(None);
        }
        if !self.manifest.supports(Capability::Rpc) || !self.has(loader::Entry::Rpc) {
            return Err("sessionView requires the rpc capability and entry".to_string());
        }
        // Null is a value, not an omission: a session-view field stays
        // present and explicitly null when the plugin has nothing yet (the
        // pre-plugin `goal: null` contract).
        let value = self.rpc(session, "get", &json!({}))?;
        Ok(Some((self.manifest.name.clone(), value)))
    }
}

#[path = "psycho_plugin_loader.rs"]
mod loader;

#[cfg(test)]
#[path = "psycho_plugin_tests.rs"]
mod tests;
