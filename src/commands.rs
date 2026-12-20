//! Slash-command registry (issue #42). Clients resolve a leading `/` into a
//! dedicated POST; normal messages never reach this module.

use crate::db::{Session, Store};
use crate::goals::Goal;
use crate::plugins::Plugins;
use crate::sandbox::Sandbox;
use serde_json::Value;
use std::borrow::Cow;
use std::sync::Arc;

pub struct CommandContext<'a> {
    pub store: &'a Arc<Store>,
    pub sandbox: &'a Arc<Sandbox>,
    pub session: &'a Session,
    pub username: &'a str,
    /// Only the HTTP layer has the full runtime; standalone tests pass `None`.
    pub automation: Option<Arc<crate::automations::AutomationRuntime>>,
    /// Enabled plugins; `None` in tests that only exercise core commands.
    pub plugins: Option<&'a Plugins>,
    pub emit: &'a mut dyn FnMut(&Value) -> bool,
}

impl CommandContext<'_> {
    /// Write a note row into the transcript and stream it to the client.
    pub fn note(&mut self, text: &str) -> Result<(), String> {
        crate::goals::emit_note(self.store, self.session, self.username, text, self.emit)
    }

    pub fn emit_goal(&mut self, goal: Option<&Goal>) -> Result<(), String> {
        crate::goals::emit_goal(self.emit, goal)
    }
}

/// One command handler: a plain function pointer, so core commands stay a
/// const table. Plugin commands are dispatched by name instead (their
/// dispatch needs the plugin identity).
pub type CommandFn = fn(&mut CommandContext<'_>, &str) -> Result<(), String>;

/// One command. Core commands carry a plain function; plugin commands leave
/// `run` empty because their dispatch needs the plugin identity, which
/// `Plugins::run_command` supplies.
#[derive(Clone, Debug)]
pub struct CommandSpec {
    pub name: Cow<'static, str>,
    pub usage: Cow<'static, str>,
    pub summary: Cow<'static, str>,
    pub run: Option<CommandFn>,
}

impl CommandSpec {
    pub const fn core(
        name: &'static str,
        usage: &'static str,
        summary: &'static str,
        run: CommandFn,
    ) -> Self {
        Self {
            name: Cow::Borrowed(name),
            usage: Cow::Borrowed(usage),
            summary: Cow::Borrowed(summary),
            run: Some(run),
        }
    }
}

fn help(ctx: &mut CommandContext<'_>, _args: &str) -> Result<(), String> {
    let mut lines = vec!["Available commands:".to_string()];
    for spec in COMMANDS {
        lines.push(format!("/{} — {}", spec.usage, spec.summary));
    }
    if let Some(plugins) = ctx.plugins {
        for spec in plugins.commands() {
            lines.push(format!("/{} — {}", spec.usage, spec.summary));
        }
    }
    ctx.note(&lines.join("\n"))
}

/// Adding a core slash command is one entry here plus its implementation.
pub const COMMANDS: &[CommandSpec] = &[
    CommandSpec::core(
        "goal",
        "goal <text>",
        "Set, show, pause, resume, verify or clear the session goal",
        crate::goals::command,
    ),
    CommandSpec::core(
        "automation",
        "automation list|create|stats|events|status|pause|resume|run|delete",
        "Manage background automations (when enabled)",
        crate::automations::command,
    ),
    CommandSpec::core(
        "function",
        "function list|create|delete",
        "Manage persisted functions (when enabled)",
        crate::functions::command,
    ),
    CommandSpec::core("help", "help", "List available commands", help),
];

pub fn find(name: &str) -> Option<&'static CommandSpec> {
    COMMANDS.iter().find(|spec| spec.name == name)
}

/// Core commands win over plugin commands with the same name.
pub fn run(ctx: &mut CommandContext<'_>, name: &str, args: &str) -> Result<(), String> {
    if let Some(spec) = find(name) {
        let run = spec
            .run
            .ok_or_else(|| format!("command /{name} has no handler"))?;
        return run(ctx, args);
    }
    let plugins = ctx.plugins;
    if let Some(plugins) = plugins {
        if plugins.command_owner(name).is_some() {
            return plugins.run_command(ctx, name, args);
        }
    }
    Err(format!("unknown command: /{name}"))
}
