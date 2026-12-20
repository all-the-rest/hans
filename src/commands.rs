//! Slash-command registry (issue #42). Clients resolve a leading `/` into a
//! dedicated POST; normal messages never reach this module.

use crate::db::{Session, Store};
use crate::goals::Goal;
use crate::plugins::Plugins;
use crate::sandbox::Sandbox;
use serde_json::Value;
use std::sync::Arc;

pub struct CommandContext<'a> {
    pub store: &'a Store,
    pub sandbox: &'a Sandbox,
    pub session: &'a Session,
    pub username: &'a str,
    /// Only the HTTP layer has the full runtime; standalone tests pass `None`.
    pub automation: Option<Arc<crate::automations::AutomationRuntime>>,
    /// Enabled built-in plugins; `None` in tests that only exercise core
    /// commands.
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

pub struct CommandSpec {
    pub name: &'static str,
    pub usage: &'static str,
    pub summary: &'static str,
    pub run: fn(&mut CommandContext<'_>, &str) -> Result<(), String>,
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

/// Adding a slash command is one entry here plus its implementation.
pub const COMMANDS: &[CommandSpec] = &[
    CommandSpec {
        name: "goal",
        usage: "goal <text>",
        summary: "Set, show, pause, resume, verify or clear the session goal",
        run: crate::goals::command,
    },
    CommandSpec {
        name: "automation",
        usage: "automation list|create|stats|events|status|pause|resume|run|delete",
        summary: "Manage background automations (when enabled)",
        run: crate::automations::command,
    },
    CommandSpec {
        name: "function",
        usage: "function list|create|delete",
        summary: "Manage persisted functions (when enabled)",
        run: crate::functions::command,
    },
    CommandSpec {
        name: "help",
        usage: "help",
        summary: "List available commands",
        run: help,
    },
];

pub fn find(name: &str) -> Option<&'static CommandSpec> {
    COMMANDS.iter().find(|spec| spec.name == name)
}

/// Core commands win over plugin commands with the same name.
pub fn run(ctx: &mut CommandContext<'_>, name: &str, args: &str) -> Result<(), String> {
    let spec = find(name)
        .or_else(|| ctx.plugins.and_then(|plugins| plugins.command(name)))
        .ok_or_else(|| format!("unknown command: /{name}"))?;
    (spec.run)(ctx, args)
}
