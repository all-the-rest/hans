//! Named, per-user psychoscript functions (issue #44): the shared runtime
//! behind the chat `code` tool's `invoke_function` global and the automation
//! `code` actions' `invoke_function` global.
//!
//! A stored function runs in a fresh psychoscript VM with `args` plus only
//! the seven sandbox globals, routed through a caller-supplied host call (so
//! the caller's rate limiter and cancellation flag apply). It deliberately
//! gets no `invoke_function`/`save_function` globals: depth is 0, a stored
//! function cannot recurse or persist further functions.

use crate::commands::CommandContext;
use crate::db::Store;
use crate::function_store::{validate_name, validate_project, StoredFunction, MAX_SOURCE_BYTES};
use crate::sandbox::Sandbox;
use psychoscript::{Clock, Failure, HostFunction, HostResult, HostValue, Limits, Runtime};
use serde_json::Value;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Fail-closed operator switch, mirroring `AutomationConfig`: the API
/// answers `403` until `functions.enabled` is set explicitly. The chat and
/// automation `save_function`/`invoke_function` globals stay installed,
/// but their calls fail with `functions are disabled` while it is off.
#[derive(Clone, Debug)]
pub struct FunctionsConfig {
    pub enabled: bool,
    pub max_per_user: u32,
}

impl Default for FunctionsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_per_user: 20,
        }
    }
}

impl FunctionsConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=200).contains(&self.max_per_user) {
            return Err("functions.maxPerUser must be between 1 and 200".to_string());
        }
        Ok(())
    }
}

/// Strict shape: wrong types are errors, missing keys keep the safe defaults.
pub fn parse_config(root: &Value) -> Result<FunctionsConfig, String> {
    let input = root.get("functions");
    let enabled = match input.and_then(|value| value.get("enabled")) {
        None => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => return Err("functions.enabled must be a boolean".to_string()),
    };
    let max_per_user = match input.and_then(|v| v.get("maxPerUser")) {
        None => 20,
        Some(Value::Number(number)) => match number.as_i64() {
            Some(value) if (1..=200).contains(&value) => value as u32,
            _ => return Err("functions.maxPerUser must be between 1 and 200".to_string()),
        },
        Some(_) => return Err("functions.maxPerUser must be an integer".to_string()),
    };
    let config = FunctionsConfig {
        enabled,
        max_per_user,
    };
    config.validate()?;
    Ok(config)
}

/// Stored-source gate. Unlike automation code there is no word scan: the
/// runtime globals are fixed, so tokens such as `code`/`ui` inside a stored
/// function are inert identifiers, never grants.
pub fn validate_source(source: &str) -> Result<(), String> {
    crate::function_store::validate_source(source)
}

/// Save with the per-user budget enforced for new names only; updating an
/// existing `(project, name)` never counts against the limit.
pub fn save_named(
    store: &Store,
    username: &str,
    project: &str,
    name: &str,
    source: &str,
    max_per_user: u32,
) -> Result<StoredFunction, String> {
    validate_name(name)?;
    validate_project(project)?;
    validate_source(source)?;
    // Count-and-upsert happen in one IMMEDIATE transaction inside the
    // store, so concurrent saves for new names cannot race past the cap.
    store.upsert_function_limited(username, project, name, source, max_per_user)
}

/// Caller-supplied sandbox dispatch: `(tool name, arguments, cancel)`.
/// The chat hook and the automation runtime each install their own limiter
/// and `tools::execute_tool_value` call here.
pub type HostCall =
    Arc<dyn Fn(&str, &Value, &Arc<AtomicBool>) -> Result<Value, String> + Send + Sync>;

pub const SANDBOX_GLOBALS: &[&str] = &[
    "shell",
    "read_file",
    "write_file",
    "edit_file",
    "list_files",
    "glob",
    "grep",
];

#[allow(clippy::too_many_arguments)]
pub fn call_named(
    store: &Store,
    sandbox: &Sandbox,
    username: &str,
    project: &str,
    name: &str,
    args: &Value,
    cancel: &Arc<AtomicBool>,
    timeout_ms: u64,
    host_call: &HostCall,
) -> Result<Value, String> {
    validate_name(name)?;
    validate_project(project)?;
    if cancel.load(Ordering::Relaxed) {
        return Err("aborted".to_string());
    }
    let record = store
        .get_function_by_name(username, project, name)?
        .ok_or_else(|| {
            if project.is_empty() {
                format!("function not found: {name}")
            } else {
                format!("function not found: {project}/{name}")
            }
        })?;
    let source = record
        .source
        .as_deref()
        .ok_or_else(|| "stored function has no source".to_string())?;
    validate_source(source)?;
    if source.len() > MAX_SOURCE_BYTES {
        return Err(format!("source must be <= {MAX_SOURCE_BYTES} bytes"));
    }

    let timeout = timeout_ms.min(sandbox.config().code_timeout_ms).max(1);
    let host_call = host_call.clone();
    let cancel_inner = cancel.clone();
    let args_value = HostValue::from_json(args);
    let runtime = Runtime::make()
        .globals(move |_run| {
            let mut globals: Vec<(&'static str, HostValue)> = vec![("args", args_value.clone())];
            for tool in SANDBOX_GLOBALS {
                let tool = *tool;
                let host_call = host_call.clone();
                let cancel = cancel_inner.clone();
                globals.push((
                    tool,
                    HostValue::Function(HostFunction::new(move |values, _call| {
                        sandbox_host_call(&host_call, &cancel, tool, values)
                    })),
                ));
            }
            globals
        })
        .limits(Limits {
            timeout_ms: Some(timeout),
            max_output_bytes: Some(sandbox.config().code_max_output_bytes),
            max_heap_bytes: Some(sandbox.config().code_max_heap_bytes),
            max_value_depth: Some(32),
            clock: Clock::ThreadCpu,
            slice_ms: Some(timeout.min(5_000)),
        });
    let outcome = runtime.execute(source);
    if let Err(diagnostic) = &outcome.result {
        let mut message = format!(
            "function {name} failed: {}: {}",
            diagnostic.kind,
            diagnostic.message_lossy()
        );
        if let Some((line, column)) = diagnostic.location {
            message.push_str(&format!(" (line {line}:{column})"));
        }
        return Err(message);
    }
    if outcome.truncated {
        return Err(format!("function {name} output truncated"));
    }
    let value = outcome.json().map_err(|error| {
        format!(
            "function {name} result is not JSON: {}",
            error.message_lossy()
        )
    })?;
    store.note_function_call(&record.id)?;
    Ok(value)
}

fn sandbox_host_call(
    host_call: &HostCall,
    cancel: &Arc<AtomicBool>,
    name: &str,
    args: Vec<HostValue>,
) -> HostResult {
    if cancel.load(Ordering::Relaxed) {
        return Err(HostValue::from(Failure::new("AbortError", "run aborted")));
    }
    if args.len() != 1 {
        return Err(HostValue::from(Failure::new(
            "TypeError",
            format!("{name} expects exactly one object argument"),
        )));
    }
    let arguments = args
        .first()
        .and_then(HostValue::to_json)
        .unwrap_or(Value::Null);
    if !arguments.is_object() {
        return Err(HostValue::from(Failure::new(
            "TypeError",
            format!("{name} expects one object argument"),
        )));
    }
    match host_call(name, &arguments, cancel) {
        Ok(value) => Ok(HostValue::from_json(&value)),
        Err(message) => Err(HostValue::from(Failure::new("ToolError", message))),
    }
}

/// Slash command `/function list|create|delete`. The full config is only
/// reachable through the automation runtime handle the HTTP layer supplies;
/// without it the command fails closed.
pub fn command(ctx: &mut CommandContext<'_>, args: &str) -> Result<(), String> {
    let runtime = ctx
        .automation
        .as_ref()
        .ok_or_else(|| "functions are unavailable in this context".to_string())?;
    let config = &runtime.config.functions;
    if !config.enabled {
        return Err("functions are disabled (set functions.enabled)".to_string());
    }
    let mut parts = args.trim().splitn(2, char::is_whitespace);
    let action = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("").trim();
    match action {
        "list" => {
            let list = ctx.store.list_functions(ctx.username)?;
            if list.is_empty() {
                return ctx.note("no functions");
            }
            let lines: Vec<String> = list
                .iter()
                .map(|item| {
                    let label = if item.project.is_empty() {
                        item.name.clone()
                    } else {
                        format!("{}/{}", item.project, item.name)
                    };
                    format!("{} {} calls={}", item.id, label, item.call_count)
                })
                .collect();
            ctx.note(&lines.join("\n"))
        }
        "create" => {
            let body: Value = serde_json::from_str(rest)
                .map_err(|error| format!("/function create needs a JSON object: {error}"))?;
            let name = body
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| "name must be a string".to_string())?;
            let project = match body.get("project") {
                None | Some(Value::Null) => "",
                Some(Value::String(text)) => text.as_str(),
                Some(_) => return Err("project must be a string".to_string()),
            };
            let source = body
                .get("source")
                .and_then(Value::as_str)
                .ok_or_else(|| "source must be a string".to_string())?;
            let item = save_named(
                ctx.store,
                ctx.username,
                project,
                name,
                source,
                config.max_per_user,
            )?;
            ctx.store
                .audit_best_effort(ctx.username, "function.save", &item.id, None);
            ctx.note(&format!("saved function {} as {}", item.name, item.id))
        }
        "delete" => {
            if rest.is_empty() {
                return Err("/function delete needs an id".to_string());
            }
            let id = rest.split_whitespace().next().unwrap_or("");
            if !ctx.store.delete_function(id, ctx.username)? {
                return Err("function not found".to_string());
            }
            ctx.store
                .audit_best_effort(ctx.username, "function.delete", id, None);
            ctx.note(&format!("deleted {id}"))
        }
        other => Err(format!(
            "unknown /function action: {other} (use list|create|delete)"
        )),
    }
}
