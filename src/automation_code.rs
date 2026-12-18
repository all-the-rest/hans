//! Pure helpers for automation execution: Code Mode host bindings, shell
//! policy validation, output bounds, identifiers and schedule calculation.
//! Run-option parsing lives in `run_pins.rs`; shell execution in
//! `automation_shell.rs`.

use crate::automation_store::Automation;
use crate::cron::{self, Trigger, Tz};
use crate::db::{now_ms, Store};
use crate::ratelimit::RateLimiter;
use crate::sandbox::Sandbox;
use psychoscript::{Failure, HostResult, HostValue};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub(crate) const MAX_OUTPUT_BYTES: usize = 32 * 1024;

pub(crate) const CODE_GLOBALS: &[&str] = &[
    "shell",
    "read_file",
    "write_file",
    "edit_file",
    "list_files",
    "glob",
    "grep",
];

pub(crate) struct CodeContext {
    pub(crate) sandbox: Arc<Sandbox>,
    pub(crate) username: String,
    pub(crate) limiter: Arc<RateLimiter>,
    pub(crate) tool_calls_per_minute: u32,
    pub(crate) cancel: Arc<AtomicBool>,
}

pub(crate) fn code_host_call(
    context: &CodeContext,
    name: &str,
    args: Vec<HostValue>,
) -> HostResult {
    if context.cancel.load(Ordering::Relaxed) {
        return Err(HostValue::from(Failure::new("AbortError", "run aborted")));
    }
    if !CODE_GLOBALS.contains(&name) {
        return Err(HostValue::from(Failure::new(
            "TypeError",
            "tool is not available in automations",
        )));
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
    context
        .limiter
        .check(
            &format!("tools:{}", context.username),
            context.tool_calls_per_minute,
            60_000,
            now_ms().max(0) as u64,
        )
        .map_err(|retry| {
            HostValue::from(Failure::new(
                "ToolError",
                format!("tool rate limit exceeded; retry in {retry} ms"),
            ))
        })?;
    match crate::tools::execute_tool_value(
        &context.sandbox,
        &context.username,
        name,
        &arguments,
        &context.cancel,
    ) {
        Ok(value) => Ok(HostValue::from_json(&value)),
        Err(message) => Err(HostValue::from(Failure::new("ToolError", message))),
    }
}

pub(crate) struct FunctionContext {
    pub(crate) store: Arc<Store>,
    pub(crate) sandbox: Arc<Sandbox>,
    pub(crate) username: String,
    pub(crate) limiter: Arc<RateLimiter>,
    pub(crate) tool_calls_per_minute: u32,
    pub(crate) enabled: bool,
    pub(crate) timeout_ms: u64,
    pub(crate) cancel: Arc<AtomicBool>,
}

pub(crate) fn code_invoke_function(context: &FunctionContext, args: Vec<HostValue>) -> HostResult {
    if context.cancel.load(Ordering::Relaxed) {
        return Err(HostValue::from(Failure::new("AbortError", "run aborted")));
    }
    if !context.enabled {
        return Err(HostValue::from(Failure::new(
            "ToolError",
            "functions are disabled",
        )));
    }
    if args.len() != 1 {
        return Err(HostValue::from(Failure::new(
            "TypeError",
            "invoke_function expects exactly one object argument",
        )));
    }
    let arguments = args
        .first()
        .and_then(HostValue::to_json)
        .unwrap_or(Value::Null);
    if !arguments.is_object() {
        return Err(HostValue::from(Failure::new(
            "TypeError",
            "invoke_function expects one object argument",
        )));
    }
    context
        .limiter
        .check(
            &format!("tools:{}", context.username),
            context.tool_calls_per_minute,
            60_000,
            now_ms().max(0) as u64,
        )
        .map_err(|retry| {
            HostValue::from(Failure::new(
                "ToolError",
                format!("tool rate limit exceeded; retry in {retry} ms"),
            ))
        })?;
    let name = match arguments.get("name").and_then(Value::as_str) {
        Some(name) if !name.is_empty() => name.to_string(),
        _ => {
            return Err(HostValue::from(Failure::new(
                "ToolError",
                "invoke_function requires a name",
            )))
        }
    };
    let project = match arguments.get("project") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(_) => {
            return Err(HostValue::from(Failure::new(
                "ToolError",
                "project must be a string",
            )))
        }
    };
    let fn_args = match arguments.get("args") {
        None | Some(Value::Null) => json!({}),
        Some(value) => value.clone(),
    };
    let host_call: crate::functions::HostCall = {
        let sandbox = context.sandbox.clone();
        let username = context.username.clone();
        let limiter = context.limiter.clone();
        let limit = context.tool_calls_per_minute;
        Arc::new(move |tool, tool_args, cancel| {
            limiter
                .check(
                    &format!("tools:{username}"),
                    limit,
                    60_000,
                    now_ms().max(0) as u64,
                )
                .map_err(|retry| format!("tool rate limit exceeded; retry in {retry} ms"))?;
            crate::tools::execute_tool_value(&sandbox, &username, tool, tool_args, cancel)
        })
    };
    match crate::functions::call_named(
        &context.store,
        &context.sandbox,
        &context.username,
        &project,
        &name,
        &fn_args,
        &context.cancel,
        context.timeout_ms,
        &host_call,
    ) {
        Ok(value) => Ok(HostValue::from_json(&value)),
        Err(message) => Err(HostValue::from(Failure::new("ToolError", message))),
    }
}

pub(crate) const MAX_COMMAND_BYTES: usize = 8 * 1024;

/// Fixed shell policy shared by creation-time validation and every run.
pub(crate) fn shell_policy(command: &str) -> Result<(), String> {
    if command.is_empty() || command.len() > MAX_COMMAND_BYTES {
        return Err(format!(
            "shell command must be 1..{MAX_COMMAND_BYTES} bytes"
        ));
    }
    if command.contains(['\0', '\n', '\r']) {
        return Err("shell command must be a single line without NUL bytes".to_string());
    }
    for denied in ["sudo", "chown", "mount ", "setuid"] {
        if command
            .split_whitespace()
            .any(|word| word == denied.trim_end())
        {
            return Err(format!("shell command is not authorized: {denied}"));
        }
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) struct ActionResult {
    pub(crate) outcome: &'static str,
    pub(crate) output: Option<String>,
    pub(crate) state: Option<String>,
    pub(crate) done: bool,
    pub(crate) paused: bool,
    /// Deterministic inbox message id when this run delivered a prompt
    /// into a session (`msg_aut_<id>_<run>`), for the run-history row.
    pub(crate) message_id: Option<String>,
    /// Session a prompt was delivered into (the automation thread for
    /// `destination: same`, the freshly created thread for `new-thread`).
    pub(crate) destination: Option<String>,
}

impl ActionResult {
    pub(crate) fn ok(output: Option<String>) -> Self {
        Self {
            outcome: "ok",
            output,
            state: None,
            done: false,
            paused: false,
            message_id: None,
            destination: None,
        }
    }

    pub(crate) fn paused(output: &str) -> Self {
        Self {
            outcome: "skipped",
            output: Some(truncate(output)),
            state: None,
            done: false,
            paused: true,
            message_id: None,
            destination: None,
        }
    }
}

pub(crate) fn truncate(text: &str) -> String {
    let mut end = text.len().min(MAX_OUTPUT_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

pub(crate) fn new_id(prefix: &str) -> String {
    let mut bytes = [0u8; 12];
    getrandom::fill(&mut bytes).expect("operating system random source");
    let mut out = String::with_capacity(prefix.len() + 24);
    out.push_str(prefix);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Next slot after a run. Missed `every`/`cron` slots are skipped rather than
/// replayed in a burst. `runNow` never calls this.
pub fn next_due(automation: &Automation, now: i64) -> Option<i64> {
    if let Some(expires) = automation.expires_at {
        if expires <= now {
            return None;
        }
    }
    let tz = cron::parse_tz(&automation.tz).unwrap_or(Tz::Utc);
    let parsed = cron::parse_trigger(&automation.trigger).ok()?;
    match parsed {
        Trigger::At(at) => (at > now).then_some(at),
        Trigger::Every(seconds) => {
            let interval = seconds.saturating_mul(1000).max(1);
            let last = automation.next_due_at.min(now);
            let steps = (now - last) / interval + 1;
            let next = (last as i128 + steps as i128 * interval as i128).min(i64::MAX as i128);
            let next = next as i64;
            automation
                .expires_at
                .map_or(Some(next), |expires| (next <= expires).then_some(next))
        }
        Trigger::Cron(expression) => {
            // HNS #81: shared DST-aware helper; IANA offsets are not constant.
            cron::next_due_ms(&expression, tz, now)
                .filter(|due| automation.expires_at.is_none_or(|expires| *due <= expires))
        }
        Trigger::Event { .. } => None,
    }
}
