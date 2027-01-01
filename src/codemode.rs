//! Code Mode: programs run in a confined psychoscript VM and reach the sandbox
//! only through schema-described host functions.
//!
//! The VM has no filesystem, network, process or timer access. Each host
//! function call is a normal Hans tool call, so it runs inside the same
//! kernel-enforced per-user sandbox as the chat tools.

use crate::config::SandboxConfig;
use crate::sandbox::Sandbox;
use crate::tools;
use psychoscript::{Clock, Failure, HostFunction, HostResult, HostValue, Limits, Outcome, Runtime};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const MAX_PROGRAM_BYTES: usize = 64 * 1024;

/// One host callback for a session-bound tool. The agent loop supplies these
/// from its own methods, so the callback inherits the agent allowlist, the
/// authenticated owner, the rate limiter and the turn's cancellation flag.
pub type SessionHook = Arc<dyn Fn(&Value) -> Result<String, String> + Send + Sync>;

/// Structured-result hook for `invoke_function`: unlike session hooks it
/// returns a JSON value, not a confirmation string.
pub type FunctionHook = Arc<dyn Fn(&Value) -> Result<Value, String> + Send + Sync>;

/// Storage hook for the eight `storage_*` globals: receives the global
/// name and the JSON-converted argument list (storage calls are
/// positional, not single-object). Returns a structured JSON value.
pub type StorageHook = Arc<dyn Fn(&str, Vec<Value>) -> Result<Value, String> + Send + Sync>;

/// One callback for all ten headless browser globals. Its first argument is
/// the browser tool name; the second is that tool's strict argument object.
pub type BrowserHook = Arc<dyn Fn(&str, &Value) -> Result<String, String> + Send + Sync>;

/// Turn-gate check run before every host call (global name + arguments).
/// `Err` becomes a `ToolError`, so a denied/asked-out call fails closed
/// inside the program exactly like a direct tool denial.
pub type GateHook = Arc<dyn Fn(&str, &Value) -> Result<(), String> + Send + Sync>;

/// Tools that need a session (and therefore cannot live in the generic sandbox
/// executor). `code` is deliberately absent: Code Mode must not recurse.
pub struct CodeHooks {
    pub rename_session: SessionHook,
    pub ui: SessionHook,
    pub app_bundle: SessionHook,
    pub document: SessionHook,
    /// Explicit publication is offered only by a real chat Code Mode turn.
    pub publish_file: Option<SessionHook>,
    pub task: SessionHook,
    /// `None` withholds the `invoke_function` global (e.g. in tests that
    /// never exercise persisted functions).
    pub invoke_function: Option<FunctionHook>,
    pub save_function: SessionHook,
    /// `None` still installs the storage globals, but every call fails
    /// closed (automation-scoped names report the missing automation
    /// context; global names report unavailability).
    pub storage: Option<StorageHook>,
    /// Turn gate applied to every host call in this context.
    pub gate: Option<GateHook>,
    /// Headless browser globals. `None` omits all of them (disabled, plan,
    /// missing permission or no network); present hooks repeat all gates.
    pub browser: Option<BrowserHook>,
}

pub type DiscoveryHook = Arc<dyn Fn(&str, &Value) -> Result<(), String> + Send + Sync>;

struct Context {
    sandbox: Arc<Sandbox>,
    username: String,
    cancel: Arc<AtomicBool>,
    hooks: Option<Arc<CodeHooks>>,
    discovery: Option<DiscoveryHook>,
}

fn check_cancel(cancel: &AtomicBool) -> Result<(), HostValue> {
    if cancel.load(Ordering::Relaxed) {
        Err(HostValue::from(Failure::new("AbortError", "run aborted")))
    } else {
        Ok(())
    }
}

fn object_argument(args: Vec<HostValue>, name: &str) -> Result<Value, HostValue> {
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
    Ok(arguments)
}

fn gate_check(context: &Context, name: &str, arguments: &Value) -> Result<(), HostValue> {
    if let Some(gate) = context.hooks.as_ref().and_then(|hooks| hooks.gate.as_ref()) {
        gate(name, arguments)
            .map_err(|message| HostValue::from(Failure::new("ToolError", message)))?;
    }
    Ok(())
}

fn invoke(context: &Context, name: &str, args: Vec<HostValue>) -> HostResult {
    check_cancel(&context.cancel)?;
    let arguments = object_argument(args, name)?;
    gate_check(context, name, &arguments)?;
    match tools::execute_tool_value(
        &context.sandbox,
        &context.username,
        name,
        &arguments,
        &context.cancel,
    ) {
        Ok(value) => {
            if let Some(observe) = &context.discovery {
                observe(name, &arguments)
                    .map_err(|message| HostValue::from(Failure::new("ToolError", message)))?;
            }
            Ok(HostValue::from_json(&value))
        }
        Err(message) => Err(HostValue::from(Failure::new("ToolError", message))),
    }
}

fn invoke_hook(context: &Context, name: &str, args: Vec<HostValue>) -> HostResult {
    check_cancel(&context.cancel)?;
    let arguments = object_argument(args, name)?;
    let hooks = context
        .hooks
        .as_ref()
        .ok_or_else(|| HostValue::from(Failure::new("TypeError", "session tool has no hooks")))?;
    gate_check(context, name, &arguments)?;
    if name == "invoke_function" {
        let hook = hooks.invoke_function.as_ref().ok_or_else(|| {
            HostValue::from(Failure::new(
                "TypeError",
                "invoke_function is not available in this context",
            ))
        })?;
        return match hook(&arguments) {
            Ok(value) => Ok(HostValue::from_json(&value)),
            Err(message) => Err(HostValue::from(Failure::new("ToolError", message))),
        };
    }
    if name == "publish_file" {
        let hook = hooks.publish_file.as_ref().ok_or_else(|| {
            HostValue::from(Failure::new("TypeError", "file publication unavailable"))
        })?;
        // Publishing may not bypass an existing path-specific read decision.
        gate_check(context, "read_file", &arguments)?;
        return hook(&arguments)
            .map(|text| HostValue::from_json(&Value::String(text)))
            .map_err(|message| HostValue::from(Failure::new("ToolError", message)));
    }
    let hook = match name {
        "rename_session" => &hooks.rename_session,
        "ui" => &hooks.ui,
        "app_bundle" => &hooks.app_bundle,
        "document" => &hooks.document,
        "task" => &hooks.task,
        "save_function" => &hooks.save_function,
        _ => return Err(HostValue::from(Failure::new("TypeError", "unknown tool"))),
    };
    match hook(&arguments) {
        Ok(text) => Ok(HostValue::from_json(&Value::String(text))),
        Err(message) => Err(HostValue::from(Failure::new("ToolError", message))),
    }
}

fn invoke_browser(context: &Context, name: &'static str, args: Vec<HostValue>) -> HostResult {
    check_cancel(&context.cancel)?;
    let arguments = object_argument(args, name)?;
    gate_check(context, name, &arguments)?;
    let hook = context
        .hooks
        .as_ref()
        .and_then(|hooks| hooks.browser.as_ref())
        .ok_or_else(|| {
            HostValue::from(Failure::new("ToolError", "browser tools are unavailable"))
        })?;
    match hook(name, &arguments) {
        Ok(text) => Ok(HostValue::from_json(&Value::String(text))),
        Err(message) => Err(HostValue::from(Failure::new("ToolError", message))),
    }
}

fn invoke_storage(context: &Context, name: &'static str, args: Vec<HostValue>) -> HostResult {
    check_cancel(&context.cancel)?;
    let values: Vec<Value> = args
        .iter()
        .map(|value| value.to_json().unwrap_or(Value::Null))
        .collect();
    if let Some(hooks) = context.hooks.as_ref() {
        gate_check(context, name, &json!({"args": values}))?;
        if let Some(hook) = hooks.storage.as_ref() {
            return match hook(name, values) {
                Ok(value) => Ok(HostValue::from_json(&value)),
                Err(message) => Err(HostValue::from(Failure::new("ToolError", message))),
            };
        }
    }
    // No storage hook in this context (chat without an agent turn, or a
    // hook-less test): fail closed. Automation-scoped names must never
    // silently fall back to the global namespace.
    let message = if crate::storage_host::is_automation_storage_name(name) {
        format!("{name} requires an automation context")
    } else {
        format!("{name} is not available in this context")
    };
    Err(HostValue::from(Failure::new("ToolError", message)))
}

/// `session` selects the session-bound dispatcher; every other global is a
/// normal `tools.rs` call that stays inside the kernel sandbox.
fn global(
    context: &Arc<Context>,
    name: &'static str,
    session: bool,
) -> (&'static str, HostFunction) {
    let context = context.clone();
    (
        name,
        HostFunction::new(move |args, _call| {
            if session {
                invoke_hook(&context, name, args)
            } else {
                invoke(&context, name, args)
            }
        }),
    )
}

fn browser_global(context: &Arc<Context>, name: &'static str) -> (&'static str, HostFunction) {
    let context = context.clone();
    (
        name,
        HostFunction::new(move |args, _call| invoke_browser(&context, name, args)),
    )
}

fn render(outcome: &Outcome) -> String {
    let mut output = String::new();
    match &outcome.result {
        Ok(data) => {
            output.push_str("result: ");
            match serde_json::to_string_pretty(&data.to_json()) {
                Ok(text) => output.push_str(&text),
                Err(_) => output.push_str("null"),
            }
        }
        Err(diagnostic) => {
            output.push_str(&format!(
                "code failed: {}: {}",
                diagnostic.kind,
                diagnostic.message_lossy()
            ));
            if let Some((line, column)) = diagnostic.location {
                output.push_str(&format!(" (line {line}:{column})"));
            }
            for suggestion in diagnostic.suggestions_lossy() {
                output.push_str(&format!("\nsuggestion: {suggestion}"));
            }
        }
    }
    let logs = outcome.log_lines();
    if !logs.is_empty() {
        output.push_str("\nlogs:");
        for line in logs {
            output.push('\n');
            output.push_str(&line);
        }
    }
    if outcome.truncated {
        output.push_str("\n[hans: code output truncated]");
    }
    output
}

/// Run a program with the seven sandbox globals and, when the caller is an
/// agent turn, the six session-bound globals (`rename_session`, `ui`,
/// `app_bundle`, `document`, `task`, `save_function`) plus the conditional
/// `invoke_function` global when the caller supplies that hook.
/// `tools::execute_tool_value`
/// calls this without hooks; the agent loop passes them so session tools keep
/// their owner scope and policy checks.
pub fn run(
    sandbox: &Arc<Sandbox>,
    username: &str,
    source: &str,
    config: &SandboxConfig,
    cancel: &Arc<AtomicBool>,
    hooks: Option<CodeHooks>,
) -> Result<String, String> {
    run_with_discovery(sandbox, username, source, config, cancel, hooks, None)
}

pub fn run_with_discovery(
    sandbox: &Arc<Sandbox>,
    username: &str,
    source: &str,
    config: &SandboxConfig,
    cancel: &Arc<AtomicBool>,
    hooks: Option<CodeHooks>,
    discovery: Option<DiscoveryHook>,
) -> Result<String, String> {
    if source.trim().is_empty() {
        return Err("source must not be empty".to_string());
    }
    if source.len() > MAX_PROGRAM_BYTES {
        return Err(format!("code program exceeds {MAX_PROGRAM_BYTES} bytes"));
    }
    if cancel.load(Ordering::Relaxed) {
        return Err("aborted".to_string());
    }

    let context = Arc::new(Context {
        sandbox: sandbox.clone(),
        username: username.to_string(),
        cancel: cancel.clone(),
        hooks: hooks.map(Arc::new),
        discovery,
    });
    let timeout = config.code_timeout_ms;
    let slice = timeout.min(5_000);
    let runtime = Runtime::make()
        .globals(move |_run| {
            let mut globals = vec![
                global(&context, "shell", false),
                global(&context, "read_file", false),
                global(&context, "write_file", false),
                global(&context, "edit_file", false),
                global(&context, "list_files", false),
                global(&context, "glob", false),
                global(&context, "grep", false),
            ];
            if context.hooks.is_some() {
                globals.extend([
                    global(&context, "rename_session", true),
                    global(&context, "ui", true),
                    global(&context, "app_bundle", true),
                    global(&context, "document", true),
                    global(&context, "task", true),
                    global(&context, "save_function", true),
                ]);
                if context
                    .hooks
                    .as_ref()
                    .is_some_and(|hooks| hooks.publish_file.is_some())
                {
                    globals.push(global(&context, "publish_file", true));
                }
                if context
                    .hooks
                    .as_ref()
                    .is_some_and(|hooks| hooks.invoke_function.is_some())
                {
                    globals.push(global(&context, "invoke_function", true));
                }
                if context
                    .hooks
                    .as_ref()
                    .is_some_and(|hooks| hooks.browser.is_some())
                {
                    for name in crate::browser::TOOL_NAMES {
                        globals.push(browser_global(&context, name));
                    }
                }
            }
            // Storage globals are always installed; without a storage
            // hook (or an automation context) every call fails closed.
            for name in crate::storage_host::AUTOMATION_STORAGE_GLOBALS
                .iter()
                .copied()
                .chain(crate::storage_host::GLOBAL_STORAGE_GLOBALS.iter().copied())
            {
                let context = context.clone();
                globals.push((
                    name,
                    HostFunction::new(move |args, _call| invoke_storage(&context, name, args)),
                ));
            }
            globals
        })
        .limits(Limits {
            timeout_ms: Some(timeout),
            max_output_bytes: Some(config.code_max_output_bytes),
            max_heap_bytes: Some(config.code_max_heap_bytes),
            max_value_depth: Some(32),
            clock: Clock::ThreadCpu,
            slice_ms: Some(slice),
        });

    let outcome = runtime.execute(source);
    let output = render(&outcome);
    if outcome.result.is_err() {
        Err(output)
    } else {
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sandbox() -> Arc<Sandbox> {
        let base = std::env::temp_dir().join(format!(
            "hans-code-test-{}-{}",
            std::process::id(),
            crate::db::now_ms()
        ));
        Arc::new(
            Sandbox::create(
                SandboxConfig {
                    runtime: crate::config::SandboxRuntime::Local,
                    data_dir: base,
                    uid_base: 20000,
                    command_timeout_ms: 5_000,
                    max_output_bytes: 16 * 1024,
                    code_timeout_ms: 5_000,
                    code_max_output_bytes: 64 * 1024,
                    code_max_heap_bytes: 16 * 1024 * 1024,
                    cgroup_root: None,
                    cgroup_memory_max_bytes: None,
                    cgroup_pids_max: None,
                    allow_network: false,
                    shared_folders: Vec::new(),
                },
                None,
                &mut |_| {},
            )
            .unwrap(),
        )
    }

    #[test]
    fn runs_a_program_and_returns_json() {
        let sandbox = sandbox();
        let output = run(
            &sandbox,
            "alice",
            "const answer = 6 * 7; return { answer }",
            sandbox.config(),
            &Arc::new(AtomicBool::new(false)),
            None,
        )
        .unwrap();
        assert!(output.contains("\"answer\": 42"), "{output}");
    }

    #[test]
    fn host_functions_reach_the_sandbox() {
        let sandbox = sandbox();
        let output = run(
            &sandbox,
            "alice",
            "const r = shell({ command: \"printf 'hello'\" }); return r.stdout",
            sandbox.config(),
            &Arc::new(AtomicBool::new(false)),
            None,
        )
        .unwrap();
        assert!(output.contains("hello"), "{output}");
    }

    #[test]
    fn busy_loops_are_stopped() {
        let sandbox = sandbox();
        let result = run(
            &sandbox,
            "alice",
            "while (true) {}",
            sandbox.config(),
            &Arc::new(AtomicBool::new(false)),
            None,
        );
        assert!(result.is_err());
        assert!(result.as_ref().unwrap_err().contains("Time"), "{result:?}");
    }
}
