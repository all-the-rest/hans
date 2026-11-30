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
use serde_json::Value;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const MAX_PROGRAM_BYTES: usize = 64 * 1024;

struct Context {
    sandbox: Arc<Sandbox>,
    username: String,
    cancel: Arc<AtomicBool>,
}

fn invoke(context: &Context, name: &str, args: Vec<HostValue>) -> HostResult {
    if context.cancel.load(Ordering::Relaxed) {
        return Err(HostValue::from(Failure::new("AbortError", "run aborted")));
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
    match tools::execute_tool_value(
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

fn global(context: &Arc<Context>, name: &'static str) -> (&'static str, HostFunction) {
    let context = context.clone();
    (
        name,
        HostFunction::new(move |args, _call| invoke(&context, name, args)),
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

pub fn run(
    sandbox: &Arc<Sandbox>,
    username: &str,
    source: &str,
    config: &SandboxConfig,
    cancel: &Arc<AtomicBool>,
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
    });
    let timeout = config.code_timeout_ms;
    let slice = timeout.min(5_000);
    let runtime = Runtime::make()
        .globals(move |_run| {
            vec![
                global(&context, "shell"),
                global(&context, "read_file"),
                global(&context, "write_file"),
                global(&context, "edit_file"),
                global(&context, "list_files"),
            ]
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
        );
        assert!(result.is_err());
        assert!(result.as_ref().unwrap_err().contains("Time"), "{result:?}");
    }
}
