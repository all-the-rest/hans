//! Shell action execution for automations, split out of
//! `automation_code.rs` (which keeps pure helpers only) and out of
//! `automations.rs` (ratchet).

use super::AutomationRuntime;
use crate::automation_code::{shell_policy, truncate, ActionResult};
use crate::automation_store::Automation;
use serde_json::{json, Value};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

impl AutomationRuntime {
    /// Run one stored `shell` action with the same fixed policy as creation
    /// time. Output is the combined stdout/stderr plus the exit code,
    /// truncated like every other automation output.
    pub(crate) fn execute_shell(&self, automation: &Automation) -> Result<ActionResult, String> {
        let command = automation
            .action
            .get("command")
            .and_then(Value::as_str)
            .ok_or_else(|| "stored shell action has no command".to_string())?;
        shell_policy(command)?;
        self.count_tool_call(&automation.username)?;
        let cancel = Arc::new(AtomicBool::new(false));
        let value = crate::tools::execute_tool_value(
            &self.sandbox,
            &automation.username,
            "shell",
            &json!({"command": command}),
            &cancel,
        )?;
        let code = value.get("code").and_then(Value::as_i64).unwrap_or(1);
        let mut output = String::new();
        if let Some(stdout) = value.get("stdout").and_then(Value::as_str) {
            output.push_str(stdout);
        }
        if let Some(stderr) = value.get("stderr").and_then(Value::as_str) {
            if !stderr.is_empty() {
                output.push_str("\n[stderr]\n");
                output.push_str(stderr);
            }
        }
        output.push_str(&format!("\n[exit code {code}]"));
        Ok(ActionResult::ok(Some(truncate(&output))))
    }
}
