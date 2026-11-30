use crate::codemode;
use crate::sandbox::{Sandbox, MAX_FILE_BYTES};
use serde_json::{json, Value};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "type": "function",
            "function": {
                "name": "shell",
                "description": "Run a shell command inside the user's isolated Linux sandbox. The working directory is the user's private workspace, which is the only persistent writable location. There is no network access.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "command": {"type": "string", "description": "Shell command to execute."}
                    },
                    "required": ["command"],
                    "additionalProperties": false
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "read_file",
                "description": "Read a UTF-8 text file from the sandbox workspace.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "File path, relative to the workspace."},
                        "offset": {"type": "integer", "description": "1-based line to start at."},
                        "limit": {"type": "integer", "description": "Maximum number of lines to return."}
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "write_file",
                "description": "Create or overwrite a file in the sandbox workspace. Parent directories are created.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "File path, relative to the workspace."},
                        "content": {"type": "string", "description": "Complete new file content."}
                    },
                    "required": ["path", "content"],
                    "additionalProperties": false
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "edit_file",
                "description": "Replace the first occurrence of old_text with new_text in a workspace file.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "File path, relative to the workspace."},
                        "old_text": {"type": "string", "description": "Exact text to replace."},
                        "new_text": {"type": "string", "description": "Replacement text."}
                    },
                    "required": ["path", "old_text", "new_text"],
                    "additionalProperties": false
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "list_files",
                "description": "List the contents of a directory in the sandbox workspace.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "Directory path, defaults to the workspace root."}
                    },
                    "additionalProperties": false
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "code",
                "description": "Run a confined JavaScript program (Code Mode) that calls the sandbox tools directly. The program runs in a psychoscript VM with no filesystem, network, process or timer access; only these host functions reach the sandbox: shell(command), read_file(path, offset?, limit?), write_file(path, content), edit_file(path, old_text, new_text), list_files(path?). Return a JSON-serializable value. Use it to batch several tool calls in one step: the result and its logs are returned as one tool result.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "source": {"type": "string", "description": "JavaScript program body. Use `return` to produce the result; console.log output is captured."}
                    },
                    "required": ["source"],
                    "additionalProperties": false
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "ui",
                "description": "Show typed interactive widgets in every Hans client (desktop, web, TUI). Pass an array of blocks; each has a `kind`: text (with optional sources), tool, subagent, progress, actions (buttons that send a user message or open a link), or applet (an interactive program opened by its URL). This tool never touches the sandbox. Use it to make results easy to explore and to ask the user a question with buttons.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "blocks": {
                            "type": "array",
                            "description": "1..64 typed blocks, e.g. [{\"kind\":\"actions\",\"id\":\"next\",\"prompt\":\"Continue?\",\"options\":[{\"id\":\"yes\",\"label\":\"Yes\",\"value\":\"yes\"}]}].",
                            "items": {"type": "object"}
                        }
                    },
                    "required": ["blocks"],
                    "additionalProperties": false
                }
            }
        }),
    ]
}

/// The subset of tool definitions an agent may call, plus `task` when the
/// subagent depth limit allows spawning.
pub fn tool_definitions_for(allowed: &[&str], include_task: bool) -> Vec<Value> {
    let mut definitions: Vec<Value> = tool_definitions()
        .into_iter()
        .filter(|definition| {
            definition["function"]["name"]
                .as_str()
                .map(|name| allowed.contains(&name))
                .unwrap_or(false)
        })
        .collect();
    if include_task {
        definitions.push(task_definition());
    }
    definitions
}

/// Schema for delegating a self-contained subtask to a subagent.
pub fn task_definition() -> Value {
    let agents: Vec<&str> = crate::agents::AGENTS.iter().map(|agent| agent.id).collect();
    json!({
        "type": "function",
        "function": {
            "name": "task",
            "description": "Delegate a self-contained subtask to a subagent. The subagent runs in its own session with its own history and returns its final answer. Use it for independent research or a focused change; the subagent cannot see this conversation, so put every needed detail in `prompt`. Subagent sessions are visible to the user.",
            "parameters": {
                "type": "object",
                "properties": {
                    "description": {"type": "string", "description": "Short label for the subtask, used as the session title."},
                    "prompt": {"type": "string", "description": "Complete instructions for the subagent, including relevant paths and expected output."},
                    "agent": {"type": "string", "enum": agents, "description": "Agent that should handle the subtask. Defaults to `general`."}
                },
                "required": ["description", "prompt"],
                "additionalProperties": false
            }
        }
    })
}

fn require_string<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{key} must be a string"))
}

/// Structured tool execution shared by the chat tools and Code Mode host
/// functions. Every filesystem and shell operation still runs through the
/// kernel sandbox as the user's dedicated UID.
pub fn execute_tool_value(
    sandbox: &Arc<Sandbox>,
    username: &str,
    name: &str,
    args: &Value,
    cancel: &Arc<AtomicBool>,
) -> Result<Value, String> {
    if !args.is_object() {
        return Err("arguments must be an object".to_string());
    }
    match name {
        "shell" => {
            let command = require_string(args, "command")?;
            let result = sandbox.exec(
                username,
                command,
                crate::sandbox::ExecOptions {
                    cancel: Some(cancel.as_ref()),
                    ..Default::default()
                },
            )?;
            Ok(json!({
                "stdout": result.stdout,
                "stderr": result.stderr,
                "code": result.code,
                "truncated": result.truncated,
            }))
        }
        "read_file" => {
            let path = require_string(args, "path")?;
            let mut text = sandbox.read_file(username, path, Some(cancel.as_ref()))?;
            let offset = args.get("offset").and_then(Value::as_i64);
            let limit = args.get("limit").and_then(Value::as_i64);
            if offset.is_some() || limit.is_some() {
                let lines: Vec<&str> = text.split('\n').collect();
                let start = offset.unwrap_or(1).max(1) as usize - 1;
                let end = match limit {
                    Some(limit) => start.saturating_add(limit.max(0) as usize),
                    None => lines.len(),
                };
                let start = start.min(lines.len());
                let end = end.min(lines.len());
                text = lines[start..end].join("\n");
            }
            Ok(json!(if text.is_empty() {
                "[empty file]"
            } else {
                &text
            }))
        }
        "write_file" => {
            let path = require_string(args, "path")?;
            let content = require_string(args, "content")?;
            let (path, bytes) =
                sandbox.write_file(username, path, content, Some(cancel.as_ref()))?;
            Ok(json!({"path": path, "bytes": bytes}))
        }
        "edit_file" => {
            let path = require_string(args, "path")?;
            let old_text = require_string(args, "old_text")?;
            let new_text = require_string(args, "new_text")?;
            let host_path = sandbox.host_path(username, path)?;
            let (current, truncated) = sandbox.read_file_detailed(
                username,
                path,
                MAX_FILE_BYTES + 64,
                Some(cancel.as_ref()),
            )?;
            if truncated || current.len() > MAX_FILE_BYTES {
                return Err(format!(
                    "refusing to edit {}: files larger than 1 MiB are not rewritten in place",
                    host_path.display()
                ));
            }
            let Some(index) = current.find(old_text) else {
                return Err(format!("old_text not found in {}", host_path.display()));
            };
            let updated = format!(
                "{}{}{}",
                &current[..index],
                new_text,
                &current[index + old_text.len()..]
            );
            if updated.len() > MAX_FILE_BYTES {
                return Err(format!(
                    "refusing to edit {}: result would exceed 1 MiB",
                    host_path.display()
                ));
            }
            let (path, bytes) =
                sandbox.write_file(username, path, &updated, Some(cancel.as_ref()))?;
            Ok(json!({"path": path, "bytes": bytes}))
        }
        "list_files" => {
            let path = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let output = sandbox.list_files(username, path, Some(cancel.as_ref()))?;
            Ok(json!(output))
        }
        "code" => {
            let source = require_string(args, "source")?;
            let output = codemode::run(sandbox, username, source, sandbox.config(), cancel)?;
            Ok(json!(output))
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}

fn format_exec(result: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(stdout) = result.get("stdout").and_then(Value::as_str) {
        if !stdout.is_empty() {
            parts.push(stdout.to_string());
        }
    }
    if let Some(stderr) = result.get("stderr").and_then(Value::as_str) {
        if !stderr.is_empty() {
            parts.push(format!("[stderr]\n{stderr}"));
        }
    }
    let code = result.get("code").and_then(Value::as_i64).unwrap_or(1);
    parts.push(format!("[exit code {code}]"));
    parts.join("\n").trim().to_string()
}

/// The string a chat tool result carries.
pub fn execute_tool(
    sandbox: &Arc<Sandbox>,
    username: &str,
    name: &str,
    args: &Value,
    cancel: &Arc<AtomicBool>,
) -> Result<String, String> {
    let value = execute_tool_value(sandbox, username, name, args, cancel)?;
    Ok(match name {
        "shell" => format_exec(&value),
        "write_file" | "edit_file" => {
            let path = value.get("path").and_then(Value::as_str).unwrap_or("?");
            let bytes = value.get("bytes").and_then(Value::as_u64).unwrap_or(0);
            if name == "write_file" {
                format!("wrote {bytes} bytes to {path}")
            } else {
                format!("edited {path} ({bytes} bytes)")
            }
        }
        _ => value
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| value.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn definitions_include_code_mode() {
        let definitions = tool_definitions();
        assert!(definitions
            .iter()
            .any(|definition| { definition["function"]["name"] == "code" }));
        assert!(definitions
            .iter()
            .any(|definition| { definition["function"]["name"] == "shell" }));
        assert!(definitions
            .iter()
            .any(|definition| { definition["function"]["name"] == "ui" }));
    }

    #[test]
    fn agent_policy_filters_tools_and_hides_task_without_depth() {
        let read_only = tool_definitions_for(crate::agents::READ_TOOLS, false);
        let names: Vec<&str> = read_only
            .iter()
            .filter_map(|definition| definition["function"]["name"].as_str())
            .collect();
        assert_eq!(names, vec!["read_file", "list_files"]);

        let with_task = tool_definitions_for(crate::agents::READ_TOOLS, true);
        assert!(with_task
            .iter()
            .any(|definition| definition["function"]["name"] == "task"));
        assert_eq!(with_task.len(), read_only.len() + 1);
    }

    #[test]
    fn task_schema_lists_the_agents() {
        let definition = task_definition();
        let agents = definition["function"]["parameters"]["properties"]["agent"]["enum"]
            .as_array()
            .unwrap();
        for agent in crate::agents::AGENTS {
            assert!(agents.iter().any(|value| value == agent.id));
        }
    }
}
