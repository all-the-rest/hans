use crate::codemode;
use crate::sandbox::{Sandbox, MAX_FILE_BYTES};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Single-quote a model-supplied argument so it can never become shell syntax.
fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "type": "function",
            "function": {
                "name": "shell",
                "description": "Run a shell command within the current authorized workspace and command-runtime policy. The working directory is the user's workspace; configured shared folders may also be authorized. File tools are scoped to workspace paths. Follow the actual runtime and network policy described in the system context; local mode does not provide kernel isolation.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "command": {"type": "string", "description": "Shell command to execute."},
                        "workdir": {"type": "string", "description": "Directory relative to the workspace to run in. Symlinks and paths outside the workspace are rejected."},
                        "timeout": {"type": "integer", "description": "Timeout in milliseconds, capped by the configured command timeout."}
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
                "name": "glob",
                "description": "Find workspace files whose relative path matches a glob pattern (`*`, `?`, `**`). Read-only.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "pattern": {"type": "string", "description": "Glob pattern, e.g. `**/*.rs`."},
                        "path": {"type": "string", "description": "Directory to search, relative to the workspace."},
                        "hidden": {"type": "boolean", "description": "Include hidden files and directories."},
                        "limit": {"type": "integer", "description": "Maximum number of results (default 100, max 1000)."}
                    },
                    "required": ["pattern"],
                    "additionalProperties": false
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "grep",
                "description": "Search workspace file contents with a regex (or literal text) and return `path:line:text` matches. Read-only.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "pattern": {"type": "string", "description": "Extended regex, or literal text when literal is true."},
                        "path": {"type": "string", "description": "File or directory to search, relative to the workspace."},
                        "include": {"type": "string", "description": "Only search files matching this filename glob, e.g. `*.rs`."},
                        "literal": {"type": "boolean", "description": "Treat the pattern as plain text."},
                        "caseSensitive": {"type": "boolean", "description": "Case-sensitive search (default true)."},
                        "limit": {"type": "integer", "description": "Maximum number of matches (default 100, max 1000)."}
                    },
                    "required": ["pattern"],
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
                        "new_text": {"type": "string", "description": "Replacement text."},
                        "replaceAll": {"type": "boolean", "description": "Replace every occurrence instead of only the first."}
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
                "description": "Run a confined JavaScript program (Code Mode) that calls the sandbox tools directly. The program runs in a psychoscript VM with no direct filesystem, network, process or timer access; only these host functions reach the sandbox: shell(command), read_file(path, offset?, limit?), write_file(path, content), edit_file(path, old_text, new_text), list_files(path?), glob(pattern, path?, hidden?, limit?), grep(pattern, path?, include?, literal?, caseSensitive?, limit?). shell follows the command runtime and configured network policy described in the system context; local mode does not enforce that policy at the kernel level. Return a JSON-serializable value. Use it to batch several tool calls in one step: the result and its logs are returned as one tool result. Full chat agents in a confined workspace may explicitly publish one readable regular workspace file after successful Code Mode completion using publish_file({path}); this creates an owned downloadable output, never a shared link. Programs in agents with the code tool also get save_function({name, project?, source}) and invoke_function({name, project?, args?}) (structured result, depth 0 sandbox-only stored functions); when persisted functions are disabled (functions.enabled off) both globals are installed but fail with a clear 'functions are disabled' error. Programs also get storage_global_get(key), storage_global_set(key, value), storage_global_delete(key) and storage_global_keys() for the session owner's persistent global KV namespace, plus storage_get/storage_set/storage_delete/storage_keys which fail here because chat has no automation context (automation code actions get them for their own namespace); all eight fail with 'storage is disabled' when storage.enabled is off.",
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
                "name": "rename_session",
                "description": "Rename the current session title. Only changes the authenticated user's own session.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "title": {"type": "string", "description": "New non-empty title (at most 200 characters)."}
                    },
                    "required": ["title"],
                    "additionalProperties": false
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "ui",
                "description": "Store typed UI blocks for clients that support them. Pass an array of blocks; each has a `kind`: text (with optional sources), tool, subagent, progress, actions (buttons that send a user message or open a link), question (nonblocking structured choice block; the answer is an ordinary user message), or applet (link metadata, not executable transcript source). Use the separately offered document tool for revisionable documents. The separately offered question tool pauses the turn for a reply. This tool never touches the sandbox; host storage does not prove a client rendered a widget.",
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
        json!({
            "type": "function",
            "function": {
                "name": "app_bundle",
                "description": "Publish an admin-vetted app widget. src, version and sha256 must exactly match one entry configured by the admin in web.appBundles; a miss is an error. Metadata only: the server never fetches the URL or computes a hash at runtime. Only `general` and `build` may call it.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "src": {"type": "string", "description": "Exact https URL from the admin allowlist."},
                        "version": {"type": "string", "description": "Pinned version from the admin allowlist (1..64 characters)."},
                        "sha256": {"type": "string", "description": "Pinned lowercase hex SHA-256 from the admin allowlist."},
                        "title": {"type": "string", "description": "Optional card title."},
                        "height": {"type": "integer", "description": "Optional card height in pixels."}
                    },
                    "required": ["src", "version", "sha256"],
                    "additionalProperties": false
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "question",
                "description": "Ask the user a structured question and pause the turn until they answer (POST /api/sessions/:id/forms/:formId/reply), the form expires, or the turn is interrupted. `fields` is 1..10 entries of {id, label, type: text|select|multi, options?: string[], required?: boolean}; select/multi fields require 1..100 options. The answers object is returned as the tool result. Only `general` and `build` may call it.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "question": {"type": "string", "description": "The question to pose to the user (non-empty, at most 1 KiB)."},
                        "fields": {"type": "array", "description": "1..10 fields; each id is unique [A-Za-z0-9_-]{1,32}, label non-empty, type text|select|multi.", "items": {"type": "object"}}
                    },
                    "required": ["question", "fields"],
                    "additionalProperties": false
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "mcp_config_propose",
                "description": "Prepare an MCP configuration change as a typed proposal for explicit confirmation. This creates NO write: the proposal lives in memory for ten minutes and is applied only after the owner approves it through the API (operator-target changes require the admin role). Never carries credentials; those go through the separate credential form. Only `general` and `build` may call it.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "target": {"type": "string", "enum": ["operator", "user"], "description": "`operator` = the shared instance configuration (admin only); `user` = your own MCP servers."},
                        "action": {"type": "string", "enum": ["create", "update", "delete"], "description": "`update` is only supported for your own user servers."},
                        "name": {"type": "string", "description": "MCP server name (ASCII alphanumerics, `-`, `_`, no `__`, at most 64 chars)."},
                        "url": {"type": "string", "description": "Endpoint for a create or user update: HTTP(S) for the operator configuration, public HTTPS for your own servers."},
                        "description": {"type": "string", "description": "Optional server description, at most 512 characters."},
                        "enabled": {"type": "boolean", "description": "Optional runtime toggle for a user update."}
                    },
                    "required": ["target", "action", "name"],
                    "additionalProperties": false
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "document",
                "description": "Store a revisionable document as a ui block in the session transcript. A direct tool call may explicitly publish the revision as a downloadable text file by setting publish=true. The revision is 1 + the number of earlier ui messages in this session containing a document with the same id (owner-scoped). There is no server-side widget state; accept/reject are ordinary user messages. Only `general` and `build` may call it.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "description": "Stable document id, 1..128 characters."},
                        "title": {"type": "string", "description": "Document title, 1..200 characters."},
                        "content": {"type": "string", "description": "Document text, at most 200000 characters."},
                        "publish": {"type": "boolean", "description": "Explicitly publish this exact revision as a retained .txt download (direct document call only; default false)."}
                    },
                    "required": ["id", "title", "content"],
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

/// The issue-#22 tools added on top of the original parity set. `plan` stays
/// read-only and never sees them; the names are kept here so offering and
/// dispatching cannot drift apart.
pub const APP_TOOL_NAMES: &[&str] = &["app_bundle", "document"];

pub fn app_tool_allowed(spec: &crate::agents::AgentSpec) -> bool {
    spec.id != "plan"
}

/// The `question` tool pauses the turn for a user answer, so it is
/// offered to the full agents only — never to read-only `plan`.
pub fn question_tool_allowed(spec: &crate::agents::AgentSpec) -> bool {
    spec.id != "plan"
}

pub const QUESTION_TOOL_NAME: &str = "question";

/// Definitions for one agent. Any schema added to `ALL_TOOLS` by the registry
/// is picked up here; the app tools are appended exactly once for full agents.
pub fn tool_definitions_for_agent(spec: &crate::agents::AgentSpec, can_spawn: bool) -> Vec<Value> {
    let mut allowed: Vec<&str> = spec.tools.to_vec();
    if app_tool_allowed(spec) {
        for name in APP_TOOL_NAMES {
            if !allowed.contains(name) {
                allowed.push(name);
            }
        }
    }
    if question_tool_allowed(spec) && !allowed.contains(&QUESTION_TOOL_NAME) {
        allowed.push(QUESTION_TOOL_NAME);
    }
    tool_definitions_for(&allowed, can_spawn)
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

fn positive_int(args: &Value, key: &str, default: usize, max: usize) -> usize {
    args.get(key)
        .and_then(Value::as_u64)
        .and_then(|value| usize::try_from(value).ok())
        .unwrap_or(default)
        .clamp(1, max)
}

/// Resolve a model-supplied path to a real workspace path. Absolute paths,
/// parent components and symlinks that lead outside the private workspace are
/// rejected before the path reaches a shell command.
fn safe_path(sandbox: &Sandbox, username: &str, input: &str) -> Result<(PathBuf, String), String> {
    if input.starts_with('/') || input.split('/').any(|part| part == "..") {
        return Err(format!("path escapes the sandbox workspace: {input}"));
    }
    let host = sandbox.host_path(username, input)?;
    sandbox.ensure(username)?;
    let root = std::fs::canonicalize(sandbox.paths(username).workspace)
        .map_err(|error| format!("cannot resolve workspace: {error}"))?;
    let mut cursor = host.as_path();
    while !cursor.exists() {
        cursor = cursor
            .parent()
            .ok_or_else(|| format!("path escapes the sandbox workspace: {input}"))?;
    }
    let resolved = std::fs::canonicalize(cursor)
        .map_err(|error| format!("cannot resolve {}: {error}", host.display()))?;
    if !resolved.starts_with(&root) {
        return Err(format!("path escapes the sandbox workspace: {input}"));
    }
    let quoted = quote(&host.to_string_lossy());
    Ok((host, quoted))
}

fn segment_matches(pattern: &[u8], text: &[u8]) -> bool {
    // Allocation-free greedy wildcard matcher with last-star backtracking:
    // '*' matches any byte sequence (including empty), '?' exactly one byte,
    // every other byte is literal. No allocation or recursion, so a hostile
    // pattern cannot force quadratic state exploration.
    let mut pattern_index = 0usize;
    let mut text_index = 0usize;
    let mut star_pattern: Option<usize> = None;
    let mut star_text = 0usize;
    while text_index < text.len() {
        if pattern_index < pattern.len()
            && pattern[pattern_index] != b'*'
            && (pattern[pattern_index] == b'?' || pattern[pattern_index] == text[text_index])
        {
            pattern_index += 1;
            text_index += 1;
        } else if pattern_index < pattern.len() && pattern[pattern_index] == b'*' {
            star_pattern = Some(pattern_index);
            pattern_index += 1;
            star_text = text_index;
        } else if let Some(star) = star_pattern {
            pattern_index = star + 1;
            star_text += 1;
            text_index = star_text;
        } else {
            return false;
        }
    }
    while pattern_index < pattern.len() && pattern[pattern_index] == b'*' {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}

fn glob_matches(pattern: &str, path: &str) -> bool {
    let pattern: Vec<&str> = pattern.split('/').filter(|part| !part.is_empty()).collect();
    let path: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    // Iterative two-row DP over (pattern_index, path_index): match(i, j) with
    // pattern[i] == "**" is match(i + 1, j) || (j < path_len && match(i, j + 1));
    // otherwise match(i + 1, j + 1) && segment_matches(pattern[i], path[j]);
    // base match(pattern_len, j) is j == path_len. No recursion: pattern
    // length is model-supplied.
    let mut next = vec![false; path.len() + 1];
    next[path.len()] = true;
    for segment in pattern.iter().rev() {
        let mut current = vec![false; path.len() + 1];
        if *segment == "**" {
            current[path.len()] = next[path.len()];
            for j in (0..path.len()).rev() {
                current[j] = next[j] || current[j + 1];
            }
        } else {
            for j in 0..path.len() {
                current[j] = next[j + 1] && segment_matches(segment.as_bytes(), path[j].as_bytes());
            }
        }
        next = current;
    }
    next[0]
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
            let timeout_ms = args
                .get("timeout")
                .and_then(Value::as_u64)
                .map(|value| value.clamp(1, sandbox.config().command_timeout_ms));
            let workdir = match args.get("workdir").and_then(Value::as_str) {
                Some(path) => Some(safe_path(sandbox, username, path)?.0),
                None => None,
            };
            let result = sandbox.exec(
                username,
                command,
                crate::sandbox::ExecOptions {
                    cancel: Some(cancel.as_ref()),
                    timeout_ms,
                    workdir: workdir.as_deref(),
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
        "glob" => {
            let pattern = require_string(args, "pattern")?;
            if pattern.len() > 1024 {
                return Err(format!(
                    "glob pattern too long: {} bytes (max 1024)",
                    pattern.len()
                ));
            }
            let path = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let hidden = args.get("hidden").and_then(Value::as_bool).unwrap_or(false);
            let limit = positive_int(args, "limit", 100, 1000);
            let (base, quoted) = safe_path(sandbox, username, path)?;
            let base_canonical = std::fs::canonicalize(&base)
                .map_err(|error| format!("cannot resolve {}: {error}", base.display()))?;
            let result = sandbox.exec(
                username,
                &format!("find {} -type f -print", quoted),
                crate::sandbox::ExecOptions {
                    cancel: Some(cancel.as_ref()),
                    ..Default::default()
                },
            )?;
            if result.code != 0 {
                return Err(format!("glob failed: {}", result.stderr.trim()));
            }
            let mut files = Vec::new();
            let mut truncated = result.truncated;
            for line in result.stdout.lines() {
                if cancel.load(Ordering::Relaxed) {
                    return Err("glob cancelled".to_string());
                }
                let Ok(relative) = Path::new(line).strip_prefix(&base_canonical) else {
                    continue;
                };
                let relative = relative.to_string_lossy().replace('\\', "/");
                if relative.is_empty() || !glob_matches(pattern, &relative) {
                    continue;
                }
                if !hidden && relative.split('/').any(|part| part.starts_with('.')) {
                    continue;
                }
                if files.len() < limit {
                    files.push(relative);
                } else {
                    truncated = true;
                }
            }
            Ok(json!({"files": files, "truncated": truncated}))
        }
        "grep" => {
            let pattern = require_string(args, "pattern")?;
            if pattern.is_empty() {
                return Err("pattern must not be empty".to_string());
            }
            let path = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let include = args.get("include").and_then(Value::as_str).unwrap_or("");
            let literal = args
                .get("literal")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let sensitive = args
                .get("caseSensitive")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let limit = positive_int(args, "limit", 100, 1000);
            let (_, quoted) = safe_path(sandbox, username, path)?;
            let root = std::fs::canonicalize(sandbox.paths(username).workspace)
                .map_err(|error| format!("cannot resolve workspace: {error}"))?;
            let mut command = format!("grep -r -n -I {}", if literal { "-F" } else { "-E" });
            if !sensitive {
                command.push_str(" -i");
            }
            if !include.is_empty() {
                command.push_str(&format!(" --include={}", quote(include)));
            }
            command.push_str(&format!(" -- {} {}", quote(pattern), quoted));
            let result = sandbox.exec(
                username,
                &command,
                crate::sandbox::ExecOptions {
                    cancel: Some(cancel.as_ref()),
                    ..Default::default()
                },
            )?;
            if result.code > 1 {
                return Err(format!("grep failed: {}", result.stderr.trim()));
            }
            let prefix = format!("{}/", root.display());
            let mut matches = Vec::new();
            let mut truncated = result.truncated;
            for line in result.stdout.lines() {
                let rendered = line.strip_prefix(&prefix).unwrap_or(line).to_string();
                if matches.len() < limit {
                    matches.push(rendered);
                } else {
                    truncated = true;
                }
            }
            Ok(json!({"matches": matches, "truncated": truncated}))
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
            let replace_all = args
                .get("replaceAll")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if old_text.is_empty() {
                return Err("old_text must not be empty".to_string());
            }
            let (host_path, _) = safe_path(sandbox, username, path)?;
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
            let updated = if replace_all {
                current.replace(old_text, new_text)
            } else {
                let Some(index) = current.find(old_text) else {
                    return Err(format!("old_text not found in {}", host_path.display()));
                };
                format!(
                    "{}{}{}",
                    &current[..index],
                    new_text,
                    &current[index + old_text.len()..]
                )
            };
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
            let output = codemode::run(sandbox, username, source, sandbox.config(), cancel, None)?;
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
        "glob" | "grep" => {
            let key = if name == "glob" { "files" } else { "matches" };
            let lines: Vec<&str> = value
                .get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let mut text = lines.join("\n");
            if value["truncated"].as_bool().unwrap_or(false) {
                text.push_str("\n[hans: results truncated]");
            }
            if text.is_empty() {
                "[no matches]".to_string()
            } else {
                text
            }
        }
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
    fn definitions_include_code_mode_and_app_tools() {
        let definitions = tool_definitions();
        assert_eq!(
            definitions.len(),
            14,
            "original 10 plus app_bundle/document/question/mcp_config_propose"
        );
        for name in [
            "code",
            "shell",
            "ui",
            "app_bundle",
            "document",
            "question",
            "mcp_config_propose",
        ] {
            assert!(definitions
                .iter()
                .any(|definition| { definition["function"]["name"] == name }));
        }
    }

    #[test]
    fn app_tools_are_offered_only_to_full_agents() {
        for id in ["general", "build"] {
            let spec = crate::agents::find(id).unwrap();
            let definitions = tool_definitions_for_agent(spec, false);
            let names: Vec<&str> = definitions
                .iter()
                .filter_map(|definition| definition["function"]["name"].as_str())
                .collect();
            assert_eq!(names.len(), 14, "{id} gets every schema");
            for name in APP_TOOL_NAMES {
                assert_eq!(names.iter().filter(|offered| *offered == name).count(), 1);
            }
        }
        let plan = crate::agents::find("plan").unwrap();
        let definitions = tool_definitions_for_agent(plan, false);
        let names: Vec<&str> = definitions
            .iter()
            .filter_map(|definition| definition["function"]["name"].as_str())
            .collect();
        assert_eq!(names, vec!["read_file", "glob", "grep", "list_files"]);
        assert!(!app_tool_allowed(plan));
    }

    #[test]
    fn agent_policy_filters_tools_and_hides_task_without_depth() {
        let read_only = tool_definitions_for(crate::agents::READ_TOOLS, false);
        let names: Vec<&str> = read_only
            .iter()
            .filter_map(|definition| definition["function"]["name"].as_str())
            .collect();
        assert_eq!(names, vec!["read_file", "glob", "grep", "list_files"]);

        let with_task = tool_definitions_for(crate::agents::READ_TOOLS, true);
        assert!(with_task
            .iter()
            .any(|definition| definition["function"]["name"] == "task"));
        assert_eq!(with_task.len(), read_only.len() + 1);
    }

    #[test]
    fn glob_double_star_matches_zero_or_more_segments() {
        assert!(glob_matches("**/*.rs", "a.rs"));
        assert!(glob_matches("a/**/b", "a/b"));
        assert!(glob_matches("**/*.rs", "x/y/a.rs"));
        assert!(glob_matches("a/**/b", "a/x/y/b"));
        assert!(!glob_matches("**/*.rs", "a.txt"));
        assert!(!glob_matches("a/**/b", "a/x/c"));
    }

    #[test]
    fn segment_matches_table_cases() {
        assert!(segment_matches(b"*.rs", b"a.rs"));
        assert!(!segment_matches(b"*.rs", b"a.txt"));
        assert!(segment_matches(b"a?c", b"abc"));
        assert!(!segment_matches(b"a?c", b"ac"));
        assert!(segment_matches(b"", b""));
        assert!(segment_matches(b"*", b""));
        assert!(segment_matches(b"**", b"abc"));
        assert!(!segment_matches(b"abc", b"abd"));
        assert!(!segment_matches(b"abc", b"ab"));
        assert!(!segment_matches(b"", b"a"));
    }

    #[test]
    fn segment_matches_long_star_patterns_stay_fast() {
        let text_255 = vec![b'a'; 255];
        let stars = format!("{}b", "*".repeat(20_000));
        assert!(!segment_matches(stars.as_bytes(), &text_255));
        let star_a = format!("{}b", "*a".repeat(500));
        assert!(!segment_matches(star_a.as_bytes(), &text_255));
        // "`*a` x500 + b" has 500 literal `a`s, so a true match needs 500
        // `a` bytes (a 254-`a` text can never match it).
        let mut matching = vec![b'a'; 500];
        matching.push(b'b');
        assert!(segment_matches(star_a.as_bytes(), &matching));
        let star_a_254 = format!("{}b", "*a".repeat(254));
        let mut matching_255 = vec![b'a'; 254];
        matching_255.push(b'b');
        assert_eq!(matching_255.len(), 255);
        assert!(segment_matches(star_a_254.as_bytes(), &matching_255));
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
