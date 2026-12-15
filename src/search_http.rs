//! `POST /api/search` (#59): bounded substring search (case-insensitive)
//! over the caller's own workspace files and own session contents only.
//! Reads never touch shared folders or other users' data. Per-source
//! failures degrade to empty groups, never a failed request.

use crate::automation_http::Response;
use crate::db::now_ms;
use crate::http::App;
use serde_json::{json, Value};
use std::path::PathBuf;

const MAX_FILE_BYTES: u64 = 256 * 1024;
const MAX_FILES_VISITED: usize = 5000;
const MAX_SESSIONS: usize = 200;
const MAX_MESSAGES_PER_SESSION: u32 = 500;

fn error(status: u16, tag: &str, message: &str) -> Response {
    Response {
        status,
        body: json!({"_tag": tag, "message": message}),
    }
}

fn snippet(line: &str) -> String {
    line.trim().chars().take(200).collect()
}

fn contains_ci(haystack: &str, needle_lower: &str) -> bool {
    haystack.to_lowercase().contains(needle_lower)
}

struct WorkspaceHits {
    hits: Vec<Value>,
    truncated: bool,
}

fn search_workspace(app: &App, username: &str, query: &str, limit: usize) -> WorkspaceHits {
    let mut out = WorkspaceHits {
        hits: Vec::new(),
        truncated: false,
    };
    let Ok(dirs) = app.sandbox.ensure(username) else {
        return out;
    };
    let root = dirs.workspace;
    let Ok(root_canon) = std::fs::canonicalize(&root) else {
        return out;
    };
    let needle = query.to_lowercase();
    let mut stack: Vec<PathBuf> = vec![root_canon.clone()];
    let mut visited: usize = 0;
    while let Some(dir) = stack.pop() {
        let Ok(read) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<_> = read.flatten().collect();
        entries.sort_by_key(|entry| entry.file_name());
        // Push in reverse so traversal order stays deterministic.
        for entry in entries.into_iter().rev() {
            let path = entry.path();
            let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.file_type().is_symlink() {
                continue; // never follow symlinks, files or directories
            }
            if metadata.is_dir() {
                if entry.file_name() == ".git" {
                    continue;
                }
                stack.push(path);
                continue;
            }
            if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
                continue;
            }
            visited += 1;
            if visited > MAX_FILES_VISITED {
                out.truncated = true;
                return out;
            }
            // Canonical containment: a candidate that resolves outside the
            // canonical workspace root is skipped even without symlinks.
            let Ok(candidate) = std::fs::canonicalize(&path) else {
                continue;
            };
            if !candidate.starts_with(&root_canon) {
                continue;
            }
            let Ok(bytes) = std::fs::read(&candidate) else {
                continue;
            };
            let probe = &bytes[..bytes.len().min(8192)];
            if probe.contains(&0) {
                continue; // binary
            }
            let text = String::from_utf8_lossy(&bytes);
            let rel = candidate
                .strip_prefix(&root_canon)
                .map(|rel| {
                    rel.components()
                        .map(|c| c.as_os_str().to_string_lossy().to_string())
                        .collect::<Vec<_>>()
                        .join("/")
                })
                .unwrap_or_default();
            for (index, line) in text.lines().enumerate() {
                if !contains_ci(line, &needle) {
                    continue;
                }
                if out.hits.len() >= limit {
                    out.truncated = true;
                    return out;
                }
                out.hits.push(json!({
                    "path": rel,
                    "line": index + 1,
                    "snippet": snippet(line),
                }));
            }
        }
    }
    out
}

fn search_chats(app: &App, username: &str, query: &str, limit: usize) -> (Vec<Value>, bool) {
    let mut hits = Vec::new();
    let mut truncated = false;
    let Ok(sessions) = app.store.list_sessions(username) else {
        return (hits, truncated);
    };
    if sessions.len() > MAX_SESSIONS {
        truncated = true;
    }
    let needle = query.to_lowercase();
    'sessions: for session in sessions.iter().take(MAX_SESSIONS) {
        // Owner-only listing: list_sessions + list_messages are both scoped
        // to `username`, so foreign (even shared-to-me) sessions never match.
        let Ok(messages) = app
            .store
            .list_messages(&session.id, username, MAX_MESSAGES_PER_SESSION)
        else {
            continue;
        };
        for message in &messages {
            // `command`/`note` rows are transcript controls, not chat text.
            if message.role == "command" || message.role == "note" {
                continue;
            }
            for line in message.content.lines() {
                if !contains_ci(line, &needle) {
                    continue;
                }
                if hits.len() >= limit {
                    truncated = true;
                    break 'sessions;
                }
                hits.push(json!({
                    "sessionId": session.id,
                    "messageId": message.id,
                    "role": message.role,
                    "snippet": snippet(line),
                }));
            }
        }
    }
    (hits, truncated)
}

pub fn handle(
    app: &App,
    method: &str,
    body: &Value,
    username: &str,
) -> Result<Response, (u16, String)> {
    if method != "POST" {
        return Ok(error(405, "MethodNotAllowed", "method not allowed"));
    }
    if let Err(retry_ms) = app.limiter.check(
        &format!("search:{username}"),
        30,
        60_000,
        now_ms().max(0) as u64,
    ) {
        return Ok(error(
            429,
            "TooManyRequests",
            &format!("rate limited; retry in {retry_ms} ms"),
        ));
    }
    let Some(query_raw) = body.get("query").and_then(Value::as_str) else {
        return Ok(error(400, "BadRequest", "query is required"));
    };
    let query = query_raw.trim();
    if query.is_empty() {
        return Ok(error(400, "BadRequest", "query must not be empty"));
    }
    if query.chars().count() > 200 {
        return Ok(error(400, "BadRequest", "query exceeds 200 characters"));
    }
    let limit = match body.get("limit") {
        None => 50usize,
        Some(raw) => {
            let Some(value) = raw.as_i64() else {
                return Ok(error(400, "BadRequest", "limit must be an integer"));
            };
            if value < 1 {
                return Ok(error(400, "BadRequest", "limit must be at least 1"));
            }
            (value as usize).min(200)
        }
    };
    let (want_workspace, want_chats) = match body.get("sources") {
        None => (true, true),
        Some(raw) => {
            let Some(list) = raw.as_array() else {
                return Ok(error(400, "BadRequest", "sources must be an array"));
            };
            let mut workspace = false;
            let mut chats = false;
            for source in list {
                match source.as_str() {
                    Some("workspace") => workspace = true,
                    Some("chats") => chats = true,
                    _ => {
                        return Ok(error(
                            400,
                            "BadRequest",
                            &format!("unknown search source: {source}"),
                        ))
                    }
                }
            }
            (workspace, chats)
        }
    };
    let mut truncated = false;
    let workspace_hits = if want_workspace {
        let found = search_workspace(app, username, query, limit);
        truncated |= found.truncated;
        found.hits
    } else {
        Vec::new()
    };
    let (chat_hits, chats_truncated) = if want_chats {
        search_chats(app, username, query, limit)
    } else {
        (Vec::new(), false)
    };
    truncated |= chats_truncated;
    Ok(Response {
        status: 200,
        body: json!({
            "workspace": workspace_hits,
            "chats": chat_hits,
            "truncated": truncated,
        }),
    })
}
