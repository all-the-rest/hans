//! Git worktrees of the caller's workspace (#59). Every git invocation runs
//! through `Sandbox::exec` as the caller's sandbox UID — never as the server
//! user on the host. Worktrees live under `<workspace>/.worktrees/`; nested
//! repositories inside the workspace are out of scope for v1.

use crate::automation_http::Response;
use crate::db::now_ms;
use crate::http::App;
use crate::jobs_http::query_param;
use crate::sandbox::{ExecOptions, ExecResult};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const GIT: &str = "git -c safe.directory=*";

fn error(status: u16, tag: &str, message: &str) -> Response {
    Response {
        status,
        body: json!({"_tag": tag, "message": message}),
    }
}

fn bad_request(message: &str) -> Response {
    error(400, "BadRequest", message)
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn exec(app: &App, username: &str, workdir: &Path, command: &str) -> Result<ExecResult, String> {
    app.sandbox.exec(
        username,
        command,
        ExecOptions {
            workdir: Some(workdir),
            timeout_ms: Some(30_000),
            ..Default::default()
        },
    )
}

/// Drop the host workspace prefix from git output so errors never leak
/// absolute host paths beyond the caller's own workspace.
fn sanitize(root: &Path, text: &str) -> String {
    let cleaned = text.replace(&root.to_string_lossy().to_string(), ".");
    cleaned
        .chars()
        .take(300)
        .collect::<String>()
        .trim()
        .to_string()
}

#[derive(Clone, Debug)]
struct Worktree {
    abs: PathBuf,
    rel: String,
    branch: Option<String>,
    head: Option<String>,
    detached: bool,
}

fn workspace_root(app: &App, username: &str) -> Result<PathBuf, String> {
    let dirs = app.sandbox.ensure(username)?;
    Ok(dirs.workspace)
}

fn relative(root: &Path, abs: &Path) -> Option<String> {
    let root_canon = std::fs::canonicalize(root).ok()?;
    let abs_canon = std::fs::canonicalize(abs).unwrap_or_else(|_| abs.to_path_buf());
    let rel = abs_canon.strip_prefix(&root_canon).ok()?;
    if rel.as_os_str().is_empty() {
        return Some(".".to_string());
    }
    Some(
        rel.components()
            .map(|c| c.as_os_str().to_string_lossy().to_string())
            .collect::<Vec<_>>()
            .join("/"),
    )
}

/// `git worktree list --porcelain` parsed into workspace-relative entries.
/// Entries outside the workspace are skipped (never leaked as host paths).
/// `Err(())` means the workspace is not a git repository.
fn list_worktrees(app: &App, username: &str, root: &Path) -> Result<Vec<Worktree>, ()> {
    let result = exec(
        app,
        username,
        root,
        &format!("{GIT} worktree list --porcelain"),
    )
    .map_err(|_| ())?;
    if result.code != 0 {
        return Err(());
    }
    let mut entries = Vec::new();
    let mut current: Option<Worktree> = None;
    let mut push = |current: &mut Option<Worktree>| {
        if let Some(entry) = current.take() {
            if let Some(rel) = relative(root, &entry.abs) {
                entries.push(Worktree { rel, ..entry });
            }
        }
    };
    for line in result.stdout.lines() {
        if line.is_empty() {
            push(&mut current);
        } else if let Some(path) = line.strip_prefix("worktree ") {
            push(&mut current);
            current = Some(Worktree {
                abs: PathBuf::from(path.trim()),
                rel: String::new(),
                branch: None,
                head: None,
                detached: false,
            });
        } else if let Some(head) = line.strip_prefix("HEAD ") {
            if let Some(entry) = current.as_mut() {
                entry.head = Some(head.trim().to_string());
            }
        } else if let Some(branch) = line.strip_prefix("branch refs/heads/") {
            if let Some(entry) = current.as_mut() {
                entry.branch = Some(branch.trim().to_string());
            }
        } else if line == "detached" {
            if let Some(entry) = current.as_mut() {
                entry.detached = true;
            }
        }
    }
    push(&mut current);
    Ok(entries)
}

fn entry_json(entry: &Worktree) -> Value {
    json!({
        "path": entry.rel,
        "branch": entry.branch,
        "head": entry.head,
        "detached": entry.detached,
    })
}

/// Safe subset of `git check-ref-format`: alphanumerics plus `. _ / -`,
/// no `..`, no leading `-`/`.`/component-dot, no `.lock` suffixes/components.
fn valid_ref(value: &str, what: &str) -> Result<(), String> {
    let invalid = || format!("invalid {what}: {value}");
    if value.is_empty() || value.chars().count() > 128 {
        return Err(invalid());
    }
    if value.starts_with('-')
        || value.starts_with('.')
        || value.ends_with('/')
        || value.ends_with('.')
        || value.contains("..")
        || value.contains("@{")
        || value.contains("//")
    {
        return Err(invalid());
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-'))
    {
        return Err(invalid());
    }
    if !value
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
    {
        return Err(invalid());
    }
    for component in value.split('/') {
        if component.is_empty()
            || component.starts_with('.')
            || component.ends_with(".lock")
            || component == "HEAD" && value.contains('/')
        {
            return Err(invalid());
        }
    }
    Ok(())
}

fn rate_limited(app: &App, username: &str) -> Option<Response> {
    match app.limiter.check(
        &format!("worktrees:{username}"),
        10,
        60_000,
        now_ms().max(0) as u64,
    ) {
        Ok(()) => None,
        Err(retry_ms) => Some(error(
            429,
            "TooManyRequests",
            &format!("rate limited; retry in {retry_ms} ms"),
        )),
    }
}

fn create(app: &App, username: &str, body: &Value) -> Response {
    if let Some(response) = rate_limited(app, username) {
        return response;
    }
    let Some(branch) = body.get("branch").and_then(Value::as_str) else {
        return bad_request("branch is required");
    };
    if let Err(message) = valid_ref(branch, "branch") {
        return bad_request(&message);
    }
    let from = body.get("from").and_then(Value::as_str).unwrap_or("HEAD");
    if let Err(message) = valid_ref(from, "from ref") {
        return bad_request(&message);
    }
    let root = match workspace_root(app, username) {
        Ok(root) => root,
        Err(message) => return error(500, "InternalError", &message),
    };
    let worktrees_root = root.join(".worktrees");
    // Target mirrors the branch path under .worktrees/.
    let target = worktrees_root.join(branch);
    if target.exists() {
        return error(409, "Conflict", "worktree target already exists");
    }
    if let Some(parent) = target.parent() {
        // Create through the sandbox so the directory belongs to the
        // caller's sandbox UID, exactly like shell-created files.
        let made = exec(
            app,
            username,
            &root,
            &format!("mkdir -p {}", shell_quote(&parent.to_string_lossy())),
        );
        match made {
            Ok(result) if result.code == 0 => {}
            _ => return error(500, "InternalError", "cannot create worktree area"),
        }
    }
    // Canonical containment: the target parent must stay in .worktrees/.
    let canon_parent = std::fs::canonicalize(target.parent().unwrap_or(&worktrees_root));
    let canon_root = std::fs::canonicalize(&worktrees_root);
    match (canon_parent, canon_root) {
        (Ok(parent), Ok(base)) if parent.starts_with(&base) => {}
        _ => return bad_request("worktree path escapes the workspace"),
    }
    let branch_exists = exec(
        app,
        username,
        &root,
        &format!(
            "{GIT} rev-parse --verify {} >/dev/null 2>&1",
            shell_quote(&format!("refs/heads/{branch}"))
        ),
    )
    .map(|result| result.code == 0)
    .unwrap_or(false);
    let command = if branch_exists {
        format!(
            "{GIT} worktree add {} {}",
            shell_quote(&target.to_string_lossy()),
            shell_quote(branch)
        )
    } else {
        format!(
            "{GIT} worktree add -b {} {} {}",
            shell_quote(branch),
            shell_quote(&target.to_string_lossy()),
            shell_quote(from)
        )
    };
    let result = match exec(app, username, &root, &command) {
        Ok(result) => result,
        Err(message) => return error(500, "InternalError", &sanitize(&root, &message)),
    };
    if result.code != 0 {
        // Clean up a partially created target directory only if it is a
        // real directory (not a symlink) under <workspace>/.worktrees.
        if let (Ok(meta), Ok(canon_target), Ok(canon_root)) = (
            std::fs::symlink_metadata(&target),
            std::fs::canonicalize(&target),
            std::fs::canonicalize(&worktrees_root),
        ) {
            if meta.is_dir()
                && !meta.file_type().is_symlink()
                && canon_target.starts_with(&canon_root)
            {
                let _ = std::fs::remove_dir_all(&target);
            }
        }
        let detail = sanitize(&root, &result.stderr);
        let message = if detail.is_empty() {
            "git worktree add failed".to_string()
        } else {
            format!("git worktree add failed: {detail}")
        };
        return bad_request(&message);
    }
    let head = exec(
        app,
        username,
        &target,
        &format!(
            "{GIT} -C {} rev-parse HEAD",
            shell_quote(&target.to_string_lossy())
        ),
    )
    .ok()
    .filter(|result| result.code == 0)
    .map(|result| result.stdout.trim().to_string())
    .filter(|text| !text.is_empty());
    match list_worktrees(app, username, &root) {
        Ok(entries) => {
            if let Some(entry) = entries.iter().find(|entry| entry.abs == target) {
                return Response {
                    status: 201,
                    body: entry_json(entry),
                };
            }
        }
        Err(()) => return bad_request("workspace is not a git repository"),
    }
    Response {
        status: 201,
        body: json!({
            "path": format!(".worktrees/{branch}"),
            "branch": branch,
            "head": head,
            "detached": false,
        }),
    }
}

fn remove(app: &App, username: &str, query: &str) -> Response {
    let Some(raw) = query_param(query, "directory") else {
        return bad_request("directory is required");
    };
    let Some(directory) = crate::http_path::decode_segment(raw) else {
        return bad_request("invalid directory");
    };
    let force = query_param(query, "force")
        .map(|value| matches!(value, "true" | "1" | "yes"))
        .unwrap_or(false);
    if directory.is_empty()
        || directory.starts_with('/')
        || directory
            .split('/')
            .any(|part| part == ".." || part.is_empty())
    {
        return bad_request("directory must be a relative path inside the workspace");
    }
    if directory == "." {
        return bad_request("refusing to remove the main workspace");
    }
    let root = match workspace_root(app, username) {
        Ok(root) => root,
        Err(message) => return error(500, "InternalError", &message),
    };
    let entries = match list_worktrees(app, username, &root) {
        Ok(entries) => entries,
        Err(()) => return bad_request("workspace is not a git repository"),
    };
    let Some(entry) = entries.iter().find(|entry| entry.rel == directory) else {
        return error(404, "NotFoundError", "worktree not found");
    };
    if !directory.starts_with(".worktrees/") {
        return bad_request("only worktrees under .worktrees/ can be removed");
    }
    let target = entry.abs.clone();
    // Race guard: verify again right before removal.
    let dirty = exec(
        app,
        username,
        &root,
        &format!(
            "{GIT} -C {} status --porcelain",
            shell_quote(&target.to_string_lossy())
        ),
    )
    .map(|result| !result.stdout.trim().is_empty())
    .unwrap_or(false);
    if dirty && !force {
        return error(409, "Conflict", "worktree has uncommitted changes");
    }
    let mut command = format!("{GIT} worktree remove");
    if force {
        command.push_str(" --force");
    }
    command.push(' ');
    command.push_str(&shell_quote(&target.to_string_lossy()));
    let result = match exec(app, username, &root, &command) {
        Ok(result) => result,
        Err(message) => return error(500, "InternalError", &sanitize(&root, &message)),
    };
    if result.code != 0 {
        // A concurrent removal is a conflict/404, never a 500.
        return match list_worktrees(app, username, &root) {
            Ok(entries) if !entries.iter().any(|entry| entry.rel == directory) => {
                error(404, "NotFoundError", "worktree not found")
            }
            _ => {
                let detail = sanitize(&root, &result.stderr);
                error(
                    409,
                    "Conflict",
                    &if detail.is_empty() {
                        "git worktree remove failed".to_string()
                    } else {
                        format!("git worktree remove failed: {detail}")
                    },
                )
            }
        };
    }
    let _ = exec(app, username, &root, &format!("{GIT} worktree prune"));
    Response {
        status: 200,
        body: json!({"removed": true, "path": directory}),
    }
}

pub fn handle(
    app: &App,
    path: &str,
    method: &str,
    query: &str,
    body: &Value,
    username: &str,
) -> Result<Response, (u16, String)> {
    if path != "/api/worktrees" {
        return Ok(error(404, "NotFoundError", "Not found"));
    }
    Ok(match method {
        "GET" => {
            let root = match workspace_root(app, username) {
                Ok(root) => root,
                Err(message) => return Ok(error(500, "InternalError", &message)),
            };
            match list_worktrees(app, username, &root) {
                Ok(entries) => Response {
                    status: 200,
                    body: json!({"data": entries.iter().map(entry_json).collect::<Vec<_>>()}),
                },
                Err(()) => bad_request("workspace is not a git repository"),
            }
        }
        "POST" => create(app, username, body),
        "DELETE" => remove(app, username, query),
        _ => error(405, "MethodNotAllowed", "method not allowed"),
    })
}
