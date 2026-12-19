//! Owner policy layer (issue #64): per-user, per-agent custom instructions,
//! custom gate rules and handoff items. All bodies are sealed with the
//! owner's key (AEAD AAD = username, as in `db.rs`); every query filters by
//! username so a foreign id is indistinguishable from an unknown one.
//! Audit/event callers record ids and outcomes only — never pattern text,
//! notes, instructions or handoff detail.

use crate::crypto::Crypto;
use crate::db::{now_ms, Store};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Maximum custom-instruction length, in characters (documented bound).
pub const MAX_INSTRUCTIONS_CHARS: usize = 8000;
pub const MAX_NOTE_CHARS: usize = 1000;
pub const MAX_RULES_PER_USER: usize = 500;

pub fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS agent_instructions (
           username TEXT NOT NULL,
           agent_id TEXT NOT NULL,
           sealed TEXT NOT NULL,
           updated_at INTEGER NOT NULL,
           PRIMARY KEY (username, agent_id)
         );
         CREATE TABLE IF NOT EXISTS custom_rules (
           id TEXT PRIMARY KEY,
           username TEXT NOT NULL,
           sealed_payload TEXT NOT NULL,
           created_at INTEGER NOT NULL,
           updated_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS custom_rules_user_idx
           ON custom_rules(username, created_at);
         CREATE TABLE IF NOT EXISTS handoff_items (
           id TEXT PRIMARY KEY,
           username TEXT NOT NULL,
           session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
           rule_id TEXT NOT NULL,
           tool TEXT NOT NULL,
           sealed_detail TEXT NOT NULL,
           status TEXT NOT NULL DEFAULT 'pending',
           created_at INTEGER NOT NULL,
           handled_at INTEGER
         );
         CREATE INDEX IF NOT EXISTS handoff_items_idx
           ON handoff_items(username, session_id, status, created_at);",
    )
    .map_err(|error| format!("cannot initialise policy schema: {error}"))
}

// ---------- instructions ----------

/// Owner instructions for one built-in agent; empty when unset.
pub fn get_instructions(store: &Store, username: &str, agent_id: &str) -> Result<String, String> {
    let sealed: Option<String> = store
        .lock()
        .query_row(
            "SELECT sealed FROM agent_instructions WHERE username = ?1 AND agent_id = ?2",
            params![username, agent_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| error.to_string())?;
    match sealed {
        Some(text) => store.crypto().decrypt(username, &text),
        None => Ok(String::new()),
    }
}

/// Store (or, for blank text, clear) one agent's instructions. Returns the
/// effective stored text.
pub fn put_instructions(
    store: &Store,
    username: &str,
    agent_id: &str,
    text: &str,
) -> Result<String, String> {
    if text.trim().is_empty() {
        store
            .lock()
            .execute(
                "DELETE FROM agent_instructions WHERE username = ?1 AND agent_id = ?2",
                params![username, agent_id],
            )
            .map_err(|error| error.to_string())?;
        return Ok(String::new());
    }
    let sealed = store.crypto().encrypt(username, text)?;
    store.lock().execute(
        "INSERT INTO agent_instructions (username, agent_id, sealed, updated_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(username, agent_id) DO UPDATE SET sealed = excluded.sealed, updated_at = excluded.updated_at",
        params![username, agent_id, sealed, now_ms()],
    ).map_err(|error| error.to_string())?;
    Ok(text.to_string())
}

/// Decrypted instructions for the prompt assembly in `agent.rs`; any store
/// error degrades to "no custom instructions" rather than failing the turn.
pub fn effective_instructions(store: &Store, username: &str, agent_id: &str) -> String {
    get_instructions(store, username, agent_id).unwrap_or_default()
}

// ---------- rules ----------

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionPattern {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub resource: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomRule {
    pub id: String,
    pub action_pattern: ActionPattern,
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Default)]
struct RulePayload {
    action_pattern: ActionPattern,
    mode: String,
    note: Option<String>,
}

fn fail<T>(message: impl Into<String>) -> Result<T, String> {
    Err(message.into())
}

fn bounded_name(value: &str, field: &str) -> Result<String, String> {
    let text = value.trim();
    if text.is_empty() || text.chars().count() > 128 || text.chars().any(char::is_whitespace) {
        return fail(format!(
            "{field} must be a non-empty name of at most 128 characters without whitespace"
        ));
    }
    Ok(text.to_string())
}

/// Strict `actionPattern` parsing: only `tool`/`server`/`resource` string
/// keys; at least one of `tool`/`server` is required, and `server` requires
/// `tool` (a bare server name is not a documented pattern).
pub fn parse_pattern(value: &Value) -> Result<ActionPattern, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "actionPattern must be an object".to_string())?;
    for key in object.keys() {
        if !["tool", "server", "resource"].contains(&key.as_str()) {
            return fail(format!("actionPattern.{key} is not a known key"));
        }
    }
    let field = |key: &str| -> Result<Option<String>, String> {
        match object.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(_) => fail(format!("actionPattern.{key} must be a string")),
        }
    };
    let tool = match field("tool")? {
        Some(text) => Some(bounded_name(&text, "actionPattern.tool")?),
        None => None,
    };
    let server = match field("server")? {
        Some(text) => Some(bounded_name(&text, "actionPattern.server")?),
        None => None,
    };
    let resource = match field("resource")? {
        Some(text) => {
            if text.is_empty() || text.chars().count() > 512 {
                return fail("actionPattern.resource must be 1..=512 characters");
            }
            Some(text)
        }
        None => None,
    };
    if tool.is_none() && server.is_none() {
        return fail("actionPattern requires tool and/or server");
    }
    if server.is_some() && tool.is_none() {
        return fail("actionPattern.server requires actionPattern.tool");
    }
    Ok(ActionPattern {
        tool,
        server,
        resource,
    })
}

pub fn validate_mode(value: &Value) -> Result<String, String> {
    match value.as_str() {
        Some(mode @ ("auto" | "explicit-only" | "ask" | "handoff")) => Ok(mode.to_string()),
        _ => fail("mode must be \"auto\", \"explicit-only\", \"ask\" or \"handoff\""),
    }
}

fn validate_note(value: &Value) -> Result<Option<String>, String> {
    match value {
        Value::Null => Ok(None),
        Value::String(text) if text.chars().count() <= MAX_NOTE_CHARS => Ok(Some(text.clone())),
        _ => fail(format!(
            "note must be a string of at most {MAX_NOTE_CHARS} characters"
        )),
    }
}

fn seal_payload(store: &Store, username: &str, payload: &RulePayload) -> Result<String, String> {
    store.crypto().encrypt(
        username,
        &json!({"actionPattern": payload.action_pattern, "mode": payload.mode, "note": payload.note}).to_string(),
    )
}

fn open_payload(
    store: &Store,
    username: &str,
    id: &str,
    sealed: &str,
    created_at: i64,
    updated_at: i64,
) -> Result<CustomRule, String> {
    let text = store.crypto().decrypt(username, sealed)?;
    let value: Value =
        serde_json::from_str(&text).map_err(|e| format!("invalid stored rule JSON: {e}"))?;
    Ok(CustomRule {
        id: id.to_string(),
        action_pattern: serde_json::from_value(
            value.get("actionPattern").cloned().unwrap_or(Value::Null),
        )
        .map_err(|e| format!("invalid stored rule pattern: {e}"))?,
        mode: value
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        note: value
            .get("note")
            .and_then(Value::as_str)
            .map(str::to_string),
        created_at,
        updated_at,
    })
}

pub fn create_rule(
    store: &Store,
    username: &str,
    pattern: ActionPattern,
    mode: &str,
    note: Option<String>,
) -> Result<CustomRule, String> {
    let count: i64 = store
        .lock()
        .query_row(
            "SELECT COUNT(*) FROM custom_rules WHERE username = ?1",
            params![username],
            |row| row.get(0),
        )
        .map_err(|e| e.to_string())?;
    if count >= MAX_RULES_PER_USER as i64 {
        return fail(format!(
            "rule limit of {MAX_RULES_PER_USER} per user reached"
        ));
    }
    let payload = RulePayload {
        action_pattern: pattern,
        mode: mode.to_string(),
        note,
    };
    let sealed = seal_payload(store, username, &payload)?;
    let id = crate::db::random_id("rul_");
    let now = now_ms();
    store.lock().execute(
        "INSERT INTO custom_rules (id, username, sealed_payload, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![id, username, sealed, now, now],
    ).map_err(|e| e.to_string())?;
    Ok(CustomRule {
        id,
        action_pattern: payload.action_pattern,
        mode: payload.mode,
        note: payload.note,
        created_at: now,
        updated_at: now,
    })
}

pub fn list_rules(store: &Store, username: &str) -> Result<Vec<CustomRule>, String> {
    let rows: Vec<(String, String, i64, i64)> = {
        let conn = store.lock();
        let mut statement = conn.prepare(
            "SELECT id, sealed_payload, created_at, updated_at FROM custom_rules WHERE username = ?1 ORDER BY created_at, id",
        ).map_err(|e| e.to_string())?;
        let rows = statement
            .query_map(params![username], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    };
    rows.into_iter()
        .map(|(id, sealed, created, updated)| {
            open_payload(store, username, &id, &sealed, created, updated)
        })
        .collect()
}

pub fn get_rule(store: &Store, username: &str, id: &str) -> Result<Option<CustomRule>, String> {
    let row: Option<(String, i64, i64)> = store.lock().query_row(
        "SELECT sealed_payload, created_at, updated_at FROM custom_rules WHERE id = ?1 AND username = ?2",
        params![id, username], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ).optional().map_err(|e| e.to_string())?;
    match row {
        Some((sealed, created, updated)) => Ok(Some(open_payload(
            store, username, id, &sealed, created, updated,
        )?)),
        None => Ok(None),
    }
}

/// Partial update: `None` fields keep their stored value; a present note
/// (including null) replaces/clears it.
pub fn update_rule(
    store: &Store,
    username: &str,
    id: &str,
    pattern: Option<ActionPattern>,
    mode: Option<String>,
    note: Option<Option<String>>,
) -> Result<Option<CustomRule>, String> {
    let Some(mut rule) = get_rule(store, username, id)? else {
        return Ok(None);
    };
    if let Some(pattern) = pattern {
        rule.action_pattern = pattern;
    }
    if let Some(mode) = mode {
        rule.mode = mode;
    }
    if let Some(note) = note {
        rule.note = note;
    }
    let payload = RulePayload {
        action_pattern: rule.action_pattern.clone(),
        mode: rule.mode.clone(),
        note: rule.note.clone(),
    };
    let sealed = seal_payload(store, username, &payload)?;
    rule.updated_at = now_ms();
    store.lock().execute(
        "UPDATE custom_rules SET sealed_payload = ?1, updated_at = ?2 WHERE id = ?3 AND username = ?4",
        params![sealed, rule.updated_at, id, username],
    ).map_err(|e| e.to_string())?;
    Ok(Some(rule))
}

pub fn delete_rule(store: &Store, username: &str, id: &str) -> Result<bool, String> {
    let changes = store
        .lock()
        .execute(
            "DELETE FROM custom_rules WHERE id = ?1 AND username = ?2",
            params![id, username],
        )
        .map_err(|e| e.to_string())?;
    Ok(changes > 0)
}

/// Parse a create body strictly (unknown keys rejected).
pub fn parse_create_body(body: &Value) -> Result<(ActionPattern, String, Option<String>), String> {
    let object = body
        .as_object()
        .ok_or_else(|| "body must be an object".to_string())?;
    for key in object.keys() {
        if !["actionPattern", "mode", "note"].contains(&key.as_str()) {
            return fail(format!("{key} is not a known key"));
        }
    }
    let pattern = object
        .get("actionPattern")
        .ok_or_else(|| "actionPattern is required".to_string())?;
    let pattern = parse_pattern(pattern)?;
    let mode = object
        .get("mode")
        .ok_or_else(|| "mode is required".to_string())?;
    let mode = validate_mode(mode)?;
    let note = match object.get("note") {
        None => None,
        Some(value) => validate_note(value)?,
    };
    Ok((pattern, mode, note))
}

/// Parsed `PATCH /api/rules/:id` fields (`note: Some(None)` clears it).
#[derive(Default)]
pub struct RulePatch {
    pub pattern: Option<ActionPattern>,
    pub mode: Option<String>,
    pub note: Option<Option<String>>,
}

/// Parse a patch body strictly; at least one known field must be present.
pub fn parse_patch_body(body: &Value) -> Result<RulePatch, String> {
    let object = body
        .as_object()
        .ok_or_else(|| "body must be an object".to_string())?;
    for key in object.keys() {
        if !["actionPattern", "mode", "note"].contains(&key.as_str()) {
            return fail(format!("{key} is not a known key"));
        }
    }
    if object.is_empty() {
        return fail("at least one of actionPattern, mode, note is required");
    }
    let pattern = match object.get("actionPattern") {
        None => None,
        Some(value) => Some(parse_pattern(value)?),
    };
    let mode = match object.get("mode") {
        None => None,
        Some(value) => Some(validate_mode(value)?),
    };
    let note = match object.get("note") {
        None => None,
        Some(value) => Some(validate_note(value)?),
    };
    Ok(RulePatch {
        pattern,
        mode,
        note,
    })
}

// ---------- matching ----------

/// The resource string a rule `resource` glob matches against: the first
/// string argument among `path`, `command`, `url`, `pattern` (MCP tools
/// usually carry `url`/`path`), else the shared gate action string.
pub fn resource_string(tool: &str, args: &Value) -> String {
    for key in ["path", "command", "url", "pattern"] {
        if let Some(text) = args.get(key).and_then(Value::as_str) {
            return text.chars().take(512).collect();
        }
    }
    crate::gates::action_string(tool, args)
}

/// Shell-style glob match: `*` = any run (including `/`), `?` = one char,
/// `\*`/`\?`/`\\` are literals. Whole-string, case-sensitive.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    fn next(pattern: &[char], i: usize) -> (char, usize) {
        if pattern.get(i) == Some(&'\\') && i + 1 < pattern.len() {
            (pattern[i + 1], i + 2)
        } else {
            (pattern[i], i + 1)
        }
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t): (Option<usize>, usize) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
            continue;
        }
        if pi < p.len() {
            let (pc, next_pi) = next(&p, pi);
            if pc == t[ti] || (pc == '?' && p[pi] != '\\') {
                pi = next_pi;
                ti += 1;
                continue;
            }
        }
        if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
            continue;
        }
        return false;
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Escape a literal resource for use as a glob pattern.
pub fn glob_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '*' | '?' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn rule_matches(rule: &CustomRule, tool: &str, resource: &str) -> bool {
    let pattern = &rule.action_pattern;
    if let Some(server) = &pattern.server {
        let Some(tool_name) = &pattern.tool else {
            return false;
        };
        match crate::mcp::parse_full_name(tool) {
            Some((srv, bare)) => {
                if &srv != server || &bare != tool_name {
                    return false;
                }
            }
            None => return false,
        }
    } else if let Some(wanted) = &pattern.tool {
        let bare = crate::mcp::parse_full_name(tool)
            .map(|(_, bare)| bare)
            .unwrap_or_else(|| tool.to_string());
        if wanted != tool && wanted != &bare {
            return false;
        }
    }
    match &pattern.resource {
        Some(glob) => glob_match(glob, resource),
        None => true,
    }
}

/// Specificity: server+tool+resource (7) > server+tool (6) > tool+resource
/// (3) > tool (2). Resource-only patterns are rejected at validation.
pub fn specificity(pattern: &ActionPattern) -> u32 {
    (pattern.server.is_some() as u32) * 4
        + (pattern.tool.is_some() as u32) * 2
        + (pattern.resource.is_some() as u32)
}

/// Tie-break rank at equal specificity: handoff beats ask beats
/// explicit-only beats auto (restrictive wins; there is no deny mode).
pub fn mode_rank(mode: &str) -> u32 {
    match mode {
        "handoff" => 3,
        "ask" => 2,
        "explicit-only" => 1,
        _ => 0,
    }
}

/// The winning rule for a tool call, if any: most specific first, then
/// restrictive mode, then rule id (deterministic).
pub fn evaluate(
    store: &Store,
    username: &str,
    tool: &str,
    args: &Value,
) -> Result<Option<CustomRule>, String> {
    // Fail-closed: a list/decrypt error propagates so callers deny instead
    // of silently falling through to static rules / default-allow.
    let rules = list_rules(store, username)?;
    let resource = resource_string(tool, args);
    let mut matching: Vec<CustomRule> = rules
        .into_iter()
        .filter(|r| rule_matches(r, tool, &resource))
        .collect();
    matching.sort_by(|a, b| {
        specificity(&b.action_pattern)
            .cmp(&specificity(&a.action_pattern))
            .then_with(|| mode_rank(&b.mode).cmp(&mode_rank(&a.mode)))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(matching.into_iter().next())
}

/// Whether a client turn marker authorises an `explicit-only` rule. A
/// marker is the full tool name, the bare tool name, `server:tool`, or the
/// full `mcp__server__tool` name. User message text never counts.
pub fn marker_matches(rule: &CustomRule, tool: &str, markers: &[String]) -> bool {
    let pattern = &rule.action_pattern;
    markers.iter().any(|marker| {
        if marker == tool {
            return true;
        }
        if let Some(wanted) = &pattern.tool {
            if marker == wanted {
                return true;
            }
        }
        if let (Some(server), Some(tool_name)) = (&pattern.server, &pattern.tool) {
            if marker == &format!("{server}:{tool_name}")
                || marker == &format!("mcp__{server}__{tool_name}")
            {
                return true;
            }
        }
        false
    })
}

// ---------- handoffs ----------

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Handoff {
    pub id: String,
    pub session_id: String,
    pub rule_id: String,
    pub tool: String,
    pub status: String,
    pub detail: Value,
    pub created_at: i64,
    pub handled_at: Option<i64>,
}

pub fn create_handoff(
    store: &Store,
    username: &str,
    session_id: &str,
    rule_id: &str,
    tool: &str,
    detail: &Value,
) -> Result<String, String> {
    let id = crate::db::random_id("hof_");
    let sealed = store.crypto().encrypt(username, &detail.to_string())?;
    store.lock().execute(
        "INSERT INTO handoff_items (id, username, session_id, rule_id, tool, sealed_detail, status, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7)",
        params![id, username, session_id, rule_id, tool, sealed, now_ms()],
    ).map_err(|e| e.to_string())?;
    Ok(id)
}

/// Row shape of `list_handoffs` before the sealed detail is opened.
type HandoffRow = (String, String, String, String, String, i64, Option<i64>);

pub fn list_handoffs(
    store: &Store,
    username: &str,
    session_id: &str,
) -> Result<Vec<Handoff>, String> {
    let rows: Vec<HandoffRow> = {
        let conn = store.lock();
        let mut statement = conn.prepare(
            "SELECT id, rule_id, tool, sealed_detail, status, created_at, handled_at FROM handoff_items
             WHERE username = ?1 AND session_id = ?2 ORDER BY created_at, id",
        ).map_err(|e| e.to_string())?;
        let rows = statement
            .query_map(params![username, session_id], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    };
    rows.into_iter()
        .map(
            |(id, rule_id, tool, sealed, status, created_at, handled_at)| {
                let text = store.crypto().decrypt(username, &sealed)?;
                let detail: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
                Ok(Handoff {
                    id,
                    session_id: session_id.to_string(),
                    rule_id,
                    tool,
                    status,
                    detail,
                    created_at,
                    handled_at,
                })
            },
        )
        .collect()
}

pub fn mark_handoff_handled(
    store: &Store,
    username: &str,
    session_id: &str,
    id: &str,
) -> Result<bool, String> {
    let changes = store
        .lock()
        .execute(
            "UPDATE handoff_items SET status = 'handled', handled_at = ?1
         WHERE id = ?2 AND username = ?3 AND session_id = ?4 AND status = 'pending'",
            params![now_ms(), id, username, session_id],
        )
        .map_err(|e| e.to_string())?;
    Ok(changes > 0)
}

/// Owner-wipe cleanup for the policy layer: instructions, rules and
/// handoffs for one user. (Session deletion also cascades handoffs.)
///
/// User removal goes through the admin API (#131): `DELETE
/// /api/admin/users/{name}` calls `App::wipe_user_data` (stopping/removing
/// browser processes and the sandbox base tree) and the generic owner wipe
/// (`user_wipe::wipe_store`), which deletes these three tables as well. This
/// function stays for narrower callers, so neither sealed policy rows,
/// credential-equivalent browser profiles nor workspace data outlive their
/// owner.
pub fn wipe_user_policy(store: &Store, username: &str) -> Result<(), String> {
    let conn = store.lock();
    conn.execute(
        "DELETE FROM agent_instructions WHERE username = ?1",
        params![username],
    )
    .map_err(|e| e.to_string())?;
    conn.execute(
        "DELETE FROM custom_rules WHERE username = ?1",
        params![username],
    )
    .map_err(|e| e.to_string())?;
    conn.execute(
        "DELETE FROM handoff_items WHERE username = ?1",
        params![username],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn rekey(conn: &Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), String> {
    fn move_rows(
        conn: &Transaction<'_>,
        old: &Crypto,
        new: &Crypto,
        table: &str,
        columns: &[&str],
    ) -> Result<(), String> {
        let cols: Vec<String> = columns.iter().map(|c| format!("{c} AS {c}")).collect();
        let sql = format!("SELECT id, username, {} FROM {table}", cols.join(", "));
        let mut statement = conn.prepare(&sql).map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| {
                let mut values = vec![row.get::<_, String>(1)?];
                for index in 2..2 + columns.len() {
                    let value: Option<String> = row.get(index)?;
                    values.push(value.unwrap_or_default());
                }
                Ok((row.get::<_, String>(0)?, values))
            })
            .map_err(|error| error.to_string())?;
        let rows: Vec<(String, Vec<String>)> = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        drop(statement);
        for (id, values) in rows {
            let owner = &values[0];
            for (column, sealed) in columns.iter().zip(&values[1..]) {
                if sealed.is_empty() {
                    continue;
                }
                let plain = old.decrypt(owner, sealed)?;
                let resealed = new.encrypt(owner, &plain)?;
                conn.execute(
                    &format!("UPDATE {table} SET {column} = ?1 WHERE id = ?2"),
                    params![resealed, id],
                )
                .map_err(|error| error.to_string())?;
            }
        }
        Ok(())
    }
    // Instructions are keyed by (username, agent_id), not by id.
    {
        let mut statement = conn
            .prepare("SELECT username, agent_id, sealed FROM agent_instructions")
            .map_err(|e| e.to_string())?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        drop(statement);
        for (owner, agent_id, sealed) in rows {
            if sealed.is_empty() {
                continue;
            }
            let plain = old.decrypt(&owner, &sealed)?;
            let resealed = new.encrypt(&owner, &plain)?;
            conn.execute(
                "UPDATE agent_instructions SET sealed = ?1 WHERE username = ?2 AND agent_id = ?3",
                params![resealed, owner, agent_id],
            )
            .map_err(|e| e.to_string())?;
        }
    }
    move_rows(conn, old, new, "custom_rules", &["sealed_payload"])?;
    move_rows(conn, old, new, "handoff_items", &["sealed_detail"])
}
