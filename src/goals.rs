//! Persisted, server-verified session goals (issue #42).
//!
//! The model can never move a goal to `verified`: only a successful run of the
//! owner's verification command inside the sandbox can. Storage is encrypted
//! with the session owner's key, so a reader of a shared session can see the
//! goal but cannot decrypt or change another user's rows.

use crate::commands::CommandContext;
use crate::crypto::Crypto;
use crate::db::{now_ms, Message, NewMessage, Session, Store};
use crate::sandbox::{ExecOptions, Sandbox};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// A goal objective is bounded so a command cannot blow up the database.
pub const MAX_GOAL_BYTES: usize = 8 * 1024;
const OUTPUT_BYTES: usize = 4096;
const EXCERPT_CHARS: usize = 160;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GoalStatus {
    Active,
    Paused,
    Verified,
}

impl GoalStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Paused => "paused",
            Self::Verified => "verified",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Check {
    pub ok: bool,
    pub code: i32,
    pub output: String,
    pub at: i64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Goal {
    pub text: String,
    pub status: GoalStatus,
    pub verify: Option<String>,
    pub last_check: Option<Check>,
    pub updated_at: i64,
}

impl Goal {
    pub fn new(text: String) -> Self {
        Self {
            text,
            status: GoalStatus::Active,
            verify: None,
            last_check: None,
            updated_at: now_ms(),
        }
    }
}

/// Called from `Store::open_with_crypto` so old databases gain the table.
pub fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS session_goals (
           session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
           owner TEXT NOT NULL,
           goal TEXT NOT NULL,
           updated_at INTEGER NOT NULL
         );",
    )
    .map_err(|e| format!("cannot initialise session_goals: {e}"))
}

/// Re-encrypt every goal with a new key, inside the caller's transaction.
pub fn rekey(conn: &Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), String> {
    let rows: Vec<(String, String, String)> = {
        let mut statement = conn
            .prepare("SELECT session_id, owner, goal FROM session_goals")
            .map_err(|e| e.to_string())?;
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        rows
    };
    for (session_id, owner, sealed) in &rows {
        let plaintext = old.decrypt(owner, sealed)?;
        let resealed = new.encrypt(owner, &plaintext)?;
        conn.execute(
            "UPDATE session_goals SET goal = ?1 WHERE session_id = ?2",
            params![resealed, session_id],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Corrupt or undecryptable rows are a hard error, never an absent goal.
pub fn load(store: &Store, session_id: &str) -> Result<Option<Goal>, String> {
    let row: Option<(String, String)> = store
        .connection()
        .query_row(
            "SELECT owner, goal FROM session_goals WHERE session_id = ?1",
            params![session_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let Some((owner, sealed)) = row else {
        return Ok(None);
    };
    let plain = store.crypto().decrypt(&owner, &sealed)?;
    serde_json::from_str(&plain)
        .map(Some)
        .map_err(|e| format!("corrupt goal for session {session_id}: {e}"))
}

pub fn save(store: &Store, session_id: &str, owner: &str, goal: &Goal) -> Result<(), String> {
    let plain = serde_json::to_string(goal).map_err(|e| e.to_string())?;
    let sealed = store.crypto().encrypt(owner, &plain)?;
    store
        .connection()
        .execute(
            "INSERT INTO session_goals (session_id, owner, goal, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(session_id) DO UPDATE SET
               owner = excluded.owner, goal = excluded.goal, updated_at = excluded.updated_at",
            params![session_id, owner, sealed, goal.updated_at],
        )
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Save only if the row still has the version the check started from. An
/// owner's pause/clear during a slow verification must win, never be undone by
/// a result computed from the old state.
pub fn save_if_current(
    store: &Store,
    session_id: &str,
    owner: &str,
    goal: &Goal,
    expected_updated_at: i64,
) -> Result<bool, String> {
    let plain = serde_json::to_string(goal).map_err(|e| e.to_string())?;
    let sealed = store.crypto().encrypt(owner, &plain)?;
    let changed = store
        .connection()
        .execute(
            "UPDATE session_goals SET owner = ?1, goal = ?2, updated_at = ?3
              WHERE session_id = ?4 AND updated_at = ?5",
            params![
                owner,
                sealed,
                goal.updated_at,
                session_id,
                expected_updated_at
            ],
        )
        .map_err(|e| e.to_string())?;
    Ok(changed == 1)
}

/// Every state change gets a stamp strictly later than the one it replaces,
/// so a check cannot race a pause/clear that happened in the same millisecond.
fn next_stamp(previous: i64) -> i64 {
    now_ms().max(previous.saturating_add(1))
}

pub fn clear(store: &Store, session_id: &str) -> Result<(), String> {
    store
        .connection()
        .execute(
            "DELETE FROM session_goals WHERE session_id = ?1",
            params![session_id],
        )
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Store a note in the transcript and stream it to the client.
pub fn note(
    store: &Store,
    session: &Session,
    username: &str,
    text: &str,
) -> Result<Message, String> {
    store.add_message(
        &session.id,
        username,
        NewMessage {
            role: "note",
            content: text,
            ..Default::default()
        },
    )
}

pub fn emit_note(
    store: &Store,
    session: &Session,
    username: &str,
    text: &str,
    emit: &mut dyn FnMut(&Value) -> bool,
) -> Result<(), String> {
    let message = note(store, session, username, text)?;
    if !emit(&json!({"type": "note", "message": message})) {
        return Err("client disconnected".to_string());
    }
    Ok(())
}

pub fn emit_goal(emit: &mut dyn FnMut(&Value) -> bool, goal: Option<&Goal>) -> Result<(), String> {
    let value = match goal {
        Some(goal) => serde_json::to_value(goal).map_err(|e| e.to_string())?,
        None => Value::Null,
    };
    if !emit(&json!({"type": "goal", "goal": value})) {
        return Err("client disconnected".to_string());
    }
    Ok(())
}

/// Run the owner's verification command with the same sandbox policy as tools.
pub fn run_check(sandbox: &Sandbox, username: &str, command: &str) -> Result<Check, String> {
    let result = sandbox.exec(
        username,
        command,
        ExecOptions {
            timeout_ms: None,
            max_bytes: Some(OUTPUT_BYTES),
            ..Default::default()
        },
    )?;
    let mut output = result.stdout;
    output.push_str(&result.stderr);
    truncate_utf8(&mut output, OUTPUT_BYTES);
    Ok(Check {
        ok: result.code == 0,
        code: result.code,
        output,
        at: now_ms(),
    })
}

fn truncate_utf8(text: &mut String, max: usize) {
    if text.len() <= max {
        return;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
}

fn excerpt(output: &str) -> String {
    let clean = output.split_whitespace().collect::<Vec<_>>().join(" ");
    if clean.chars().count() > EXCERPT_CHARS {
        let short: String = clean.chars().take(EXCERPT_CHARS).collect();
        format!("{short}…")
    } else {
        clean
    }
}

fn audit(ctx: &CommandContext<'_>, action: &str) {
    ctx.store
        .audit_best_effort(ctx.username, action, &ctx.session.id, None);
}

fn describe(goal: &Goal) -> String {
    let mut lines = vec![
        format!("Goal: {}", goal.text),
        format!("Status: {}", goal.status.as_str()),
    ];
    lines.push(match &goal.verify {
        Some(command) => format!("Verify: {command}"),
        None => "Verify: none".to_string(),
    });
    lines.push(match &goal.last_check {
        Some(check) => {
            let verdict = if check.ok { "passed" } else { "failed" };
            let output = excerpt(&check.output);
            if output.is_empty() {
                format!(
                    "Last check: {verdict} (exit {}, at {})",
                    check.code, check.at
                )
            } else {
                format!(
                    "Last check: {verdict} (exit {}, at {}): {output}",
                    check.code, check.at
                )
            }
        }
        None => "Last check: none".to_string(),
    });
    lines.join("\n")
}

/// The single `/goal` command. Reserved words are handled before setting text;
/// everything else becomes the new objective.
pub fn command(ctx: &mut CommandContext<'_>, arguments: &str) -> Result<(), String> {
    let args = arguments.trim();
    let mut words = args.splitn(2, char::is_whitespace);
    let head = words.next().unwrap_or("");
    let rest = words.next().unwrap_or("").trim();
    match head {
        "" | "status" => show(ctx),
        "pause" => pause(ctx),
        "resume" => resume(ctx),
        "clear" => clear_command(ctx),
        "verify" => verify(ctx, rest),
        _ => set(ctx, args),
    }
}

fn show(ctx: &mut CommandContext<'_>) -> Result<(), String> {
    match load(ctx.store, &ctx.session.id)? {
        Some(goal) => ctx.note(&describe(&goal)),
        None => ctx.note("No goal set. Use /goal <text> to set one."),
    }
}

fn pause(ctx: &mut CommandContext<'_>) -> Result<(), String> {
    let Some(mut goal) = load(ctx.store, &ctx.session.id)? else {
        return ctx.note("No goal set. Use /goal <text> to set one.");
    };
    if goal.status == GoalStatus::Paused {
        return ctx.note("Goal is already paused.");
    }
    goal.status = GoalStatus::Paused;
    goal.updated_at = next_stamp(goal.updated_at);
    save(ctx.store, &ctx.session.id, ctx.username, &goal)?;
    audit(ctx, "goal.pause");
    emit_goal(&mut *ctx.emit, Some(&goal))?;
    ctx.note("Goal paused.")
}

fn resume(ctx: &mut CommandContext<'_>) -> Result<(), String> {
    let Some(mut goal) = load(ctx.store, &ctx.session.id)? else {
        return ctx.note("No goal set. Use /goal <text> to set one.");
    };
    if goal.status == GoalStatus::Active {
        return ctx.note("Goal is already active.");
    }
    goal.status = GoalStatus::Active;
    goal.updated_at = next_stamp(goal.updated_at);
    save(ctx.store, &ctx.session.id, ctx.username, &goal)?;
    audit(ctx, "goal.resume");
    emit_goal(&mut *ctx.emit, Some(&goal))?;
    ctx.note("Goal resumed.")
}

fn clear_command(ctx: &mut CommandContext<'_>) -> Result<(), String> {
    clear(ctx.store, &ctx.session.id)?;
    audit(ctx, "goal.clear");
    emit_goal(&mut *ctx.emit, None)?;
    ctx.note("Goal cleared.")
}

fn verify(ctx: &mut CommandContext<'_>, args: &str) -> Result<(), String> {
    if args.is_empty() {
        return verify_now(ctx);
    }
    let Some(mut goal) = load(ctx.store, &ctx.session.id)? else {
        return ctx.note("No goal set. Use /goal <text> to set one.");
    };
    if args.len() > MAX_GOAL_BYTES {
        return ctx.note("Verification command exceeds 8 KiB.");
    }
    goal.status = GoalStatus::Active;
    goal.last_check = None;
    goal.updated_at = next_stamp(goal.updated_at);
    let message = if args == "none" {
        goal.verify = None;
        "Verification command removed."
    } else {
        goal.verify = Some(args.to_string());
        "Verification command set."
    };
    save(ctx.store, &ctx.session.id, ctx.username, &goal)?;
    audit(ctx, "goal.verify");
    emit_goal(&mut *ctx.emit, Some(&goal))?;
    ctx.note(message)
}

fn verify_now(ctx: &mut CommandContext<'_>) -> Result<(), String> {
    let Some(mut goal) = load(ctx.store, &ctx.session.id)? else {
        return ctx.note("No goal set. Use /goal <text> to set one.");
    };
    let Some(command) = goal.verify.clone() else {
        return ctx.note("No verification command set. Use /goal verify <command> first.");
    };
    let expected = goal.updated_at;
    let check = match run_check(ctx.sandbox, ctx.username, &command) {
        Ok(check) => check,
        Err(error) => return ctx.note(&format!("Verification could not run: {error}")),
    };
    goal.status = if check.ok {
        GoalStatus::Verified
    } else {
        GoalStatus::Paused
    };
    goal.last_check = Some(check.clone());
    goal.updated_at = next_stamp(goal.updated_at);
    if !save_if_current(ctx.store, &ctx.session.id, ctx.username, &goal, expected)? {
        return ctx.note("Goal changed while verification was running; check result not applied.");
    }
    audit(ctx, "goal.verify");
    emit_goal(&mut *ctx.emit, Some(&goal))?;
    let verdict = if check.ok { "passed" } else { "failed" };
    let output = excerpt(&check.output);
    let text = if output.is_empty() {
        format!("Verification {verdict} (exit code {}).", check.code)
    } else {
        format!(
            "Verification {verdict} (exit code {}): {output}",
            check.code
        )
    };
    ctx.note(&text)
}

fn set(ctx: &mut CommandContext<'_>, text: &str) -> Result<(), String> {
    if text.len() > MAX_GOAL_BYTES {
        return ctx.note("Goal text exceeds 8 KiB.");
    }
    // Replacing the objective keeps the owner's verification command.
    let previous = load(ctx.store, &ctx.session.id)?;
    let verify = previous.as_ref().and_then(|goal| goal.verify.clone());
    let stamp = next_stamp(previous.as_ref().map(|goal| goal.updated_at).unwrap_or(0));
    let goal = Goal {
        text: text.to_string(),
        status: GoalStatus::Active,
        verify,
        last_check: None,
        updated_at: stamp,
    };
    save(ctx.store, &ctx.session.id, ctx.username, &goal)?;
    audit(ctx, "goal.set");
    emit_goal(&mut *ctx.emit, Some(&goal))?;
    ctx.note(&format!("Goal set: {text}"))
}

/// Green-or-pause: run an active goal's verification after a successful turn.
/// Every problem is reported as a note so the model stream never fails.
pub fn auto_verify(
    store: &Store,
    sandbox: &Sandbox,
    session: &Session,
    username: &str,
    emit: &mut dyn FnMut(&Value) -> bool,
) -> Result<(), String> {
    if let Err(error) = verify_after_turn(store, sandbox, session, username, emit) {
        let _ = emit_note(
            store,
            session,
            username,
            &format!("Goal verification could not run: {error}"),
            emit,
        );
    }
    Ok(())
}

fn verify_after_turn(
    store: &Store,
    sandbox: &Sandbox,
    session: &Session,
    username: &str,
    emit: &mut dyn FnMut(&Value) -> bool,
) -> Result<(), String> {
    let Some(mut goal) = load(store, &session.id)? else {
        return Ok(());
    };
    if goal.status != GoalStatus::Active {
        return Ok(());
    }
    let Some(command) = goal.verify.clone() else {
        return Ok(());
    };
    let expected = goal.updated_at;
    emit_note(
        store,
        session,
        username,
        &format!("Verifying goal: {command}"),
        emit,
    )?;
    let check = match run_check(sandbox, username, &command) {
        Ok(check) => check,
        Err(error) => {
            return emit_note(
                store,
                session,
                username,
                &format!("Verification could not run: {error}"),
                emit,
            );
        }
    };
    goal.status = if check.ok {
        GoalStatus::Verified
    } else {
        GoalStatus::Paused
    };
    goal.last_check = Some(check.clone());
    goal.updated_at = next_stamp(goal.updated_at);
    if !save_if_current(store, &session.id, username, &goal, expected)? {
        return emit_note(
            store,
            session,
            username,
            "Goal changed while verification was running; check result not applied.",
            emit,
        );
    }
    store.audit_best_effort(username, "goal.verify", &session.id, None);
    emit_goal(emit, Some(&goal))?;
    let verdict = if check.ok { "passed" } else { "failed" };
    let output = excerpt(&check.output);
    let text = if output.is_empty() {
        format!(
            "Automatic verification {verdict} (exit code {}).",
            check.code
        )
    } else {
        format!(
            "Automatic verification {verdict} (exit code {}): {output}",
            check.code
        )
    };
    emit_note(store, session, username, &text, emit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{SandboxConfig, SandboxRuntime};
    use crate::crypto::Crypto;

    static TEMP_DB_COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn store(name: &str) -> Store {
        // Counter, not just timestamp: parallel store() calls within one
        // millisecond must not share a database path ("database is locked").
        let path = std::env::temp_dir().join(format!(
            "hans-goals-{name}-{}-{}-{}.sqlite",
            std::process::id(),
            now_ms(),
            TEMP_DB_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let store = Store::open_with_crypto(&path, Crypto::new([7u8; 32])).unwrap();
        let session = store.create_session("alice", "goal test").unwrap();
        assert_eq!(session.username, "alice");
        store
    }

    fn context<'a>(
        store: &'a std::sync::Arc<Store>,
        sandbox: &'a std::sync::Arc<Sandbox>,
        session: &'a Session,
        emit: &'a mut dyn FnMut(&Value) -> bool,
    ) -> CommandContext<'a> {
        CommandContext {
            store,
            sandbox,
            session,
            username: "alice",
            automation: None,
            plugins: None,
            emit,
        }
    }

    fn sandbox() -> Sandbox {
        let base = std::env::temp_dir().join(format!(
            "hans-goals-sandbox-{}-{}",
            std::process::id(),
            now_ms()
        ));
        Sandbox::create(
            SandboxConfig {
                runtime: SandboxRuntime::Local,
                data_dir: base,
                uid_base: 27_500,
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
        .unwrap()
    }

    #[test]
    fn goal_storage_round_trips_and_clear_deletes() {
        let store = store("roundtrip");
        let session = store.list_sessions("alice").unwrap().remove(0);
        assert_eq!(load(&store, &session.id).unwrap(), None);
        let mut goal = Goal::new("ship v0.6.0".to_string());
        goal.verify = Some("true".to_string());
        save(&store, &session.id, "alice", &goal).unwrap();
        assert_eq!(load(&store, &session.id).unwrap(), Some(goal.clone()));
        clear(&store, &session.id).unwrap();
        assert_eq!(load(&store, &session.id).unwrap(), None);
    }

    #[test]
    fn conditional_save_cannot_resurrect_a_cleared_or_paused_goal() {
        let store = store("conditional");
        let session = store.list_sessions("alice").unwrap().remove(0);
        let goal = Goal::new("ship it".to_string());
        let expected = goal.updated_at;
        save(&store, &session.id, "alice", &goal).unwrap();
        clear(&store, &session.id).unwrap();
        let mut stale = goal.clone();
        stale.status = GoalStatus::Verified;
        stale.updated_at = next_stamp(expected);
        assert!(!save_if_current(&store, &session.id, "alice", &stale, expected).unwrap());
        assert_eq!(load(&store, &session.id).unwrap(), None);

        // A pause from the owner also wins over a stale check result.
        save(&store, &session.id, "alice", &goal).unwrap();
        let mut paused = goal.clone();
        paused.status = GoalStatus::Paused;
        paused.updated_at = next_stamp(expected);
        save(&store, &session.id, "alice", &paused).unwrap();
        assert!(!save_if_current(&store, &session.id, "alice", &stale, expected).unwrap());
        assert_eq!(
            load(&store, &session.id).unwrap().unwrap().status,
            GoalStatus::Paused
        );
    }

    #[test]
    fn corrupt_goal_row_is_an_error() {
        let store = store("corrupt");
        let session = store.list_sessions("alice").unwrap().remove(0);
        let sealed = store.crypto().encrypt("alice", "{not json").unwrap();
        store
            .connection()
            .execute(
                "INSERT INTO session_goals (session_id, owner, goal, updated_at) VALUES (?1, ?2, ?3, ?4)",
                params![session.id, "alice", sealed, now_ms()],
            )
            .unwrap();
        assert!(load(&store, &session.id).is_err());
    }

    #[test]
    fn state_machine_only_verifies_through_a_check() {
        let store = std::sync::Arc::new(store("machine"));
        let session = store.list_sessions("alice").unwrap().remove(0);
        let sandbox = std::sync::Arc::new(sandbox());
        let mut events = Vec::new();
        let mut emit = |event: &Value| -> bool {
            events.push(event.clone());
            true
        };
        let mut ctx = context(&store, &sandbox, &session, &mut emit);

        command(&mut ctx, "ship v0.6.0").unwrap();
        assert_eq!(
            load(&store, &session.id).unwrap().unwrap().status,
            GoalStatus::Active
        );
        command(&mut ctx, "verify true").unwrap();
        assert_eq!(
            load(&store, &session.id).unwrap().unwrap().status,
            GoalStatus::Active
        );
        command(&mut ctx, "verify").unwrap();
        let goal = load(&store, &session.id).unwrap().unwrap();
        assert_eq!(goal.status, GoalStatus::Verified);
        assert_eq!(goal.last_check.unwrap().code, 0);
        command(&mut ctx, "pause").unwrap();
        assert_eq!(
            load(&store, &session.id).unwrap().unwrap().status,
            GoalStatus::Paused
        );
        command(&mut ctx, "resume").unwrap();
        assert_eq!(
            load(&store, &session.id).unwrap().unwrap().status,
            GoalStatus::Active
        );
        command(&mut ctx, "verify false").unwrap();
        command(&mut ctx, "verify").unwrap();
        let goal = load(&store, &session.id).unwrap().unwrap();
        assert_eq!(goal.status, GoalStatus::Paused);
        assert_eq!(goal.last_check.unwrap().code, 1);
        command(&mut ctx, "clear").unwrap();
        assert_eq!(load(&store, &session.id).unwrap(), None);
        assert!(events.iter().any(|event| event["type"] == "goal"));
        assert!(events.iter().any(|event| event["type"] == "note"));
    }

    #[test]
    fn run_check_reports_exit_code_and_combined_output() {
        let sandbox = sandbox();
        let ok = run_check(&sandbox, "alice", "printf out; printf err >&2").unwrap();
        assert!(ok.ok);
        assert_eq!(ok.code, 0);
        assert_eq!(ok.output, "outerr");
        let failed = run_check(&sandbox, "alice", "printf bad >&2; exit 3").unwrap();
        assert!(!failed.ok);
        assert_eq!(failed.code, 3);
        assert_eq!(failed.output, "bad");
    }
}
