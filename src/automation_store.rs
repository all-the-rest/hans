//! Persistence for automations and their session inbox. All logic lives here
//! instead of in the ratcheted `db.rs`; storage is a single shared SQLite file
//! with the username as the ownership column.
//!
//! Sensitive values (name, action, args, state, last output, inbox text and
//! metadata) are encrypted with the OWNER key. AEAD associated data is the
//! username (`src/crypto.rs`), so a row copied to another user fails to open.

use crate::crypto::{Crypto, PREFIX};
use crate::db::{now_ms, Store};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde_json::Value;
use std::sync::MutexGuard;

/// Open a ciphertext with the owner key. Ordinary rows stay readable.
fn open(crypto: &Crypto, owner: &str, stored: &str) -> Result<String, String> {
    crypto.decrypt(owner, stored)
}

fn seal(crypto: &Crypto, owner: &str, value: &str) -> Result<String, String> {
    crypto.encrypt(owner, value)
}

/// Non-secret, unguessable claim token. Only the caller that still holds it
/// may settle a reserved run; the lease bounds a crashed caller.
fn new_claim() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("operating system random source");
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn json_text(value: &Value) -> Result<String, String> {
    serde_json::to_string(value).map_err(|error| error.to_string())
}

fn parse_json(value: Option<String>, fallback: Value) -> Result<Value, String> {
    match value {
        Some(text) if !text.is_empty() => {
            serde_json::from_str(&text).map_err(|error| format!("invalid stored JSON: {error}"))
        }
        _ => Ok(fallback),
    }
}

/// Owner-scoped existence probe for the `automations` table. Lives here, next
/// to the table it owns, so other modules (observability reads and writes) do
/// not query `automations` directly. Works on a `Connection` and therefore
/// also inside an open transaction.
pub(crate) fn automation_exists_conn(
    conn: &Connection,
    id: &str,
    username: &str,
) -> Result<bool, String> {
    let exists: i64 = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM automations WHERE id=?1 AND username=?2)",
            params![id, username],
            |row| row.get(0),
        )
        .map_err(|error| error.to_string())?;
    Ok(exists == 1)
}

/// Schema creation is idempotent and runs on every `Store::open`.
pub fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS automations (
           id TEXT PRIMARY KEY,
           username TEXT NOT NULL,
           session_id TEXT NOT NULL,
           name TEXT NOT NULL DEFAULT '',
           trigger TEXT NOT NULL DEFAULT '{}',
           action TEXT NOT NULL DEFAULT '{}',
           tz TEXT NOT NULL DEFAULT 'UTC',
           status TEXT NOT NULL DEFAULT 'active',
           next_due_at INTEGER NOT NULL,
           expires_at INTEGER,
           retry_at INTEGER,
           claim TEXT,
           lease_until INTEGER,
           run_count INTEGER NOT NULL DEFAULT 0,
           last_run_at INTEGER,
           last_outcome TEXT,
           last_output TEXT,
           state TEXT NOT NULL DEFAULT '',
           args TEXT NOT NULL DEFAULT '{}',
           created_at INTEGER NOT NULL,
           updated_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS automations_user_idx ON automations(username, status, next_due_at);
         CREATE INDEX IF NOT EXISTS automations_due_idx ON automations(status, next_due_at, retry_at);
         CREATE TABLE IF NOT EXISTS session_inbox (
           id TEXT PRIMARY KEY,
           username TEXT NOT NULL,
           session_id TEXT NOT NULL,
           automation_id TEXT NOT NULL,
           text TEXT NOT NULL DEFAULT '',
           metadata TEXT,
           status TEXT NOT NULL DEFAULT 'pending',
           created_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS session_inbox_user_idx ON session_inbox(username, session_id, status);
         CREATE TABLE IF NOT EXISTS automation_runs (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           username TEXT NOT NULL,
           automation_id TEXT NOT NULL,
           run_index INTEGER NOT NULL,
           trigger_kind TEXT NOT NULL,
           action_type TEXT NOT NULL,
           started_at INTEGER NOT NULL,
           finished_at INTEGER NOT NULL,
           outcome TEXT NOT NULL,
           output_preview TEXT,
           error_preview TEXT,
           delivered_message_id TEXT,
           created_at INTEGER NOT NULL,
           UNIQUE(username, automation_id, run_index)
         );
         CREATE INDEX IF NOT EXISTS automation_runs_user_idx
           ON automation_runs(username, automation_id, run_index DESC);",
    )
    .map_err(|error| format!("cannot initialise automation schema: {error}"))?;
    // v0.7.0 databases predate the claim lease. Add both columns in place;
    // existing rows are unclaimed and can be reserved on the next tick.
    for (column, ddl) in [
        ("claim", "ALTER TABLE automations ADD COLUMN claim TEXT"),
        (
            "lease_until",
            "ALTER TABLE automations ADD COLUMN lease_until INTEGER",
        ),
    ] {
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('automations') WHERE name = ?1)",
                params![column],
                |row| row.get(0),
            )
            .map_err(|error| format!("cannot inspect automations schema: {error}"))?;
        if !exists {
            conn.execute(ddl, [])
                .map_err(|error| format!("cannot migrate automations.{column}: {error}"))?;
        }
    }
    Ok(())
}

/// Re-encrypt automation and inbox rows with a new key, inside the caller's
/// transaction so a failure never leaves half-migrated ciphertext.
pub fn rekey(conn: &Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), String> {
    let automations: Vec<(String, String, String, String, String, Option<String>)> = {
        let mut statement = conn
            .prepare("SELECT id, username, name, action, state, last_output FROM automations")
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            })
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        rows
    };
    for (id, owner, name, action, state, output) in &automations {
        let name = new.encrypt(owner, &old.decrypt(owner, name)?)?;
        let action = new.encrypt(owner, &old.decrypt(owner, action)?)?;
        let state = new.encrypt(owner, &old.decrypt(owner, state)?)?;
        let output = match output {
            Some(text) => Some(new.encrypt(owner, &old.decrypt(owner, text)?)?),
            None => None,
        };
        conn.execute(
            "UPDATE automations SET name=?1, action=?2, state=?3, last_output=?4 WHERE id=?5",
            params![name, action, state, output, id],
        )
        .map_err(|error| error.to_string())?;
    }
    // `args` was sealed with the owner key as well.
    let args: Vec<(String, String, String)> = {
        let mut statement = conn
            .prepare("SELECT id, username, args FROM automations")
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        rows
    };
    for (id, owner, text) in &args {
        let value = new.encrypt(owner, &old.decrypt(owner, text)?)?;
        conn.execute(
            "UPDATE automations SET args=?1 WHERE id=?2",
            params![value, id],
        )
        .map_err(|error| error.to_string())?;
    }
    let inbox: Vec<(String, String, String, Option<String>)> = {
        let mut statement = conn
            .prepare("SELECT id, username, text, metadata FROM session_inbox")
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        rows
    };
    for (id, owner, text, metadata) in &inbox {
        let text = new.encrypt(owner, &old.decrypt(owner, text)?)?;
        let metadata = match metadata {
            Some(value) => Some(new.encrypt(owner, &old.decrypt(owner, value)?)?),
            None => None,
        };
        conn.execute(
            "UPDATE session_inbox SET text=?1, metadata=?2 WHERE id=?3",
            params![text, metadata, id],
        )
        .map_err(|error| error.to_string())?;
    }
    // Run-history previews (#61) are sealed with the owner key as well; an
    // absent preview stays absent (NULL re-encrypts to NULL).
    let runs: Vec<(i64, String, Option<String>, Option<String>)> = {
        let mut statement = conn
            .prepare("SELECT id, username, output_preview, error_preview FROM automation_runs")
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        rows
    };
    for (id, owner, output, error) in &runs {
        let output = match output {
            Some(text) => Some(new.encrypt(owner, &old.decrypt(owner, text)?)?),
            None => None,
        };
        let error = match error {
            Some(text) => Some(new.encrypt(owner, &old.decrypt(owner, text)?)?),
            None => None,
        };
        conn.execute(
            "UPDATE automation_runs SET output_preview=?1, error_preview=?2 WHERE id=?3",
            params![output, error, id],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

/// The decrypted, owner-scoped view returned by the API and used by the
/// scheduler. `trigger` is stored as plain JSON (no secrets); `action`, `args`,
/// `state` and `last_output` are opened with the owner key.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Automation {
    pub id: String,
    pub username: String,
    pub session_id: String,
    pub name: String,
    pub trigger: Value,
    pub action: Value,
    pub tz: String,
    pub status: String,
    pub next_due_at: i64,
    pub expires_at: Option<i64>,
    pub retry_at: Option<i64>,
    /// Internal reservation token; never exposed through the API.
    #[serde(skip_serializing)]
    pub claim: Option<String>,
    /// Internal reservation deadline; never exposed through the API.
    #[serde(skip_serializing)]
    pub lease_until: Option<i64>,
    pub run_count: i64,
    pub last_run_at: Option<i64>,
    pub last_outcome: Option<String>,
    pub last_output: Option<String>,
    pub state: Value,
    pub args: Value,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Input for a new row; all secret fields are sealed by `insert_automation`.
pub struct NewAutomation<'a> {
    pub id: String,
    pub username: &'a str,
    pub session_id: &'a str,
    pub name: &'a str,
    pub trigger: &'a Value,
    pub action: &'a Value,
    pub tz: &'a str,
    pub next_due_at: i64,
    pub expires_at: Option<i64>,
    pub args: &'a Value,
}

/// Editable fields of an existing row (#98). Status, run history, claim and
/// state stay untouched; the owner scope is part of the UPDATE.
pub struct UpdateAutomation<'a> {
    pub id: &'a str,
    pub username: &'a str,
    pub name: &'a str,
    pub trigger: &'a Value,
    pub action: &'a Value,
    pub tz: &'a str,
    pub next_due_at: i64,
    pub expires_at: Option<i64>,
    pub args: &'a Value,
}

type AutomationRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    Option<i64>,
    Option<i64>,
    i64,
    Option<i64>,
    Option<String>,
    Option<String>,
    String,
    String,
    i64,
    i64,
    Option<String>,
    Option<i64>,
);

fn from_row(crypto: &Crypto, row: AutomationRow) -> Result<Automation, String> {
    let (
        id,
        username,
        session_id,
        name,
        trigger,
        action,
        tz,
        status,
        next_due_at,
        expires_at,
        retry_at,
        run_count,
        last_run_at,
        last_outcome,
        last_output,
        state,
        args,
        created_at,
        updated_at,
        claim,
        lease_until,
    ) = row;
    Ok(Automation {
        id,
        username: username.clone(),
        session_id,
        name: open(crypto, &username, &name)?,
        trigger: serde_json::from_str(&trigger).unwrap_or(Value::Null),
        action: parse_json(Some(open(crypto, &username, &action)?), Value::Null)?,
        tz,
        status,
        next_due_at,
        expires_at,
        retry_at,
        claim,
        lease_until,
        run_count,
        last_run_at,
        last_outcome,
        last_output: match last_output {
            Some(text) if text.starts_with(PREFIX) => Some(open(crypto, &username, &text)?),
            Some(text) => Some(text),
            None => None,
        },
        state: parse_json(
            Some(open(crypto, &username, &state)?),
            serde_json::json!({}),
        )?,
        args: parse_json(Some(open(crypto, &username, &args)?), serde_json::json!({}))?,
        created_at,
        updated_at,
    })
}

fn row_from(row: &rusqlite::Row<'_>) -> rusqlite::Result<AutomationRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
        row.get(12)?,
        row.get(13)?,
        row.get(14)?,
        row.get(15)?,
        row.get(16)?,
        row.get(17)?,
        row.get(18)?,
        row.get(19)?,
        row.get(20)?,
    ))
}

const AUTOMATION_COLUMNS: &str =
    "id, username, session_id, name, trigger, action, tz, status, next_due_at, expires_at, \
     retry_at, run_count, last_run_at, last_outcome, last_output, state, args, created_at, updated_at, \
     claim, lease_until";

/// One pending delivery. Deterministic `id` (`msg_aut_<id>_<run>`) makes
/// repeated scheduling idempotent, and the status transition makes the drain
/// happen once per delivery.
#[derive(Clone, Debug)]
pub struct InboxMessage {
    pub id: String,
    pub text: String,
    pub metadata: Option<Value>,
    pub created_at: i64,
}

impl Store {
    pub fn insert_automation(&self, input: NewAutomation<'_>) -> Result<Automation, String> {
        let crypto = self.crypto().clone();
        let now = now_ms();
        let name = seal(&crypto, input.username, input.name)?;
        let action = seal(&crypto, input.username, &json_text(input.action)?)?;
        let state = seal(&crypto, input.username, "{}")?;
        let args = seal(&crypto, input.username, &json_text(input.args)?)?;
        let trigger = json_text(input.trigger)?;
        self.lock()
            .execute(
                "INSERT INTO automations
                 (id, username, session_id, name, trigger, action, tz, status, next_due_at,
                  expires_at, retry_at, run_count, last_run_at, last_outcome, last_output,
                  state, args, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'active', ?8, ?9, NULL, 0, NULL, NULL, NULL,
                         ?10, ?11, ?12, ?12)",
                params![
                    input.id,
                    input.username,
                    input.session_id,
                    name,
                    trigger,
                    action,
                    input.tz,
                    input.next_due_at,
                    input.expires_at,
                    state,
                    args,
                    now
                ],
            )
            .map_err(|error| error.to_string())?;
        self.get_automation(&input.id, input.username)?
            .ok_or_else(|| "automation was not stored".to_string())
    }

    /// Owner-scoped config update (#98), optionally resetting the MCP event
    /// subscription in the same transaction so trigger and subscription can
    /// never diverge. Refuses while a run claims the row (`claim IS NULL`)
    /// so a settle with a stale snapshot cannot overwrite the schedule.
    /// Returns false for a foreign/unknown id (or a concurrently claimed
    /// row); the caller distinguishes not-found from busy.
    pub fn update_automation(
        &self,
        input: UpdateAutomation<'_>,
        event_reset: Option<Option<(&str, &str)>>,
    ) -> Result<bool, String> {
        let crypto = self.crypto().clone();
        let name = seal(&crypto, input.username, input.name)?;
        let action = seal(&crypto, input.username, &json_text(input.action)?)?;
        let args = seal(&crypto, input.username, &json_text(input.args)?)?;
        let trigger = json_text(input.trigger)?;
        let mut conn = self.lock();
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let changes = transaction
            .execute(
                "UPDATE automations
                    SET name=?1, trigger=?2, action=?3, tz=?4, next_due_at=?5,
                        expires_at=?6, args=?7, updated_at=?8
                  WHERE id=?9 AND username=?10 AND claim IS NULL",
                params![
                    name,
                    trigger,
                    action,
                    input.tz,
                    input.next_due_at,
                    input.expires_at,
                    args,
                    now_ms(),
                    input.id,
                    input.username
                ],
            )
            .map_err(|error| error.to_string())?;
        if changes != 1 {
            return Ok(false);
        }
        if let Some(next) = event_reset {
            Store::reset_event_subscription_tx(&transaction, input.id, input.username, next)?;
        }
        transaction.commit().map_err(|error| error.to_string())?;
        Ok(true)
    }

    /// Owner-scoped read. A foreign id is indistinguishable from no row.
    pub fn get_automation(&self, id: &str, username: &str) -> Result<Option<Automation>, String> {
        let conn = self.lock();
        let row: Option<AutomationRow> = conn
            .query_row(
                &format!(
                    "SELECT {AUTOMATION_COLUMNS} FROM automations WHERE id=?1 AND username=?2"
                ),
                params![id, username],
                row_from,
            )
            .optional()
            .map_err(|error| error.to_string())?;
        match row {
            Some(row) => Ok(Some(from_row(self.crypto(), row)?)),
            None => Ok(None),
        }
    }

    /// Scheduler read: the row carries its own owner, which is the only key
    /// that can open its ciphertext.
    pub fn automation_any(&self, id: &str) -> Result<Option<Automation>, String> {
        let conn = self.lock();
        let row: Option<AutomationRow> = conn
            .query_row(
                &format!("SELECT {AUTOMATION_COLUMNS} FROM automations WHERE id=?1"),
                params![id],
                row_from,
            )
            .optional()
            .map_err(|error| error.to_string())?;
        match row {
            Some(row) => Ok(Some(from_row(self.crypto(), row)?)),
            None => Ok(None),
        }
    }

    pub fn list_automations(&self, username: &str) -> Result<Vec<Automation>, String> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(&format!(
                "SELECT {AUTOMATION_COLUMNS} FROM automations WHERE username=?1 ORDER BY created_at DESC"
            ))
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![username], row_from)
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        drop(statement);
        drop(conn);
        rows.into_iter()
            .map(|row| from_row(self.crypto(), row))
            .collect()
    }

    pub fn automation_count(&self, username: &str) -> Result<usize, String> {
        self.lock()
            .query_row(
                "SELECT COUNT(*) FROM automations WHERE username=?1",
                params![username],
                |row| row.get::<_, i64>(0),
            )
            .map(|count| count as usize)
            .map_err(|error| error.to_string())
    }

    /// Atomic reservation. The CAS on (run_count, next_due_at) only updates an
    /// unclaimed row and installs a fresh claim token; the token, not a
    /// re-observed `run_count`, is the stable proof of ownership until settle.
    /// Returns the token on success, `None` when another caller won the slot.
    pub fn reserve_automation(
        &self,
        id: &str,
        username: &str,
        run_count: i64,
        next_due_at: i64,
        now: i64,
        lease_ms: i64,
    ) -> Result<Option<String>, String> {
        let claim = new_claim();
        let changes = self
            .lock()
            .execute(
                "UPDATE automations
                    SET run_count = run_count + 1, last_run_at=?1, retry_at=NULL,
                        claim=?2, lease_until=?1 + ?3, updated_at=?1
                  WHERE id=?4 AND username=?5 AND status='active' AND claim IS NULL
                    AND run_count=?6 AND next_due_at=?7
                    AND (retry_at IS NULL OR retry_at <= ?1)",
                params![now, claim, lease_ms, id, username, run_count, next_due_at],
            )
            .map_err(|error| error.to_string())?;
        Ok((changes == 1).then_some(claim))
    }

    /// Manual trigger reservation: same claim token, but a pending retry does
    /// not block an explicit `runNow`.
    pub fn reserve_automation_now(
        &self,
        id: &str,
        username: &str,
        run_count: i64,
        next_due_at: i64,
        now: i64,
        lease_ms: i64,
    ) -> Result<Option<String>, String> {
        let claim = new_claim();
        let changes = self
            .lock()
            .execute(
                "UPDATE automations
                    SET run_count = run_count + 1, last_run_at=?1, retry_at=NULL,
                        claim=?2, lease_until=?1 + ?3, updated_at=?1
                  WHERE id=?4 AND username=?5 AND status='active' AND claim IS NULL
                    AND run_count=?6 AND next_due_at=?7",
                params![now, claim, lease_ms, id, username, run_count, next_due_at],
            )
            .map_err(|error| error.to_string())?;
        Ok((changes == 1).then_some(claim))
    }

    /// Reclaim rows whose lease expired (e.g. a crashed scheduler). Called at
    /// the start of every tick, before due ids are selected.
    pub fn release_stale_claims(&self, now: i64) -> Result<usize, String> {
        self.lock()
            .execute(
                "UPDATE automations SET claim=NULL, lease_until=NULL
                  WHERE claim IS NOT NULL AND lease_until IS NOT NULL AND lease_until <= ?1",
                params![now],
            )
            .map_err(|error| error.to_string())
    }

    pub fn due_automation_ids(&self, now: i64, limit: u32) -> Result<Vec<String>, String> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT id FROM automations
                  WHERE status='active' AND claim IS NULL AND next_due_at <= ?1
                    AND (retry_at IS NULL OR retry_at <= ?1)
                  ORDER BY next_due_at, id LIMIT ?2",
            )
            .map_err(|error| error.to_string())?;
        let ids = statement
            .query_map(params![now, limit], |row| row.get(0))
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        Ok(ids)
    }

    /// Write a run result only while the reserved claim is still held and the
    /// row is still active: a pause/resume during the run drops stale results.
    /// `next_due` is optional so `runNow` can leave the schedule untouched.
    #[allow(clippy::too_many_arguments)]
    pub fn settle_automation(
        &self,
        id: &str,
        username: &str,
        run_count: i64,
        claim: &str,
        next_due: Option<i64>,
        status: Option<&str>,
        outcome: &str,
        output: Option<&str>,
        state: Option<&str>,
        retry_at: Option<i64>,
    ) -> Result<bool, String> {
        let crypto = self.crypto();
        let output = match output {
            Some(text) => Some(seal(crypto, username, text)?),
            None => None,
        };
        let state = match state {
            Some(text) => Some(seal(crypto, username, text)?),
            None => None,
        };
        let changes = self
            .lock()
            .execute(
                "UPDATE automations SET
                   next_due_at = COALESCE(?1, next_due_at),
                   status = COALESCE(?2, status),
                   last_outcome = ?3,
                   last_output = COALESCE(?4, last_output),
                   state = COALESCE(?5, state),
                   retry_at = ?6,
                   claim = NULL,
                   lease_until = NULL,
                   updated_at = ?7
                 WHERE id=?8 AND username=?9 AND run_count=?10 AND claim=?11
                   AND status='active'",
                params![
                    next_due,
                    status,
                    outcome,
                    output,
                    state,
                    retry_at,
                    now_ms(),
                    id,
                    username,
                    run_count,
                    claim
                ],
            )
            .map_err(|error| error.to_string())?;
        Ok(changes == 1)
    }

    /// A job paused because its user or session vanished is retried after one
    /// hour. User-initiated pauses have no `retry_at` and stay paused.
    pub fn revive_paused(&self, now: i64) -> Result<usize, String> {
        self.lock()
            .execute(
                "UPDATE automations SET status='active', retry_at=NULL, updated_at=?1
                  WHERE status='paused' AND last_outcome='skipped'
                    AND retry_at IS NOT NULL AND retry_at <= ?1",
                params![now],
            )
            .map_err(|error| error.to_string())
    }

    pub fn set_automation_status(
        &self,
        id: &str,
        username: &str,
        status: &str,
    ) -> Result<bool, String> {
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let changes = tx
            .execute(
                "UPDATE automations SET status=?1, retry_at=NULL,
                  claim=NULL, lease_until=NULL,
                  last_outcome=CASE WHEN ?1='paused' THEN 'paused' ELSE last_outcome END,
                  updated_at=?2 WHERE id=?3 AND username=?4",
                params![status, now_ms(), id, username],
            )
            .map_err(|error| error.to_string())?;
        if changes == 1 && status == "active" {
            // Only manual recovery from a terminal event state (gap/error)
            // clears the subscription, in the same transaction; a healthy
            // pause->resume preserves the persisted cursor.
            crate::mcp_event_store::clear_terminal_subscription_tx(&tx, id, username)?;
        }
        tx.commit().map_err(|error| error.to_string())?;
        Ok(changes == 1)
    }

    /// Owner-scoped 404 probe shared by every observability read route.
    pub fn automation_exists(&self, id: &str, username: &str) -> Result<bool, String> {
        automation_exists_conn(&self.lock(), id, username)
    }

    pub fn delete_automation(&self, id: &str, username: &str) -> Result<bool, String> {
        let mut conn = self.lock();
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let changes = transaction
            .execute(
                "DELETE FROM automations WHERE id=?1 AND username=?2",
                params![id, username],
            )
            .map_err(|error| error.to_string())?;
        // Event rows are removed only when the owner-scoped delete matched:
        // a foreign/nonexistent id must leave the victim's rows intact.
        if changes == 1 {
            transaction
                .execute(
                    "DELETE FROM session_inbox WHERE automation_id=?1 AND username=?2",
                    params![id, username],
                )
                .map_err(|error| error.to_string())?;
            // Run history belongs to the automation row (#61): deleting the
            // automation removes its history in the same transaction. A
            // foreign id (changes == 0 above) leaves every row intact.
            transaction
                .execute(
                    "DELETE FROM automation_runs WHERE automation_id=?1 AND username=?2",
                    params![id, username],
                )
                .map_err(|error| error.to_string())?;
            crate::mcp_event_store::delete_automation_event_rows_tx(&transaction, id)?;
            // KV rows of this automation's namespace die with it, in the
            // same transaction (#67); the owner's `global` namespace and
            // foreign rows are untouched.
            crate::kv_store::delete_namespace_tx(&transaction, username, id)?;
            // Observability events and counter aggregates belong to the
            // automation row too (#120).
            crate::automation_observability_store::delete_automation_tx(
                &transaction,
                username,
                id,
            )?;
        }
        transaction.commit().map_err(|error| error.to_string())?;
        Ok(changes == 1)
    }

    /// #76 retention: delete one automation only when a fresh recheck in the
    /// same immediate transaction still sees it terminal (paused/done, no
    /// retry/claim/lease) and older than `cutoff_ms`. Cleans inbox, history,
    /// event rows and the automation KV namespace exactly like
    /// `delete_automation`, so a raced resume/claim is never deleted.
    pub fn delete_terminal_automation(
        &self,
        id: &str,
        username: &str,
        cutoff_ms: i64,
    ) -> Result<bool, String> {
        let mut conn = self.lock();
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let changes = transaction
            .execute(
                "DELETE FROM automations
                  WHERE id=?1 AND username=?2
                    AND (status = 'done'
                         OR (status = 'paused'
                             AND COALESCE(last_outcome, '') != 'paused'
                             AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.id = automations.session_id)))
                    AND retry_at IS NULL AND claim IS NULL AND lease_until IS NULL
                    AND updated_at < ?3",
                params![id, username, cutoff_ms],
            )
            .map_err(|error| error.to_string())?;
        if changes == 1 {
            transaction
                .execute(
                    "DELETE FROM session_inbox WHERE automation_id=?1 AND username=?2",
                    params![id, username],
                )
                .map_err(|error| error.to_string())?;
            transaction
                .execute(
                    "DELETE FROM automation_runs WHERE automation_id=?1 AND username=?2",
                    params![id, username],
                )
                .map_err(|error| error.to_string())?;
            crate::mcp_event_store::delete_automation_event_rows_tx(&transaction, id)?;
            crate::kv_store::delete_namespace_tx(&transaction, username, id)?;
            crate::automation_observability_store::delete_automation_tx(
                &transaction,
                username,
                id,
            )?;
        }
        transaction.commit().map_err(|error| error.to_string())?;
        Ok(changes == 1)
    }

    /// Deterministic id means a repeated enqueue is a no-op.
    pub fn enqueue_inbox(
        &self,
        id: &str,
        username: &str,
        session_id: &str,
        automation_id: &str,
        text: &str,
        metadata: &Value,
    ) -> Result<bool, String> {
        let crypto = self.crypto();
        let sealed = seal(crypto, username, text)?;
        let metadata = seal(crypto, username, &json_text(metadata)?)?;
        let changes = self
            .lock()
            .execute(
                "INSERT OR IGNORE INTO session_inbox
                 (id, username, session_id, automation_id, text, metadata, status, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7)",
                params![
                    id,
                    username,
                    session_id,
                    automation_id,
                    sealed,
                    metadata,
                    now_ms()
                ],
            )
            .map_err(|error| error.to_string())?;
        Ok(changes == 1)
    }

    pub fn pending_inbox_count(&self, session_id: &str, username: &str) -> Result<usize, String> {
        self.lock()
            .query_row(
                "SELECT COUNT(*) FROM session_inbox WHERE session_id=?1 AND username=?2 AND status='pending'",
                params![session_id, username],
                |row| row.get::<_, i64>(0),
            )
            .map(|count| count as usize)
            .map_err(|error| error.to_string())
    }

    /// Claim every pending delivery in one immediate transaction, then open it
    /// with the owner key. A second drain cannot see the same row.
    pub fn drain_inbox(
        &self,
        session_id: &str,
        username: &str,
    ) -> Result<Vec<InboxMessage>, String> {
        let rows: Vec<(String, String, Option<String>, i64)> = {
            let mut conn: MutexGuard<'_, Connection> = self.lock();
            let transaction = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|error| error.to_string())?;
            let mut statement = transaction
                .prepare(
                    "SELECT id, text, metadata, created_at FROM session_inbox
                      WHERE session_id=?1 AND username=?2 AND status='pending'
                      ORDER BY created_at, id",
                )
                .map_err(|error| error.to_string())?;
            let rows: Vec<(String, String, Option<String>, i64)> = statement
                .query_map(params![session_id, username], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })
                .map_err(|error| error.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())?;
            drop(statement);
            for (id, _, _, _) in &rows {
                transaction
                    .execute(
                        "UPDATE session_inbox SET status='delivered' WHERE id=?1 AND status='pending'",
                        params![id],
                    )
                    .map_err(|error| error.to_string())?;
            }
            transaction.commit().map_err(|error| error.to_string())?;
            rows
        };
        let crypto = self.crypto();
        let mut out = Vec::with_capacity(rows.len());
        for (id, text, metadata, created_at) in rows {
            let text = open(crypto, username, &text)?;
            let metadata = match metadata {
                Some(value) => Some(parse_json(
                    Some(open(crypto, username, &value)?),
                    Value::Null,
                )?),
                None => None,
            };
            out.push(InboxMessage {
                id,
                text,
                metadata,
                created_at,
            });
        }
        Ok(out)
    }

    /// Pending deliveries without claiming them, oldest first. Used by the
    /// merged drain (#57) so automation and user-queue entries can be
    /// interleaved by `created_at` before any of them is claimed.
    pub fn pending_inbox(
        &self,
        session_id: &str,
        username: &str,
    ) -> Result<Vec<InboxMessage>, String> {
        let rows: Vec<(String, String, Option<String>, i64)> = {
            let conn = self.lock();
            let mut statement = conn
                .prepare(
                    "SELECT id, text, metadata, created_at FROM session_inbox
                      WHERE session_id=?1 AND username=?2 AND status='pending'
                      ORDER BY created_at, id",
                )
                .map_err(|error| error.to_string())?;
            let collected = statement
                .query_map(params![session_id, username], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })
                .map_err(|error| error.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())?;
            collected
        };
        let crypto = self.crypto();
        let mut out = Vec::with_capacity(rows.len());
        for (id, text, metadata, created_at) in rows {
            let text = open(crypto, username, &text)?;
            let metadata = match metadata {
                Some(value) => Some(parse_json(
                    Some(open(crypto, username, &value)?),
                    Value::Null,
                )?),
                None => None,
            };
            out.push(InboxMessage {
                id,
                text,
                metadata,
                created_at,
            });
        }
        Ok(out)
    }

    /// Claim exactly one pending delivery (CAS on `status`). Returns the
    /// opened entry, or `None` when another drain already claimed it.
    pub fn claim_inbox(
        &self,
        id: &str,
        session_id: &str,
        username: &str,
    ) -> Result<Option<InboxMessage>, String> {
        let raw: Option<(String, Option<String>, i64)> = {
            let mut conn: MutexGuard<'_, Connection> = self.lock();
            let transaction = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|error| error.to_string())?;
            // Gate the claim itself on the pause state, read under the
            // same lock/transaction hold: a pause landing between the
            // drain's per-item recheck and this claim must not deliver.
            let paused: bool = transaction
                .query_row(
                    "SELECT paused_at IS NOT NULL FROM sessions WHERE id = ?1 AND username = ?2",
                    params![session_id, username],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|error| error.to_string())?
                .unwrap_or(false);
            if paused {
                return Ok(None);
            }
            let raw: Option<(String, Option<String>, i64)> = transaction
                .query_row(
                    "SELECT text, metadata, created_at FROM session_inbox
                      WHERE id=?1 AND session_id=?2 AND username=?3 AND status='pending'",
                    params![id, session_id, username],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()
                .map_err(|error| error.to_string())?;
            if raw.is_none() {
                return Ok(None);
            }
            let changes = transaction
                .execute(
                    "UPDATE session_inbox SET status='delivered' WHERE id=?1 AND status='pending'",
                    params![id],
                )
                .map_err(|error| error.to_string())?;
            if changes != 1 {
                return Ok(None);
            }
            transaction.commit().map_err(|error| error.to_string())?;
            raw
        };
        let (text, metadata, created_at) = raw.unwrap();
        let crypto = self.crypto();
        Ok(Some(InboxMessage {
            id: id.to_string(),
            text: open(crypto, username, &text)?,
            metadata: match metadata {
                Some(value) => Some(parse_json(
                    Some(open(crypto, username, &value)?),
                    Value::Null,
                )?),
                None => None,
            },
            created_at,
        }))
    }
}
