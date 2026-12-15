//! Per-run history for automations (#61): one sealed row per claimed run.
//!
//! `automations.last_*` keeps only the latest result; this module persists
//! every run in `automation_runs` (schema in `automation_store::ensure_schema`)
//! so clients can show the last runs of an automation. Output and error
//! previews are capped before sealing with the owner key (AEAD AAD =
//! username, like every other automation text field) and stored as
//! `output_preview`/`error_preview` ciphertext; an absent preview stays
//! `NULL`. The cap is [`crate::automation_code::MAX_OUTPUT_BYTES`] (32 KiB),
//! the same bound as `last_output`.
//!
//! Trigger-kind mapping (stored on every row):
//! - `event` when the run was dispatched from an MCP event inbox entry, or
//!   the stored trigger itself is an `event` trigger;
//! - `manual` for an explicit `runNow` on a time-triggered automation;
//! - otherwise the stored trigger type: `at`, `every` or `cron`.
//!
//! Lease-expiry settlement (see `record_expired_lease_runs`) has no origin
//! flag persisted at reserve time, so it derives the kind from the stored
//! trigger alone.
//!
//! Outcome mapping (history vocabulary, distinct from the automation row's
//! `last_outcome` values `ok`/`error`/`skipped`/`paused`, which are
//! unchanged):
//! - `done`: the action executed successfully (`ActionResult` ok, including
//!   a `done:true` code result that ends the schedule);
//! - `skipped`: the run never executed because the automation expired, or
//!   the owner user / producing session vanished (the same conditions that
//!   settle the automation row as `skipped` + paused);
//! - `retry`: the action errored (including tool rate limits) and the
//!   automation row was settled with a `retry_at` backoff;
//! - `failed`: the runner holding the claim vanished; the scheduler records
//!   this exactly once when it reclaims the expired lease.
//!
//! A run rejected before a claim exists (disabled feature, rate-limited or
//! already-running `runNow`) claims no `run_index` and leaves no row.

use crate::automation_code::truncate;
use crate::automation_store::Automation;
use crate::automations::AutomationRuntime;
use crate::db::{now_ms, Store};
use rusqlite::{params, TransactionBehavior};
use serde_json::{json, Value};

/// Error text sealed into a lease-expiry `failed` row.
pub(crate) const LEASE_EXPIRY_ERROR: &str =
    "lease expired before the run settled (runner crashed or was lost); slot reclaimed by the scheduler";

/// One decrypted history row, owner-scoped. `output`/`error` are the capped
/// previews (sealed at rest); `message_id` links a prompt delivery into the
/// session inbox (`msg_aut_<automation>_<run>`).
#[derive(Clone, Debug)]
pub struct AutomationRun {
    pub id: i64,
    pub automation_id: String,
    pub run_index: i64,
    pub trigger_kind: String,
    pub action_type: String,
    pub started_at: i64,
    pub finished_at: i64,
    pub outcome: String,
    pub output: Option<String>,
    pub error: Option<String>,
    pub message_id: Option<String>,
}

impl AutomationRun {
    /// Wall-clock duration of the run in milliseconds (never negative).
    pub fn duration_ms(&self) -> i64 {
        (self.finished_at - self.started_at).max(0)
    }
}

/// Input for `Store::record_automation_run`. Output/error are capped by
/// `truncate` before sealing; callers pass the already-sanitized text the
/// automation row itself would store.
pub struct NewAutomationRun {
    pub automation_id: String,
    pub username: String,
    pub run_index: i64,
    pub trigger_kind: String,
    pub action_type: String,
    pub started_at: i64,
    pub finished_at: i64,
    pub outcome: String,
    pub output: Option<String>,
    pub error: Option<String>,
    pub message_id: Option<String>,
}

/// Derive the history trigger kind (see module docs for the mapping).
pub fn trigger_kind(trigger: &Value, manual: bool, from_event: bool) -> String {
    let stored = trigger.get("type").and_then(Value::as_str).unwrap_or("");
    if from_event || stored == "event" {
        return "event".to_string();
    }
    if manual {
        return "manual".to_string();
    }
    match stored {
        "at" | "every" | "cron" => stored.to_string(),
        _ => "manual".to_string(),
    }
}

/// The stored action type (`prompt`/`code`/`shell`/`decide`).
pub fn action_kind(action: &Value) -> String {
    action
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

impl Store {
    /// Persist one history row and prune to the newest `keep` rows for the
    /// automation. `UNIQUE(username, automation_id, run_index)` plus
    /// `INSERT OR IGNORE` make recording exactly-once per claimed run: a
    /// retry of the recording (or a second lease-expiry reclaim) is a no-op
    /// and never creates a duplicate or touches the automation counters.
    /// Returns `true` when a new row was inserted (and pruning ran).
    pub fn record_automation_run(&self, run: &NewAutomationRun, keep: i64) -> Result<bool, String> {
        let crypto = self.crypto().clone();
        let seal = |text: &Option<String>| -> Result<Option<String>, String> {
            match text {
                Some(text) => Ok(Some(crypto.encrypt(&run.username, &truncate(text))?)),
                None => Ok(None),
            }
        };
        let output = seal(&run.output)?;
        let error = seal(&run.error)?;
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let changes = tx
            .execute(
                "INSERT OR IGNORE INTO automation_runs
                 (username, automation_id, run_index, trigger_kind, action_type,
                  started_at, finished_at, outcome, output_preview, error_preview,
                  delivered_message_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    run.username,
                    run.automation_id,
                    run.run_index,
                    run.trigger_kind,
                    run.action_type,
                    run.started_at,
                    run.finished_at,
                    run.outcome,
                    output,
                    error,
                    run.message_id,
                    now_ms()
                ],
            )
            .map_err(|error| error.to_string())?;
        if changes == 1 {
            // Retention: drop everything older than the newest `keep` rows.
            // This deletes history rows only; automation counters
            // (`run_count`, `last_*`) are never touched by pruning.
            tx.execute(
                "DELETE FROM automation_runs
                  WHERE username=?1 AND automation_id=?2 AND id IN (
                    SELECT id FROM automation_runs
                     WHERE username=?1 AND automation_id=?2
                     ORDER BY run_index DESC, id DESC LIMIT -1 OFFSET ?3)",
                params![run.username, run.automation_id, keep.max(1)],
            )
            .map_err(|error| error.to_string())?;
        }
        tx.commit().map_err(|error| error.to_string())?;
        Ok(changes == 1)
    }

    /// Newest-first history for one automation, decrypted with the owner
    /// key. Owner scope is part of the query: a foreign id yields no rows.
    pub fn list_automation_runs(
        &self,
        automation_id: &str,
        username: &str,
        limit: i64,
    ) -> Result<Vec<AutomationRun>, String> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT id, automation_id, run_index, trigger_kind, action_type,
                        started_at, finished_at, outcome, output_preview,
                        error_preview, delivered_message_id
                   FROM automation_runs
                  WHERE automation_id=?1 AND username=?2
                  ORDER BY run_index DESC, id DESC LIMIT ?3",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![automation_id, username, limit.max(0)], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, Option<String>>(8)?,
                    row.get::<_, Option<String>>(9)?,
                    row.get::<_, Option<String>>(10)?,
                ))
            })
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        drop(statement);
        drop(conn);
        let crypto = self.crypto();
        let open = |stored: Option<String>| -> Result<Option<String>, String> {
            match stored {
                Some(text) if text.starts_with(crate::crypto::PREFIX) => {
                    Ok(Some(crypto.decrypt(username, &text)?))
                }
                other => Ok(other),
            }
        };
        rows.into_iter()
            .map(
                |(
                    id,
                    automation_id,
                    run_index,
                    trigger_kind,
                    action_type,
                    started_at,
                    finished_at,
                    outcome,
                    output,
                    error,
                    message_id,
                )| {
                    Ok(AutomationRun {
                        id,
                        automation_id,
                        run_index,
                        trigger_kind,
                        action_type,
                        started_at,
                        finished_at,
                        outcome,
                        output: open(output)?,
                        error: open(error)?,
                        message_id,
                    })
                },
            )
            .collect()
    }

    /// Settle crashed runs: for every automation whose claim lease has
    /// expired, record one `failed` history row for the claimed
    /// `run_count` (the row the vanished runner never settled), then let
    /// the caller release the claim with `release_stale_claims`. The
    /// unique constraint makes this exactly-once: a second reclaim finds
    /// the row already present and records nothing. Returns the newly
    /// recorded rows so the runtime can publish run-finished events.
    pub fn record_expired_lease_runs(
        &self,
        now: i64,
        keep: i64,
    ) -> Result<Vec<NewAutomationRun>, String> {
        let ids: Vec<String> = {
            let conn = self.lock();
            let mut statement = conn
                .prepare(
                    "SELECT id FROM automations
                      WHERE claim IS NOT NULL AND lease_until IS NOT NULL AND lease_until <= ?1
                      ORDER BY id",
                )
                .map_err(|error| error.to_string())?;
            let ids = statement
                .query_map(params![now], |row| row.get::<_, String>(0))
                .map_err(|error| error.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())?;
            ids
        };
        let mut recorded = Vec::new();
        for id in ids {
            let Some(automation) = self.automation_any(&id)? else {
                continue;
            };
            let started_at = automation
                .last_run_at
                .unwrap_or_else(|| automation.lease_until.unwrap_or(now));
            let run = NewAutomationRun {
                automation_id: automation.id.clone(),
                username: automation.username.clone(),
                run_index: automation.run_count,
                trigger_kind: trigger_kind(&automation.trigger, false, false),
                action_type: action_kind(&automation.action),
                started_at,
                finished_at: now,
                outcome: "failed".to_string(),
                output: None,
                error: Some(LEASE_EXPIRY_ERROR.to_string()),
                message_id: None,
            };
            if self.record_automation_run(&run, keep)? {
                recorded.push(run);
            }
        }
        Ok(recorded)
    }
}

impl AutomationRuntime {
    /// Publish `automation.run.finished` on the owner-routed global event
    /// bus. The payload carries only ids and bounded metadata — never
    /// output/error/preview text (clients fetch history for detail).
    pub(crate) fn publish_automation_run_finished(&self, run: &NewAutomationRun) {
        self.events.publish(
            &run.username,
            "automation.run.finished",
            json!({
                "automationId": run.automation_id,
                "run": run.run_index,
                "outcome": run.outcome,
                "trigger": run.trigger_kind,
                "action": run.action_type,
                "durationMs": (run.finished_at - run.started_at).max(0),
            }),
        );
    }

    /// Record one finished run (best-effort: a history write failure is
    /// logged, never allowed to fail the run itself) and, when the row is
    /// new, publish the run-finished event.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_run_history(
        &self,
        automation: &Automation,
        run_index: i64,
        trigger: &str,
        started_at: i64,
        finished_at: i64,
        outcome: &str,
        output: Option<String>,
        error: Option<String>,
        message_id: Option<String>,
    ) {
        let run = NewAutomationRun {
            automation_id: automation.id.clone(),
            username: automation.username.clone(),
            run_index,
            trigger_kind: trigger.to_string(),
            action_type: action_kind(&automation.action),
            started_at,
            finished_at,
            outcome: outcome.to_string(),
            output,
            error,
            message_id,
        };
        match self.store.record_automation_run(
            &run,
            self.automation_config().history_max_per_automation as i64,
        ) {
            Ok(true) => self.publish_automation_run_finished(&run),
            Ok(false) => {}
            Err(error) => {
                eprintln!("hans: cannot record automation run history: {error}");
            }
        }
    }
}
