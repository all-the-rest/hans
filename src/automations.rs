//! Background automations: a scheduler loop over SQLite rows, with Code Mode
//! as the default execution path and escalation to a session only when a
//! program explicitly asks for it.
//!
//! There is no hidden model loop: a `code` action runs in the confined VM with
//! no session, no provider call and no new session row. `prompt` and
//! `send.prompt` are delivered through `session_inbox` and joined into a
//! running agent turn as `role: "user"` messages with `metadata.automation`.

use crate::agent::Agent;
pub(crate) use crate::automation_code::ActionResult;
use crate::automation_code::{
    code_host_call, code_invoke_function, new_id, truncate, CodeContext, FunctionContext,
    CODE_GLOBALS, MAX_OUTPUT_BYTES,
};
use crate::automation_notify::{notify_matches, parse_notify, NotifyRule};
use crate::automation_observability::{
    observability_call, ObservabilityConfig, ObservabilityContext, OBSERVABILITY_GLOBALS,
};
use crate::automation_store::{Automation, NewAutomation};
use crate::config::Config;
use crate::cron::{self, Trigger, Tz};
use crate::db::{now_ms, Session, Store};
use crate::ratelimit::RateLimiter;
use crate::sandbox::Sandbox;
use crate::storage_host::{automation_storage_call, AutomationStorageContext};
use psychoscript::{Clock, HostFunction, HostValue, Limits, Runtime};
use serde_json::{json, Value};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Condvar, Mutex};

#[path = "automations_scheduler.rs"]
mod scheduler_impl;

#[path = "automations_prompt.rs"]
mod prompt_impl;

#[path = "automation_shell.rs"]
mod shell_impl;

pub use scheduler_impl::spawn_scheduler;

const MAX_NAME_BYTES: usize = 200;
const MAX_PROMPT_BYTES: usize = 32 * 1024;
const MAX_CODE_BYTES: usize = 64 * 1024;
const RETRY_MS: i64 = 5 * 60 * 1000;
const DISABLED_RETRY_MS: i64 = 60 * 60 * 1000;
const MAX_SLEEP_SECS: u64 = 30;
const DUE_BATCH: u32 = 64;

/// Fail-closed operator switch: no API, no slash command, no scheduler thread
/// until an operator sets `automations.enabled` explicitly.
#[derive(Clone, Debug)]
pub struct AutomationConfig {
    pub enabled: bool,
    pub max_per_user: u32,
    pub min_interval_secs: i64,
    pub code_min_interval_secs: i64,
    pub tick_secs: u64,
    pub code_timeout_ms: u64,
    /// Newest runs kept per automation in the history table (#61).
    pub history_max_per_automation: u32,
    /// Structured `log`/`event`/`counter` emissions from Code Mode (#120).
    pub observability: ObservabilityConfig,
}

impl Default for AutomationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_per_user: 20,
            min_interval_secs: 60,
            code_min_interval_secs: 15,
            tick_secs: 5,
            code_timeout_ms: 30_000,
            history_max_per_automation: 100,
            observability: ObservabilityConfig::default(),
        }
    }
}

fn bounded_int(
    value: Option<&Value>,
    key: &str,
    default: i64,
    min: i64,
    max: i64,
) -> Result<i64, String> {
    match value {
        None => Ok(default),
        Some(Value::Number(number)) => match number.as_i64() {
            Some(number) if (min..=max).contains(&number) => Ok(number),
            _ => Err(format!("automations.{key} must be between {min} and {max}")),
        },
        Some(_) => Err(format!("automations.{key} must be an integer")),
    }
}

/// Strict shape: wrong types are errors, missing keys keep the safe defaults.
pub fn parse_config(root: &Value) -> Result<AutomationConfig, String> {
    let input = root.get("automations");
    let enabled = match input.and_then(|value| value.get("enabled")) {
        None => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => return Err("automations.enabled must be a boolean".to_string()),
    };
    let max_per_user = bounded_int(
        input.and_then(|v| v.get("maxPerUser")),
        "maxPerUser",
        20,
        1,
        200,
    )? as u32;
    let min_interval_secs = bounded_int(
        input.and_then(|v| v.get("minIntervalSecs")),
        "minIntervalSecs",
        60,
        1,
        86_400,
    )?;
    let code_min_interval_secs = bounded_int(
        input.and_then(|v| v.get("codeMinIntervalSecs")),
        "codeMinIntervalSecs",
        15,
        1,
        86_400,
    )?;
    if code_min_interval_secs > min_interval_secs {
        return Err("automations.codeMinIntervalSecs must be <= minIntervalSecs".to_string());
    }
    let tick_secs = bounded_int(
        input.and_then(|v| v.get("tickSecs")),
        "tickSecs",
        5,
        1,
        MAX_SLEEP_SECS as i64,
    )? as u64;
    let code_timeout_ms = bounded_int(
        input.and_then(|v| v.get("codeTimeoutMs")),
        "codeTimeoutMs",
        30_000,
        1_000,
        600_000,
    )? as u64;
    let history_max_per_automation = bounded_int(
        input.and_then(|v| v.get("historyMaxPerAutomation")),
        "historyMaxPerAutomation",
        100,
        1,
        1000,
    )? as u32;
    Ok(AutomationConfig {
        enabled,
        max_per_user,
        min_interval_secs,
        code_min_interval_secs,
        tick_secs,
        code_timeout_ms,
        history_max_per_automation,
        observability: crate::automation_observability::parse_config(input)?,
    })
}

/// Worst-case lifetime of one claimed run, including an escalated subagent
/// turn: `provider.timeoutMs * maxSteps * (maxSubagentDepth + 1)`, bounded also
/// by the code and shell budgets, plus a safety margin. Saturating arithmetic
/// keeps the 24 h cap authoritative: beyond it a crashed runner's slot is
/// released and picked up once, but a still-running turn never outlives its
/// lease (and therefore never loses its claim to a second scheduler).
pub(crate) fn compute_lease_ms(
    provider_timeout_ms: u64,
    max_steps: u32,
    max_subagent_depth: u32,
    code_timeout_ms: u64,
    command_timeout_ms: u64,
) -> i64 {
    let model_budget = provider_timeout_ms
        .saturating_mul(max_steps as u64)
        .saturating_mul((max_subagent_depth as u64).saturating_add(1));
    model_budget
        .max(code_timeout_ms)
        .max(command_timeout_ms)
        .saturating_add(60_000)
        .min(24 * 60 * 60 * 1000) as i64
}

/// Shared handles needed by HTTP handlers, the slash command and the
/// scheduler. Keeping them in one object avoids a second App type. Every
/// instance carries its own doorbell so a wake from this runtime always
/// reaches the scheduler thread started from the same runtime.
#[derive(Clone)]
pub struct AutomationRuntime {
    pub store: Arc<Store>,
    pub sandbox: Arc<Sandbox>,
    pub agent: Arc<Agent>,
    pub config: Arc<Config>,
    pub limiter: Arc<RateLimiter>,
    pub doorbell: Arc<Doorbell>,
    pub mcp: Arc<crate::mcp::McpManager>,
    pub listeners: crate::automation_events::ListenerRegistry,
    pub models: Option<Arc<crate::models::ModelRegistry>>,
    pub events: Arc<crate::events::EventBus>,
    pub jobs: Option<Arc<crate::jobs::JobRegistry>>,
}

impl AutomationRuntime {
    pub fn from_app(app: &crate::http::App) -> Self {
        Self {
            store: app.store.clone(),
            sandbox: app.sandbox.clone(),
            agent: app.agent.clone(),
            config: app.config.clone(),
            limiter: app.limiter.clone(),
            // The scheduler and the HTTP/slash handlers must share one bell;
            // otherwise a wake would not reach the waiting thread.
            doorbell: app.automation.doorbell.clone(),
            mcp: app.mcp.clone(),
            listeners: app.automation.listeners.clone(),
            models: Some(app.models.clone()),
            events: app.events.clone(),
            jobs: Some(app.jobs.clone()),
        }
    }

    pub(crate) fn automation_config(&self) -> &AutomationConfig {
        &self.config.automations
    }

    /// Wake the scheduler thread that belongs to this runtime.
    pub fn wake(&self) {
        self.doorbell.notify();
    }

    /// A claim must outlive the longest action this runtime can start,
    /// including a fully escalated subagent turn.
    pub(crate) fn lease_ms(&self) -> i64 {
        compute_lease_ms(
            self.config.provider.timeout_ms,
            self.config.agent.max_steps,
            self.config.agent.max_subagent_depth,
            self.automation_config().code_timeout_ms,
            self.sandbox.config().command_timeout_ms,
        )
    }

    fn rate_limit(&self, key: &str, max: u32) -> Result<(), String> {
        self.limiter
            .check(key, max, 60_000, now_ms().max(0) as u64)
            .map(|_| ())
            .map_err(|retry| format!("rate limited; retry in {retry} ms"))
    }

    pub(crate) fn count_tool_call(&self, username: &str) -> Result<(), String> {
        self.limiter
            .check(
                &format!("tools:{username}"),
                self.config.limits.tool_calls_per_minute,
                60_000,
                now_ms().max(0) as u64,
            )
            .map(|_| ())
            .map_err(|retry| format!("tool rate limit exceeded; retry in {retry} ms"))
    }
}

/// Condvar doorbell: create/resume/runNow notify it so a new job does not wait
/// for the next tick. Without a notification the loop sleeps at most 30 s.
pub struct Doorbell {
    pending: Mutex<bool>,
    wake: Condvar,
}

/// Normalized creation request shared by the HTTP handler and slash command.
#[derive(Debug)]
pub struct Prepared {
    pub name: String,
    pub trigger: Value,
    pub parsed_trigger: Trigger,
    pub action: Value,
    pub tz: String,
    pub expires_at: Option<i64>,
    pub run_now: bool,
    pub args: Value,
    pub next_due_at: i64,
    pub session_id: String,
    pub action_type: String,
}

fn string_field<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{key} must be a string"))
}

/// Static scan at creation: Code Mode automations never get automation tools,
/// the `code` tool or session hooks. The VM also withholds them at runtime;
/// this check turns a typo or an escalation attempt into a clear early error.
/// The word scan is deliberately conservative and also matches identifiers or
/// strings (e.g. `code`/`ui`): failing closed here is cheap, and the VM's
/// runtime globals remain the actual authority.
pub(crate) fn scan_code_source(source: &str) -> Result<bool, String> {
    let forbidden = [
        "code",
        "automation",
        "automations",
        "schedule",
        "rename_session",
        "app_bundle",
        "document",
        "ui",
    ];
    let bytes = source.as_bytes();
    for word in forbidden {
        let needle = word.as_bytes();
        let mut start = 0;
        while let Some(index) = source[start..].find(word) {
            let at = start + index;
            let before = at == 0 || !bytes[at - 1].is_ascii_alphanumeric() && bytes[at - 1] != b'_';
            let after = at + needle.len() >= bytes.len()
                || !bytes[at + needle.len()].is_ascii_alphanumeric()
                    && bytes[at + needle.len()] != b'_';
            if before && after {
                return Err(format!(
                    "code action must not reference {word}: automations have no code tool, automation tools or session hooks"
                ));
            }
            start = at + needle.len();
        }
    }
    Ok(source.contains("subagent"))
}

/// One-time authorization against existing agent gates. No `save` of an
/// "always" permission is performed: a denied action stays denied.
pub fn authorize_action(
    action: &Value,
    config: &Config,
    username: &str,
    session: &Session,
) -> Result<(), String> {
    authorize_action_with_models(action, config, username, session, None)
}

pub(crate) fn authorize_action_with_models(
    action: &Value,
    config: &Config,
    username: &str,
    session: &Session,
    models: Option<&crate::models::ModelRegistry>,
) -> Result<(), String> {
    let kind = string_field(action, "type")?;
    let spec = crate::agents::find(&session.agent)
        .ok_or_else(|| format!("unknown agent for session: {}", session.agent))?;
    match kind {
        "prompt" => {
            let text = string_field(action, "prompt")?;
            if text.trim().is_empty() || text.len() > MAX_PROMPT_BYTES {
                return Err(format!(
                    "prompt must be non-empty and <= {MAX_PROMPT_BYTES} bytes"
                ));
            }
        }
        "code" => {
            let source = string_field(action, "source")?;
            if source.trim().is_empty() || source.len() > MAX_CODE_BYTES {
                return Err(format!(
                    "code source must be non-empty and <= {MAX_CODE_BYTES} bytes"
                ));
            }
            scan_code_source(source)?;
            if !spec.tools.contains(&"shell") {
                return Err(format!(
                    "the {} agent has no shell permission; code automations need it",
                    spec.id
                ));
            }
            let wants_subagent = source.contains("subagent");
            if wants_subagent && (!spec.can_spawn || config.agent.max_subagent_depth == 0) {
                return Err(
                    "subagent send requires can_spawn and agent.maxSubagentDepth >= 1".to_string(),
                );
            }
        }
        "shell" => {
            let command = string_field(action, "command")?;
            crate::automation_code::shell_policy(command)?;
            if !spec.tools.contains(&"shell") {
                return Err(format!("the {} agent has no shell permission", spec.id));
            }
        }
        "decide" => {
            crate::decide::validate_decide(action, config, username, session, models)?;
        }
        other => return Err(format!("unknown action type: {other}")),
    }
    // Optional notification rule (#100): strict shape, safe defaults.
    parse_notify(action, kind)?;
    let _ = username;
    Ok(())
}

/// Validate a full create request, including trigger minima and owner scope.
#[derive(Clone, Copy, Default)]
struct PrepareMode {
    /// PATCH kept the stored trigger: skip create-time future/minimum checks
    /// (a past `at` or old interval must not block renaming an automation).
    trigger_unchanged: bool,
    /// PATCH kept both trigger and action: skip event-authorization checks.
    action_unchanged: bool,
}

pub fn prepare(
    body: &Value,
    session: &Session,
    store: &Store,
    config: &Config,
    mcp: &crate::mcp::McpManager,
) -> Result<Prepared, String> {
    prepare_with_models(body, session, store, config, mcp, None)
}

pub(crate) fn prepare_with_models(
    body: &Value,
    session: &Session,
    store: &Store,
    config: &Config,
    mcp: &crate::mcp::McpManager,
    models: Option<&crate::models::ModelRegistry>,
) -> Result<Prepared, String> {
    prepare_with_mode(
        body,
        session,
        store,
        config,
        mcp,
        models,
        PrepareMode::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_update_with_models(
    body: &Value,
    session: &Session,
    store: &Store,
    config: &Config,
    mcp: &crate::mcp::McpManager,
    models: Option<&crate::models::ModelRegistry>,
    trigger_unchanged: bool,
    action_unchanged: bool,
) -> Result<Prepared, String> {
    prepare_with_mode(
        body,
        session,
        store,
        config,
        mcp,
        models,
        PrepareMode {
            trigger_unchanged,
            action_unchanged,
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn prepare_with_mode(
    body: &Value,
    session: &Session,
    store: &Store,
    config: &Config,
    mcp: &crate::mcp::McpManager,
    models: Option<&crate::models::ModelRegistry>,
    mode: PrepareMode,
) -> Result<Prepared, String> {
    let name = string_field(body, "name")?;
    if name.trim().is_empty() || name.len() > MAX_NAME_BYTES {
        return Err(format!(
            "name must be non-empty and <= {MAX_NAME_BYTES} bytes"
        ));
    }
    let trigger = body
        .get("trigger")
        .filter(|value| value.is_object())
        .ok_or_else(|| "trigger must be an object".to_string())?;
    let parsed_trigger = cron::parse_trigger(trigger)?;
    let action = body
        .get("action")
        .filter(|value| value.is_object())
        .ok_or_else(|| "action must be an object".to_string())?;
    let action_type = string_field(action, "type")?.to_string();
    authorize_action_with_models(action, config, &session.username, session, models)?;
    // Re-validating stored options on every update would turn a rename into a
    // 400 as soon as one selected MCP server disappeared. An unchanged action
    // is kept verbatim: run-time resolution drops stale names fail-closed.
    let run_options = if mode.action_unchanged {
        None
    } else {
        Some(crate::run_pins::RunPins::from_action_options(
            action, mcp, config, session,
        )?)
    };
    if !(mode.trigger_unchanged && mode.action_unchanged) {
        crate::automation_events::validate_event_prepare(
            mcp,
            config,
            session,
            &parsed_trigger,
            action,
        )?;
    }
    let mut action = action.clone();
    if let Some(run_options) = &run_options {
        run_options.normalize_action(&mut action);
    }
    // Persist the effective rule (default destination `same`) so create,
    // read and update responses always show the complete `notify` object.
    if let Some(rule) = parse_notify(&action, &action_type)? {
        if let Some(object) = action.get_mut("notify").and_then(Value::as_object_mut) {
            object.insert("destination".to_string(), json!(rule.destination));
        }
    }
    if action_type == "code" {
        let source = string_field(&action, "source")?;
        if scan_code_source(source)? {
            // Authorized once here; rechecked on every send at runtime.
            if let Some(object) = action.as_object_mut() {
                object.insert("allowSubagent".to_string(), json!(true));
            }
        }
    }
    if action_type == "decide" {
        crate::decide::normalize_branches(&mut action, body, session, store)?;
    }

    let now = now_ms();
    let minimum = if action_type == "code" {
        config.automations.code_min_interval_secs
    } else {
        config.automations.min_interval_secs
    };
    let next_due_at = match &parsed_trigger {
        Trigger::At(at) => {
            if !mode.trigger_unchanged && *at <= now {
                return Err("trigger.at must be in the future".to_string());
            }
            *at
        }
        Trigger::Every(seconds) => {
            if !mode.trigger_unchanged && *seconds < minimum {
                return Err(format!(
                    "{action_type} actions require every >= {minimum} seconds"
                ));
            }
            now + seconds.saturating_mul(1000)
        }
        Trigger::Cron(expression) => {
            let tz = parse_tz_field(body)?;
            // HNS #81: resolve local wall-clock slots in UTC, fixed-offset or
            // DST-aware IANA timezones via the shared scheduler helper.
            cron::next_due_ms(expression, tz, now).ok_or_else(|| {
                "cron expression has no matching slot in the next four years".to_string()
            })?
        }
        // Event automations are never time-due; the sentinel keeps them out
        // of due-selection by construction.
        Trigger::Event { .. } => i64::MAX,
    };
    let tz_field = parse_tz_field(body)?;
    let tz = tz_field.as_str();
    let expires_at = match body.get("expires") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => {
            let at = cron::parse_at(text)?;
            if at <= now {
                return Err("expires must be in the future".to_string());
            }
            if !matches!(parsed_trigger, Trigger::Event { .. }) && at < next_due_at {
                return Err("expires must be after the first due time".to_string());
            }
            Some(at)
        }
        Some(_) => return Err("expires must be a timestamp string".to_string()),
    };
    let run_now = body.get("runNow").and_then(Value::as_bool).unwrap_or(false);
    let args = match body.get("args") {
        None | Some(Value::Null) => json!({}),
        Some(value) if value.is_object() => value.clone(),
        Some(_) => return Err("args must be an object".to_string()),
    };
    if args.to_string().len() > 16 * 1024 {
        return Err("args must be <= 16 KiB".to_string());
    }

    // A target session is always resolved with the owner key. Foreign ids are
    // rejected here; a later deletion of the session makes runs `skipped`.
    if action_type == "prompt" {
        let target = body
            .get("sessionId")
            .and_then(Value::as_str)
            .unwrap_or(&session.id);
        if store.get_session(target, &session.username)?.is_none() {
            return Err("session not found for this user".to_string());
        }
        if let Some(object) = action.as_object_mut() {
            object.insert("to".to_string(), json!({"session": target}));
        }
    }
    Ok(Prepared {
        name: name.to_string(),
        trigger: trigger.clone(),
        parsed_trigger,
        action,
        tz,
        expires_at,
        run_now,
        args,
        next_due_at,
        session_id: session.id.clone(),
        action_type,
    })
}

fn parse_tz_field(body: &Value) -> Result<Tz, String> {
    match body.get("tz") {
        None | Some(Value::Null) => Ok(Tz::Utc),
        Some(Value::String(text)) => cron::parse_tz(text),
        Some(_) => Err("tz must be a string".to_string()),
    }
}

/// Outcome of one claimed run, for the event inbox settler.
pub(crate) enum RunOutcome {
    Completed,
    Failed(String),
    NotRun,
}

impl AutomationRuntime {
    /// Create, budget-check and audit one automation. Actor is always the
    /// owner; details never carry message text or code.
    pub fn create(
        &self,
        username: &str,
        session: &Session,
        body: &Value,
        ip: Option<&str>,
    ) -> Result<Automation, String> {
        if !self.automation_config().enabled {
            return Err("automations are disabled".to_string());
        }
        self.rate_limit(&format!("automation:create:{username}"), 10)?;
        let count = self.store.automation_count(username)?;
        if count >= self.automation_config().max_per_user as usize {
            return Err(format!(
                "automation limit reached (maxPerUser = {})",
                self.automation_config().max_per_user
            ));
        }
        let prepared = prepare_with_models(
            body,
            session,
            &self.store,
            &self.config,
            &self.mcp,
            self.models.as_deref(),
        )?;
        let id = new_id("aut_");
        let automation = self.store.insert_automation(NewAutomation {
            id: id.clone(),
            username,
            session_id: &prepared.session_id,
            name: &prepared.name,
            trigger: &prepared.trigger,
            action: &prepared.action,
            tz: &prepared.tz,
            next_due_at: prepared.next_due_at,
            expires_at: prepared.expires_at,
            args: &prepared.args,
        })?;
        crate::automation_events::ensure_subscription_row(&self.store, &automation);
        self.store.audit_best_effort(
            username,
            "automation.create",
            &format!("{id}:{}", prepared.action_type),
            ip,
        );
        self.wake();
        if prepared.run_now {
            self.run_now(&id, username, ip)?;
        }
        Ok(automation)
    }

    /// Edit one owned automation in place (#98): merge the patch over the
    /// stored row, validate it through the same create path, then update only
    /// the editable columns. A foreign or unknown id is `Ok(None)` (fixed
    /// 404); an untouched field keeps its stored value.
    pub fn update(
        &self,
        id: &str,
        username: &str,
        body: &Value,
        ip: Option<&str>,
    ) -> Result<Option<Automation>, String> {
        if !self.automation_config().enabled {
            return Err("automations are disabled".to_string());
        }
        let Some(existing) = self.store.get_automation(id, username)? else {
            return Ok(None);
        };
        let object = body
            .as_object()
            .ok_or_else(|| "body must be an object".to_string())?;
        const EDITABLE: &[&str] = &["name", "trigger", "action", "tz", "expires", "args"];
        if let Some(key) = object.keys().find(|key| !EDITABLE.contains(&key.as_str())) {
            return Err(format!("unknown field: {key}"));
        }
        if object.is_empty() {
            return Ok(Some(existing));
        }
        let session = self
            .store
            .get_session(&existing.session_id, username)?
            .ok_or_else(|| "session not found for this user".to_string())?;
        // Preserve the stored prompt destination: PATCH never moves an
        // automation to another session.
        let target = existing
            .action
            .get("to")
            .and_then(|to| to.get("session"))
            .and_then(Value::as_str)
            .unwrap_or(&existing.session_id)
            .to_string();
        let mut merged = json!({
            "sessionId": target,
            "name": existing.name,
            "trigger": existing.trigger,
            "action": existing.action,
            "tz": existing.tz,
            "args": existing.args,
            "runNow": false,
        });
        for key in ["name", "trigger", "action", "tz", "expires", "args"] {
            if let Some(value) = object.get(key) {
                merged[key] = value.clone();
            }
        }
        let trigger_unchanged = !object.contains_key("trigger");
        let action_unchanged = !object.contains_key("action");
        let prepared = prepare_update_with_models(
            &merged,
            &session,
            &self.store,
            &self.config,
            &self.mcp,
            self.models.as_deref(),
            trigger_unchanged,
            action_unchanged,
        )?;
        // Only a trigger (or a cron timezone) change moves the next slot;
        // renaming or retargeting must not shift the schedule.
        let rescheduled = object.contains_key("trigger")
            || (object.contains_key("tz") && matches!(prepared.parsed_trigger, Trigger::Cron(_)));
        let next_due_at = if rescheduled {
            prepared.next_due_at
        } else {
            existing.next_due_at
        };
        let expires_at = if object.contains_key("expires") {
            prepared.expires_at
        } else {
            existing.expires_at
        };
        if let Some(expires) = expires_at {
            if !matches!(prepared.parsed_trigger, Trigger::Event { .. }) && expires < next_due_at {
                return Err("expires must be after the first due time".to_string());
            }
        }
        let trigger_changed = object
            .get("trigger")
            .is_some_and(|trigger| *trigger != existing.trigger);
        let next_subscription = if trigger_changed {
            crate::mcp_event_store::event_trigger_parts(&prepared.trigger)
                .map(|(server, event, _)| (server, event))
        } else {
            None
        };
        let event_reset = trigger_changed.then(|| {
            next_subscription
                .as_ref()
                .map(|(server, event)| (server.as_str(), event.as_str()))
        });
        let updated = self.store.update_automation(
            crate::automation_store::UpdateAutomation {
                id,
                username,
                name: &prepared.name,
                trigger: &prepared.trigger,
                action: &prepared.action,
                tz: &prepared.tz,
                next_due_at,
                expires_at,
                args: &prepared.args,
            },
            event_reset,
        )?;
        if !updated {
            if self.store.get_automation(id, username)?.is_some() {
                return Err("automation is currently running; retry the update".to_string());
            }
            // The row vanished between the read and the update: same 404.
            return Ok(None);
        }
        self.store.audit_best_effort(
            username,
            "automation.update",
            &format!("{id}:{}", prepared.action_type),
            ip,
        );
        self.wake();
        self.store.get_automation(id, username)
    }

    /// One scheduler pass. Stale claims are released first, then each due row
    /// is reserved separately with its own claim token, so a slow action cannot
    /// block the rest of the batch.
    pub fn tick(&self) -> Result<(), String> {
        let now = now_ms();
        self.store.revive_paused(now)?;
        // Crashed runs settle to `failed` history rows (exactly once per
        // claimed run) before their expired claims are released; the slot
        // itself is then picked up once below, as before.
        let expired = self.store.record_expired_lease_runs(
            now,
            self.automation_config().history_max_per_automation as i64,
        )?;
        self.store.release_stale_claims(now)?;
        for run in &expired {
            self.publish_automation_run_finished(run);
            // A crashed run settled `failed` must notify exactly like an
            // in-process failure (#100); the deterministic notification id
            // dedupes against any later settlement of the same run index.
            if let Ok(Some(automation)) = self.store.automation_any(&run.automation_id) {
                let kind = automation
                    .action
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let rule = parse_notify(&automation.action, kind).ok().flatten();
                self.publish_notify(&automation, run.run_index, "failed", None, rule.as_ref());
            }
        }
        self.reconcile_event_listeners()?;
        let _ = self.store.prune_terminal_event_rows(
            now.saturating_sub(crate::mcp_event_store::TERMINAL_RETENTION_MS),
            crate::mcp_event_store::PRUNE_BATCH,
        );
        for id in self.store.due_automation_ids(now, DUE_BATCH)? {
            if let Err(error) = self.run_due(&id, now) {
                eprintln!("hans: automation {id} failed: {error}");
            }
        }
        self.dispatch_event_inbox()?;
        Ok(())
    }

    fn run_due(&self, id: &str, now: i64) -> Result<(), String> {
        let Some(automation) = self.store.automation_any(id)? else {
            return Ok(());
        };
        let Some(claim) = self.store.reserve_automation(
            id,
            &automation.username,
            automation.run_count,
            automation.next_due_at,
            now,
            self.lease_ms(),
        )?
        else {
            return Ok(()); // another process or a concurrent tick holds the claim
        };
        self.finish_run(
            &automation.id,
            &automation.username,
            &claim,
            now,
            false,
            None,
        )
        .map(|_| ())
    }

    /// Manual trigger: executes once without changing `next_due_at`.
    pub fn run_now(
        &self,
        id: &str,
        username: &str,
        ip: Option<&str>,
    ) -> Result<Automation, String> {
        if !self.automation_config().enabled {
            return Err("automations are disabled".to_string());
        }
        self.rate_limit(&format!("automation:run:{username}"), 20)?;
        let automation = self
            .store
            .get_automation(id, username)?
            .ok_or_else(|| "automation not found".to_string())?;
        let now = now_ms();
        let Some(claim) = self.store.reserve_automation_now(
            id,
            username,
            automation.run_count,
            automation.next_due_at,
            now,
            self.lease_ms(),
        )?
        else {
            return Err("automation is already running".to_string());
        };
        self.store
            .audit_best_effort(username, "automation.run", id, ip);
        self.finish_run(id, username, &claim, now, true, None)?;
        self.store
            .get_automation(id, username)?
            .ok_or_else(|| "automation not found".to_string())
    }

    /// Metadata-only notification event (#100): published when the action's
    /// `notify` rule matches the settled run. Carries ids/status only, never
    /// prompt, output or error text; clients fetch the run history for detail.
    fn publish_notify(
        &self,
        automation: &Automation,
        run: i64,
        outcome: &str,
        destination: Option<&str>,
        rule: Option<&NotifyRule>,
    ) {
        let Some(rule) = rule else {
            return;
        };
        if !notify_matches(rule, outcome) {
            return;
        }
        self.events.publish(
            &automation.username,
            "automation.notify",
            json!({
                "notificationId": format!("ntf_{}_{}", automation.id, run),
                "automationId": automation.id,
                "run": run,
                "on": rule.on,
                "destination": rule.destination,
                // Delivery target only: for `same` this is the target (often
                // the producing) session, and null when no prompt was
                // delivered (code/shell, a failed new-thread creation).
                "sessionId": destination,
                "outcome": outcome,
            }),
        );
    }

    pub(crate) fn finish_run(
        &self,
        id: &str,
        username: &str,
        claim: &str,
        now: i64,
        manual: bool,
        event: Option<&Value>,
    ) -> Result<RunOutcome, String> {
        // Re-read after the reservation: an edit between selection and run
        // must not be overwritten by a stale copy. A cleared or replaced claim
        // means a pause/resume or lease release happened meanwhile: do not run.
        let Some(automation) = self.store.automation_any(id)? else {
            return Ok(RunOutcome::NotRun);
        };
        if automation.claim.as_deref() != Some(claim) {
            return Ok(RunOutcome::NotRun);
        }
        let run_count = automation.run_count;
        // One top-level job per run (#59): shell actions are `shell` jobs,
        // everything else is an `automation` job. Label is the bounded
        // automation name only — never prompt/code/output content.
        let action_kind = automation
            .action
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("");
        let job_id = self.jobs.as_ref().map(|jobs| {
            jobs.begin(
                username,
                if action_kind == "shell" {
                    "shell"
                } else {
                    "automation"
                },
                Some(&automation.session_id),
                &automation.name.chars().take(80).collect::<String>(),
            )
        });
        let trigger_kind =
            crate::automation_history::trigger_kind(&automation.trigger, manual, event.is_some());
        let started_at = now;
        let mut effective_notify: Option<NotifyRule> = None;
        let result = self.execute(&automation, run_count, now, event, &mut effective_notify);
        let finished_at = now_ms();
        if let (Some(jobs), Some(job_id)) = (&self.jobs, &job_id) {
            match &result {
                Ok(_) => jobs.finish(job_id, "finished"),
                Err(error) => jobs.fail(job_id, "automation_failed", error),
            }
        }
        match result {
            Ok(action) => {
                let (next_due, status) = if action.done || action.paused {
                    (None, Some("done"))
                } else if manual {
                    (None, None)
                } else {
                    (next_due(&automation, now), None)
                };
                let history_outcome = if action.paused { "skipped" } else { "done" };
                let (output, message_id) = (action.output.clone(), action.message_id.clone());
                self.store.settle_automation(
                    id,
                    username,
                    run_count,
                    claim,
                    next_due,
                    status,
                    action.outcome,
                    action.output.as_deref(),
                    action.state.as_deref(),
                    None,
                )?;
                self.record_run_history(
                    &automation,
                    run_count,
                    &trigger_kind,
                    started_at,
                    finished_at,
                    history_outcome,
                    output,
                    None,
                    message_id,
                );
                let notify_outcome = if action.paused { "skipped" } else { "finished" };
                self.publish_notify(
                    &automation,
                    run_count,
                    notify_outcome,
                    action.destination.as_deref(),
                    effective_notify.as_ref(),
                );
                self.store
                    .audit_best_effort(username, "automation.run", &format!("{id}:ok"), None);
                Ok(RunOutcome::Completed)
            }
            Err(error) => {
                let missing =
                    error.starts_with("session not found") || error.starts_with("user not found");
                let status = if missing { Some("paused") } else { None };
                let outcome = if missing { "skipped" } else { "error" };
                let history_outcome = if missing { "skipped" } else { "retry" };
                // Keep the old due slot: retrying only through `retry_at`
                // avoids drifting `every`/`cron` schedules on transient errors.
                self.store.settle_automation(
                    id,
                    username,
                    run_count,
                    claim,
                    None,
                    status,
                    outcome,
                    Some(&truncate(&error)),
                    None,
                    if missing {
                        Some(now.saturating_add(DISABLED_RETRY_MS))
                    } else {
                        Some(now.saturating_add(RETRY_MS))
                    },
                )?;
                self.record_run_history(
                    &automation,
                    run_count,
                    &trigger_kind,
                    started_at,
                    finished_at,
                    history_outcome,
                    None,
                    Some(error.clone()),
                    None,
                );
                self.publish_notify(
                    &automation,
                    run_count,
                    if missing { "skipped" } else { "failed" },
                    None,
                    effective_notify.as_ref(),
                );
                self.store.audit_best_effort(
                    username,
                    "automation.run",
                    &format!("{id}:{outcome}"),
                    None,
                );
                Ok(RunOutcome::Failed(error))
            }
        }
    }

    fn execute(
        &self,
        automation: &Automation,
        run: i64,
        now: i64,
        event: Option<&Value>,
        notify_out: &mut Option<NotifyRule>,
    ) -> Result<ActionResult, String> {
        let kind = automation
            .action
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| "stored action has no type".to_string())?;
        // Effective notification rule: the top-level action's rule, possibly
        // overridden by the decide branch that actually runs.
        *notify_out = parse_notify(&automation.action, kind).ok().flatten();
        // #106: resolve this run's MCP subset and prompt choice exactly once;
        // every delivered prompt and child run below reuses this value, so a
        // config reload or session PATCH mid-run cannot change it.
        let pins = crate::run_pins::from_action(
            &automation.action,
            &self.mcp,
            &self.config,
            &automation.username,
        );
        if let Some(expires) = automation.expires_at {
            if expires <= now {
                return Ok(ActionResult::paused("automation expired"));
            }
        }
        if let Some(reason) = self.config.automation_owner_gate(&automation.username)? {
            return Ok(ActionResult::paused(reason));
        }
        // Every action type needs the producing session: `shell` has no
        // per-action check, and a deleted owner session must pause the job
        // just like a vanished target session.
        if self
            .store
            .get_session(&automation.session_id, &automation.username)?
            .is_none()
        {
            return Err(format!("session not found: {}", automation.session_id));
        }
        // Stored-contract guard: an event trigger + shell action is rejected
        // from the stored trigger itself, even on a manual run_now.
        let stored_is_event =
            crate::mcp_event_store::event_trigger_parts(&automation.trigger).is_some();
        match kind {
            "prompt" => {
                self.execute_prompt(automation, now, run, event, notify_out.as_ref(), &pins)
            }
            "code" => self.execute_code(automation, now, run, event, &pins),
            "decide" => self.execute_decide(automation, now, run, event, notify_out, &pins),
            "shell" => {
                if event.is_some() || stored_is_event {
                    return Err("shell actions cannot run from event triggers".to_string());
                }
                self.execute_shell(automation)
            }
            other => Err(format!("unknown action type: {other}")),
        }
    }

    pub(crate) fn execute_code(
        &self,
        automation: &Automation,
        now: i64,
        run: i64,
        event: Option<&Value>,
        pins: &crate::run_pins::RunPins,
    ) -> Result<ActionResult, String> {
        let source = automation
            .action
            .get("source")
            .and_then(Value::as_str)
            .ok_or_else(|| "stored code action has no source".to_string())?;
        scan_code_source(source)?;
        // Re-authorize against the producing session's live agent policy.
        let parent = self
            .store
            .get_session(&automation.session_id, &automation.username)?
            .ok_or_else(|| format!("session not found: {}", automation.session_id))?;
        let spec = crate::agents::find(&parent.agent)
            .ok_or_else(|| "unknown session agent".to_string())?;
        if !spec.tools.contains(&"shell") {
            return Err("code automation has no shell permission".to_string());
        }
        let timeout_ms = self
            .automation_config()
            .code_timeout_ms
            .min(self.sandbox.config().code_timeout_ms);
        let context = Arc::new(CodeContext {
            sandbox: self.sandbox.clone(),
            username: automation.username.clone(),
            limiter: self.limiter.clone(),
            tool_calls_per_minute: self.config.limits.tool_calls_per_minute,
            cancel: Arc::new(AtomicBool::new(false)),
        });
        let fn_context = Arc::new(FunctionContext {
            store: self.store.clone(),
            sandbox: self.sandbox.clone(),
            username: automation.username.clone(),
            limiter: self.limiter.clone(),
            tool_calls_per_minute: self.config.limits.tool_calls_per_minute,
            enabled: self.config.functions.enabled,
            timeout_ms,
            cancel: Arc::new(AtomicBool::new(false)),
        });
        let storage_context = Arc::new(AutomationStorageContext {
            store: self.store.clone(),
            username: automation.username.clone(),
            automation_id: automation.id.clone(),
            config: self.config.storage.clone(),
            limiter: self.limiter.clone(),
            tool_calls_per_minute: self.config.limits.tool_calls_per_minute,
            cancel: Arc::new(AtomicBool::new(false)),
        });
        let observability_context = Arc::new(ObservabilityContext {
            store: self.store.clone(),
            events: self.events.clone(),
            username: automation.username.clone(),
            automation_id: automation.id.clone(),
            run_index: run,
            config: self.automation_config().observability.clone(),
            limiter: self.limiter.clone(),
            tool_calls_per_minute: self.config.limits.tool_calls_per_minute,
            cancel: Arc::new(AtomicBool::new(false)),
        });
        let state = automation.state.clone();
        let mut args = automation.args.clone();
        if let Some(payload) = event {
            if let Some(object) = args.as_object_mut() {
                object.insert("event".to_string(), payload.clone());
            }
        }
        let runtime = Runtime::make()
            .globals(move |_run| {
                let mut globals: Vec<(&'static str, HostValue)> = vec![
                    ("state", HostValue::from_json(&state)),
                    ("now", HostValue::from_json(&json!(now))),
                    ("runs", HostValue::from_json(&json!(run))),
                    ("args", HostValue::from_json(&args)),
                ];
                for name in CODE_GLOBALS {
                    let context = context.clone();
                    let name = *name;
                    globals.push((
                        name,
                        HostValue::Function(HostFunction::new(move |values, _call| {
                            code_host_call(&context, name, values)
                        })),
                    ));
                }
                let fn_context = fn_context.clone();
                globals.push((
                    "invoke_function",
                    HostValue::Function(HostFunction::new(move |values, _call| {
                        code_invoke_function(&fn_context, values)
                    })),
                ));
                for name in crate::storage_host::AUTOMATION_STORAGE_GLOBALS
                    .iter()
                    .copied()
                    .chain(crate::storage_host::GLOBAL_STORAGE_GLOBALS.iter().copied())
                {
                    let storage_context = storage_context.clone();
                    globals.push((
                        name,
                        HostValue::Function(HostFunction::new(move |values, _call| {
                            automation_storage_call(&storage_context, name, values)
                        })),
                    ));
                }
                for name in OBSERVABILITY_GLOBALS {
                    let observability_context = observability_context.clone();
                    let name = *name;
                    globals.push((
                        name,
                        HostValue::Function(HostFunction::new(move |values, _call| {
                            observability_call(&observability_context, name, values)
                        })),
                    ));
                }
                globals
            })
            .limits(Limits {
                timeout_ms: Some(timeout_ms),
                max_output_bytes: Some(MAX_OUTPUT_BYTES),
                max_heap_bytes: Some(self.sandbox.config().code_max_heap_bytes),
                max_value_depth: Some(32),
                clock: Clock::ThreadCpu,
                slice_ms: Some(timeout_ms.min(5_000)),
            });
        let outcome = runtime.execute(source);
        if outcome.result.is_err() {
            let diagnostic = outcome.result.as_ref().err().unwrap();
            return Err(format!(
                "code failed: {}: {}",
                diagnostic.kind,
                diagnostic.message_lossy()
            ));
        }
        let value = outcome
            .json()
            .map_err(|error| format!("code result is not JSON: {}", error.message_lossy()))?;
        let mut result = ActionResult::ok(None);
        if let Some(object) = value.as_object() {
            if let Some(next_state) = object.get("state") {
                result.state = Some(serde_json::to_string(next_state).map_err(|e| e.to_string())?);
            }
            if object.get("done").and_then(Value::as_bool).unwrap_or(false) {
                result.done = true;
            }
            if let Some(send) = object.get("send").filter(|value| value.is_object()) {
                self.deliver_send(automation, send, &mut result, pins)?;
            }
            if result.output.is_none() {
                result.output = Some(truncate(&value.to_string()));
            }
        }
        Ok(result)
    }

    /// `send.prompt` goes to the producing session; `send.to.subagent` starts
    /// exactly one silent child through the existing task path.
    fn deliver_send(
        &self,
        automation: &Automation,
        send: &Value,
        result: &mut ActionResult,
        pins: &crate::run_pins::RunPins,
    ) -> Result<(), String> {
        let prompt = send
            .get("prompt")
            .and_then(Value::as_str)
            .ok_or_else(|| "send.prompt must be a string".to_string())?;
        if prompt.trim().is_empty() || prompt.len() > MAX_PROMPT_BYTES {
            return Err(format!(
                "send.prompt must be non-empty and <= {MAX_PROMPT_BYTES} bytes"
            ));
        }
        let target_subagent = send
            .get("to")
            .and_then(|to| to.get("subagent"))
            .and_then(Value::as_str);
        if let Some(agent_id) = target_subagent {
            let allowed = automation
                .action
                .get("allowSubagent")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !allowed {
                return Err("subagent send was not authorized at creation".to_string());
            }
            let spec = crate::agents::find(agent_id)
                .ok_or_else(|| format!("unknown subagent: {agent_id}"))?;
            let parent = self
                .store
                .get_session(&automation.session_id, &automation.username)?
                .ok_or_else(|| format!("session not found: {}", automation.session_id))?;
            let parent_spec = crate::agents::find(&parent.agent)
                .ok_or_else(|| "unknown parent agent".to_string())?;
            if !parent_spec.can_spawn || !spec.can_spawn || self.config.agent.max_subagent_depth < 1
            {
                return Err("subagent send requires can_spawn and depth >= 1".to_string());
            }
            let child_id = self.agent.automation_subagent(
                &parent,
                &automation.username,
                agent_id,
                prompt,
                pins,
            )?;
            result.output = Some(truncate(&format!("sent to subagent {child_id}")));
        } else {
            let target = automation.session_id.clone();
            if self
                .store
                .get_session(&target, &automation.username)?
                .is_none()
            {
                return Err(format!("session not found: {target}"));
            }
            let mut metadata = json!({
                "automation": {
                    "id": automation.id,
                    "name": automation.name,
                    "run": automation.run_count,
                    "dueAt": automation.next_due_at,
                    "late": false,
                }
            });
            pins.attach(&mut metadata);
            let id = format!("msg_aut_{}_{}", automation.id, automation.run_count);
            if self.store.enqueue_inbox(
                &id,
                &automation.username,
                &target,
                &automation.id,
                prompt,
                &metadata,
            )? {
                self.publish_automation_delivered(&automation.username, &target, &automation.id);
            }
            result.message_id = Some(id);
            result.output = Some(truncate(&format!("steered session {target}")));
        }
        Ok(())
    }
}

pub use crate::automation_code::next_due;
pub use crate::automation_slash::command;
