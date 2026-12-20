//! Structured observability for Code Mode automation runs (#120).
//!
//! Automation `code` actions get three host globals on top of the sandbox and
//! storage functions:
//!
//! - `log(level, message, fields?)` with `level` one of `debug`, `info`,
//!   `warn`, `error`;
//! - `event(name, fields?)`;
//! - `counter(name, delta = 1)`.
//!
//! `fields` is a flat object of string/number/boolean values. Names, field
//! keys and values are length-capped; free text (log messages and field JSON)
//! is sealed at rest by the store. Names are free per automation: two
//! automations may use the same name and never share a counter.
//!
//! Live updates: `event` and `counter` also publish on the owner-scoped global
//! event bus (`automation.event`, `automation.counter`). Payloads carry ids,
//! names and the aggregated counter value only - never free text.
//!
//! Emitting must never break a run: invalid arguments raise a `TypeError`
//! (a script bug), a disabled feature raises the fixed `ToolError`
//! `observability is disabled`, but a rate-limited or failed write returns
//! `false` instead of aborting the run.

use crate::automation_observability_store::{
    NewAutomationEvent, WriteOutcome, KIND_EVENT, KIND_LOG,
};
use crate::db::{now_ms, Store};
use crate::events::EventBus;
use crate::ratelimit::RateLimiter;
use psychoscript::{Failure, HostResult, HostValue};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub const OBSERVABILITY_GLOBALS: &[&str] = &["log", "event", "counter"];
pub const MAX_NAME_BYTES: usize = 128;
pub const MAX_MESSAGE_BYTES: usize = 4096;
pub const MAX_FIELDS: usize = 32;
pub const MAX_FIELD_KEY_BYTES: usize = 64;
pub const MAX_FIELD_STRING_BYTES: usize = 1024;
pub const MAX_FIELDS_BYTES: usize = 4096;
pub const MAX_DELTA: i64 = 1_000_000;
pub const LEVELS: &[&str] = &["debug", "info", "warn", "error"];

/// Caps and retention for structured emissions. Parsed from the
/// `automations` config object; the feature is on by default when automations
/// run, and an operator can turn it off (the globals then fail with a fixed
/// `observability is disabled` error).
#[derive(Clone, Debug)]
pub struct ObservabilityConfig {
    pub enabled: bool,
    /// Hard per-automation event/log row cap.
    pub event_max_per_automation: u32,
    /// Age bound for event/log rows; `0` disables age pruning (cap only).
    pub event_retention_days: u32,
    /// Distinct counter names one automation may use.
    pub counter_max_names: u32,
    /// Age bound for counter day aggregates; `0` keeps them until the
    /// automation is deleted.
    pub counter_retention_days: u32,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            event_max_per_automation: 1000,
            event_retention_days: 30,
            counter_max_names: 200,
            counter_retention_days: 365,
        }
    }
}

fn bounded(
    input: Option<&Value>,
    key: &str,
    default: u32,
    min: u32,
    max: u32,
) -> Result<u32, String> {
    match input {
        None => Ok(default),
        Some(Value::Number(number)) => match number.as_i64() {
            Some(value) if (min as i64..=max as i64).contains(&value) => Ok(value as u32),
            _ => Err(format!("automations.{key} must be between {min} and {max}")),
        },
        Some(_) => Err(format!("automations.{key} must be an integer")),
    }
}

/// Strict shape inside the `automations` object; unknown keys are rejected.
pub fn parse_config(input: Option<&Value>) -> Result<ObservabilityConfig, String> {
    let Some(object) = input.and_then(Value::as_object) else {
        return Ok(ObservabilityConfig::default());
    };
    for key in object.keys() {
        let observability_key = key.starts_with("observability")
            || key.starts_with("event")
            || key.starts_with("counter");
        if observability_key
            && !matches!(
                key.as_str(),
                "observabilityEnabled"
                    | "eventMaxPerAutomation"
                    | "eventRetentionDays"
                    | "counterMaxNamesPerAutomation"
                    | "counterRetentionDays"
            )
        {
            return Err(format!("automations.{key} is not a known setting"));
        }
    }
    let enabled = match object.get("observabilityEnabled") {
        None => true,
        Some(Value::Bool(value)) => *value,
        Some(_) => return Err("automations.observabilityEnabled must be a boolean".to_string()),
    };
    Ok(ObservabilityConfig {
        enabled,
        event_max_per_automation: bounded(
            object.get("eventMaxPerAutomation"),
            "eventMaxPerAutomation",
            1000,
            1,
            100_000,
        )?,
        event_retention_days: bounded(
            object.get("eventRetentionDays"),
            "eventRetentionDays",
            30,
            0,
            3650,
        )?,
        counter_max_names: bounded(
            object.get("counterMaxNamesPerAutomation"),
            "counterMaxNamesPerAutomation",
            200,
            1,
            1000,
        )?,
        counter_retention_days: bounded(
            object.get("counterRetentionDays"),
            "counterRetentionDays",
            365,
            0,
            3650,
        )?,
    })
}

/// Names are identifiers, never free text: ascii letters/digits and
/// `. _ - : /`, 1..=128 bytes. The same rule bounds event/counter names and
/// event field keys (with a shorter cap for keys).
pub fn valid_name(name: &str, max_bytes: usize) -> bool {
    !name.is_empty()
        && name.len() <= max_bytes
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':' | b'/')
        })
}

fn validate_name(kind: &str, name: &str) -> Result<(), String> {
    if valid_name(name, MAX_NAME_BYTES) {
        Ok(())
    } else {
        Err(format!(
            "{kind} name must match ^[A-Za-z0-9._:/-]{{1,{MAX_NAME_BYTES}}}$"
        ))
    }
}

/// Flat object of string/number/bool values, size-capped. `null`/absent is an
/// empty object; nested objects, arrays and null values are rejected.
pub fn normalize_fields(fields: Option<&Value>) -> Result<Value, String> {
    let empty = serde_json::Map::new();
    let map = match fields {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(map)) => map,
        Some(_) => return Err("fields must be an object".to_string()),
    };
    if map.len() > MAX_FIELDS {
        return Err(format!("fields must have at most {MAX_FIELDS} keys"));
    }
    for (key, value) in map {
        if !valid_name(key, MAX_FIELD_KEY_BYTES) {
            return Err(format!(
                "field keys must match ^[A-Za-z0-9._:/-]{{1,{MAX_FIELD_KEY_BYTES}}}$"
            ));
        }
        match value {
            Value::String(text) if text.len() <= MAX_FIELD_STRING_BYTES => {}
            Value::Number(_) | Value::Bool(_) => {}
            Value::String(_) => {
                return Err(format!(
                    "field string values must be <= {MAX_FIELD_STRING_BYTES} bytes"
                ))
            }
            _ => return Err("field values must be strings, numbers or booleans".to_string()),
        }
    }
    let value = Value::Object(map.clone());
    if value.to_string().len() > MAX_FIELDS_BYTES {
        return Err(format!("fields must be <= {MAX_FIELDS_BYTES} bytes"));
    }
    Ok(value)
}

/// Dispatch context for one automation run: owner and automation come from the
/// claimed row, never from script arguments.
pub struct ObservabilityContext {
    pub store: Arc<Store>,
    pub events: Arc<EventBus>,
    pub username: String,
    pub automation_id: String,
    pub run_index: i64,
    pub config: ObservabilityConfig,
    pub limiter: Arc<RateLimiter>,
    pub tool_calls_per_minute: u32,
    pub cancel: Arc<AtomicBool>,
}

impl ObservabilityContext {
    /// Consume one token of the owner's observability bucket. Over the limit
    /// the emission is dropped, not raised. Emissions use their own bucket
    /// (not the shared `tools:<owner>` one) so a chatty script can never
    /// starve a later `shell`/`invoke_function` call in the same run. The
    /// bucket size is the same configured `limits.toolCallsPerMinute` value;
    /// there is deliberately no separate knob (decision: one limit setting
    /// for all tool-like calls, but independent buckets).
    fn rate_limited(&self) -> bool {
        self.limiter
            .check(
                &format!("tools:{}:observability", self.username),
                self.tool_calls_per_minute,
                60_000,
                now_ms().max(0) as u64,
            )
            .is_err()
    }

    fn event_limits(&self) -> (i64, u32) {
        (
            self.config.event_max_per_automation as i64,
            self.config.event_retention_days,
        )
    }
}

type ParsedResult = Result<HostValue, HostValue>;

fn type_error(message: impl Into<String>) -> HostValue {
    HostValue::from(Failure::new("TypeError", message.into()))
}

fn string_arg(values: &[Value], index: usize, what: &str) -> Result<String, HostValue> {
    values
        .get(index)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| type_error(format!("{what} must be a string")))
}

fn emit_log(context: &ObservabilityContext, values: &[Value]) -> ParsedResult {
    if !(2..=3).contains(&values.len()) {
        return Err(type_error("log expects (level, message, fields?)"));
    }
    let level = string_arg(values, 0, "log level")?;
    if !LEVELS.contains(&level.as_str()) {
        return Err(type_error(format!(
            "log level must be one of {}",
            LEVELS.join(", ")
        )));
    }
    let message = string_arg(values, 1, "log message")?;
    if message.is_empty() || message.len() > MAX_MESSAGE_BYTES {
        return Err(type_error(format!(
            "log message must be 1..{MAX_MESSAGE_BYTES} bytes"
        )));
    }
    let fields = normalize_fields(values.get(2)).map_err(type_error)?;
    if context.rate_limited() {
        return Ok(HostValue::from_json(&json!(false)));
    }
    let event = NewAutomationEvent {
        username: &context.username,
        automation_id: &context.automation_id,
        run_index: context.run_index,
        kind: KIND_LOG,
        name: &level,
        level: Some(&level),
        message: Some(&message),
        fields: &fields,
    };
    let (keep, retention) = context.event_limits();
    match context
        .store
        .record_automation_event(&event, keep, retention)
    {
        Ok(WriteOutcome::Written(())) => Ok(HostValue::from_json(&json!(true))),
        Ok(WriteOutcome::AutomationGone) => Ok(HostValue::from_json(&json!(false))),
        Err(error) => {
            eprintln!("hans: cannot record automation log: {error}");
            Ok(HostValue::from_json(&json!(false)))
        }
    }
}

fn emit_event(context: &ObservabilityContext, values: &[Value]) -> ParsedResult {
    if !(1..=2).contains(&values.len()) {
        return Err(type_error("event expects (name, fields?)"));
    }
    let name = string_arg(values, 0, "event name")?;
    validate_name("event", &name).map_err(type_error)?;
    let fields = normalize_fields(values.get(1)).map_err(type_error)?;
    if context.rate_limited() {
        return Ok(HostValue::from_json(&json!(false)));
    }
    let event = NewAutomationEvent {
        username: &context.username,
        automation_id: &context.automation_id,
        run_index: context.run_index,
        kind: KIND_EVENT,
        name: &name,
        level: None,
        message: None,
        fields: &fields,
    };
    let (keep, retention) = context.event_limits();
    match context
        .store
        .record_automation_event(&event, keep, retention)
    {
        Ok(WriteOutcome::Written(())) => {
            context.events.publish(
                &context.username,
                "automation.event",
                json!({
                    "automationId": context.automation_id,
                    "name": name,
                    "run": context.run_index,
                }),
            );
            Ok(HostValue::from_json(&json!(true)))
        }
        Ok(WriteOutcome::AutomationGone) => Ok(HostValue::from_json(&json!(false))),
        Err(error) => {
            eprintln!("hans: cannot record automation event: {error}");
            Ok(HostValue::from_json(&json!(false)))
        }
    }
}

fn emit_counter(context: &ObservabilityContext, values: &[Value]) -> ParsedResult {
    if !(1..=2).contains(&values.len()) {
        return Err(type_error("counter expects (name, delta = 1)"));
    }
    let name = string_arg(values, 0, "counter name")?;
    validate_name("counter", &name).map_err(type_error)?;
    let delta = match values.get(1) {
        None => 1,
        Some(Value::Number(number)) => match number.as_i64() {
            Some(delta) if (1..=MAX_DELTA).contains(&delta) => delta,
            _ => {
                return Err(type_error(format!(
                    "counter delta must be an integer between 1 and {MAX_DELTA}"
                )))
            }
        },
        Some(_) => return Err(type_error("counter delta must be an integer")),
    };
    if context.rate_limited() {
        return Ok(HostValue::from_json(&json!(false)));
    }
    match context.store.increment_automation_counter(
        &context.username,
        &context.automation_id,
        &name,
        delta,
        context.config.counter_max_names,
        context.config.counter_retention_days,
    ) {
        Ok(WriteOutcome::Written(total)) => {
            context.events.publish(
                &context.username,
                "automation.counter",
                json!({
                    "automationId": context.automation_id,
                    "name": name,
                    "delta": delta,
                    "total": total,
                    "run": context.run_index,
                }),
            );
            Ok(HostValue::from_json(&json!(true)))
        }
        Ok(WriteOutcome::AutomationGone) => Ok(HostValue::from_json(&json!(false))),
        Err(error) => {
            eprintln!("hans: cannot record automation counter: {error}");
            Ok(HostValue::from_json(&json!(false)))
        }
    }
}

/// Host dispatch for `log`, `event` and `counter`.
pub fn observability_call(
    context: &ObservabilityContext,
    name: &str,
    args: Vec<HostValue>,
) -> HostResult {
    if context.cancel.load(Ordering::Relaxed) {
        return Err(HostValue::from(Failure::new("AbortError", "run aborted")));
    }
    if !context.config.enabled {
        return Err(HostValue::from(Failure::new(
            "ToolError",
            "observability is disabled",
        )));
    }
    let values: Vec<Value> = args
        .iter()
        .map(|value| value.to_json().unwrap_or(Value::Null))
        .collect();
    match name {
        "log" => emit_log(context, &values),
        "event" => emit_event(context, &values),
        "counter" => emit_counter(context, &values),
        _ => Err(type_error("unknown observability function")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_fields_are_strictly_bounded() {
        assert!(valid_name("mail.decision", MAX_NAME_BYTES));
        assert!(valid_name("outbox/sent:1", MAX_NAME_BYTES));
        assert!(!valid_name("", MAX_NAME_BYTES));
        assert!(!valid_name("has space", MAX_NAME_BYTES));
        assert!(!valid_name(&"x".repeat(MAX_NAME_BYTES + 1), MAX_NAME_BYTES));
        assert_eq!(normalize_fields(None).unwrap(), json!({}));
        assert_eq!(
            normalize_fields(Some(&json!({"a": "x", "b": 1, "c": true}))).unwrap(),
            json!({"a": "x", "b": 1, "c": true})
        );
        for bad in [
            json!("text"),
            json!([1]),
            json!({"nested": {"x": 1}}),
            json!({"list": []}),
            json!({"none": null}),
            json!({"long": "x".repeat(MAX_FIELD_STRING_BYTES + 1)}),
            json!({"bad key": 1}),
        ] {
            assert!(normalize_fields(Some(&bad)).is_err(), "{bad}");
        }
        let many: serde_json::Map<String, Value> = (0..=MAX_FIELDS)
            .map(|index| (format!("k{index}"), json!(1)))
            .collect();
        assert!(normalize_fields(Some(&Value::Object(many))).is_err());
    }

    #[test]
    fn config_defaults_and_rejects_unknown_observability_keys() {
        let config = parse_config(None).unwrap();
        assert!(config.enabled);
        assert_eq!(config.event_max_per_automation, 1000);
        let parsed = parse_config(Some(&json!({
            "observabilityEnabled": false,
            "eventMaxPerAutomation": 5,
            "eventRetentionDays": 0,
            "counterMaxNamesPerAutomation": 3,
            "counterRetentionDays": 1,
        })))
        .unwrap();
        assert!(!parsed.enabled);
        assert_eq!(parsed.event_max_per_automation, 5);
        assert_eq!(parsed.counter_max_names, 3);
        for bad in [
            json!({"observabilityEnabled": "yes"}),
            json!({"eventMaxPerAutomation": 0}),
            json!({"eventRetentionDays": -1}),
            json!({"counterMaxNamesPerAutomation": 1.5}),
            json!({"eventMaxPerAutomationExtra": 1}),
        ] {
            assert!(parse_config(Some(&bad)).is_err(), "{bad}");
        }
    }
}
