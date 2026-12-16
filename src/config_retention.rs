//! Strict `retention` config parser (#76).
//!
//! Maintainer decision D5 (2026-12-16): an absent `retention` block keeps
//! the disposable Ebene-1 sweep on (default 14 days), while archived-session
//! retention (Ebene 2) and `audit_log` truncation (Ebene 3) stay opt-in and
//! disabled by default. Unknown keys, wrong types and out-of-range values are
//! startup errors; `*Days: 0` is only accepted while the level is disabled.

use serde_json::{Map, Value};

pub const DEFAULT_DISPOSABLE_DAYS: u32 = 14;
pub const DEFAULT_ARCHIVED_DAYS: u32 = 90;
pub const DEFAULT_MAX_PER_DAY: u32 = 10;
pub const MAX_RETENTION_DAYS: i64 = 3650;
pub const MAX_RETENTION_PER_DAY: i64 = 1000;

/// Ebene 1: disposable follow-up rows (queue, inbox, gates, handoffs,
/// superseded compactions, stale drafts in the server sweep only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisposableRetention {
    pub enabled: bool,
    pub days: u32,
}

/// Ebene 2: archived-only session-tree retention (opt-in).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRetention {
    pub enabled: bool,
    pub archived_days: u32,
    pub max_per_day: u32,
}

/// Ebene 3: `audit_log` truncation, CLI only (opt-in).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditLogRetention {
    pub enabled: bool,
    pub days: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionConfig {
    pub disposable: DisposableRetention,
    pub sessions: SessionRetention,
    pub audit_log: AuditLogRetention,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            disposable: DisposableRetention {
                enabled: true,
                days: DEFAULT_DISPOSABLE_DAYS,
            },
            sessions: SessionRetention {
                enabled: false,
                archived_days: DEFAULT_ARCHIVED_DAYS,
                max_per_day: DEFAULT_MAX_PER_DAY,
            },
            audit_log: AuditLogRetention {
                enabled: false,
                days: 0,
            },
        }
    }
}

impl RetentionConfig {
    /// Sanitized summary for `hans doctor` / `hans prune` (no secrets).
    pub fn summary_json(&self) -> Value {
        serde_json::json!({
            "disposable": {"enabled": self.disposable.enabled, "days": self.disposable.days},
            "sessions": {
                "enabled": self.sessions.enabled,
                "archivedDays": self.sessions.archived_days,
                "maxPerDay": self.sessions.max_per_day,
            },
            "auditLog": {"enabled": self.audit_log.enabled, "days": self.audit_log.days},
        })
    }
}

fn fail<T>(message: impl Into<String>) -> Result<T, String> {
    Err(message.into())
}

fn reject_unknown(object: &Map<String, Value>, allowed: &[&str], path: &str) -> Result<(), String> {
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return fail(format!("{path}.{key} is not a known key"));
        }
    }
    Ok(())
}

fn section<'a>(
    root: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a Map<String, Value>>, String> {
    match root.get(key) {
        None => Ok(None),
        Some(Value::Object(object)) => Ok(Some(object)),
        Some(_) => fail(format!("retention.{key} must be an object")),
    }
}

fn enabled_field(object: &Map<String, Value>, path: &str, default: bool) -> Result<bool, String> {
    match object.get("enabled") {
        None => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => fail(format!("{path}.enabled must be a boolean")),
    }
}

fn integer_field(
    object: &Map<String, Value>,
    key: &str,
    path: &str,
    default: i64,
) -> Result<i64, String> {
    match object.get(key) {
        None => Ok(default),
        Some(Value::Number(number)) => number
            .as_i64()
            .ok_or_else(|| format!("{path}.{key} must be an integer")),
        Some(_) => fail(format!("{path}.{key} must be an integer")),
    }
}

fn bounded_days(value: i64, enabled: bool, path: &str) -> Result<u32, String> {
    let min = if enabled { 1 } else { 0 };
    if !(min..=MAX_RETENTION_DAYS).contains(&value) {
        if enabled {
            return fail(format!(
                "{path} must be between 1 and {MAX_RETENTION_DAYS} when enabled (0 is only allowed when disabled)"
            ));
        }
        return fail(format!("{path} must be between 0 and {MAX_RETENTION_DAYS}"));
    }
    Ok(value as u32)
}

fn bounded_max_per_day(value: i64, enabled: bool, path: &str) -> Result<u32, String> {
    let min = if enabled { 1 } else { 0 };
    if !(min..=MAX_RETENTION_PER_DAY).contains(&value) {
        if enabled {
            return fail(format!(
                "{path} must be between 1 and {MAX_RETENTION_PER_DAY} when enabled"
            ));
        }
        return fail(format!(
            "{path} must be between 0 and {MAX_RETENTION_PER_DAY}"
        ));
    }
    Ok(value as u32)
}

/// Strict `retention` block parser wired into `validate_config`.
pub fn parse_config(root: &Value) -> Result<RetentionConfig, String> {
    let Some(value) = root.get("retention") else {
        return Ok(RetentionConfig::default());
    };
    let object = value
        .as_object()
        .ok_or_else(|| "retention must be an object".to_string())?;
    reject_unknown(object, &["disposable", "sessions", "auditLog"], "retention")?;

    let disposable_object = section(object, "disposable")?;
    let disposable_enabled = match disposable_object {
        Some(section) => enabled_field(section, "retention.disposable", true)?,
        None => true,
    };
    if let Some(section) = disposable_object {
        reject_unknown(section, &["enabled", "days"], "retention.disposable")?;
    }
    let disposable_days = bounded_days(
        match disposable_object {
            Some(section) => integer_field(
                section,
                "days",
                "retention.disposable",
                DEFAULT_DISPOSABLE_DAYS as i64,
            )?,
            None => DEFAULT_DISPOSABLE_DAYS as i64,
        },
        disposable_enabled,
        "retention.disposable.days",
    )?;

    let sessions_object = section(object, "sessions")?;
    let sessions_enabled = match sessions_object {
        Some(section) => enabled_field(section, "retention.sessions", false)?,
        None => false,
    };
    if let Some(section) = sessions_object {
        reject_unknown(
            section,
            &["enabled", "archivedDays", "maxPerDay"],
            "retention.sessions",
        )?;
    }
    let sessions_archived_days = bounded_days(
        match sessions_object {
            Some(section) => integer_field(
                section,
                "archivedDays",
                "retention.sessions",
                DEFAULT_ARCHIVED_DAYS as i64,
            )?,
            None => DEFAULT_ARCHIVED_DAYS as i64,
        },
        sessions_enabled,
        "retention.sessions.archivedDays",
    )?;
    let sessions_max_per_day = bounded_max_per_day(
        match sessions_object {
            Some(section) => integer_field(
                section,
                "maxPerDay",
                "retention.sessions",
                DEFAULT_MAX_PER_DAY as i64,
            )?,
            None => DEFAULT_MAX_PER_DAY as i64,
        },
        sessions_enabled,
        "retention.sessions.maxPerDay",
    )?;

    let audit_object = section(object, "auditLog")?;
    let audit_enabled = match audit_object {
        Some(section) => enabled_field(section, "retention.auditLog", false)?,
        None => false,
    };
    if let Some(section) = audit_object {
        reject_unknown(section, &["enabled", "days"], "retention.auditLog")?;
    }
    let audit_days = bounded_days(
        match audit_object {
            Some(section) => integer_field(section, "days", "retention.auditLog", 0)?,
            None => 0,
        },
        audit_enabled,
        "retention.auditLog.days",
    )?;

    Ok(RetentionConfig {
        disposable: DisposableRetention {
            enabled: disposable_enabled,
            days: disposable_days,
        },
        sessions: SessionRetention {
            enabled: sessions_enabled,
            archived_days: sessions_archived_days,
            max_per_day: sessions_max_per_day,
        },
        audit_log: AuditLogRetention {
            enabled: audit_enabled,
            days: audit_days,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn absent_block_uses_decision_d5_defaults() {
        let parsed = parse_config(&json!({})).unwrap();
        assert_eq!(parsed, RetentionConfig::default());
        assert!(parsed.disposable.enabled);
        assert_eq!(parsed.disposable.days, 14);
        assert!(!parsed.sessions.enabled);
        assert_eq!(parsed.sessions.archived_days, 90);
        assert_eq!(parsed.sessions.max_per_day, 10);
        assert!(!parsed.audit_log.enabled);
        assert_eq!(parsed.audit_log.days, 0);
    }

    #[test]
    fn explicit_valid_config_overrides_defaults() {
        let parsed = parse_config(&json!({
            "retention": {
                "disposable": {"enabled": false, "days": 0},
                "sessions": {"enabled": true, "archivedDays": 365, "maxPerDay": 3},
                "auditLog": {"enabled": true, "days": 30}
            }
        }))
        .unwrap();
        assert_eq!(
            parsed.disposable,
            DisposableRetention {
                enabled: false,
                days: 0
            }
        );
        assert_eq!(
            parsed.sessions,
            SessionRetention {
                enabled: true,
                archived_days: 365,
                max_per_day: 3
            }
        );
        assert_eq!(
            parsed.audit_log,
            AuditLogRetention {
                enabled: true,
                days: 30
            }
        );
    }

    #[test]
    fn strict_unknown_keys_are_rejected_at_every_level() {
        for value in [
            json!({"retention": {"unknown": true}}),
            json!({"retention": {"disposable": {"enabled": true, "unknown": 1}}}),
            json!({"retention": {"sessions": {"enabled": true, "maxPerDay": 1, "x": 2}}}),
            json!({"retention": {"auditLog": {"enabled": true, "days": 1, "extra": null}}}),
        ] {
            let error = parse_config(&value).unwrap_err();
            assert!(error.contains("not a known key"), "{error}");
        }
    }

    #[test]
    fn wrong_types_are_rejected() {
        for value in [
            json!({"retention": null}),
            json!({"retention": []}),
            json!({"retention": {"disposable": true}}),
            json!({"retention": {"disposable": {"enabled": "yes"}}}),
            json!({"retention": {"disposable": {"days": "14"}}}),
            json!({"retention": {"disposable": {"days": 14.5}}}),
            json!({"retention": {"sessions": {"enabled": 1}}}),
            json!({"retention": {"sessions": {"archivedDays": true}}}),
            json!({"retention": {"auditLog": {"days": null}}}),
        ] {
            assert!(parse_config(&value).is_err(), "{value}");
        }
    }

    #[test]
    fn ranges_and_zero_with_enabled_are_enforced() {
        for value in [
            json!({"retention": {"disposable": {"enabled": true, "days": 0}}}),
            json!({"retention": {"disposable": {"enabled": true, "days": 3651}}}),
            json!({"retention": {"disposable": {"enabled": false, "days": 3651}}}),
            json!({"retention": {"disposable": {"enabled": false, "days": -1}}}),
            json!({"retention": {"sessions": {"enabled": true, "archivedDays": 0}}}),
            json!({"retention": {"sessions": {"enabled": true, "archivedDays": 3651}}}),
            json!({"retention": {"sessions": {"enabled": false, "archivedDays": -1}}}),
            json!({"retention": {"sessions": {"enabled": true, "maxPerDay": 0}}}),
            json!({"retention": {"sessions": {"enabled": true, "maxPerDay": 1001}}}),
            json!({"retention": {"sessions": {"enabled": false, "maxPerDay": 1001}}}),
            json!({"retention": {"auditLog": {"enabled": true, "days": 0}}}),
            json!({"retention": {"auditLog": {"enabled": true, "days": 3651}}}),
            json!({"retention": {"auditLog": {"enabled": false, "days": -1}}}),
        ] {
            assert!(parse_config(&value).is_err(), "{value}");
        }
        assert!(parse_config(&json!({
            "retention": {"sessions": {"enabled": false, "archivedDays": 0, "maxPerDay": 0}}
        }))
        .is_ok());
        assert!(parse_config(&json!({
            "retention": {"disposable": {"enabled": false, "days": 3650}}
        }))
        .is_ok());
    }
}
