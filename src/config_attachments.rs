//! Strict `attachments` config parser (#89).
//!
//! Session-bound client attachments are an in-memory control plane. The only
//! operator-tunable value is the idle TTL: `attachments.idleTtlSeconds`,
//! default 300, range 1..=3600. Unknown keys, wrong types and out-of-range
//! values are startup errors (same fail-closed conventions as other blocks).

use serde_json::Value;

pub const DEFAULT_IDLE_TTL_SECONDS: u64 = 300;
pub const MIN_IDLE_TTL_SECONDS: u64 = 1;
pub const MAX_IDLE_TTL_SECONDS: u64 = 3600;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentsConfig {
    pub idle_ttl_seconds: u64,
}

impl Default for AttachmentsConfig {
    fn default() -> Self {
        Self {
            idle_ttl_seconds: DEFAULT_IDLE_TTL_SECONDS,
        }
    }
}

impl AttachmentsConfig {
    pub fn idle_ttl_ms(&self) -> u64 {
        self.idle_ttl_seconds.saturating_mul(1000)
    }
}

pub fn parse_config(value: Option<&Value>) -> Result<AttachmentsConfig, String> {
    let mut config = AttachmentsConfig::default();
    let Some(value) = value else {
        return Ok(config);
    };
    let object = value
        .as_object()
        .ok_or_else(|| "attachments must be an object".to_string())?;
    for key in object.keys() {
        if key.as_str() != "idleTtlSeconds" {
            return Err(format!("attachments.{key} is not a known key"));
        }
    }
    if let Some(idle) = object.get("idleTtlSeconds") {
        let seconds = idle.as_i64().ok_or_else(|| {
            format!(
                "attachments.idleTtlSeconds must be an integer between {MIN_IDLE_TTL_SECONDS} and {MAX_IDLE_TTL_SECONDS}"
            )
        })?;
        if !(MIN_IDLE_TTL_SECONDS as i64..=MAX_IDLE_TTL_SECONDS as i64).contains(&seconds) {
            return Err(format!(
                "attachments.idleTtlSeconds must be an integer between {MIN_IDLE_TTL_SECONDS} and {MAX_IDLE_TTL_SECONDS}"
            ));
        }
        config.idle_ttl_seconds = seconds as u64;
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_and_bounds() {
        assert_eq!(parse_config(None).unwrap().idle_ttl_seconds, 300);
        assert_eq!(
            parse_config(Some(&json!({}))).unwrap().idle_ttl_seconds,
            300
        );
        assert_eq!(
            parse_config(Some(&json!({"idleTtlSeconds": 1})))
                .unwrap()
                .idle_ttl_ms(),
            1000
        );
        assert_eq!(
            parse_config(Some(&json!({"idleTtlSeconds": 3600})))
                .unwrap()
                .idle_ttl_seconds,
            3600
        );
    }

    #[test]
    fn strict_types_unknown_keys_and_range() {
        for value in [
            json!(null),
            json!([]),
            json!({"idleTtlSeconds": 0}),
            json!({"idleTtlSeconds": 3601}),
            json!({"idleTtlSeconds": -1}),
            json!({"idleTtlSeconds": 1.5}),
            json!({"idleTtlSeconds": "300"}),
            json!({"idleTtlSeconds": true}),
            json!({"idleTtlSeconds": 300, "extra": true}),
            json!({"enabled": true}),
        ] {
            assert!(parse_config(Some(&value)).is_err(), "must reject {value}");
        }
    }
}
