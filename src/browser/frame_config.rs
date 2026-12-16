//! Strict `browser` frame limits (#92), parsed in one place so
//! `config_browser.rs` stays reviewable. Unknown keys, wrong types and
//! out-of-range values are hard startup errors even when the browser is off.

use serde_json::Value;

pub const DEFAULT_TTL_SECONDS: u64 = 60;
pub const DEFAULT_MAX_BYTES: u64 = 256 * 1024;
pub const DEFAULT_MAX_WIDTH: u64 = 1280;
pub const DEFAULT_FPS: u64 = 5;
pub const DEFAULT_MAX_PER_SESSION: u64 = 32;
pub const DEFAULT_MAX_BYTES_PER_SESSION: u64 = 8 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameConfig {
    pub ttl_seconds: u64,
    pub max_bytes: usize,
    pub max_width: u32,
    pub fps: u32,
    pub max_per_session: usize,
    pub max_bytes_per_session: u64,
}

impl Default for FrameConfig {
    fn default() -> Self {
        Self {
            ttl_seconds: DEFAULT_TTL_SECONDS,
            max_bytes: DEFAULT_MAX_BYTES as usize,
            max_width: DEFAULT_MAX_WIDTH as u32,
            fps: DEFAULT_FPS as u32,
            max_per_session: DEFAULT_MAX_PER_SESSION as usize,
            max_bytes_per_session: DEFAULT_MAX_BYTES_PER_SESSION,
        }
    }
}

/// Parse the six flat `frame*` keys from the strict `browser` object.
pub fn parse(object: &serde_json::Map<String, Value>) -> Result<FrameConfig, String> {
    let mut config = FrameConfig::default();
    for (key, default, min, max) in [
        ("frameTtlSeconds", DEFAULT_TTL_SECONDS, 1, 86_400),
        ("frameMaxBytes", DEFAULT_MAX_BYTES, 1024, DEFAULT_MAX_BYTES),
        ("frameMaxWidth", DEFAULT_MAX_WIDTH, 64, DEFAULT_MAX_WIDTH),
        ("frameFps", DEFAULT_FPS, 1, 30),
        ("frameMaxPerSession", DEFAULT_MAX_PER_SESSION, 1, 512),
        (
            "frameMaxBytesPerSession",
            DEFAULT_MAX_BYTES_PER_SESSION,
            4096,
            64 * 1024 * 1024,
        ),
    ] {
        let value = match object.get(key) {
            None => default,
            Some(Value::Number(number)) => number
                .as_u64()
                .filter(|value| (min..=max).contains(value))
                .ok_or_else(|| {
                    format!("browser.{key} must be an integer between {min} and {max}")
                })?,
            Some(_) => return Err(format!("browser.{key} must be an integer")),
        };
        match key {
            "frameTtlSeconds" => config.ttl_seconds = value,
            "frameMaxBytes" => config.max_bytes = value as usize,
            "frameMaxWidth" => config.max_width = value as u32,
            "frameFps" => config.fps = value as u32,
            "frameMaxPerSession" => config.max_per_session = value as usize,
            "frameMaxBytesPerSession" => config.max_bytes_per_session = value,
            _ => unreachable!(),
        }
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn strict_bounds_and_defaults() {
        let object = serde_json::Map::new();
        assert_eq!(parse(&object).unwrap(), FrameConfig::default());
        let mut object = json!({
            "frameTtlSeconds": 120,
            "frameMaxBytes": 65536,
            "frameMaxWidth": 640,
            "frameFps": 2,
            "frameMaxPerSession": 8,
            "frameMaxBytesPerSession": 1048576
        })
        .as_object()
        .unwrap()
        .clone();
        let config = parse(&object).unwrap();
        assert_eq!(config.ttl_seconds, 120);
        assert_eq!(config.max_bytes, 65536);
        assert_eq!(config.max_width, 640);
        assert_eq!(config.fps, 2);
        assert_eq!(config.max_per_session, 8);
        assert_eq!(config.max_bytes_per_session, 1_048_576);
        for (key, bad) in [
            ("frameTtlSeconds", json!(0)),
            ("frameMaxBytes", json!(262145)),
            ("frameMaxWidth", json!(1281)),
            ("frameFps", json!(31)),
            ("frameMaxPerSession", json!(0)),
            ("frameMaxBytesPerSession", json!(1)),
            ("frameFps", json!("5")),
        ] {
            object.insert(key.to_string(), bad);
            assert!(parse(&object).is_err(), "must reject {key}");
        }
    }
}
