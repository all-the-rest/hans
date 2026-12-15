//! MCP server auth-object parsing, split out of `config.rs`
//! (ratchet file-size) without behaviour change.

use crate::config::{valid_header_name, McpAuthConfig};
use serde_json::{Map, Value};

pub(crate) fn parse_mcp_auth(name: &str, value: &Value) -> Result<McpAuthConfig, String> {
    let fail = |what: &str| format!("mcp server {name} auth {what}");
    let object = value.as_object().ok_or_else(|| fail("must be an object"))?;
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "kind" | "name" | "value"))
    {
        return Err(fail("has unknown keys"));
    }
    let kind = object
        .get("kind")
        .and_then(Value::as_str)
        .filter(|kind| matches!(*kind, "none" | "header" | "bearer"))
        .ok_or_else(|| fail("kind must be none, header or bearer"))?
        .to_string();
    let present = |key: &str| object.get(key).filter(|v| !v.is_null());
    let read_value = |object: &Map<String, Value>| -> Result<Option<String>, String> {
        match object.get("value").filter(|v| !v.is_null()) {
            None => Ok(None),
            Some(Value::String(v))
                if !v.is_empty() && v.len() <= 4096 && !v.chars().any(char::is_control) =>
            {
                Ok(Some(v.clone()))
            }
            Some(_) => Err(fail(
                "value must be a non-empty string of at most 4096 bytes",
            )),
        }
    };
    let (auth_name, auth_value) = match kind.as_str() {
        "none" => {
            if present("value").is_some() || present("name").is_some() {
                return Err(fail("none must not carry name or value"));
            }
            (None, None)
        }
        "bearer" => {
            if present("name").is_some() {
                return Err(fail("bearer must not carry a header name"));
            }
            match read_value(object)? {
                Some(value) => (None, Some(value)),
                None => return Err(fail("value is required")),
            }
        }
        _ => {
            let header_name = match present("name") {
                None => None,
                Some(Value::String(v)) if valid_header_name(v) => Some(v.clone()),
                Some(_) => return Err(fail("name must be a valid header name")),
            };
            match read_value(object)? {
                Some(value) => (header_name, Some(value)),
                None => return Err(fail("value is required")),
            }
        }
    };
    Ok(McpAuthConfig {
        kind,
        name: auth_name,
        value: auth_value,
    })
}
