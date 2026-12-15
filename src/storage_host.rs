//! Psychoscript storage globals (issue #67): the shared dispatch behind
//! the automation `code` actions and the chat `code` tool.
//!
//! Automation-scoped names (`storage_get/set/delete/keys`) act on the
//! running automation's namespace — the automation id, never a
//! user-supplied parameter. In chat there is no automation context, so
//! they fail closed with a fixed error instead of silently falling back
//! to `global`. The explicit `storage_global_*` names act on the
//! reserved `global` namespace of the session/automation owner; no
//! username is ever accepted as an argument.
//!
//! Values are any JSON-serializable psychoscript values, stored as
//! compact JSON. `set` returns `true`, `get` returns the value or
//! `null`, `delete` returns whether the key existed, `keys` returns the
//! sorted key names. Every call is rate-limited by the caller in the
//! shared `tools:<username>` bucket before it reaches the store.

use crate::db::{now_ms, Store};
use crate::kv_store::{validate_key, StorageConfig, GLOBAL_NAMESPACE};
use crate::ratelimit::RateLimiter;
use psychoscript::{Failure, HostResult, HostValue};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub const AUTOMATION_STORAGE_GLOBALS: &[&str] = &[
    "storage_get",
    "storage_set",
    "storage_delete",
    "storage_keys",
];
pub const GLOBAL_STORAGE_GLOBALS: &[&str] = &[
    "storage_global_get",
    "storage_global_set",
    "storage_global_delete",
    "storage_global_keys",
];

pub fn is_automation_storage_name(name: &str) -> bool {
    AUTOMATION_STORAGE_GLOBALS.contains(&name)
}

pub fn is_global_storage_name(name: &str) -> bool {
    GLOBAL_STORAGE_GLOBALS.contains(&name)
}

pub fn is_storage_name(name: &str) -> bool {
    is_automation_storage_name(name) || is_global_storage_name(name)
}

/// A dispatch failure keeps its psychoscript kind (`TypeError` for
/// arity/type problems, `ToolError` for disabled/limit/store errors).
/// Messages never contain stored values.
#[derive(Debug)]
pub struct StorageFailure {
    pub kind: &'static str,
    pub message: String,
}

impl StorageFailure {
    fn type_error(message: impl Into<String>) -> Self {
        Self {
            kind: "TypeError",
            message: message.into(),
        }
    }
    fn tool_error(message: impl Into<String>) -> Self {
        Self {
            kind: "ToolError",
            message: message.into(),
        }
    }
    pub fn to_host_value(&self) -> HostValue {
        HostValue::from(Failure::new(self.kind, self.message.clone()))
    }
}

type DispatchResult = Result<Value, StorageFailure>;

fn key_argument(name: &str, args: &[Value]) -> Result<String, StorageFailure> {
    if args.len() != 1 {
        return Err(StorageFailure::type_error(format!(
            "{name} expects exactly one key argument"
        )));
    }
    let key = args[0]
        .as_str()
        .ok_or_else(|| StorageFailure::type_error(format!("{name} key must be a string")))?;
    validate_key(key).map_err(StorageFailure::type_error)?;
    Ok(key.to_string())
}

/// Core dispatch over already-converted JSON arguments. `automation_id`
/// is the running automation's id (automation `code` only); the owner
/// username always comes from the session/automation context.
pub fn dispatch(
    store: &Store,
    config: &StorageConfig,
    username: &str,
    automation_id: Option<&str>,
    name: &str,
    args: &[Value],
) -> DispatchResult {
    let global = match name {
        "storage_global_get"
        | "storage_global_set"
        | "storage_global_delete"
        | "storage_global_keys" => true,
        "storage_get" | "storage_set" | "storage_delete" | "storage_keys" => false,
        _ => return Err(StorageFailure::type_error("unknown storage function")),
    };
    if !config.enabled {
        return Err(StorageFailure::tool_error("storage is disabled"));
    }
    let namespace = if global {
        GLOBAL_NAMESPACE
    } else {
        match automation_id {
            Some(id) if crate::kv_store::valid_namespace(id) && id != GLOBAL_NAMESPACE => id,
            Some(_) => {
                return Err(StorageFailure::tool_error("invalid automation namespace"));
            }
            None => {
                return Err(StorageFailure::tool_error(format!(
                    "{name} requires an automation context"
                )));
            }
        }
    };
    let store_err = |message: String| StorageFailure::tool_error(message);
    match name {
        "storage_get" | "storage_global_get" => {
            let key = key_argument(name, args)?;
            match store.kv_get(username, namespace, &key).map_err(store_err)? {
                Some(value) => Ok(value),
                None => Ok(Value::Null),
            }
        }
        "storage_set" | "storage_global_set" => {
            if args.len() != 2 {
                return Err(StorageFailure::type_error(format!(
                    "{name} expects exactly a key and a value argument"
                )));
            }
            let key = args[0]
                .as_str()
                .ok_or_else(|| StorageFailure::type_error(format!("{name} key must be a string")))?
                .to_string();
            validate_key(&key).map_err(StorageFailure::type_error)?;
            store
                .kv_set(username, namespace, &key, &args[1], config)
                .map_err(store_err)?;
            Ok(json!(true))
        }
        "storage_delete" | "storage_global_delete" => {
            let key = key_argument(name, args)?;
            let existed = store
                .kv_delete(username, namespace, &key)
                .map_err(store_err)?;
            Ok(json!(existed))
        }
        "storage_keys" | "storage_global_keys" => {
            if !args.is_empty() {
                return Err(StorageFailure::type_error(format!(
                    "{name} expects no arguments"
                )));
            }
            let keys = store.kv_keys(username, namespace).map_err(store_err)?;
            Ok(json!(keys))
        }
        _ => Err(StorageFailure::type_error("unknown storage function")),
    }
}

/// Automation-context call: rate-limited in the automation runtime's
/// `tools:<username>` bucket, then dispatched against the automation's
/// own namespace (or `global` for the explicit names).
pub struct AutomationStorageContext {
    pub store: Arc<Store>,
    pub username: String,
    pub automation_id: String,
    pub config: StorageConfig,
    pub limiter: Arc<RateLimiter>,
    pub tool_calls_per_minute: u32,
    pub cancel: Arc<AtomicBool>,
}

pub fn automation_storage_call(
    context: &AutomationStorageContext,
    name: &str,
    args: Vec<HostValue>,
) -> HostResult {
    if context.cancel.load(Ordering::Relaxed) {
        return Err(HostValue::from(Failure::new("AbortError", "run aborted")));
    }
    if !context.config.enabled {
        return Err(HostValue::from(Failure::new(
            "ToolError",
            "storage is disabled",
        )));
    }
    if !is_storage_name(name) {
        return Err(HostValue::from(Failure::new(
            "TypeError",
            "unknown storage function",
        )));
    }
    context
        .limiter
        .check(
            &format!("tools:{}", context.username),
            context.tool_calls_per_minute,
            60_000,
            now_ms().max(0) as u64,
        )
        .map_err(|retry| {
            HostValue::from(Failure::new(
                "ToolError",
                format!("tool rate limit exceeded; retry in {retry} ms"),
            ))
        })?;
    let values: Vec<Value> = args
        .iter()
        .map(|value| value.to_json().unwrap_or(Value::Null))
        .collect();
    match dispatch(
        &context.store,
        &context.config,
        &context.username,
        Some(&context.automation_id),
        name,
        &values,
    ) {
        Ok(value) => Ok(HostValue::from_json(&value)),
        Err(failure) => Err(failure.to_host_value()),
    }
}

/// Chat `code`-tool hook: owner from the session, no automation context.
/// Automation-scoped names fail closed; the global names work against
/// the session owner's `global` namespace. The agent supplies the rate
/// limiter (shared `tools:<username>` bucket) and the `code`-tool
/// availability check.
/// Caller-supplied rate check (the agent's shared `tools:<username>` hook).
pub type RateCheck = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

#[allow(clippy::too_many_arguments)]
pub fn chat_hook(
    store: Arc<Store>,
    config: StorageConfig,
    username: String,
    code_allowed: bool,
    agent_id: &'static str,
    rate_limit: RateCheck,
) -> crate::codemode::StorageHook {
    Arc::new(
        move |name: &str, args: Vec<Value>| -> Result<Value, String> {
            rate_limit(name)?;
            if !code_allowed {
                return Err(format!(
                    "tool 'code' is not available to the {agent_id} agent"
                ));
            }
            dispatch(&store, &config, &username, None, name, &args)
                .map_err(|failure| failure.message)
        },
    )
}
