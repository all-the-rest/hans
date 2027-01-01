//! Versioned, fail-closed config snapshot (issue #97, Phase 1).
//!
//! `Config` is deliberately not `PartialEq`: the last accepted raw JSON is
//! kept beside it (in memory only) so a reload can name the changed top-level
//! keys without ever serializing a `Config` or a secret. A reload reads and
//! validates the whole file before it swaps anything; on any error the last
//! valid snapshot stays active and the outcome carries a fixed reason only.
//!
//! Classification is intentionally conservative: only `mcp`, `models` (#104),
//! `toolGates` and `users` (#131) are hot. Any other changed top-level key
//! means `RestartRequired`, and the snapshot is not swapped. A `users` reload
//! treats the file as the source of truth and replaces the live directory;
//! name-reuse protection then comes from the cookie's password-hash binding
//! and from create/rename refusing names with residual owner state.

use crate::config::{read_config_value, validate_config, Config, ConfigReadError};
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};

/// The last accepted configuration. Every field is immutable after
/// publication except `config.runtime_users`: that shared live handle is
/// updated in place by admin-API provisioning and `users` reloads, so a
/// reader holding an older snapshot sees current users but stale values for
/// everything else.
pub struct ConfigSnapshot {
    pub generation: u64,
    pub config: Arc<Config>,
    /// Raw JSON of the accepted file. Kept in memory for key diffing; never
    /// logged, audited, returned or persisted anywhere else.
    raw: Arc<Value>,
}

/// Fixed reasons only: no file content, path, key values or secrets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidReason {
    /// No config path, unreadable file, or a file that is not private (0600).
    Unavailable,
    /// JSON syntax error.
    Malformed,
    /// Syntactically valid JSON that failed full strict validation.
    Invalid,
}

impl InvalidReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "configuration file unavailable",
            Self::Malformed => "configuration file is not valid JSON",
            Self::Invalid => "configuration file failed validation",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReloadOutcome {
    Applied {
        generation: u64,
        changed_keys: Vec<String>,
    },
    RestartRequired {
        keys: Vec<String>,
    },
    Invalid {
        reason: InvalidReason,
    },
}

impl ReloadOutcome {
    /// Everything a response, audit row or event is allowed to carry:
    /// generation, top-level key names and a fixed outcome label. Keys are
    /// sanitized: arbitrary JSON keys can contain control characters, which
    /// must never reach a log line or an SSE frame.
    pub fn summary(&self, current_generation: u64) -> (u64, Vec<String>, &'static str) {
        let safe = |keys: &[String]| {
            let mut out: Vec<String> = keys.iter().take(32).map(|key| sanitize_key(key)).collect();
            if keys.len() > 32 {
                out.push("more".to_string());
            }
            out
        };
        match self {
            Self::Applied {
                generation,
                changed_keys,
            } => (*generation, safe(changed_keys), "applied"),
            Self::RestartRequired { keys } => (current_generation, safe(keys), "restart-required"),
            Self::Invalid { .. } => (current_generation, Vec::new(), "invalid"),
        }
    }

    pub fn detail(&self) -> &'static str {
        match self {
            Self::Applied { .. } => "configuration reloaded",
            Self::RestartRequired { .. } => "restart required for changed configuration keys",
            Self::Invalid { reason } => reason.as_str(),
        }
    }

    pub fn hot_keys(&self) -> &[String] {
        match self {
            Self::Applied { changed_keys, .. } => changed_keys,
            _ => &[],
        }
    }

    pub fn is_applied(&self) -> bool {
        matches!(self, Self::Applied { .. })
    }
}

pub struct ConfigStore {
    current: RwLock<Arc<ConfigSnapshot>>,
}

impl ConfigStore {
    /// Seed a store from the startup config. Prefer the exact document that
    /// produced `config` (`load_config` keeps it) so a file change between
    /// startup validation and store creation cannot desync the baseline;
    /// a second read is only a fallback for configs built by other callers.
    pub fn new(config: Arc<Config>) -> Self {
        let raw = config
            .raw_json
            .clone()
            .or_else(|| {
                config
                    .config_path
                    .as_deref()
                    .and_then(|path| read_config_value(path).ok())
            })
            .map(Arc::new);
        Self {
            current: RwLock::new(Arc::new(ConfigSnapshot {
                generation: 1,
                config,
                raw: raw.unwrap_or_else(|| Arc::new(Value::Null)),
            })),
        }
    }

    /// Explicit baseline for tests and for callers that already hold the raw
    /// document that produced `config`.
    pub fn with_raw(config: Arc<Config>, raw: Value) -> Self {
        Self {
            current: RwLock::new(Arc::new(ConfigSnapshot {
                generation: 1,
                config,
                raw: Arc::new(raw),
            })),
        }
    }

    pub fn current(&self) -> Arc<ConfigSnapshot> {
        self.current
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn config(&self) -> Arc<Config> {
        self.current().config.clone()
    }

    /// Checks that an admin write starts from the last accepted config.
    pub(crate) fn matches_raw(&self, raw: &Value) -> bool {
        self.current().raw.as_ref() == raw
    }

    pub fn generation(&self) -> u64 {
        self.current().generation
    }

    /// Record a config file written by another in-process admin path while
    /// `CONFIG_WRITE_LOCK` is already held. Only the diff baseline changes;
    /// generation, config and runtime state are untouched. Without this the
    /// next reload would report those in-process writes as external changes
    /// (and block hot reloads with a spurious restart-required).
    pub fn record_written(&self, raw: Value) {
        let current = self.current();
        let next = Arc::new(ConfigSnapshot {
            generation: current.generation,
            config: current.config.clone(),
            raw: Arc::new(raw.clone()),
        });
        let mut slot = self
            .current
            .write()
            .unwrap_or_else(|error| error.into_inner());
        *slot = next;
    }

    /// Re-read, parse and fully validate the operator file, then swap only
    /// when every changed top-level key is hot. Serialized against the other
    /// operator-config writers (provider keys, MCP admin) with the shared lock
    /// so no writer observes a half-applied file.
    pub fn reload(&self) -> ReloadOutcome {
        self.reload_with(|_, _| Ok(()))
    }

    /// Reload with a pre-publication hook: `apply` receives the fully
    /// validated new config and the changed top-level keys while the write
    /// lock is held, before the snapshot is swapped. Services reconcile
    /// runtime state first, so a step never observes a new config paired with
    /// old MCP/models/gate runtime. An error aborts the reload without a swap.
    pub fn reload_with<F: FnOnce(&Config, &[String]) -> Result<(), String>>(
        &self,
        apply: F,
    ) -> ReloadOutcome {
        let _guard = crate::admin_providers::config_write_guard();
        let current = self.current();
        let Some(path) = current.config.config_path.clone() else {
            return ReloadOutcome::Invalid {
                reason: InvalidReason::Unavailable,
            };
        };
        let raw = match read_config_value(&path) {
            Ok(raw) => raw,
            Err(ConfigReadError::Json) => {
                return ReloadOutcome::Invalid {
                    reason: InvalidReason::Malformed,
                }
            }
            Err(_) => {
                return ReloadOutcome::Invalid {
                    reason: InvalidReason::Unavailable,
                }
            }
        };
        let source = path.display().to_string();
        let mut config = match validate_config(&raw, &source) {
            Ok(config) => config,
            Err(_) => {
                return ReloadOutcome::Invalid {
                    reason: InvalidReason::Invalid,
                }
            }
        };
        config.config_path = Some(path);
        config.raw_json = Some(raw.clone());

        let changed_keys = changed_top_level_keys(current.raw.as_ref(), &raw);
        if changed_keys
            .iter()
            .any(|key| !matches!(key.as_str(), "mcp" | "models" | "toolGates" | "users"))
        {
            return ReloadOutcome::RestartRequired { keys: changed_keys };
        }
        if changed_keys.is_empty() {
            return ReloadOutcome::Applied {
                generation: current.generation,
                changed_keys,
            };
        }
        // Hold the write lock across the runtime reconcile and the swap: a
        // step that resolves its context meanwhile blocks on the read lock
        // and then observes the new config together with the new MCP/gate
        // runtime, never a mixed pair. Lock order is config -> mcp/gates,
        // matching the step path (snapshot cloned, then MCP resolved).
        let mut slot = self
            .current
            .write()
            .unwrap_or_else(|error| error.into_inner());
        if apply(&config, &changed_keys).is_err() {
            return ReloadOutcome::Invalid {
                reason: InvalidReason::Invalid,
            };
        }
        let next = Arc::new(ConfigSnapshot {
            generation: current.generation.saturating_add(1),
            config: Arc::new(config),
            raw: Arc::new(raw),
        });
        *slot = next.clone();
        drop(slot);
        ReloadOutcome::Applied {
            generation: next.generation,
            changed_keys,
        }
    }
}

/// Output-side key hygiene: keep readable identifiers, replace everything
/// else with `_` and cap length so no attacker-controlled newline or value
/// can be injected into audit/event/response text.
fn sanitize_key(key: &str) -> String {
    key.chars()
        .take(64)
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-' | '/' | ':') {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

fn changed_top_level_keys(before: &Value, after: &Value) -> Vec<String> {
    if before.is_null() {
        // No baseline was available at startup: demand a restart rather than
        // guessing which keys changed.
        return after
            .as_object()
            .map(|object| object.keys().cloned().collect())
            .unwrap_or_default();
    }
    let (Some(before), Some(after)) = (before.as_object(), after.as_object()) else {
        return Vec::new();
    };
    let mut keys: BTreeSet<&str> = BTreeSet::new();
    for (key, value) in before {
        if after.get(key) != Some(value) {
            keys.insert(key);
        }
    }
    for (key, value) in after {
        if before.get(key) != Some(value) {
            keys.insert(key);
        }
    }
    keys.into_iter().map(str::to_string).collect()
}

#[cfg(test)]
#[path = "config_store_tests.rs"]
mod tests;
