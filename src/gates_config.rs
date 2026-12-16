//! Runtime-swappable `toolGates` config for `ConfigGate` (issue #97).
//! Kept in a child module so `gates.rs` stays under the repository size
//! ceiling; the fields are private to `crate::gates` and visible here.

use super::ConfigGate;
use crate::db::Store;
use crate::gates::ToolGatesConfig;
use std::sync::{Arc, RwLock};

impl ConfigGate {
    pub fn new(store: Arc<Store>, config: ToolGatesConfig) -> Self {
        Self {
            store,
            config: RwLock::new(config),
            timeout_override_ms: RwLock::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_timeout_ms(&self, ms: i64) {
        *self
            .timeout_override_ms
            .write()
            .unwrap_or_else(|error| error.into_inner()) = Some(ms);
    }

    pub(super) fn effective_timeout_ms(&self) -> i64 {
        self.timeout_override_ms
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .unwrap_or_else(|| {
                self.config
                    .read()
                    .unwrap_or_else(|error| error.into_inner())
                    .timeout_ms()
            })
    }

    pub fn config(&self) -> ToolGatesConfig {
        self.config
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    /// Install a newly validated `toolGates` section without restarting.
    pub fn set_config(&self, config: ToolGatesConfig) {
        *self
            .config
            .write()
            .unwrap_or_else(|error| error.into_inner()) = config;
    }
}
