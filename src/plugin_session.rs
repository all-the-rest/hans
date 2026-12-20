//! Per-plugin session and turn views (`PluginSession`, `PluginTurn`).
//!
//! Split out of `plugins.rs` to stay under the reviewable-size target. The
//! public path is unchanged: `plugins.rs` re-exports both types.

use crate::db::{Session, Store};
use crate::plugins::{Capability, SessionPlugin};
use crate::sandbox::Sandbox;
use serde_json::Value;

/// Owner-bound view of a session handed to one plugin. The plugin name is
/// fixed here, so a plugin can only ever read or write its own state row.
pub struct PluginSession<'a> {
    pub store: &'a Store,
    pub session: &'a Session,
    pub username: &'a str,
    pub plugin: &'static dyn SessionPlugin,
}

impl<'a> PluginSession<'a> {
    pub fn new(
        store: &'a Store,
        session: &'a Session,
        username: &'a str,
        plugin: &'static dyn SessionPlugin,
    ) -> Self {
        Self {
            store,
            session,
            username,
            plugin,
        }
    }

    pub fn name(&self) -> &'static str {
        self.plugin.manifest().name
    }

    /// Capability check shared by every helper.
    pub fn require(&self, capability: Capability) -> Result<(), String> {
        if self.plugin.manifest().supports(capability) {
            Ok(())
        } else {
            Err(format!(
                "plugin '{}' does not declare the '{}' capability",
                self.name(),
                capability.as_str()
            ))
        }
    }

    /// State is sealed to the session owner, not to whoever is acting.
    fn owner(&self) -> &str {
        &self.session.username
    }

    pub fn load(&self) -> Result<Option<Value>, String> {
        self.require(Capability::SessionState)?;
        crate::plugin_state::load(self.store, self.name(), &self.session.id)
    }

    pub fn load_stamped(&self) -> Result<Option<(Value, i64)>, String> {
        self.require(Capability::SessionState)?;
        crate::plugin_state::load_stamped(self.store, self.name(), &self.session.id)
    }

    pub fn save(&self, value: &Value) -> Result<i64, String> {
        self.require(Capability::SessionState)?;
        crate::plugin_state::save(
            self.store,
            self.name(),
            &self.session.id,
            self.owner(),
            value,
        )
    }

    pub fn save_if_current(&self, value: &Value, expected_updated_at: i64) -> Result<bool, String> {
        self.require(Capability::SessionState)?;
        crate::plugin_state::save_if_current(
            self.store,
            self.name(),
            &self.session.id,
            self.owner(),
            value,
            expected_updated_at,
        )
    }

    pub fn clear(&self) -> Result<(), String> {
        self.require(Capability::SessionState)?;
        crate::plugin_state::clear(self.store, self.name(), &self.session.id)
    }

    pub fn audit(&self, action: &str) -> Result<(), String> {
        self.require(Capability::Audit)?;
        self.store
            .audit_best_effort(self.username, action, &self.session.id, None);
        Ok(())
    }
}

/// One after-turn invocation. Sandbox access and event emission go through
/// methods that check the matching capability.
pub struct PluginTurn<'a> {
    pub session: PluginSession<'a>,
    sandbox: &'a Sandbox,
    emit: &'a mut dyn FnMut(&Value) -> bool,
}

impl<'a> PluginTurn<'a> {
    pub(crate) fn new(
        session: PluginSession<'a>,
        sandbox: &'a Sandbox,
        emit: &'a mut dyn FnMut(&Value) -> bool,
    ) -> Self {
        Self {
            session,
            sandbox,
            emit,
        }
    }

    pub fn sandbox(&self) -> Result<&'a Sandbox, String> {
        self.session.require(Capability::SandboxExec)?;
        Ok(self.sandbox)
    }

    /// Emit one client event on the command/turn SSE stream. Returns `false`
    /// when the client is gone; a plugin should then stop early.
    pub fn emit(&mut self, event: &Value) -> bool {
        (self.emit)(event)
    }
}
