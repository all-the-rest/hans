//! Per-plugin session, command and turn views (`PluginSession`,
//! `PluginCommand`, `PluginTurn`).
//!
//! Split out of `plugins.rs` to stay under the reviewable-size target. The
//! public path is unchanged: `plugins.rs` re-exports the types.
//!
//! Every view is owner-bound and capability-checked: a plugin only sees its
//! own state row, and the store/sandbox handles behind the hooks are handed
//! out only through accessors whose caller checked the declared capability.

use crate::db::{NewMessage, Session, Store};
use crate::plugins::{Capability, SessionPlugin};
use crate::sandbox::Sandbox;
use serde_json::{json, Value};
use std::sync::Arc;

/// Owner-bound view of a session handed to one plugin. The plugin name is
/// fixed here, so a plugin can only ever read or write its own state row.
/// The actor is always the session owner, never a caller-supplied name.
pub struct PluginSession<'a> {
    store: &'a Arc<Store>,
    session: &'a Session,
    plugin: &'a dyn SessionPlugin,
}

impl<'a> PluginSession<'a> {
    pub fn new(store: &'a Arc<Store>, session: &'a Session, plugin: &'a dyn SessionPlugin) -> Self {
        Self {
            store,
            session,
            plugin,
        }
    }

    pub fn name(&self) -> &str {
        &self.plugin.manifest().name
    }

    pub fn session(&self) -> &Session {
        self.session
    }

    /// The authenticated actor: derived from the session, so a plugin can
    /// never act as another user.
    pub fn username(&self) -> &str {
        &self.session.username
    }

    pub fn plugin(&self) -> &'a dyn SessionPlugin {
        self.plugin
    }

    pub(crate) fn store(&self) -> &'a Arc<Store> {
        self.store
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
            self.username(),
            value,
        )
    }

    pub fn save_if_current(&self, value: &Value, expected_updated_at: i64) -> Result<bool, String> {
        self.require(Capability::SessionState)?;
        crate::plugin_state::save_if_current(
            self.store,
            self.name(),
            &self.session.id,
            self.username(),
            value,
            expected_updated_at,
        )
        .map(|stamp| stamp.is_some())
    }

    pub fn clear(&self) -> Result<(), String> {
        self.require(Capability::SessionState)?;
        crate::plugin_state::clear(self.store, self.name(), &self.session.id)
    }

    pub fn audit(&self, action: &str) -> Result<(), String> {
        self.require(Capability::Audit)?;
        self.store.audit_best_effort(
            self.username(),
            &namespaced_audit(self.name(), action),
            &self.session.id,
            None,
        );
        Ok(())
    }
}

/// Audit rows are namespaced and bounded: a plugin can never write a row that
/// looks like a core action, and a huge action cannot bloat the log.
pub(crate) fn namespaced_audit(plugin: &str, action: &str) -> String {
    let clean: String = action
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    let clean = clean.trim_matches('_');
    if clean.is_empty() {
        format!("plugin.{plugin}")
    } else {
        format!("plugin.{plugin}.{clean}")
    }
}

/// Write a note row into the transcript and stream it to the client. Shared by
/// core commands, plugin notes and turn-hook error notes.
pub fn emit_note(
    store: &Store,
    session: &Session,
    username: &str,
    text: &str,
    emit: &mut dyn FnMut(&Value) -> bool,
) -> Result<(), String> {
    let message = store.add_message(
        &session.id,
        username,
        NewMessage {
            role: "note",
            content: text,
            ..Default::default()
        },
    )?;
    if !emit(&json!({"type": "note", "message": message})) {
        return Err("client disconnected".to_string());
    }
    Ok(())
}

/// Keep plugin-provided text (a note, a log line, an error detail) to one
/// bounded, printable line: control characters become spaces and the length
/// is capped. Server logs and transcript notes use the same rule so a plugin
/// can never smuggle prompt or state content as raw control output.
pub(crate) fn sanitize_note(text: &str) -> String {
    let clean: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(300)
        .collect();
    clean.trim().to_string()
}

/// A plugin frame stays inside the plugin's own type namespace: `type` is
/// exactly the plugin name or starts with `<name>.`. A reserved core type is
/// only accepted as the plugin's own name (the goal plugin), and that frame is
/// passed through byte-identical; a namespaced subframe gets `plugin` injected.
pub(crate) fn plugin_frame(plugin: &str, frame: &Value) -> Result<Value, String> {
    let object = frame
        .as_object()
        .ok_or_else(|| "hans.emit expects an object frame".to_string())?;
    let kind = object
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| "hans.emit frame needs a string type".to_string())?;
    let own = kind == plugin;
    let namespaced = kind
        .strip_prefix(plugin)
        .is_some_and(|rest| rest.starts_with('.'));
    if !own && !namespaced {
        return Err(format!(
            "plugin frame type '{kind}' must be '{plugin}' or start with '{plugin}.'"
        ));
    }
    if crate::plugins::is_reserved_frame_type(kind) && !own {
        return Err(format!(
            "plugin frame type '{kind}' is reserved for the core"
        ));
    }
    if own {
        return Ok(frame.clone());
    }
    let mut tagged = object.clone();
    tagged.insert("plugin".to_string(), Value::String(plugin.to_string()));
    Ok(Value::Object(tagged))
}

/// One command invocation, narrowed to what the declared capabilities allow.
/// It deliberately carries no automation runtime and no raw `CommandContext`.
pub struct PluginCommand<'a> {
    session: PluginSession<'a>,
    sandbox: &'a Arc<Sandbox>,
    queue_max_depth: u32,
    emit: &'a mut dyn FnMut(&Value) -> bool,
}

impl<'a> PluginCommand<'a> {
    pub(crate) fn new(
        session: PluginSession<'a>,
        sandbox: &'a Arc<Sandbox>,
        queue_max_depth: u32,
        emit: &'a mut dyn FnMut(&Value) -> bool,
    ) -> Self {
        Self {
            session,
            sandbox,
            queue_max_depth,
            emit,
        }
    }

    pub(crate) fn queue_max_depth(&self) -> u32 {
        self.queue_max_depth
    }

    pub fn session(&self) -> &PluginSession<'a> {
        &self.session
    }

    pub fn require(&self, capability: Capability) -> Result<(), String> {
        self.session.require(capability)
    }

    pub(crate) fn store(&self) -> &'a Arc<Store> {
        self.session.store()
    }

    pub fn sandbox(&self) -> Result<&'a Sandbox, String> {
        self.require(Capability::SandboxExec)?;
        Ok(self.sandbox.as_ref())
    }

    /// The shared sandbox, for a plugin runtime that must keep it in a
    /// `'static` host function after this command view is gone.
    pub(crate) fn sandbox_arc(&self) -> Result<&'a Arc<Sandbox>, String> {
        self.require(Capability::SandboxExec)?;
        Ok(self.sandbox)
    }

    pub(crate) fn raw_emit(&mut self, event: &Value) -> bool {
        (self.emit)(event)
    }

    /// One client event in the plugin's own type namespace. Returns `false`
    /// when the client is gone; an invalid frame or a missing `Emit`
    /// capability is an error.
    pub fn emit(&mut self, event: &Value) -> Result<bool, String> {
        self.require(Capability::Emit)?;
        let wrapped = plugin_frame(self.session.name(), event)?;
        Ok(self.raw_emit(&wrapped))
    }
}

/// One after-turn invocation. Sandbox access, prompt enqueueing and event
/// emission go through methods that check the matching capability.
pub struct PluginTurn<'a> {
    session: PluginSession<'a>,
    sandbox: &'a Arc<Sandbox>,
    emit: &'a mut dyn FnMut(&Value) -> bool,
    queue_max_depth: u32,
    /// The turn's cancellation token, passed to sandbox commands so a
    /// cancelled turn also stops a running `hans.exec`.
    cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl<'a> PluginTurn<'a> {
    pub(crate) fn new(
        session: PluginSession<'a>,
        sandbox: &'a Arc<Sandbox>,
        emit: &'a mut dyn FnMut(&Value) -> bool,
        queue_max_depth: u32,
    ) -> Self {
        Self {
            session,
            sandbox,
            emit,
            queue_max_depth,
            cancel: None,
        }
    }

    pub(crate) fn with_cancel(
        mut self,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Self {
        self.cancel = cancel;
        self
    }

    pub fn session(&self) -> &PluginSession<'a> {
        &self.session
    }

    pub fn sandbox(&self) -> Result<&'a Sandbox, String> {
        self.session.require(Capability::SandboxExec)?;
        Ok(self.sandbox.as_ref())
    }

    /// The shared sandbox, for a plugin runtime that must keep it in a
    /// `'static` host function after this turn view is gone.
    pub(crate) fn sandbox_arc(&self) -> Result<&'a Arc<Sandbox>, String> {
        self.session.require(Capability::SandboxExec)?;
        Ok(self.sandbox)
    }

    pub(crate) fn cancel(&self) -> Option<Arc<std::sync::atomic::AtomicBool>> {
        self.cancel.clone()
    }

    pub(crate) fn raw_emit(&mut self, event: &Value) -> bool {
        (self.emit)(event)
    }

    /// Emit one client event on the command/turn SSE stream, inside the
    /// plugin's own type namespace. Returns `false` when the client is gone;
    /// a plugin should then stop early. A missing `Emit` capability is an
    /// error, matching the psychoscript bindings.
    pub fn emit(&mut self, event: &Value) -> Result<bool, String> {
        self.session.require(Capability::Emit)?;
        let wrapped = plugin_frame(self.session.name(), event)?;
        Ok(self.raw_emit(&wrapped))
    }

    pub(crate) fn queue_max_depth(&self) -> u32 {
        self.queue_max_depth
    }

    /// Queue a synthetic owner prompt in this session's normal queue, exactly
    /// like a user message sent while the session is busy. Returns its id.
    pub fn enqueue_prompt(&mut self, text: &str) -> Result<String, String> {
        self.session.require(Capability::TurnHook)?;
        enqueue_prompt(
            self.session.store(),
            self.session.username(),
            &self.session.session().id,
            text,
            self.queue_max_depth,
        )
    }
}

/// Owner-scoped queue enqueue shared by the turn view and `hans.enqueue`.
pub(crate) fn enqueue_prompt(
    store: &Store,
    username: &str,
    session_id: &str,
    text: &str,
    max_depth: u32,
) -> Result<String, String> {
    let (entry, _) = store
        .enqueue_queue(username, session_id, text, None, max_depth)
        .map_err(|error| error.to_string())?;
    Ok(entry.id)
}
