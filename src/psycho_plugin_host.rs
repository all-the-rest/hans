//! Host globals for one psychoscript plugin invocation (#143).
//!
//! Only the functions of the capabilities in the plugin's manifest are
//! installed. Everything else is genuinely absent: `hans.exec` is
//! `undefined`, not a function that refuses. Each function is bound to the
//! invocation's owner and session; none of them can reach another owner's
//! state or widen the sandbox.

use crate::db::{Session, Store};
use crate::plugin_session::{
    namespaced_audit, plugin_frame, PluginCommand, PluginSession, PluginTurn,
};
use crate::plugins::{Capability, PluginManifest};
use crate::sandbox::{ExecOptions, Sandbox};
use psychoscript::{Failure, HostFunction, HostResult, HostValue};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

pub(crate) struct Bindings {
    plugin: String,
    capabilities: Vec<Capability>,
    store: Arc<Store>,
    session: Session,
    sandbox: Option<Arc<Sandbox>>,
    events: Option<Arc<Mutex<Vec<Value>>>>,
    /// Set only in a turn hook: the queue depth cap for `hans.enqueue`.
    queue_max_depth: Option<u32>,
}

pub(crate) fn session_facts(session: &Session) -> Value {
    json!({"id": session.id, "agent": session.agent})
}

impl Bindings {
    pub(crate) fn from_session(session: &PluginSession<'_>, manifest: &PluginManifest) -> Self {
        Self {
            plugin: manifest.name.clone(),
            capabilities: manifest.capabilities.clone(),
            store: Arc::clone(session.store()),
            session: session.session().clone(),
            sandbox: None,
            events: None,
            queue_max_depth: None,
        }
    }

    pub(crate) fn from_turn(turn: &PluginTurn<'_>, manifest: &PluginManifest) -> Self {
        Self {
            plugin: manifest.name.clone(),
            capabilities: manifest.capabilities.clone(),
            store: Arc::clone(turn.session().store()),
            session: turn.session().session().clone(),
            sandbox: manifest
                .supports(Capability::SandboxExec)
                .then(|| Arc::clone(turn.sandbox_arc())),
            events: manifest
                .supports(Capability::Emit)
                .then(|| Arc::new(Mutex::new(Vec::new()))),
            queue_max_depth: Some(turn.queue_max_depth()),
        }
    }

    pub(crate) fn from_command(
        view: &PluginCommand<'_>,
        manifest: &PluginManifest,
    ) -> Result<Self, String> {
        let sandbox = if manifest.supports(Capability::SandboxExec) {
            Some(Arc::clone(view.sandbox_arc()?))
        } else {
            None
        };
        Ok(Self {
            plugin: manifest.name.clone(),
            capabilities: manifest.capabilities.clone(),
            store: Arc::clone(view.store()),
            session: view.session().session().clone(),
            sandbox,
            events: manifest
                .supports(Capability::Emit)
                .then(|| Arc::new(Mutex::new(Vec::new()))),
            queue_max_depth: None,
        })
    }

    /// Buffered client events, in call order. Frames from `hans.emit` are
    /// already namespaced; note events are the host's own.
    pub(crate) fn take_events(&self) -> Vec<Value> {
        self.events
            .as_ref()
            .map(|events| std::mem::take(&mut *lock(events)))
            .unwrap_or_default()
    }

    pub(crate) fn globals(&self) -> Vec<(String, HostValue)> {
        let mut hans: Vec<(String, HostValue)> = vec![(
            "session".to_string(),
            HostValue::from_json(&session_facts(&self.session)),
        )];
        if self.capabilities.contains(&Capability::SessionState) {
            hans.push(("state".to_string(), self.state_object()));
        }
        if self.capabilities.contains(&Capability::Emit) {
            hans.push(("note".to_string(), self.note_function()));
            hans.push(("emit".to_string(), self.emit_function()));
        }
        if self.capabilities.contains(&Capability::Audit) {
            hans.push(("audit".to_string(), self.audit_function()));
        }
        if self.capabilities.contains(&Capability::SandboxExec) && self.sandbox.is_some() {
            hans.push(("exec".to_string(), self.exec_function()));
        }
        if self.queue_max_depth.is_some() {
            hans.push(("enqueue".to_string(), self.enqueue_function()));
        }
        vec![("hans".to_string(), HostValue::object(hans))]
    }

    fn state_object(&self) -> HostValue {
        let store = Arc::clone(&self.store);
        let plugin = self.plugin.clone();
        let session = self.session.id.clone();
        let load = HostFunction::new(move |args, _| state_load(&store, &plugin, &session, args));

        let store = Arc::clone(&self.store);
        let plugin = self.plugin.clone();
        let session = self.session.id.clone();
        let owner = self.session.username.clone();
        let save =
            HostFunction::new(move |args, _| state_save(&store, &plugin, &session, &owner, args));

        let store = Arc::clone(&self.store);
        let plugin = self.plugin.clone();
        let session = self.session.id.clone();
        let clear = HostFunction::new(move |args, _| state_clear(&store, &plugin, &session, args));

        HostValue::object([
            ("load", HostValue::from(load)),
            ("save", HostValue::from(save)),
            ("clear", HostValue::from(clear)),
        ])
    }

    fn note_function(&self) -> HostValue {
        let store = Arc::clone(&self.store);
        let session = self.session.clone();
        let owner = self.session.username.clone();
        let events = self.events.clone();
        HostValue::from(HostFunction::new(move |args, _| {
            note(&store, &session, &owner, events.as_ref(), args)
        }))
    }

    fn emit_function(&self) -> HostValue {
        let plugin = self.plugin.clone();
        let events = self.events.clone();
        HostValue::from(HostFunction::new(move |args, _| {
            emit(&plugin, events.as_ref(), args)
        }))
    }

    fn audit_function(&self) -> HostValue {
        let store = Arc::clone(&self.store);
        let plugin = self.plugin.clone();
        let session = self.session.id.clone();
        let owner = self.session.username.clone();
        HostValue::from(HostFunction::new(move |args, _| {
            audit(&store, &plugin, &session, &owner, args)
        }))
    }

    fn exec_function(&self) -> HostValue {
        let sandbox = self.sandbox.clone();
        let owner = self.session.username.clone();
        HostValue::from(HostFunction::new(move |args, _| {
            exec(sandbox.as_ref(), &owner, args)
        }))
    }

    fn enqueue_function(&self) -> HostValue {
        let store = Arc::clone(&self.store);
        let owner = self.session.username.clone();
        let session = self.session.id.clone();
        let max_depth = self.queue_max_depth.unwrap_or(1);
        HostValue::from(HostFunction::new(move |args, _| {
            enqueue(&store, &owner, &session, max_depth, args)
        }))
    }
}

fn lock(events: &Arc<Mutex<Vec<Value>>>) -> std::sync::MutexGuard<'_, Vec<Value>> {
    events.lock().unwrap_or_else(|error| error.into_inner())
}

fn failure(kind: &str, message: impl Into<String>) -> HostValue {
    HostValue::from(Failure::new(kind, message.into()))
}

fn type_error(message: impl Into<String>) -> HostValue {
    failure("TypeError", message)
}

fn plugin_error(message: impl Into<String>) -> HostValue {
    failure("PluginError", message)
}

fn no_args(args: &[HostValue], name: &str) -> HostResult {
    if args.is_empty() {
        Ok(HostValue::Undefined)
    } else {
        Err(type_error(format!("{name} takes no arguments")))
    }
}

fn one(args: Vec<HostValue>, name: &str) -> Result<HostValue, HostValue> {
    if args.len() != 1 {
        return Err(type_error(format!("{name} takes exactly one argument")));
    }
    args.into_iter()
        .next()
        .ok_or_else(|| type_error(format!("{name} takes exactly one argument")))
}

fn json_arg(args: Vec<HostValue>, name: &str) -> Result<Value, HostValue> {
    one(args, name)?
        .to_json()
        .ok_or_else(|| type_error(format!("{name} expects a JSON value")))
}

fn string_arg(args: Vec<HostValue>, name: &str) -> Result<String, HostValue> {
    match one(args, name)? {
        HostValue::String(text) => Ok(text.to_string_lossy().into_owned()),
        _ => Err(type_error(format!("{name} expects a string"))),
    }
}

fn state_load(store: &Arc<Store>, plugin: &str, session: &str, args: Vec<HostValue>) -> HostResult {
    no_args(&args, "hans.state.load")?;
    match crate::plugin_state::load(store, plugin, session) {
        Ok(Some(value)) => Ok(HostValue::from_json(&value)),
        Ok(None) => Ok(HostValue::Null),
        Err(error) => Err(plugin_error(error)),
    }
}

fn state_save(
    store: &Arc<Store>,
    plugin: &str,
    session: &str,
    owner: &str,
    args: Vec<HostValue>,
) -> HostResult {
    let value = json_arg(args, "hans.state.save")?;
    let stamp =
        crate::plugin_state::save(store, plugin, session, owner, &value).map_err(plugin_error)?;
    Ok(HostValue::Number(stamp as f64))
}

fn state_clear(
    store: &Arc<Store>,
    plugin: &str,
    session: &str,
    args: Vec<HostValue>,
) -> HostResult {
    no_args(&args, "hans.state.clear")?;
    crate::plugin_state::clear(store, plugin, session).map_err(plugin_error)?;
    Ok(HostValue::Undefined)
}

fn note(
    store: &Arc<Store>,
    session: &Session,
    owner: &str,
    events: Option<&Arc<Mutex<Vec<Value>>>>,
    args: Vec<HostValue>,
) -> HostResult {
    let text = string_arg(args, "hans.note")?;
    let mut sink = |event: &Value| {
        if let Some(events) = events {
            lock(events).push(event.clone());
        }
        true
    };
    crate::goals::emit_note(store, session, owner, &text, &mut sink).map_err(plugin_error)?;
    Ok(HostValue::Undefined)
}

fn emit(plugin: &str, events: Option<&Arc<Mutex<Vec<Value>>>>, args: Vec<HostValue>) -> HostResult {
    let frame = json_arg(args, "hans.emit")?;
    if !frame.is_object() {
        return Err(type_error("hans.emit expects an object frame"));
    }
    let Some(events) = events else {
        return Err(plugin_error("hans.emit is not available in this entry"));
    };
    lock(events).push(plugin_frame(plugin, &frame));
    Ok(HostValue::Undefined)
}

fn audit(
    store: &Arc<Store>,
    plugin: &str,
    session: &str,
    owner: &str,
    args: Vec<HostValue>,
) -> HostResult {
    let action = string_arg(args, "hans.audit")?;
    store.audit_best_effort(owner, &namespaced_audit(plugin, &action), session, None);
    Ok(HostValue::Undefined)
}

fn exec(sandbox: Option<&Arc<Sandbox>>, owner: &str, args: Vec<HostValue>) -> HostResult {
    let command = string_arg(args, "hans.exec")?;
    let Some(sandbox) = sandbox else {
        return Err(plugin_error("hans.exec is not available in this entry"));
    };
    let result = sandbox
        .exec(owner, &command, ExecOptions::default())
        .map_err(plugin_error)?;
    Ok(HostValue::from_json(&json!({
        "code": result.code,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "truncated": result.truncated,
    })))
}

fn enqueue(
    store: &Arc<Store>,
    owner: &str,
    session: &str,
    max_depth: u32,
    args: Vec<HostValue>,
) -> HostResult {
    let text = string_arg(args, "hans.enqueue")?;
    if text.trim().is_empty() {
        return Err(type_error("hans.enqueue expects a non-empty prompt"));
    }
    let id = crate::plugin_session::enqueue_prompt(store, owner, session, &text, max_depth)
        .map_err(plugin_error)?;
    Ok(HostValue::String(id.into()))
}
