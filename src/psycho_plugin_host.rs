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
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
    /// The `get` RPC (and the session-view hook) gets reads only: session
    /// facts plus `state.load`/`state.loadStamped`, never a mutation.
    read_only: bool,
    /// The turn's cancellation token, handed to sandbox commands.
    cancel: Option<Arc<AtomicBool>>,
    /// `hans.enqueue` calls made by this invocation; capped at one so a
    /// plugin cannot turn a hook into an unbounded paid turn loop.
    enqueues: Arc<AtomicUsize>,
}

/// At most one `hans.enqueue` per turn hook invocation: a plugin must not
/// sustain an endless paid turn loop. A plugin that needs several rounds
/// keeps its own counter (`maxRounds` in the goal port).
pub(crate) const MAX_ENQUEUES_PER_INVOCATION: usize = 1;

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
            read_only: false,
            cancel: None,
            enqueues: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Bindings for the owner-scoped `get` RPC: reads only, so a plugin can
    /// never mutate state (or write notes/audit rows) from a GET.
    pub(crate) fn from_rpc(session: &PluginSession<'_>, manifest: &PluginManifest) -> Self {
        Self {
            read_only: true,
            ..Self::from_session(session, manifest)
        }
    }

    pub(crate) fn from_turn(
        turn: &PluginTurn<'_>,
        manifest: &PluginManifest,
    ) -> Result<Self, String> {
        let sandbox = if manifest.supports(Capability::SandboxExec) {
            Some(Arc::clone(turn.sandbox_arc()?))
        } else {
            None
        };
        Ok(Self {
            plugin: manifest.name.clone(),
            capabilities: manifest.capabilities.clone(),
            store: Arc::clone(turn.session().store()),
            session: turn.session().session().clone(),
            sandbox,
            events: manifest
                .supports(Capability::Emit)
                .then(|| Arc::new(Mutex::new(Vec::new()))),
            queue_max_depth: Some(turn.queue_max_depth()),
            read_only: false,
            cancel: turn.cancel(),
            enqueues: Arc::new(AtomicUsize::new(0)),
        })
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
            // Enqueueing is a turn-hook facility; a plugin command may use
            // it only when the plugin also declares `turnHook`.
            queue_max_depth: manifest
                .supports(Capability::TurnHook)
                .then(|| view.queue_max_depth()),
            read_only: false,
            cancel: None,
            enqueues: Arc::new(AtomicUsize::new(0)),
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
        if !self.read_only {
            if self.capabilities.contains(&Capability::Emit) {
                hans.push(("note".to_string(), self.note_function()));
                // Only where an event sink exists (command/turn); in a prompt
                // section the function is absent instead of always refusing.
                if self.events.is_some() {
                    hans.push(("emit".to_string(), self.emit_function()));
                }
            }
            if self.capabilities.contains(&Capability::Audit) {
                hans.push(("audit".to_string(), self.audit_function()));
            }
            if self.capabilities.contains(&Capability::SandboxExec) && self.sandbox.is_some() {
                hans.push(("exec".to_string(), self.exec_function()));
            }
            if self.queue_max_depth.is_some() {
                hans.push(("enqueue".to_string(), self.enqueue_function()));
                if self.capabilities.contains(&Capability::SessionState) {
                    hans.push((
                        "enqueueIfCurrent".to_string(),
                        self.enqueue_if_current_function(),
                    ));
                }
            }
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
        let load_stamped =
            HostFunction::new(move |args, _| state_load_stamped(&store, &plugin, &session, args));

        let store = Arc::clone(&self.store);
        let plugin = self.plugin.clone();
        let session = self.session.id.clone();
        let owner = self.session.username.clone();
        let save =
            HostFunction::new(move |args, _| state_save(&store, &plugin, &session, &owner, args));

        let store = Arc::clone(&self.store);
        let plugin = self.plugin.clone();
        let session = self.session.id.clone();
        let owner = self.session.username.clone();
        let save_if_current = HostFunction::new(move |args, _| {
            state_save_if_current(&store, &plugin, &session, &owner, args)
        });

        let store = Arc::clone(&self.store);
        let plugin = self.plugin.clone();
        let session = self.session.id.clone();
        let clear = HostFunction::new(move |args, _| state_clear(&store, &plugin, &session, args));

        let mut functions = vec![
            ("load", HostValue::from(load)),
            ("loadStamped", HostValue::from(load_stamped)),
        ];
        if !self.read_only {
            functions.push(("save", HostValue::from(save)));
            functions.push(("saveIfCurrent", HostValue::from(save_if_current)));
            functions.push(("clear", HostValue::from(clear)));
        }
        HostValue::object(functions)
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
        let cancel = self.cancel.clone();
        HostValue::from(HostFunction::new(move |args, _| {
            exec(sandbox.as_ref(), &owner, cancel.as_deref(), args)
        }))
    }

    fn enqueue_function(&self) -> HostValue {
        let store = Arc::clone(&self.store);
        let owner = self.session.username.clone();
        let session = self.session.id.clone();
        let max_depth = self.queue_max_depth.unwrap_or(1);
        let enqueues = Arc::clone(&self.enqueues);
        HostValue::from(HostFunction::new(move |args, _| {
            enqueue(&store, &owner, &session, max_depth, &enqueues, args)
        }))
    }

    fn enqueue_if_current_function(&self) -> HostValue {
        let store = Arc::clone(&self.store);
        let plugin = self.plugin.clone();
        let owner = self.session.username.clone();
        let session = self.session.id.clone();
        let max_depth = self.queue_max_depth.unwrap_or(1);
        let enqueues = Arc::clone(&self.enqueues);
        HostValue::from(HostFunction::new(move |args, _| {
            enqueue_if_current(
                &store, &plugin, &owner, &session, max_depth, &enqueues, args,
            )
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

fn state_load_stamped(
    store: &Arc<Store>,
    plugin: &str,
    session: &str,
    args: Vec<HostValue>,
) -> HostResult {
    no_args(&args, "hans.state.loadStamped")?;
    match crate::plugin_state::load_stamped(store, plugin, session) {
        Ok(Some((value, stamp))) => Ok(HostValue::from_json(&json!({
            "state": value,
            "stamp": stamp,
        }))),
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

/// Compare-and-swap: `saveIfCurrent(value, expectedStamp)` returns the new
/// stamp, or `null` when the row changed (or was cleared) since the read.
fn state_save_if_current(
    store: &Arc<Store>,
    plugin: &str,
    session: &str,
    owner: &str,
    args: Vec<HostValue>,
) -> HostResult {
    if args.len() != 2 {
        return Err(type_error(
            "hans.state.saveIfCurrent expects a value and an expected stamp",
        ));
    }
    let mut args = args.into_iter();
    let value = args
        .next()
        .and_then(|value| value.to_json())
        .ok_or_else(|| type_error("hans.state.saveIfCurrent expects a JSON value"))?;
    let expected = match args.next() {
        Some(HostValue::Number(number)) if number.is_finite() => number as i64,
        _ => {
            return Err(type_error(
                "hans.state.saveIfCurrent expects a numeric stamp",
            ))
        }
    };
    let stamp =
        crate::plugin_state::save_if_current(store, plugin, session, owner, &value, expected)
            .map_err(plugin_error)?;
    Ok(match stamp {
        Some(stamp) => HostValue::Number(stamp as f64),
        None => HostValue::Null,
    })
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
    crate::plugin_session::emit_note(store, session, owner, &text, &mut sink)
        .map_err(plugin_error)?;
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
    let frame = plugin_frame(plugin, &frame).map_err(plugin_error)?;
    lock(events).push(frame);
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

fn exec(
    sandbox: Option<&Arc<Sandbox>>,
    owner: &str,
    cancel: Option<&AtomicBool>,
    args: Vec<HostValue>,
) -> HostResult {
    if args.is_empty() || args.len() > 2 {
        return Err(type_error(
            "hans.exec expects a command and optional {maxBytes} options",
        ));
    }
    let mut args = args.into_iter();
    let command = match args.next() {
        Some(HostValue::String(text)) => text.to_string_lossy().into_owned(),
        _ => return Err(type_error("hans.exec expects a string command")),
    };
    let max_bytes = match args.next() {
        None => None,
        Some(options) => {
            let options = options
                .to_json()
                .ok_or_else(|| type_error("hans.exec options must be an object"))?;
            let object = options
                .as_object()
                .ok_or_else(|| type_error("hans.exec options must be an object"))?;
            for key in object.keys() {
                if key != "maxBytes" {
                    return Err(type_error(format!(
                        "hans.exec options has an unknown key: {key}"
                    )));
                }
            }
            match object.get("maxBytes") {
                None => None,
                Some(Value::Number(number)) => match number.as_u64() {
                    Some(bytes) if bytes > 0 => Some(bytes as usize),
                    _ => return Err(type_error("hans.exec maxBytes must be a positive integer")),
                },
                Some(_) => return Err(type_error("hans.exec maxBytes must be a positive integer")),
            }
        }
    };
    let Some(sandbox) = sandbox else {
        return Err(plugin_error("hans.exec is not available in this entry"));
    };
    // Downward only: a plugin may ask for less output than the sandbox allows,
    // never for more.
    let max_bytes = max_bytes.map(|bytes| bytes.min(sandbox.config().max_output_bytes));
    let result = sandbox
        .exec(
            owner,
            &command,
            ExecOptions {
                cancel,
                max_bytes,
                ..ExecOptions::default()
            },
        )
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
    enqueues: &AtomicUsize,
    args: Vec<HostValue>,
) -> HostResult {
    let text = string_arg(args, "hans.enqueue")?;
    if text.trim().is_empty() {
        return Err(type_error("hans.enqueue expects a non-empty prompt"));
    }
    if enqueues.fetch_add(1, Ordering::Relaxed) >= MAX_ENQUEUES_PER_INVOCATION {
        return Err(plugin_error(format!(
            "hans.enqueue is limited to {MAX_ENQUEUES_PER_INVOCATION} call per turn hook"
        )));
    }
    let id = crate::plugin_session::enqueue_prompt(store, owner, session, &text, max_depth)
        .map_err(plugin_error)?;
    Ok(HostValue::String(id.into()))
}

/// `enqueueIfCurrent(prompt, expectedStamp, state)`: one transaction inserts
/// the queue entry and saves `state` only if the row still has the expected
/// stamp. Returns `{id, stamp}`, or `null` (and no queue entry) on a stale
/// stamp; a full queue throws and changes nothing.
fn enqueue_if_current(
    store: &Arc<Store>,
    plugin: &str,
    owner: &str,
    session: &str,
    max_depth: u32,
    enqueues: &AtomicUsize,
    args: Vec<HostValue>,
) -> HostResult {
    if args.len() != 3 {
        return Err(type_error(
            "hans.enqueueIfCurrent expects a prompt, an expected stamp and a state value",
        ));
    }
    let mut args = args.into_iter();
    let text = match args.next() {
        Some(HostValue::String(text)) => text.to_string_lossy().into_owned(),
        _ => return Err(type_error("hans.enqueueIfCurrent expects a string prompt")),
    };
    if text.trim().is_empty() {
        return Err(type_error(
            "hans.enqueueIfCurrent expects a non-empty prompt",
        ));
    }
    let expected = match args.next() {
        Some(HostValue::Number(number)) if number.is_finite() => number as i64,
        _ => return Err(type_error("hans.enqueueIfCurrent expects a numeric stamp")),
    };
    let state = args
        .next()
        .and_then(|value| value.to_json())
        .ok_or_else(|| type_error("hans.enqueueIfCurrent expects a JSON state value"))?;
    if enqueues.fetch_add(1, Ordering::Relaxed) >= MAX_ENQUEUES_PER_INVOCATION {
        return Err(plugin_error(format!(
            "hans.enqueue is limited to {MAX_ENQUEUES_PER_INVOCATION} call per invocation"
        )));
    }
    let mut conn = store.connection();
    let transaction = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|error| plugin_error(error.to_string()))?;
    let (entry, _) = crate::queue_store::enqueue_in(
        &transaction,
        store.crypto(),
        owner,
        session,
        &text,
        None,
        max_depth,
    )
    .map_err(|error| plugin_error(error.to_string()))?;
    let stamp = match crate::plugin_state::save_if_current_conn(
        &transaction,
        store.crypto(),
        plugin,
        session,
        owner,
        &state,
        expected,
    ) {
        Ok(Some(stamp)) => stamp,
        Ok(None) => {
            transaction
                .rollback()
                .map_err(|error| plugin_error(error.to_string()))?;
            return Ok(HostValue::Null);
        }
        Err(error) => {
            transaction
                .rollback()
                .map_err(|rollback| plugin_error(rollback.to_string()))?;
            return Err(plugin_error(error));
        }
    };
    transaction
        .commit()
        .map_err(|error| plugin_error(error.to_string()))?;
    Ok(HostValue::from_json(
        &json!({"id": entry.id, "stamp": stamp}),
    ))
}
