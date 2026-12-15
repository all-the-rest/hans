//! Listener supervisor and inbox dispatch for MCP `event` automations.
//!
//! One thread per active event automation streams `events/stream` without
//! holding the shared MCP connection mutex. The supervisor reconciles the
//! thread set against the store on every tick: paused, deleted, done or
//! trigger-changed automations have their threads cancelled within one tick,
//! and terminal subscription states (`gap`/`error`) are never auto-respawned
//! — resuming the automation clears the subscription row first.

use crate::automation_store::Automation;
use crate::automations::{AutomationRuntime, RunOutcome};
use crate::config::Config;
use crate::cron::Trigger;
use crate::db::{now_ms, Session, Store};
use crate::mcp_event_store::{
    cursor_ok, event_trigger_parts, DesiredEvent, MAX_EVENT_BYTES, MAX_EVENT_LISTENERS,
};
use crate::mcp_events::{StreamControl, StreamEnd, StreamMessage};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DISPATCH_BATCH: u32 = 16;
const BACKOFF_START_MS: u64 = 500;
const BACKOFF_MAX_MS: u64 = 30_000;

#[derive(Clone)]
struct ListenerEntry {
    cancel: Arc<AtomicBool>,
    signature: String,
    done: Arc<AtomicBool>,
}

/// Shared set of running listener threads, cloned with the runtime.
#[derive(Clone, Default)]
pub struct ListenerRegistry {
    inner: Arc<Mutex<BTreeMap<String, ListenerEntry>>>,
}

impl ListenerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_listening(&self, automation_id: &str) -> bool {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.get(automation_id)
            .is_some_and(|entry| !entry.done.load(Ordering::Relaxed))
    }

    pub fn stop_all(&self) {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for entry in map.values() {
            entry.cancel.store(true, Ordering::Relaxed);
        }
    }
}

/// Create-time gate for `event` triggers, called from `automations::prepare`.
pub(crate) fn validate_event_prepare(
    mcp: &crate::mcp::McpManager,
    config: &Config,
    session: &Session,
    parsed: &Trigger,
    action: &Value,
) -> Result<(), String> {
    let Trigger::Event {
        server,
        event,
        args,
    } = parsed
    else {
        return Ok(());
    };
    let action_type = action.get("type").and_then(Value::as_str).unwrap_or("");
    // A decide action may only route to prompt/code branches from events.
    let branch_types = crate::decide::branch_types(action);
    if !matches!(action_type, "prompt" | "code" | "decide")
        || branch_types.iter().any(|kind| kind == "shell")
    {
        return Err(
            "event triggers require a prompt or code action (shell is not allowed)".to_string(),
        );
    }
    mcp.validate_event_trigger(
        &session.agent,
        &config.permissions_for_user(&session.username),
        server,
        event,
        args,
    )?;
    Ok(())
}

pub(crate) fn ensure_subscription_row(store: &Store, automation: &Automation) {
    if let Some((server, event, _)) = event_trigger_parts(&automation.trigger) {
        let _ = store.ensure_event_subscription(&automation.id, &server, &event);
    }
}

fn short(text: &str) -> String {
    text.chars().take(300).collect()
}

fn sleep_backoff(cancel: &Arc<AtomicBool>, millis: u64) {
    let deadline = std::time::Instant::now() + Duration::from_millis(millis);
    while !cancel.load(Ordering::Relaxed) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Deterministic per-automation jitter (stable FNV hash of the id, no RNG),
/// so listeners for one server do not reconnect in lockstep.
fn jittered(base_ms: u64, automation_id: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in automation_id.bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let window = (base_ms / 2).max(1);
    base_ms + (hash % window)
}

/// JSON-encode an identifier for the untrusted prompt header: control
/// characters/newlines are escaped and length is bounded, so a hostile
/// server/event/eventId cannot spoof delimiters. Data stays JSON.
pub fn sanitize_header_id(value: &str) -> String {
    let bounded: String = value.chars().take(128).collect();
    serde_json::to_string(&bounded).unwrap_or_else(|_| "\"?\"".to_string())
}

impl AutomationRuntime {
    /// Cancel every listener thread (shutdown and tests).
    pub fn stop_event_listeners(&self) {
        self.listeners.stop_all();
    }

    pub(crate) fn reconcile_event_listeners(&self) -> Result<(), String> {
        if !self.config.automations.enabled {
            self.stop_event_listeners();
            return Ok(());
        }
        // One JOIN query gives desired rows (unexpired, session present)
        // with agent + existing subscription status. No per-row queries.
        let now = now_ms();
        let all = self.store.desired_event_automations(now)?;
        let mut desired: Vec<DesiredEvent> = Vec::new();
        let mut missing_subs: Vec<(String, String, String)> = Vec::new();
        let mut overflow: Vec<DesiredEvent> = Vec::new();
        let mut revoked: Vec<DesiredEvent> = Vec::new();
        for item in all {
            // Re-check allowlist + permission every tick (agent from JOIN).
            let permissions = self.config.permissions_for_user(&item.username);
            if self.mcp.can_access(&item.agent, &item.server, &permissions) != Some(true) {
                if item.subscription_status.is_none() {
                    missing_subs.push((
                        item.automation_id.clone(),
                        item.server.clone(),
                        item.event.clone(),
                    ));
                }
                revoked.push(item);
                continue;
            }
            if item.subscription_status.is_none() {
                missing_subs.push((
                    item.automation_id.clone(),
                    item.server.clone(),
                    item.event.clone(),
                ));
            }
            // Gap/error are manual-recovery states: resume clears the row,
            // only then may a new thread start.
            if matches!(
                item.subscription_status.as_deref(),
                Some("gap") | Some("error")
            ) {
                continue;
            }
            if desired.len() >= MAX_EVENT_LISTENERS {
                overflow.push(item);
                continue;
            }
            desired.push(item);
        }
        self.store.ensure_event_subscriptions_batch(&missing_subs)?;
        for item in &revoked {
            if item.subscription_status.as_deref() != Some("error") {
                let _ = self.store.set_event_subscription_status(
                    &item.automation_id,
                    "error",
                    Some("MCP access was revoked for this automation"),
                );
            }
        }
        for item in &overflow {
            if item.subscription_status.as_deref() != Some("error") {
                let _ = self.store.set_event_subscription_status(
                    &item.automation_id,
                    "error",
                    Some(&short(&format!(
                        "event listener limit reached (max {MAX_EVENT_LISTENERS}); pause another event automation"
                    ))),
                );
            }
        }
        {
            let mut map = self
                .listeners
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.retain(|id, entry| {
                let keep = desired.iter().any(|item| {
                    &item.automation_id == id
                        && item.signature() == entry.signature
                        && !entry.done.load(Ordering::Relaxed)
                });
                if !keep {
                    entry.cancel.store(true, Ordering::Relaxed);
                }
                keep
            });
        }
        for item in desired {
            let running = {
                let map = self
                    .listeners
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                map.get(&item.automation_id).is_some_and(|entry| {
                    entry.signature == item.signature() && !entry.done.load(Ordering::Relaxed)
                })
            };
            if running {
                continue;
            }
            if let Err(error) = self.mcp.stream_endpoint(&item.server) {
                let _ = self.store.set_event_subscription_status(
                    &item.automation_id,
                    "unavailable",
                    Some(&short(&error)),
                );
                continue;
            }
            let cancel = Arc::new(AtomicBool::new(false));
            let done = Arc::new(AtomicBool::new(false));
            let thread_cancel = cancel.clone();
            let thread_done = done.clone();
            let runtime = self.clone();
            let automation_id = item.automation_id.clone();
            let signature = item.signature();
            let spawned = std::thread::Builder::new()
                .name("hans-mcp-events".to_string())
                .spawn(move || run_listener(runtime, item, thread_cancel, thread_done));
            match spawned {
                Ok(_) => {
                    let mut map = self
                        .listeners
                        .inner
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    map.insert(
                        automation_id.clone(),
                        ListenerEntry {
                            cancel,
                            signature,
                            done,
                        },
                    );
                }
                Err(error) => {
                    eprintln!("hans: cannot start MCP event listener: {error}");
                }
            }
        }
        Ok(())
    }

    /// Drain recorded events through the normal automation claim/settle
    /// path, exactly like a manual run but with the event payload attached.
    pub(crate) fn dispatch_event_inbox(&self) -> Result<(), String> {
        if !self.config.automations.enabled {
            return Ok(());
        }
        let now = now_ms();
        for id in self.store.claimable_event_ids(now, DISPATCH_BATCH)? {
            let Some(token) = self.store.claim_event_inbox(&id, now, self.lease_ms())? else {
                continue;
            };
            let Some(event) = self.store.pending_event(&id)? else {
                let _ = self.store.release_event_claim(&id, &token);
                continue;
            };
            let Some(automation) = self.store.automation_any(&event.automation_id)? else {
                let _ = self.store.release_event_claim(&id, &token);
                continue;
            };
            if automation.status != "active" {
                let _ = self.store.release_event_claim(&id, &token);
                continue;
            }
            // Re-check at dispatch (not only in reconcile): expiry and
            // allowlist/permission revocation stop queued events from
            // running. The row is settled failed (visible, attempt counted)
            // and the subscription shows the reason; it never executes.
            let deny_reason: Option<String> =
                if automation.expires_at.is_some_and(|expires| expires <= now) {
                    Some("automation expired before event dispatch".to_string())
                } else {
                    let session = self
                        .store
                        .get_session(&automation.session_id, &event.username)?;
                    let allowed = session.is_some_and(|session| {
                        let permissions = self.config.permissions_for_user(&event.username);
                        self.mcp
                            .can_access(&session.agent, &event.server, &permissions)
                            == Some(true)
                    });
                    if allowed {
                        None
                    } else {
                        Some("MCP access was revoked before event dispatch".to_string())
                    }
                };
            if let Some(reason) = deny_reason {
                match self
                    .store
                    .settle_event_inbox(&id, &token, false, Some(&reason))
                {
                    Ok(_) => {
                        let _ = self.store.set_event_subscription_status(
                            &event.automation_id,
                            "error",
                            Some(&reason),
                        );
                    }
                    Err(error) => eprintln!("hans: event inbox settle failed: {error}"),
                }
                continue;
            }
            let Some(claim) = self.store.reserve_automation_now(
                &event.automation_id,
                &event.username,
                automation.run_count,
                automation.next_due_at,
                now,
                self.lease_ms(),
            )?
            else {
                let _ = self.store.release_event_claim(&id, &token);
                continue;
            };
            match self.finish_run(
                &event.automation_id,
                &event.username,
                &claim,
                now,
                true,
                Some(&event.payload),
            ) {
                Ok(RunOutcome::Completed) => {
                    let _ = self.store.settle_event_inbox(&id, &token, true, None);
                }
                Ok(RunOutcome::Failed(message)) => {
                    match self
                        .store
                        .settle_event_inbox(&id, &token, false, Some(&message))
                    {
                        Ok(Some(status)) if status == "failed" => {
                            let _ = self.store.set_event_subscription_status(
                                &event.automation_id,
                                "error",
                                Some(&short(&message)),
                            );
                        }
                        Ok(_) => {}
                        Err(error) => eprintln!("hans: event inbox settle failed: {error}"),
                    }
                }
                Ok(RunOutcome::NotRun) => {
                    let _ = self.store.release_event_claim(&id, &token);
                }
                Err(error) => {
                    let _ = self.store.release_event_claim(&id, &token);
                    eprintln!("hans: event dispatch failed: {error}");
                }
            }
        }
        Ok(())
    }
}

struct DoneGuard(Arc<AtomicBool>);

impl Drop for DoneGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn run_listener(
    runtime: AutomationRuntime,
    desired: DesiredEvent,
    cancel: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
) {
    let _guard = DoneGuard(done);
    let store = runtime.store.clone();
    let automation_id = desired.automation_id.clone();
    // Fail closed at start: the event must currently exist with a
    // supported payload schema (freshly listed). Absent/unsupported is a
    // terminal `error`, never an unvalidated stream. Receipt re-verifies
    // the schema fresh per event (see handle_message).
    if let Err(error) = runtime
        .mcp
        .payload_schema_for(&desired.server, &desired.event)
    {
        let _ = store.set_event_subscription_status(&automation_id, "error", Some(&short(&error)));
        return;
    }
    let mut backoff_ms = BACKOFF_START_MS;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let Some(current) = store.automation_any(&automation_id).ok().flatten() else {
            return;
        };
        if current.status != "active" {
            return;
        }
        let Some((server, event, args)) = event_trigger_parts(&current.trigger) else {
            return;
        };
        if server != desired.server || event != desired.event || args != desired.args {
            return;
        }
        let subscription = store.event_subscription(&automation_id).ok().flatten();
        if let Some(subscription) = &subscription {
            if matches!(subscription.status.as_str(), "gap" | "error") {
                return;
            }
        }
        let had_cursor = subscription.and_then(|sub| sub.cursor.clone());
        let username = current.username.clone();
        let _ = store.set_event_subscription_status(
            &automation_id,
            if had_cursor.is_some() {
                "reconnecting"
            } else {
                "connecting"
            },
            None,
        );
        let endpoint = match runtime.mcp.stream_endpoint(&server) {
            Ok(endpoint) => endpoint,
            Err(error) => {
                let _ = store.set_event_subscription_status(
                    &automation_id,
                    "unavailable",
                    Some(&short(&error)),
                );
                sleep_backoff(&cancel, jittered(backoff_ms, &automation_id));
                backoff_ms = (backoff_ms * 2).min(BACKOFF_MAX_MS);
                continue;
            }
        };
        let mut saw_event = false;
        let mut last_heartbeat_persist: Option<std::time::Instant> = None;
        let outcome = crate::mcp_events::stream_events(
            &endpoint,
            &event,
            &args,
            had_cursor.as_deref(),
            had_cursor.as_ref().map(|_| 3_600_000),
            &cancel,
            &mut |message| {
                if matches!(message, StreamMessage::Event { .. }) {
                    saw_event = true;
                }
                handle_message(
                    &runtime,
                    &store,
                    &automation_id,
                    &username,
                    &server,
                    &event,
                    &args,
                    had_cursor.as_deref(),
                    &mut last_heartbeat_persist,
                    message,
                )
            },
        );
        // Backoff resets only after a real Event (a stable stream proxy):
        // Active/Heartbeat alone must not mask a flapping server.
        if saw_event {
            backoff_ms = BACKOFF_START_MS;
        }
        match outcome {
            StreamEnd::Cancelled | StreamEnd::MessageStop => return,
            StreamEnd::Rejected(error) => {
                let _ = store.set_event_subscription_status(
                    &automation_id,
                    "error",
                    Some(&short(&error)),
                );
                return;
            }
            StreamEnd::MessageDisconnect => {
                sleep_backoff(&cancel, jittered(backoff_ms, &automation_id));
                backoff_ms = (backoff_ms * 2).min(BACKOFF_MAX_MS);
            }
            StreamEnd::Ended => {
                sleep_backoff(&cancel, jittered(backoff_ms, &automation_id));
                backoff_ms = (backoff_ms * 2).min(BACKOFF_MAX_MS);
            }
            StreamEnd::Io(error) => {
                if !error.is_empty() {
                    let _ = store.set_event_subscription_status(
                        &automation_id,
                        "reconnecting",
                        Some(&short(&error)),
                    );
                }
                sleep_backoff(&cancel, jittered(backoff_ms, &automation_id));
                backoff_ms = (backoff_ms * 2).min(BACKOFF_MAX_MS);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_message(
    runtime: &AutomationRuntime,
    store: &Store,
    automation_id: &str,
    username: &str,
    server: &str,
    event: &str,
    args: &Value,
    had_cursor: Option<&str>,
    last_heartbeat_persist: &mut Option<std::time::Instant>,
    message: StreamMessage,
) -> StreamControl {
    match message {
        StreamMessage::Active {
            cursor, truncated, ..
        } => {
            if truncated {
                let _ = store.set_event_subscription_status(
                    automation_id,
                    "gap",
                    Some("server truncated the stream; some events were missed — resume the automation to resubscribe"),
                );
                return StreamControl::Stop;
            }
            if had_cursor.is_some() && cursor.is_none() {
                let _ = store.set_event_subscription_status(
                    automation_id,
                    "gap",
                    Some(
                        "server dropped the persisted cursor; resume the automation to resubscribe",
                    ),
                );
                return StreamControl::Stop;
            }
            if let Some(cursor) = &cursor {
                if !cursor_ok(cursor) {
                    let _ = store.set_event_subscription_status(
                        automation_id,
                        "error",
                        Some("event cursor exceeds the maximum length; resume the automation to resubscribe"),
                    );
                    return StreamControl::Stop;
                }
            }
            match &cursor {
                Some(cursor) => {
                    let _ = store.set_event_subscription_cursor(automation_id, cursor, "active");
                }
                None => {
                    let _ = store.set_event_subscription_status(automation_id, "active", None);
                }
            }
            StreamControl::Continue
        }
        StreamMessage::Event {
            event_id,
            name,
            timestamp,
            data,
            cursor,
        } => {
            if name != event {
                return StreamControl::Continue;
            }
            let sized = json!({"eventId": event_id, "timestamp": timestamp, "data": data});
            if sized.to_string().len() > MAX_EVENT_BYTES {
                let _ = store.set_event_subscription_status(
                    automation_id,
                    "error",
                    Some("event exceeded the 16 KiB bound and was dropped"),
                );
                return StreamControl::Stop;
            }
            if !data.is_object() {
                let _ = store.set_event_subscription_status(
                    automation_id,
                    "error",
                    Some("event data is not an object and was dropped"),
                );
                return StreamControl::Stop;
            }
            if let Some(cursor) = &cursor {
                if !cursor_ok(cursor) {
                    let _ = store.set_event_subscription_status(
                        automation_id,
                        "error",
                        Some("event cursor exceeds the maximum length; resume the automation to resubscribe"),
                    );
                    return StreamControl::Stop;
                }
            }
            // Fresh schema per receipt: absent/unsupported now, or a payload
            // mismatch, is terminal — never dispatch unvalidated data.
            let schema = match runtime.mcp.payload_schema_for(server, event) {
                Ok(schema) => schema,
                Err(error) => {
                    let _ = store.set_event_subscription_status(
                        automation_id,
                        "error",
                        Some(&short(&error)),
                    );
                    return StreamControl::Stop;
                }
            };
            if let Err(error) = crate::mcp_events::validate_schema(&data, &schema) {
                let _ = store.set_event_subscription_status(
                    automation_id,
                    "error",
                    Some(&short(&format!("event payload failed validation: {error}"))),
                );
                return StreamControl::Stop;
            }
            match store.record_event(
                automation_id,
                username,
                server,
                event,
                &event_id,
                &timestamp,
                &data,
                cursor.as_deref(),
                args,
            ) {
                Ok(_) => {
                    runtime.wake();
                    StreamControl::Continue
                }
                Err(error) => {
                    let _ = store.set_event_subscription_status(
                        automation_id,
                        "error",
                        Some(&short(&error)),
                    );
                    StreamControl::Stop
                }
            }
        }
        StreamMessage::Heartbeat { cursor } => {
            if let Some(cursor) = cursor {
                if !cursor_ok(&cursor) {
                    let _ = store.set_event_subscription_status(
                        automation_id,
                        "error",
                        Some("event cursor exceeds the maximum length; resume the automation to resubscribe"),
                    );
                    return StreamControl::Stop;
                }
                // Throttle heartbeat-only cursor writes to ~30 s; event
                // receipt still persists its cursor transactionally.
                let due = last_heartbeat_persist
                    .is_none_or(|last| last.elapsed() >= Duration::from_secs(30));
                if due {
                    let _ = store.set_event_subscription_cursor(automation_id, &cursor, "active");
                    *last_heartbeat_persist = Some(std::time::Instant::now());
                }
            }
            StreamControl::Continue
        }
        StreamMessage::Error { message } => {
            let _ =
                store.set_event_subscription_status(automation_id, "error", Some(&short(&message)));
            StreamControl::Stop
        }
        StreamMessage::Terminated { .. } => StreamControl::Disconnect,
    }
}

/// Text for `/automation events [<server>]`.
pub fn events_note(
    runtime: &AutomationRuntime,
    username: &str,
    session: &Session,
    server_arg: &str,
) -> Result<String, String> {
    let permissions = runtime.config.permissions_for_user(username);
    let mut lines: Vec<String> = Vec::new();
    // Single gate helper for both branches: the allowlist+permission check
    // runs BEFORE any protocol/capability/permission metadata is printed,
    // and denied/unknown servers show only a generic status.
    let gate =
        |name: &str| runtime.mcp.can_access(&session.agent, name, &permissions) == Some(true);
    if server_arg.is_empty() {
        let infos = runtime.mcp.all_server_infos();
        let mut shown = 0usize;
        for info in &infos {
            if !gate(&info.name) {
                continue;
            }
            shown += 1;
            lines.push(format!(
                "{} protocol={} eventsCapable={} permission={}",
                info.name,
                info.protocol_version.as_deref().unwrap_or("-"),
                info.events_capable,
                info.permission.as_deref().unwrap_or("-")
            ));
        }
        if shown == 0 {
            lines.push("events: permission denied".to_string());
        }
    } else if !gate(server_arg) {
        lines.push("events: permission denied".to_string());
    } else {
        let info = runtime
            .mcp
            .server_info(server_arg)
            .ok_or_else(|| "events: permission denied".to_string())?;
        lines.push(format!(
            "{} protocol={} eventsCapable={} permission={}",
            info.name,
            info.protocol_version.as_deref().unwrap_or("-"),
            info.events_capable,
            info.permission.as_deref().unwrap_or("-")
        ));
        if info.events_capable {
            match runtime.mcp.list_events(&info.name, false) {
                Ok(types) => {
                    if types.is_empty() {
                        lines.push("events: (none)".to_string());
                    }
                    for event in &types {
                        lines.push(format!(
                            "- {} delivery={:?} {}",
                            event.name,
                            event.delivery,
                            event.description.as_deref().unwrap_or("")
                        ));
                    }
                }
                Err(error) => lines.push(format!("events unavailable: {error}")),
            }
        } else {
            lines.push("events: unsupported (offers no push events)".to_string());
        }
    }
    lines.push("your event subscriptions:".to_string());
    let subscriptions = runtime.store.event_subscriptions_for_user(username)?;
    if subscriptions.is_empty() {
        lines.push("(none)".to_string());
    }
    for sub in subscriptions {
        lines.push(format!(
            "{} {} {} status={} error={}",
            sub.automation_id,
            sub.server,
            sub.event_name,
            sub.status,
            sub.error.as_deref().unwrap_or("-")
        ));
    }
    Ok(lines.join("\n"))
}
