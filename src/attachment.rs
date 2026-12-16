//! Session-bound client attachments (#89) — in-memory control plane only.
//!
//! Attachments are keyed by `(owner, session_id, surface)`; at most one is
//! active per key. They carry only IDs, status and small bounded JSON command
//! payloads. No browser/CDP/frame bytes or database rows exist here, and no
//! command argument or result value is ever published on the event bus, in
//! audit rows or persisted.
//!
//! Semantics:
//! - A new attach for the same key invalidates the old token, fails its
//!   pending commands and emits `attachment.replaced`; the old attachment
//!   never auto-returns.
//! - Explicit detach, disconnect and idle-TTL expiry invalidate the token and
//!   fail every pending request; commands are delivered at most once and are
//!   never replayed.
//! - `disconnect` marks the attachment not connected and fails pending work
//!   immediately; after [`DISCONNECT_GRACE_MS`] the lazy sweep (and the
//!   server reaper) removes it and emits `attachment.detached` with reason
//!   `"disconnected"`.
//! - Idle expiry is lazy on every operation plus an optional server reaper
//!   in `serve_listener`; expiry emits `attachment.detached` reason `"idle"`.
//! - `request` waits for one client result with a caller timeout. Timeouts
//!   remove the pending entry so a late `result` POST gets `404`.

use crate::config_attachments::AttachmentsConfig;
use crate::db::now_ms;
use crate::events::EventBus;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub const MAX_SURFACE_LEN: usize = 64;
pub const MAX_VERSION: i64 = 100;
pub const MAX_CAPABILITIES_BYTES: usize = 4096;
pub const MAX_ARGS_BYTES: usize = 16 * 1024;
pub const MAX_RESULT_BYTES: usize = 64 * 1024;
pub const MAX_TOOL_LEN: usize = 128;
/// Maximum undelivered + delivered-awaiting-result commands per attachment.
pub const MAX_QUEUE_DEPTH: usize = 16;
/// Grace after `disconnect` before the attachment is removed and
/// `attachment.detached` (reason `disconnected`) is emitted.
pub const DISCONNECT_GRACE_MS: i64 = 10_000;
pub const COMMAND_POLL_DEFAULT_MS: u64 = 10_000;
pub const COMMAND_POLL_MAX_MS: u64 = 25_000;

pub const ERR_ATTACHMENT_UNAVAILABLE: &str = "attachment not available";
pub const ERR_ATTACHMENT_REPLACED: &str = "attachment replaced";
pub const ERR_ATTACHMENT_DETACHED: &str = "attachment detached";
pub const ERR_ATTACHMENT_DISCONNECTED: &str = "attachment disconnected";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachmentError {
    NotFound,
    BadRequest(String),
    PayloadTooLarge,
}

impl fmt::Display for AttachmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AttachmentError::NotFound => write!(f, "Not found"),
            AttachmentError::BadRequest(message) => write!(f, "{message}"),
            AttachmentError::PayloadTooLarge => write!(f, "payload too large"),
        }
    }
}

pub fn valid_surface(surface: &str) -> bool {
    let bytes = surface.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_SURFACE_LEN
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[derive(Clone, Debug)]
pub struct AttachmentSummary {
    pub id: String,
    pub surface: String,
    pub connected: bool,
    pub last_seen: i64,
}

impl AttachmentSummary {
    pub fn to_json(&self) -> Value {
        json!({
            "surface": self.surface,
            "id": self.id,
            "connected": self.connected,
            "lastSeen": self.last_seen,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachResult {
    pub attachment_id: String,
    pub seq: u64,
    pub replaced: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ActiveAttachment {
    pub id: String,
    pub owner: String,
    pub session_id: String,
    pub surface: String,
    pub version: i64,
    pub seq: u64,
    pub connected: bool,
    pub last_seen_ms: i64,
}

enum PendingOutcome {
    Completed(Result<Value, String>),
    Failed(String),
}

struct PendingCommand {
    tool: String,
    args: Value,
    tx: SyncSender<PendingOutcome>,
}

struct AttachmentRecord {
    id: String,
    owner: String,
    session_id: String,
    surface: String,
    version: i64,
    /// Kept server-side only; never listed, evented, audited or persisted.
    _capabilities: Value,
    seq: u64,
    connected: bool,
    last_seen_ms: i64,
    disconnected_at_ms: Option<i64>,
    /// Request ids awaiting the next command long-poll (FIFO).
    commands: VecDeque<String>,
    /// All undelivered and delivered-awaiting-result commands.
    pending: BTreeMap<String, PendingCommand>,
}

struct Inner {
    attachments: BTreeMap<String, AttachmentRecord>,
    active: BTreeMap<(String, String, String), String>,
    next_seq: BTreeMap<String, u64>,
}

pub struct AttachmentRegistry {
    inner: Mutex<Inner>,
    cv: Condvar,
    events: Arc<EventBus>,
    idle_ttl_ms: u64,
}

fn lock(inner: &Mutex<Inner>) -> std::sync::MutexGuard<'_, Inner> {
    inner.lock().unwrap_or_else(|error| error.into_inner())
}

fn fail_pending(record: &mut AttachmentRecord, reason: &str) {
    record.commands.clear();
    for (_, pending) in std::mem::take(&mut record.pending) {
        let _ = pending.tx.send(PendingOutcome::Failed(reason.to_string()));
    }
}

impl AttachmentRegistry {
    pub fn new(events: Arc<EventBus>, idle_ttl_seconds: u64) -> Self {
        Self {
            inner: Mutex::new(Inner {
                attachments: BTreeMap::new(),
                active: BTreeMap::new(),
                next_seq: BTreeMap::new(),
            }),
            cv: Condvar::new(),
            events,
            idle_ttl_ms: idle_ttl_seconds.max(1).saturating_mul(1000),
        }
    }

    pub fn from_config(events: Arc<EventBus>, config: &AttachmentsConfig) -> Self {
        Self::new(events, config.idle_ttl_seconds)
    }

    pub fn idle_ttl_ms(&self) -> u64 {
        self.idle_ttl_ms
    }

    /// Remove idle-expired and disconnect-grace-expired attachments, failing
    /// their pending requests and emitting `attachment.detached`.
    fn sweep_locked(&self, inner: &mut Inner, now: i64) -> usize {
        let mut expired: Vec<(String, bool)> = Vec::new();
        for (id, record) in &inner.attachments {
            let expired_now = if !record.connected {
                record
                    .disconnected_at_ms
                    .is_some_and(|at| now.saturating_sub(at) >= DISCONNECT_GRACE_MS)
            } else {
                now.saturating_sub(record.last_seen_ms) >= self.idle_ttl_ms as i64
            };
            if expired_now {
                expired.push((id.clone(), !record.connected));
            }
        }
        let count = expired.len();
        for (id, disconnected) in expired {
            let Some(mut record) = inner.attachments.remove(&id) else {
                continue;
            };
            inner.active.remove(&(
                record.owner.clone(),
                record.session_id.clone(),
                record.surface.clone(),
            ));
            let reason = if disconnected {
                ERR_ATTACHMENT_DISCONNECTED
            } else {
                "attachment idle expired"
            };
            fail_pending(&mut record, reason);
            self.events.publish(
                &record.owner,
                "attachment.detached",
                json!({
                    "sessionId": record.session_id,
                    "attachmentId": record.id,
                    "surface": record.surface,
                    "reason": if disconnected { "disconnected" } else { "idle" },
                }),
            );
        }
        count
    }

    pub fn reap_at(&self, now_ms: i64) -> usize {
        let mut inner = lock(&self.inner);
        self.sweep_locked(&mut inner, now_ms)
    }

    pub fn reap_idle(&self) -> usize {
        self.reap_at(now_ms())
    }

    pub fn attach(
        &self,
        owner: &str,
        session_id: &str,
        surface: &str,
        version: i64,
        capabilities: Value,
    ) -> Result<AttachResult, AttachmentError> {
        if owner.is_empty() || session_id.is_empty() {
            return Err(AttachmentError::BadRequest(
                "owner and session are required".to_string(),
            ));
        }
        if !valid_surface(surface) {
            return Err(AttachmentError::BadRequest(
                "surface must match [A-Za-z0-9._-]{1,64}".to_string(),
            ));
        }
        if !(1..=MAX_VERSION).contains(&version) {
            return Err(AttachmentError::BadRequest(format!(
                "version must be an integer between 1 and {MAX_VERSION}"
            )));
        }
        if !capabilities.is_object() && !capabilities.is_array() {
            return Err(AttachmentError::BadRequest(
                "capabilities must be a JSON object or array".to_string(),
            ));
        }
        let capabilities_bytes = serde_json::to_vec(&capabilities)
            .map_err(|_| AttachmentError::BadRequest("invalid capabilities".to_string()))?;
        if capabilities_bytes.len() > MAX_CAPABILITIES_BYTES {
            return Err(AttachmentError::PayloadTooLarge);
        }
        let now = now_ms();
        let key = (
            owner.to_string(),
            session_id.to_string(),
            surface.to_string(),
        );
        let mut inner = lock(&self.inner);
        self.sweep_locked(&mut inner, now);
        let attachment_id = loop {
            let candidate = crate::db::random_id("att_");
            if !inner.attachments.contains_key(&candidate) {
                break candidate;
            }
        };
        let seq = {
            let entry = inner.next_seq.entry(owner.to_string()).or_insert(0);
            *entry += 1;
            *entry
        };
        let mut replaced = None;
        if let Some(old_id) = inner.active.remove(&key) {
            if let Some(mut old) = inner.attachments.remove(&old_id) {
                fail_pending(&mut old, ERR_ATTACHMENT_REPLACED);
                replaced = Some(old_id.clone());
                self.events.publish(
                    owner,
                    "attachment.replaced",
                    json!({
                        "sessionId": session_id,
                        "attachmentId": attachment_id,
                        "replacedAttachmentId": old_id,
                        "surface": surface,
                    }),
                );
            }
        }
        if replaced.is_none() {
            self.events.publish(
                owner,
                "attachment.attached",
                json!({
                    "sessionId": session_id,
                    "attachmentId": attachment_id,
                    "surface": surface,
                    "seq": seq,
                }),
            );
        }
        inner.attachments.insert(
            attachment_id.clone(),
            AttachmentRecord {
                id: attachment_id.clone(),
                owner: owner.to_string(),
                session_id: session_id.to_string(),
                surface: surface.to_string(),
                version,
                _capabilities: capabilities,
                seq,
                connected: true,
                last_seen_ms: now,
                disconnected_at_ms: None,
                commands: VecDeque::new(),
                pending: BTreeMap::new(),
            },
        );
        inner.active.insert(key, attachment_id.clone());
        self.cv.notify_all();
        Ok(AttachResult {
            attachment_id,
            seq,
            replaced,
        })
    }

    fn active_record_key(
        inner: &Inner,
        owner: &str,
        session_id: &str,
        attachment_id: &str,
    ) -> Result<(String, String, String), AttachmentError> {
        let record = inner
            .attachments
            .get(attachment_id)
            .ok_or(AttachmentError::NotFound)?;
        if record.owner != owner || record.session_id != session_id {
            return Err(AttachmentError::NotFound);
        }
        let key = (
            record.owner.clone(),
            record.session_id.clone(),
            record.surface.clone(),
        );
        if inner.active.get(&key).map(String::as_str) != Some(attachment_id) {
            return Err(AttachmentError::NotFound);
        }
        Ok(key)
    }

    pub fn detach(
        &self,
        owner: &str,
        session_id: &str,
        attachment_id: &str,
    ) -> Result<(), AttachmentError> {
        let mut inner = lock(&self.inner);
        self.sweep_locked(&mut inner, now_ms());
        let key = Self::active_record_key(&inner, owner, session_id, attachment_id)?;
        let Some(mut record) = inner.attachments.remove(attachment_id) else {
            return Err(AttachmentError::NotFound);
        };
        inner.active.remove(&key);
        fail_pending(&mut record, ERR_ATTACHMENT_DETACHED);
        let surface = record.surface.clone();
        drop(inner);
        self.cv.notify_all();
        self.events.publish(
            owner,
            "attachment.detached",
            json!({
                "sessionId": session_id,
                "attachmentId": attachment_id,
                "surface": surface,
                "reason": "requested",
            }),
        );
        Ok(())
    }

    /// Mark an attachment disconnected: pending requests fail immediately and
    /// the token is unusable; after [`DISCONNECT_GRACE_MS`] the sweep removes
    /// it and emits `attachment.detached` reason `"disconnected"`.
    pub fn disconnect(
        &self,
        owner: &str,
        session_id: &str,
        attachment_id: &str,
    ) -> Result<(), AttachmentError> {
        let mut inner = lock(&self.inner);
        let now = now_ms();
        self.sweep_locked(&mut inner, now);
        let _ = Self::active_record_key(&inner, owner, session_id, attachment_id)?;
        let Some(record) = inner.attachments.get_mut(attachment_id) else {
            return Err(AttachmentError::NotFound);
        };
        record.connected = false;
        record.disconnected_at_ms = Some(now);
        record.last_seen_ms = now;
        fail_pending(record, ERR_ATTACHMENT_DISCONNECTED);
        drop(inner);
        self.cv.notify_all();
        Ok(())
    }

    pub fn list(&self, owner: &str, session_id: &str) -> Vec<AttachmentSummary> {
        let mut inner = lock(&self.inner);
        self.sweep_locked(&mut inner, now_ms());
        let mut list: Vec<AttachmentSummary> = inner
            .attachments
            .values()
            .filter(|record| record.owner == owner && record.session_id == session_id)
            .map(|record| AttachmentSummary {
                id: record.id.clone(),
                surface: record.surface.clone(),
                connected: record.connected,
                last_seen: record.last_seen_ms,
            })
            .collect();
        list.sort_by(|a, b| a.surface.cmp(&b.surface).then_with(|| a.id.cmp(&b.id)));
        list
    }

    /// Read-only state snapshot alias used by future server tool routing.
    pub fn state(&self, owner: &str, session_id: &str) -> Vec<AttachmentSummary> {
        self.list(owner, session_id)
    }

    /// All active, connected `browser` attachments as `(owner, session, id)`.
    /// Used by the frame pump; the attachment registry remains the only
    /// source of truth for which surface may produce frames (#92).
    pub fn active_browser(&self) -> Vec<(String, String, String)> {
        let mut inner = lock(&self.inner);
        self.sweep_locked(&mut inner, now_ms());
        let mut out: Vec<(String, String, String)> = inner
            .attachments
            .values()
            .filter(|record| record.surface == "browser" && record.connected)
            .filter(|record| {
                inner.active.get(&(
                    record.owner.clone(),
                    record.session_id.clone(),
                    record.surface.clone(),
                )) == Some(&record.id)
            })
            .map(|record| {
                (
                    record.owner.clone(),
                    record.session_id.clone(),
                    record.id.clone(),
                )
            })
            .collect();
        out.sort();
        out
    }

    /// Long-poll for the next queued command for an active attachment token.
    /// Returns `Ok(None)` when `wait` elapses without a command. A command is
    /// popped exactly once (at-most-once delivery, no replay).
    pub fn poll_command(
        &self,
        owner: &str,
        session_id: &str,
        attachment_id: &str,
        wait: Duration,
    ) -> Result<Option<Value>, AttachmentError> {
        let deadline = Instant::now() + wait;
        let mut inner = lock(&self.inner);
        loop {
            let now = now_ms();
            self.sweep_locked(&mut inner, now);
            let _ = Self::active_record_key(&inner, owner, session_id, attachment_id)?;
            let payload = {
                let record = inner
                    .attachments
                    .get_mut(attachment_id)
                    .ok_or(AttachmentError::NotFound)?;
                if !record.connected {
                    return Err(AttachmentError::NotFound);
                }
                record.last_seen_ms = now;
                let mut found = None;
                while let Some(request_id) = record.commands.pop_front() {
                    if let Some(pending) = record.pending.get(&request_id) {
                        found = Some(json!({
                            "requestID": request_id,
                            "tool": pending.tool,
                            "args": pending.args,
                        }));
                        break;
                    }
                }
                found
            };
            if let Some(payload) = payload {
                return Ok(Some(payload));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            // Keep the long-poll attachment alive while it is waiting, but
            // wake periodically so detach/replace notifications are observed.
            let step = remaining.min(Duration::from_millis((self.idle_ttl_ms / 2).max(50)));
            let (guard, _) = self
                .cv
                .wait_timeout(inner, step)
                .unwrap_or_else(|error| error.into_inner());
            inner = guard;
        }
    }

    /// Complete one delivered/queued command exactly once. Retries, expired
    /// request ids and inactive tokens answer `NotFound`.
    pub fn submit_result(
        &self,
        owner: &str,
        session_id: &str,
        attachment_id: &str,
        request_id: &str,
        outcome: Result<Value, String>,
    ) -> Result<(), AttachmentError> {
        if request_id.is_empty() || request_id.len() > 128 {
            return Err(AttachmentError::BadRequest(
                "requestID must be a non-empty string of at most 128 characters".to_string(),
            ));
        }
        match &outcome {
            Ok(value) => {
                let size = serde_json::to_vec(value)
                    .map_err(|_| AttachmentError::BadRequest("invalid result".to_string()))?
                    .len();
                if size > MAX_RESULT_BYTES {
                    return Err(AttachmentError::PayloadTooLarge);
                }
            }
            Err(message) => {
                if message.is_empty() {
                    return Err(AttachmentError::BadRequest(
                        "error must not be empty".to_string(),
                    ));
                }
                if message.len() > MAX_RESULT_BYTES {
                    return Err(AttachmentError::PayloadTooLarge);
                }
            }
        }
        let mut inner = lock(&self.inner);
        let now = now_ms();
        self.sweep_locked(&mut inner, now);
        let _ = Self::active_record_key(&inner, owner, session_id, attachment_id)?;
        let Some(record) = inner.attachments.get_mut(attachment_id) else {
            return Err(AttachmentError::NotFound);
        };
        if !record.connected {
            return Err(AttachmentError::NotFound);
        }
        let Some(pending) = record.pending.remove(request_id) else {
            return Err(AttachmentError::NotFound);
        };
        record.commands.retain(|id| id != request_id);
        record.last_seen_ms = now;
        let _ = pending.tx.send(PendingOutcome::Completed(outcome));
        Ok(())
    }

    /// Enqueue a command for the active attachment of `(owner, session, surface)`
    /// and wait up to `timeout` for the client's result. Arguments and results
    /// stay in memory; only ID/status `attachment.control` is evented.
    pub fn request(
        &self,
        owner: &str,
        session_id: &str,
        surface: &str,
        tool: &str,
        args: &Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        if tool.is_empty()
            || tool.len() > MAX_TOOL_LEN
            || tool.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err("invalid attachment tool name".to_string());
        }
        let args_size = serde_json::to_vec(args)
            .map_err(|_| "invalid attachment arguments".to_string())?
            .len();
        if args_size > MAX_ARGS_BYTES {
            return Err("attachment command arguments too large".to_string());
        }
        let key = (
            owner.to_string(),
            session_id.to_string(),
            surface.to_string(),
        );
        let (request_id, attachment_id, rx) = {
            let mut inner = lock(&self.inner);
            self.sweep_locked(&mut inner, now_ms());
            let Some(attachment_id) = inner.active.get(&key).cloned() else {
                return Err(format!("attachment required for surface '{surface}'"));
            };
            {
                let Some(record) = inner.attachments.get(&attachment_id) else {
                    return Err(ERR_ATTACHMENT_UNAVAILABLE.to_string());
                };
                if !record.connected {
                    return Err(ERR_ATTACHMENT_UNAVAILABLE.to_string());
                }
                if record.pending.len() >= MAX_QUEUE_DEPTH {
                    return Err("attachment command queue is full".to_string());
                }
            }
            let request_id = loop {
                let candidate = crate::db::random_id("atr_");
                if inner
                    .attachments
                    .values()
                    .all(|record| !record.pending.contains_key(&candidate))
                {
                    break candidate;
                }
            };
            let (tx, rx) = mpsc::sync_channel(1);
            let Some(record) = inner.attachments.get_mut(&attachment_id) else {
                return Err(ERR_ATTACHMENT_UNAVAILABLE.to_string());
            };
            record.commands.push_back(request_id.clone());
            record.pending.insert(
                request_id.clone(),
                PendingCommand {
                    tool: tool.to_string(),
                    args: args.clone(),
                    tx,
                },
            );
            (request_id, attachment_id, rx)
        };
        self.events.publish(
            owner,
            "attachment.control",
            json!({
                "sessionId": session_id,
                "attachmentId": attachment_id,
                "requestId": request_id,
                "status": "queued",
            }),
        );
        self.cv.notify_all();
        match rx.recv_timeout(timeout) {
            Ok(PendingOutcome::Completed(Ok(value))) => Ok(value),
            Ok(PendingOutcome::Completed(Err(error))) => Err(error),
            Ok(PendingOutcome::Failed(reason)) => Err(reason),
            Err(RecvTimeoutError::Timeout) => {
                let still_pending = {
                    let mut inner = lock(&self.inner);
                    if let Some(record) = inner.attachments.get_mut(&attachment_id) {
                        record.commands.retain(|id| id != &request_id);
                        record.pending.remove(&request_id).is_some()
                    } else {
                        false
                    }
                };
                if still_pending {
                    return Err("attachment command timed out".to_string());
                }
                match rx.try_recv() {
                    Ok(PendingOutcome::Completed(Ok(value))) => Ok(value),
                    Ok(PendingOutcome::Completed(Err(error))) => Err(error),
                    Ok(PendingOutcome::Failed(reason)) => Err(reason),
                    Err(_) => Err("attachment command timed out".to_string()),
                }
            }
            Err(RecvTimeoutError::Disconnected) => Err("attachment command failed".to_string()),
        }
    }

    /// Require an active, connected attachment of exactly this owner, session
    /// and surface (fixed errors, fail-closed for surface-bound tools).
    pub fn require_attachment(
        &self,
        owner: &str,
        session_id: &str,
        surface: &str,
    ) -> Result<ActiveAttachment, String> {
        let mut inner = lock(&self.inner);
        self.sweep_locked(&mut inner, now_ms());
        let key = (
            owner.to_string(),
            session_id.to_string(),
            surface.to_string(),
        );
        let Some(id) = inner.active.get(&key) else {
            return Err(format!("attachment required for surface '{surface}'"));
        };
        let Some(record) = inner.attachments.get(id) else {
            return Err(ERR_ATTACHMENT_UNAVAILABLE.to_string());
        };
        if !record.connected {
            return Err(ERR_ATTACHMENT_UNAVAILABLE.to_string());
        }
        Ok(ActiveAttachment {
            id: record.id.clone(),
            owner: record.owner.clone(),
            session_id: record.session_id.clone(),
            surface: record.surface.clone(),
            version: record.version,
            seq: record.seq,
            connected: record.connected,
            last_seen_ms: record.last_seen_ms,
        })
    }
}

/// Surface required by a tool name, if it is surface-bound. Future browser
/// tools (`browser_*`) require a `browser` attachment; all other tools are
/// unchanged and return `None`.
pub fn surface_for_tool(tool: &str) -> Option<&'static str> {
    if tool == "browser" || tool.starts_with("browser_") {
        Some("browser")
    } else {
        None
    }
}

pub fn is_surface_bound_tool(tool: &str) -> bool {
    surface_for_tool(tool).is_some()
}

/// Fail-closed authorization helper for surface-bound tools. Non-surface
/// tools always pass. Surface tools require an active, connected attachment
/// of the same owner and session; there is no fallback or implicit surface.
pub fn authorize_surface_tool(
    registry: &AttachmentRegistry,
    owner: &str,
    session_id: &str,
    tool: &str,
) -> Result<(), String> {
    let Some(surface) = surface_for_tool(tool) else {
        return Ok(());
    };
    registry
        .require_attachment(owner, session_id, surface)
        .map(|_| ())
}

/// Same helper when the agent has no registry wired: surface tools fail
/// closed with the fixed unavailable error instead of being allowed.
pub fn authorize_surface_tool_with(
    registry: Option<&Arc<AttachmentRegistry>>,
    owner: &str,
    session_id: &str,
    tool: &str,
) -> Result<(), String> {
    if !is_surface_bound_tool(tool) {
        return Ok(());
    }
    match registry {
        Some(registry) => authorize_surface_tool(registry, owner, session_id, tool),
        None => Err(ERR_ATTACHMENT_UNAVAILABLE.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup(ttl: u64) -> (Arc<AttachmentRegistry>, Arc<EventBus>) {
        let bus = Arc::new(EventBus::new());
        (Arc::new(AttachmentRegistry::new(bus.clone(), ttl)), bus)
    }

    fn event_types(bus: &EventBus, owner: &str, since: u64) -> Vec<Value> {
        let sub = bus.subscribe(owner, Some(since));
        let mut out = Vec::new();
        while let Ok(event) = sub.rx.try_recv() {
            out.push(event.as_ref().clone());
        }
        out
    }

    fn next_control(sub: &crate::events::Subscription) -> Value {
        loop {
            let event = sub.rx.recv_timeout(Duration::from_secs(2)).unwrap();
            if event["type"] == "attachment.control" {
                return event.as_ref().clone();
            }
        }
    }

    #[test]
    fn attach_list_require_and_owner_isolation() {
        let (registry, _) = setup(300);
        let first = registry
            .attach(
                "alice",
                "ses_1",
                "browser",
                4,
                json!({"secret": "cap-marker"}),
            )
            .unwrap();
        assert!(first.attachment_id.starts_with("att_"));
        assert_eq!(first.seq, 1);
        let list = registry.list("alice", "ses_1");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, first.attachment_id);
        assert_eq!(list[0].surface, "browser");
        assert!(list[0].connected);
        // Foreign owner and foreign session see nothing and cannot use it.
        assert!(registry.list("bob", "ses_1").is_empty());
        assert!(registry.list("alice", "ses_2").is_empty());
        assert_eq!(
            registry
                .detach("bob", "ses_1", &first.attachment_id)
                .unwrap_err(),
            AttachmentError::NotFound
        );
        assert!(registry
            .submit_result("bob", "ses_1", &first.attachment_id, "atr_x", Ok(json!({})))
            .is_err());
        // Same session id string for another owner is a separate key.
        let bob = registry
            .attach("bob", "ses_1", "browser", 4, json!({}))
            .unwrap();
        assert_ne!(bob.attachment_id, first.attachment_id);
        assert!(registry
            .require_attachment("alice", "ses_1", "browser")
            .is_ok());
        assert!(registry
            .require_attachment("bob", "ses_1", "browser")
            .is_ok());
        assert!(registry
            .require_attachment("alice", "ses_2", "browser")
            .is_err());
        // Invalid inputs are hard errors.
        for (surface, version, caps) in [
            ("", 4, json!({})),
            ("bad space", 4, json!({})),
            ("x".repeat(65).as_str(), 4, json!({})),
            ("browser", 0, json!({})),
            ("browser", 101, json!({})),
            ("browser", 4, json!("not-object")),
            ("browser", 4, json!({"big": "x".repeat(5000)})),
        ] {
            assert!(registry
                .attach("alice", "ses_1", surface, version, caps)
                .is_err());
        }
    }

    #[test]
    fn replace_invalidates_old_and_fails_pending() {
        let (registry, bus) = setup(300);
        let first = registry
            .attach("alice", "ses_1", "browser", 4, json!({}))
            .unwrap();
        let old_id = first.attachment_id.clone();
        let runner = {
            let registry = registry.clone();
            std::thread::spawn(move || {
                registry.request(
                    "alice",
                    "ses_1",
                    "browser",
                    "browser_open",
                    &json!({"url": "https://secret.invalid/args-marker"}),
                    Duration::from_secs(5),
                )
            })
        };
        // Wait for the pending command to be queued (control event).
        let sub = bus.subscribe("alice", None);
        let control = next_control(&sub);
        assert_eq!(control["type"], "attachment.control");
        let request_id = control["data"]["requestId"].as_str().unwrap().to_string();
        let second = registry
            .attach("alice", "ses_1", "browser", 4, json!({}))
            .unwrap();
        assert_eq!(second.replaced.as_deref(), Some(old_id.as_str()));
        let rejected = runner.join().unwrap();
        assert_eq!(rejected.unwrap_err(), ERR_ATTACHMENT_REPLACED);
        // Old token cannot command or result; new token works.
        assert_eq!(
            registry
                .poll_command("alice", "ses_1", &old_id, Duration::from_millis(10))
                .unwrap_err(),
            AttachmentError::NotFound
        );
        assert_eq!(
            registry
                .submit_result(
                    "alice",
                    "ses_1",
                    &old_id,
                    &request_id,
                    Ok(json!({"leak": "result-marker"}))
                )
                .unwrap_err(),
            AttachmentError::NotFound
        );
        assert_eq!(
            registry
                .require_attachment("alice", "ses_1", "browser")
                .unwrap()
                .id,
            second.attachment_id
        );
        // Event mentions IDs/status only, never arguments/urls/capabilities.
        let events = event_types(&bus, "alice", 0);
        assert!(events.iter().any(|e| e["type"] == "attachment.replaced"));
        let text = serde_json::to_string(&events).unwrap();
        assert!(!text.contains("args-marker"));
        assert!(!text.contains("secret.invalid"));
        assert!(!text.contains("result-marker"));
        let replaced_event = events
            .iter()
            .find(|e| e["type"] == "attachment.replaced")
            .unwrap();
        assert_eq!(
            replaced_event["data"]["replacedAttachmentId"],
            old_id.as_str()
        );
        assert_eq!(
            replaced_event["data"]["attachmentId"],
            second.attachment_id.as_str()
        );
    }

    #[test]
    fn command_result_roundtrip_at_most_once_and_caps() {
        let (registry, bus) = setup(300);
        let attach = registry
            .attach(
                "alice",
                "ses_1",
                "browser",
                4,
                json!({"token": "cap-secret"}),
            )
            .unwrap();
        let id = attach.attachment_id.clone();
        let args_marker = "args-secret-marker";
        let result_marker = "result-secret-marker";
        let runner = {
            let registry = registry.clone();
            std::thread::spawn(move || {
                registry.request(
                    "alice",
                    "ses_1",
                    "browser",
                    "browser_click",
                    &json!({"url": format!("https://user:pass@example.invalid/{args_marker}")}),
                    Duration::from_secs(5),
                )
            })
        };
        let command = loop {
            match registry
                .poll_command("alice", "ses_1", &id, Duration::from_millis(500))
                .unwrap()
            {
                Some(command) => break command,
                None => continue,
            }
        };
        assert!(command["requestID"].as_str().unwrap().starts_with("atr_"));
        assert_eq!(command["tool"], "browser_click");
        assert!(command["args"]
            .to_string()
            .contains("https://user:pass@example.invalid"));
        // Delivered at most once: another poll does not replay it.
        assert_eq!(
            registry
                .poll_command("alice", "ses_1", &id, Duration::from_millis(20))
                .unwrap(),
            None
        );
        // Wrong request id rejected.
        assert_eq!(
            registry
                .submit_result("alice", "ses_1", &id, "atr_wrong", Ok(json!({"x": 1})))
                .unwrap_err(),
            AttachmentError::NotFound
        );
        let request_id = command["requestID"].as_str().unwrap().to_string();
        // Oversized result rejected and stays pending.
        assert_eq!(
            registry
                .submit_result(
                    "alice",
                    "ses_1",
                    &id,
                    &request_id,
                    Ok(json!({"big": "x".repeat(MAX_RESULT_BYTES + 1)}))
                )
                .unwrap_err(),
            AttachmentError::PayloadTooLarge
        );
        registry
            .submit_result(
                "alice",
                "ses_1",
                &id,
                &request_id,
                Ok(json!({"text": result_marker, "n": 7})),
            )
            .unwrap();
        let result = runner.join().unwrap().unwrap();
        assert_eq!(result["text"], result_marker);
        assert_eq!(result["n"], 7);
        // Retry after result is rejected (no replay).
        assert_eq!(
            registry
                .submit_result("alice", "ses_1", &id, &request_id, Ok(json!({})))
                .unwrap_err(),
            AttachmentError::NotFound
        );
        // Events never carry arguments, result, URL or credentials.
        let sub = bus.subscribe("alice", Some(0));
        let mut events = Vec::new();
        while let Ok(event) = sub.rx.try_recv() {
            events.push(event.as_ref().clone());
        }
        assert!(events.iter().any(|e| e["type"] == "attachment.control"));
        let text = serde_json::to_string(&events).unwrap();
        for marker in [
            args_marker,
            result_marker,
            "https://",
            "user:pass",
            "cap-secret",
            "browser_click",
        ] {
            assert!(!text.contains(marker), "event leaked {marker}: {text}");
        }
    }

    #[test]
    fn timeout_detach_disconnect_and_old_token_fail_without_replay() {
        let (registry, bus) = setup(300);
        let attach = registry
            .attach("alice", "ses_1", "browser", 4, json!({}))
            .unwrap();
        let id = attach.attachment_id.clone();
        let sub = bus.subscribe("alice", None);
        // Timeout fails pending and removes the command queue entry.
        let timed_out = registry.request(
            "alice",
            "ses_1",
            "browser",
            "browser_open",
            &json!({}),
            Duration::from_millis(40),
        );
        assert_eq!(timed_out.unwrap_err(), "attachment command timed out");
        let control = next_control(&sub);
        let timed_out_id = control["data"]["requestId"].as_str().unwrap().to_string();
        assert_eq!(
            registry
                .poll_command("alice", "ses_1", &id, Duration::from_millis(20))
                .unwrap(),
            None
        );
        assert_eq!(
            registry
                .submit_result("alice", "ses_1", &id, &timed_out_id, Ok(json!({})))
                .unwrap_err(),
            AttachmentError::NotFound
        );

        // Detach fails a pending request and old token is dead.
        let runner = {
            let registry = registry.clone();
            std::thread::spawn(move || {
                registry.request(
                    "alice",
                    "ses_1",
                    "browser",
                    "browser_open",
                    &json!({}),
                    Duration::from_secs(5),
                )
            })
        };
        let control = next_control(&sub);
        let detach_request = control["data"]["requestId"].as_str().unwrap().to_string();
        registry.detach("alice", "ses_1", &id).unwrap();
        assert_eq!(runner.join().unwrap().unwrap_err(), ERR_ATTACHMENT_DETACHED);
        assert_eq!(
            registry
                .poll_command("alice", "ses_1", &id, Duration::from_millis(10))
                .unwrap_err(),
            AttachmentError::NotFound
        );
        assert_eq!(
            registry
                .submit_result("alice", "ses_1", &id, &detach_request, Ok(json!({})))
                .unwrap_err(),
            AttachmentError::NotFound
        );
        assert_eq!(
            registry.detach("alice", "ses_1", &id).unwrap_err(),
            AttachmentError::NotFound
        );
        assert!(registry.list("alice", "ses_1").is_empty());

        // Disconnect fails pending immediately; after grace sweep detaches.
        let second = registry
            .attach("alice", "ses_1", "browser", 4, json!({}))
            .unwrap();
        let id2 = second.attachment_id.clone();
        let runner = {
            let registry = registry.clone();
            std::thread::spawn(move || {
                registry.request(
                    "alice",
                    "ses_1",
                    "browser",
                    "browser_open",
                    &json!({}),
                    Duration::from_secs(5),
                )
            })
        };
        let control = next_control(&sub);
        let disconnect_request = control["data"]["requestId"].as_str().unwrap().to_string();
        registry.disconnect("alice", "ses_1", &id2).unwrap();
        assert_eq!(
            runner.join().unwrap().unwrap_err(),
            ERR_ATTACHMENT_DISCONNECTED
        );
        assert!(registry
            .require_attachment("alice", "ses_1", "browser")
            .is_err());
        assert_eq!(
            registry
                .poll_command("alice", "ses_1", &id2, Duration::from_millis(10))
                .unwrap_err(),
            AttachmentError::NotFound
        );
        assert_eq!(
            registry
                .submit_result("alice", "ses_1", &id2, &disconnect_request, Ok(json!({})))
                .unwrap_err(),
            AttachmentError::NotFound
        );
        assert!(!registry.list("alice", "ses_1")[0].connected);
        let now = registry.list("alice", "ses_1")[0].last_seen;
        assert_eq!(registry.reap_at(now + DISCONNECT_GRACE_MS - 1), 0);
        assert_eq!(registry.reap_at(now + DISCONNECT_GRACE_MS), 1);
        assert!(registry.list("alice", "ses_1").is_empty());
    }

    #[test]
    fn idle_ttl_expires_lazily_and_tool_authorization_fails_closed() {
        let (registry, bus) = setup(300);
        // Browser tools require an active attachment of the same owner/session.
        assert!(authorize_surface_tool(&registry, "alice", "ses_1", "browser_open").is_err());
        assert!(authorize_surface_tool_with(None, "alice", "ses_1", "browser_open").is_err());
        // Non surface tools are unchanged.
        assert!(authorize_surface_tool(&registry, "alice", "ses_1", "shell").is_ok());
        assert!(authorize_surface_tool_with(None, "alice", "ses_1", "shell").is_ok());
        let attach = registry
            .attach("alice", "ses_1", "browser", 4, json!({}))
            .unwrap();
        assert!(authorize_surface_tool(&registry, "alice", "ses_1", "browser_open").is_ok());
        // Same owner but different session, or different owner, fail closed.
        assert!(authorize_surface_tool(&registry, "alice", "ses_other", "browser_open").is_err());
        assert!(authorize_surface_tool(&registry, "bob", "ses_1", "browser_open").is_err());
        // TTL expiry triggers on an operation and emits detached reason idle.
        let last_seen = registry.list("alice", "ses_1")[0].last_seen;
        assert_eq!(registry.reap_at(last_seen + 299_999), 0);
        assert_eq!(registry.reap_at(last_seen + 300_000), 1);
        assert!(registry
            .require_attachment("alice", "ses_1", "browser")
            .is_err());
        assert_eq!(
            registry
                .detach("alice", "ses_1", &attach.attachment_id)
                .unwrap_err(),
            AttachmentError::NotFound
        );
        let sub = bus.subscribe("alice", Some(0));
        let mut events = Vec::new();
        while let Ok(event) = sub.rx.try_recv() {
            events.push(event.as_ref().clone());
        }
        let detached = events
            .iter()
            .find(|e| e["type"] == "attachment.detached")
            .unwrap();
        assert_eq!(detached["data"]["reason"], "idle");
        assert_eq!(
            detached["data"]["attachmentId"],
            attach.attachment_id.as_str()
        );
    }

    #[test]
    fn csprng_identifiers_and_full_queue_depth() {
        let (registry, _bus) = setup(300);
        let first = registry
            .attach("alice", "ses_1", "browser", 4, json!({}))
            .unwrap();
        let second = registry
            .attach("alice", "ses_2", "browser", 4, json!({}))
            .unwrap();
        for id in [&first.attachment_id, &second.attachment_id] {
            assert!(id.starts_with("att_"));
            assert_eq!(id.len(), 4 + 24, "att ids use 96-bit random hex: {id}");
            assert!(id[4..].chars().all(|c| c.is_ascii_hexdigit()));
        }
        assert_ne!(first.attachment_id, second.attachment_id);

        let (registry, bus) = setup(300);
        let attach = registry
            .attach("alice", "ses_1", "browser", 4, json!({}))
            .unwrap();
        let id = attach.attachment_id.clone();
        let sub = bus.subscribe("alice", None);
        let mut threads = Vec::new();
        for _ in 0..MAX_QUEUE_DEPTH {
            let registry = registry.clone();
            threads.push(std::thread::spawn(move || {
                registry.request(
                    "alice",
                    "ses_1",
                    "browser",
                    "browser_open",
                    &json!({}),
                    Duration::from_secs(5),
                )
            }));
        }
        let mut request_ids = std::collections::HashSet::new();
        for _ in 0..MAX_QUEUE_DEPTH {
            let control = next_control(&sub);
            let request_id = control["data"]["requestId"].as_str().unwrap().to_string();
            assert!(request_id.starts_with("atr_"));
            assert_eq!(request_id.len(), 4 + 24);
            assert!(request_id[4..].chars().all(|c| c.is_ascii_hexdigit()));
            request_ids.insert(request_id);
        }
        assert_eq!(request_ids.len(), MAX_QUEUE_DEPTH);
        assert_eq!(
            registry
                .request(
                    "alice",
                    "ses_1",
                    "browser",
                    "browser_open",
                    &json!({}),
                    Duration::from_millis(50),
                )
                .unwrap_err(),
            "attachment command queue is full"
        );
        registry.detach("alice", "ses_1", &id).unwrap();
        for thread in threads {
            assert_eq!(thread.join().unwrap().unwrap_err(), ERR_ATTACHMENT_DETACHED);
        }
    }
}
