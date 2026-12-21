//! Session-bound client attachments (#89) — in-memory control plane only.
//!
//! Attachments are keyed by `(owner, session_id, surface)`: at most one
//! controller plus a bounded number of viewers per key. They carry only IDs,
//! status and small bounded JSON command payloads. No browser/CDP/frame bytes
//! or database rows exist here, and no command argument or result value is
//! ever published on the event bus, in audit rows or persisted.
//!
//! Semantics:
//! - A new controller attach for the same key replaces the old controller,
//!   fails its pending commands and emits `attachment.replaced`; the old
//!   attachment never auto-returns. Viewers never replace anyone and never
//!   receive commands.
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
/// Viewer attachments allowed per `(owner, session, surface)` in addition to
/// the single controller attachment.
pub const MAX_VIEWERS_PER_KEY: usize = 4;
/// Total live attachments per owner, and across all owners.
pub const MAX_ATTACHMENTS_PER_OWNER: usize = 16;
pub const MAX_ATTACHMENTS_GLOBAL: usize = 64;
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
    LimitReached,
}

impl fmt::Display for AttachmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AttachmentError::NotFound => write!(f, "Not found"),
            AttachmentError::BadRequest(message) => write!(f, "{message}"),
            AttachmentError::PayloadTooLarge => write!(f, "payload too large"),
            AttachmentError::LimitReached => write!(f, "attachment limit reached"),
        }
    }
}

/// A viewer may read the owner surface (and keep the frame pump alive) but
/// never drives the browser; exactly one controller per key receives commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachmentRole {
    Viewer,
    Controller,
}

impl AttachmentRole {
    pub fn as_str(self) -> &'static str {
        match self {
            AttachmentRole::Viewer => "viewer",
            AttachmentRole::Controller => "controller",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "viewer" => Some(AttachmentRole::Viewer),
            "controller" => Some(AttachmentRole::Controller),
            _ => None,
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
    pub role: AttachmentRole,
    pub connected: bool,
    pub last_seen: i64,
}

impl AttachmentSummary {
    pub fn to_json(&self) -> Value {
        json!({
            "surface": self.surface,
            "id": self.id,
            "role": self.role.as_str(),
            "connected": self.connected,
            "lastSeen": self.last_seen,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachResult {
    pub attachment_id: String,
    pub seq: u64,
    pub role: AttachmentRole,
    pub replaced: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ActiveAttachment {
    pub id: String,
    pub owner: String,
    pub session_id: String,
    pub surface: String,
    pub role: AttachmentRole,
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
    role: AttachmentRole,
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
            let key = (
                record.owner.clone(),
                record.session_id.clone(),
                record.surface.clone(),
            );
            if inner.active.get(&key) == Some(&record.id) {
                inner.active.remove(&key);
            }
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

    /// Attach the single controller for `(owner, session, surface)`; kept as
    /// the five-argument entry point for existing callers.
    pub fn attach(
        &self,
        owner: &str,
        session_id: &str,
        surface: &str,
        version: i64,
        capabilities: Value,
    ) -> Result<AttachResult, AttachmentError> {
        self.attach_with_role(
            owner,
            session_id,
            surface,
            version,
            capabilities,
            AttachmentRole::Controller,
        )
    }

    /// Attach a controller (replacing the previous controller) or an
    /// additional read-only viewer. Viewers never enter the controller slot,
    /// so they can neither receive commands nor invalidate the controller.
    pub fn attach_with_role(
        &self,
        owner: &str,
        session_id: &str,
        surface: &str,
        version: i64,
        capabilities: Value,
        role: AttachmentRole,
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
        if role == AttachmentRole::Viewer {
            let viewers = inner
                .attachments
                .values()
                .filter(|record| {
                    record.role == AttachmentRole::Viewer
                        && record.owner == owner
                        && record.session_id == session_id
                        && record.surface == surface
                })
                .count();
            if viewers >= MAX_VIEWERS_PER_KEY {
                return Err(AttachmentError::LimitReached);
            }
        }
        // A controller attach replaces the existing controller of this key, so
        // it is net-zero for the owner/global caps (a page reload at the cap
        // must not fail).
        let replaces = role == AttachmentRole::Controller
            && inner
                .active
                .get(&key)
                .is_some_and(|id| inner.attachments.contains_key(id));
        if !replaces {
            let owner_total = inner
                .attachments
                .values()
                .filter(|record| record.owner == owner)
                .count();
            if owner_total >= MAX_ATTACHMENTS_PER_OWNER
                || inner.attachments.len() >= MAX_ATTACHMENTS_GLOBAL
            {
                return Err(AttachmentError::LimitReached);
            }
        }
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
        if role == AttachmentRole::Controller {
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
                            "role": role.as_str(),
                        }),
                    );
                }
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
                    "role": role.as_str(),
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
                role,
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
        if role == AttachmentRole::Controller {
            inner.active.insert(key, attachment_id.clone());
        }
        self.cv.notify_all();
        Ok(AttachResult {
            attachment_id,
            seq,
            role,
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
        let is_controller = inner.active.get(&key).map(String::as_str) == Some(attachment_id);
        if !is_controller && record.role != AttachmentRole::Viewer {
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
        if inner.active.get(&key).map(String::as_str) == Some(attachment_id) {
            inner.active.remove(&key);
        }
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

    /// Forget one owner on delete: drop their attachment records and active
    /// slots, fail pending commands and clear their sequence number. A later
    /// account with the same name starts without inherited attachments.
    pub fn remove_owner(&self, owner: &str) {
        let mut inner = lock(&self.inner);
        let ids: Vec<String> = inner
            .attachments
            .iter()
            .filter(|(_, record)| record.owner == owner)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            if let Some(mut record) = inner.attachments.remove(&id) {
                let key = (
                    record.owner.clone(),
                    record.session_id.clone(),
                    record.surface.clone(),
                );
                if inner.active.get(&key) == Some(&record.id) {
                    inner.active.remove(&key);
                }
                fail_pending(&mut record, ERR_ATTACHMENT_DISCONNECTED);
            }
        }
        inner.next_seq.remove(owner);
        drop(inner);
        self.cv.notify_all();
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
                role: record.role,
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
        // One capture per owner/session, no matter how many viewers watch it:
        // the controller wins, otherwise any connected viewer keeps it alive.
        let mut primary: BTreeMap<(String, String), String> = BTreeMap::new();
        for record in inner
            .attachments
            .values()
            .filter(|record| record.surface == "browser" && record.connected)
        {
            let key = (record.owner.clone(), record.session_id.clone());
            let is_controller = inner.active.get(&(
                record.owner.clone(),
                record.session_id.clone(),
                record.surface.clone(),
            )) == Some(&record.id);
            match primary.entry(key) {
                std::collections::btree_map::Entry::Occupied(mut entry) => {
                    if is_controller {
                        entry.insert(record.id.clone());
                    }
                }
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(record.id.clone());
                }
            }
        }
        primary
            .into_iter()
            .map(|((owner, session), id)| (owner, session, id))
            .collect()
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
    /// and surface (fixed errors, fail-closed for visible-surface consumers).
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
            role: record.role,
            version: record.version,
            seq: record.seq,
            connected: record.connected,
            last_seen_ms: record.last_seen_ms,
        })
    }

    /// Require one specific connected attachment of this owner/session/surface.
    /// Unlike [`Self::require_view_attachment`], this never falls back to another
    /// attachment: a client that attached as the second viewer keeps its own
    /// identity, role and ticket binding. Counts as activity for the idle TTL.
    pub fn require_owned_attachment(
        &self,
        owner: &str,
        session_id: &str,
        surface: &str,
        attachment_id: &str,
    ) -> Result<ActiveAttachment, String> {
        let mut inner = lock(&self.inner);
        self.sweep_locked(&mut inner, now_ms());
        let record = inner
            .attachments
            .get_mut(attachment_id)
            .ok_or_else(|| ERR_ATTACHMENT_UNAVAILABLE.to_string())?;
        if record.owner != owner || record.session_id != session_id || record.surface != surface {
            return Err(ERR_ATTACHMENT_UNAVAILABLE.to_string());
        }
        if !record.connected {
            return Err(ERR_ATTACHMENT_UNAVAILABLE.to_string());
        }
        record.last_seen_ms = now_ms();
        Ok(ActiveAttachment {
            id: record.id.clone(),
            owner: record.owner.clone(),
            session_id: record.session_id.clone(),
            surface: record.surface.clone(),
            role: record.role,
            version: record.version,
            seq: record.seq,
            connected: record.connected,
            last_seen_ms: record.last_seen_ms,
        })
    }

    /// Refresh `lastSeen` for every connected attachment of this key. A frame
    /// read means a client is actively watching (and the frame pump must not
    /// keep an idle attachment alive by itself). Never authorizes anything.
    /// Returns how many attachments were touched.
    pub fn touch_surface(&self, owner: &str, session_id: &str, surface: &str) -> usize {
        let mut inner = lock(&self.inner);
        let now = now_ms();
        let mut touched = 0;
        for record in inner.attachments.values_mut() {
            if record.connected
                && record.owner == owner
                && record.session_id == session_id
                && record.surface == surface
            {
                record.last_seen_ms = now;
                touched += 1;
            }
        }
        touched
    }

    /// Mark client activity on one attachment (WebSocket messages, frame
    /// reads). Unknown or foreign ids are ignored: this never reveals
    /// existence and never authorizes anything.
    pub fn touch_attachment(
        &self,
        owner: &str,
        session_id: &str,
        surface: &str,
        attachment_id: &str,
    ) -> bool {
        let mut inner = lock(&self.inner);
        let Some(record) = inner.attachments.get_mut(attachment_id) else {
            return false;
        };
        if record.owner != owner || record.session_id != session_id || record.surface != surface {
            return false;
        }
        record.last_seen_ms = now_ms();
        true
    }

    /// Require any connected attachment for read-only consumers (the frame
    /// pump): the controller if connected, otherwise the connected viewer with
    /// the smallest id. Never authorizes commands; callers that drive the
    /// browser must use [`Self::require_attachment`] and check
    /// [`ActiveAttachment::role`].
    pub fn require_view_attachment(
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
        let controller = inner.active.get(&key).cloned();
        let id = match controller {
            Some(id) => {
                let connected = inner
                    .attachments
                    .get(&id)
                    .is_some_and(|record| record.connected);
                if connected {
                    id
                } else if let Some(viewer) =
                    Self::first_connected(&inner, owner, session_id, surface)
                {
                    viewer
                } else {
                    return Err(ERR_ATTACHMENT_UNAVAILABLE.to_string());
                }
            }
            None => Self::first_connected(&inner, owner, session_id, surface)
                .ok_or_else(|| format!("attachment required for surface '{surface}'"))?,
        };
        let record = inner
            .attachments
            .get(&id)
            .ok_or_else(|| ERR_ATTACHMENT_UNAVAILABLE.to_string())?;
        Ok(ActiveAttachment {
            id: record.id.clone(),
            owner: record.owner.clone(),
            session_id: record.session_id.clone(),
            surface: record.surface.clone(),
            role: record.role,
            version: record.version,
            seq: record.seq,
            connected: record.connected,
            last_seen_ms: record.last_seen_ms,
        })
    }

    fn first_connected(
        inner: &Inner,
        owner: &str,
        session_id: &str,
        surface: &str,
    ) -> Option<String> {
        inner
            .attachments
            .values()
            .filter(|record| {
                record.connected
                    && record.owner == owner
                    && record.session_id == session_id
                    && record.surface == surface
            })
            .map(|record| record.id.clone())
            .min()
    }
}

#[cfg(test)]
#[path = "attachment_tests.rs"]
mod tests;
