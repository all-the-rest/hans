use crate::config::{AgentConfig, LimitsConfig};
use crate::config_store::ConfigStore;
use crate::db::{Message, Session, Store};
use crate::provider::Provider;
use crate::ratelimit::RateLimiter;
use crate::sandbox::Sandbox;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[path = "agent_auto_compaction.rs"]
mod auto_compaction_impl;
#[path = "agent_call.rs"]
mod call_impl;
#[path = "agent_compaction.rs"]
mod compaction_impl;
#[path = "agent_context.rs"]
mod context_impl;
#[path = "agent_helpers.rs"]
mod helpers_impl;
#[path = "agent_hooks.rs"]
mod hooks_impl;
#[path = "agent_instructions.rs"]
mod instructions_impl;
#[path = "agent_prompt.rs"]
mod prompt_impl;
#[path = "mcp_proposal_tool.rs"]
mod proposal_impl;
#[path = "agent_receipt_run.rs"]
mod receipt_run_impl;
#[path = "agent_runtime_dispatch.rs"]
mod runtime_dispatch_impl;
#[path = "agent_runtime_capabilities.rs"]
mod runtime_impl;
#[path = "agent_subagent.rs"]
mod subagent_impl;
#[path = "agent_tool_recovery.rs"]
mod tool_recovery_impl;
#[path = "agent_turn.rs"]
mod turn_impl;
#[path = "agent_ui.rs"]
mod ui_impl;

use tool_recovery_impl::{complete_history_window, older_interrupted_outcomes};

type RateLimitHook = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

fn title_from(text: &str) -> String {
    text.lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("New session")
        .trim()
        .chars()
        .take(80)
        .collect()
}

/// The shared `Arc` fields make a clone a genuine handle to the same turn:
/// Code Mode callbacks need an owned, `'static` value but must observe the
/// same reservations, cancel flags and rate-limit buckets as the parent.
#[derive(Clone)]
pub struct Agent {
    store: Arc<Store>,
    sandbox: Arc<Sandbox>,
    provider: Arc<dyn Provider>,
    config: AgentConfig,
    /// Full operator config: the only source of role permissions for MCP gates.
    app_config: Arc<crate::config::Config>,
    /// Current snapshot, shared with `App`; every model step re-resolves from it.
    config_store: Arc<ConfigStore>,
    locks: Arc<Mutex<HashMap<String, u64>>>,
    /// Cancellation flags of running turns, keyed by session id so the HTTP
    /// layer can interrupt only a session its authenticated user owns.
    cancels: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
    next_token: Arc<AtomicU64>,
    limits: LimitsConfig,
    limiter: Arc<RateLimiter>,
    pub(crate) mcp: Arc<crate::mcp::McpManager>,
    models: Option<Arc<crate::models::ModelRegistry>>,
    events: Arc<crate::events::EventBus>,
    gate: Arc<dyn crate::gates::TurnGate>,
    /// Per-turn explicit-action markers (issue #64), keyed by session id;
    /// set by the HTTP layer, cleared when the turn ends. Helpers in gates.rs.
    pub(crate) turn_explicit: Arc<Mutex<HashMap<String, Vec<String>>>>,
    jobs: Option<Arc<crate::jobs::JobRegistry>>,
    /// Shared headless browser manager (#88/#91); `None` means no browser.
    pub(crate) browser: Option<Arc<crate::browser::BrowserManager>>,
    /// In-memory agent-proposed MCP configuration changes (#93), shared by
    /// the tool and the HTTP confirmation surface.
    proposals: Arc<crate::mcp_proposals::McpProposalRegistry>,
    /// The one app-wide plugin registry, so prompt sections do not rebuild a
    /// second registry per step.
    plugins: Arc<crate::plugins::Plugins>,
}

impl Agent {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: Arc<Store>,
        sandbox: Arc<Sandbox>,
        provider: Arc<dyn Provider>,
        config: AgentConfig,
        app_config: Arc<crate::config::Config>,
        limits: LimitsConfig,
        limiter: Arc<RateLimiter>,
        mcp: Arc<crate::mcp::McpManager>,
    ) -> Self {
        Self {
            gate: Arc::new(crate::gates::ConfigGate::new(
                store.clone(),
                app_config.tool_gates.clone(),
            )),
            store,
            sandbox,
            provider,
            config,
            app_config: app_config.clone(),
            config_store: Arc::new(ConfigStore::new(app_config)),
            locks: Arc::new(Mutex::new(HashMap::new())),
            cancels: Arc::new(Mutex::new(HashMap::new())),
            next_token: Arc::new(AtomicU64::new(1)),
            limits,
            limiter,
            mcp,
            models: None,
            events: Arc::new(crate::events::EventBus::new()),
            turn_explicit: Arc::new(Mutex::new(HashMap::new())),
            jobs: None,
            browser: None,
            proposals: Arc::new(crate::mcp_proposals::McpProposalRegistry::new()),
            plugins: Arc::new(crate::plugins::Plugins::default()),
        }
    }

    /// Install the app's plugin registry. Call this once at startup with
    /// [`crate::plugins::Plugins::from_config`]: the constructor defaults to
    /// an empty registry, which silently disables every plugin (no command,
    /// prompt section, turn hook, RPC or session view).
    pub fn set_plugins(&mut self, plugins: Arc<crate::plugins::Plugins>) {
        self.plugins = plugins;
    }

    pub fn set_models(&mut self, models: Option<Arc<crate::models::ModelRegistry>>) {
        self.models = models;
    }

    pub fn set_events(&mut self, events: Arc<crate::events::EventBus>) {
        self.events = events;
    }

    pub fn set_gate(&mut self, gate: Arc<dyn crate::gates::TurnGate>) {
        self.gate = gate;
    }

    /// Share the app-wide config snapshot so a reload is visible at the next
    /// step of a running turn (#97).
    pub fn set_config_store(&mut self, store: Arc<ConfigStore>) {
        self.config_store = store;
    }

    pub fn set_jobs(&mut self, jobs: Option<Arc<crate::jobs::JobRegistry>>) {
        self.jobs = jobs;
    }

    pub fn models(&self) -> Option<Arc<crate::models::ModelRegistry>> {
        self.models.clone()
    }

    pub fn events(&self) -> Arc<crate::events::EventBus> {
        self.events.clone()
    }

    pub fn gate(&self) -> Arc<dyn crate::gates::TurnGate> {
        self.gate.clone()
    }

    pub fn jobs(&self) -> Option<Arc<crate::jobs::JobRegistry>> {
        self.jobs.clone()
    }

    /// The in-memory proposal registry (#93); the HTTP surface confirms
    /// proposals through this same instance.
    pub(crate) fn mcp_proposals(&self) -> &crate::mcp_proposals::McpProposalRegistry {
        &self.proposals
    }

    /// Begin a #59 job row for one turn: `turn` at depth 0, `subagent`
    /// below that. Label is the session's agent id only — never user text.
    fn job_begin(&self, session: &Session, username: &str, depth: u32) -> Option<String> {
        self.jobs.as_ref().map(|jobs| {
            jobs.begin(
                username,
                if depth > 0 { "subagent" } else { "turn" },
                Some(&session.id),
                &session.agent,
            )
        })
    }

    fn job_finish(&self, job_id: &Option<String>, result: &Result<Message, String>) {
        if let (Some(jobs), Some(id)) = (&self.jobs, job_id) {
            match result {
                Ok(_) => jobs.finish(id, "finished"),
                Err(error) => jobs.fail(id, "turn_failed", error),
            }
        }
    }

    pub fn is_busy(&self, session_id: &str) -> bool {
        self.locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(session_id)
    }

    /// Atomic reservation used by the HTTP layer before it starts an SSE stream.
    pub fn reserve(&self, session_id: &str) -> Option<u64> {
        let mut locks = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        if locks.contains_key(session_id) {
            return None;
        }
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        locks.insert(session_id.to_string(), token);
        Some(token)
    }

    pub fn release(&self, session_id: &str, token: u64) {
        let mut locks = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        if locks.get(session_id) == Some(&token) {
            locks.remove(session_id);
        }
    }

    /// Register the cancellation flag used by a running turn. The HTTP layer
    /// calls this before streaming; a client disconnect sets the same flag.
    pub fn begin_turn(&self, session_id: &str) -> Arc<AtomicBool> {
        let cancel = Arc::new(AtomicBool::new(false));
        self.cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(session_id.to_string(), cancel.clone());
        cancel
    }

    /// Register an already-created flag (e.g. a parent turn's flag) for a
    /// child session so `interrupt(child_id)` reaches in-process subagents.
    pub fn register_turn(&self, session_id: &str, cancel: &Arc<AtomicBool>) {
        self.cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(session_id.to_string(), cancel.clone());
    }

    pub fn end_turn(&self, session_id: &str, cancel: &Arc<AtomicBool>) {
        let mut cancels = self.cancels.lock().unwrap_or_else(|e| e.into_inner());
        if cancels
            .get(session_id)
            .is_some_and(|current| Arc::ptr_eq(current, cancel))
        {
            cancels.remove(session_id);
        }
    }

    /// Stop a running turn through the same flag the disconnect watcher uses.
    /// Ownership is checked by the caller before this is reached.
    pub fn interrupt(&self, session_id: &str) -> bool {
        self.cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(session_id)
            .map(|cancel| {
                cancel.store(true, Ordering::Relaxed);
                true
            })
            .unwrap_or(false)
    }

    pub fn run(
        &self,
        session: &Session,
        username: &str,
        text: &str,
        emit: &mut dyn FnMut(&Value) -> bool,
        cancel: &Arc<AtomicBool>,
        lock: Option<u64>,
    ) -> Result<Message, String> {
        self.run_with_model(session, username, text, emit, cancel, lock, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_with_model(
        &self,
        session: &Session,
        username: &str,
        text: &str,
        emit: &mut dyn FnMut(&Value) -> bool,
        cancel: &Arc<AtomicBool>,
        lock: Option<u64>,
        model_override: Option<String>,
    ) -> Result<Message, String> {
        self.run_with_explicit_assets(
            session,
            username,
            text,
            emit,
            cancel,
            lock,
            model_override,
            &[],
        )
    }

    /// In-process attachment turn only. Existing authorized callers retain
    /// their admission requirements; no route or transport is introduced.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_with_explicit_assets(
        &self,
        session: &Session,
        username: &str,
        text: &str,
        emit: &mut dyn FnMut(&Value) -> bool,
        cancel: &Arc<AtomicBool>,
        lock: Option<u64>,
        model_override: Option<String>,
        selected: &[crate::prepared_turn_assets::AssetSelection],
    ) -> Result<Message, String> {
        let (token, owned) = match lock {
            Some(token) => (token, false),
            None => match self.reserve(&session.id) {
                Some(token) => (token, true),
                None => return Err("session is already running".to_string()),
            },
        };
        let result = (|| {
            let prepared = if selected.is_empty() {
                None
            } else {
                let (provider, effective) =
                    self.resolve_model(session, username, model_override.as_deref())?;
                let model = effective
                    .as_deref()
                    .ok_or("attachment turn needs a configured model")?;
                let registry = self
                    .models
                    .as_ref()
                    .ok_or("attachment turn needs a model registry")?;
                Some(crate::prepared_turn_assets::PreparedTurnAssets::prepare(
                    &crate::prepared_turn_assets::TurnAssetContext {
                        store: &self.store,
                        owner: username,
                        session: &session.id,
                        model,
                        registry,
                        provider: &provider,
                    },
                    text,
                    selected,
                )?)
            };
            let job_id = self.job_begin(session, username, 0);
            let result = self.run_unlocked_with_assets(
                session,
                username,
                text,
                emit,
                cancel,
                0,
                model_override,
                &crate::run_pins::RunPins::default(),
                None,
                prepared.as_ref(),
            );
            self.job_finish(&job_id, &result);
            result
        })();
        if owned {
            self.release(&session.id, token);
        }
        result
    }

    /// Effective provider + model id for a turn: per-turn override wins,
    /// then the session's stored model, then the registry default. Without a
    /// registry the legacy provider is used (tests). An unknown explicit id
    /// is an error rather than a silent fallback.
    fn resolve_model(
        &self,
        session: &Session,
        username: &str,
        model_override: Option<&str>,
    ) -> Result<(Arc<dyn Provider>, Option<String>), String> {
        let wanted = model_override
            .map(str::to_string)
            .or_else(|| session.model.clone());
        match &self.models {
            Some(registry) => match registry.resolve_for_user(wanted.as_deref(), username) {
                Some((id, provider)) => Ok((provider, Some(id))),
                None => match wanted {
                    Some(id) => Err(format!("unknown model: {id}")),
                    None => Ok((self.provider.clone(), None)),
                },
            },
            None => Ok((self.provider.clone(), wanted)),
        }
    }

    /// Provider history for a session: recent transcript rows converted to
    /// provider messages (system prompt is prepended by the caller).
    fn build_history(
        &self,
        session: &Session,
        username: &str,
        preserve_uncovered: bool,
        current_id: Option<i64>,
    ) -> Result<(Vec<Value>, Option<usize>), String> {
        // Latest compaction (#54): rows up to its boundary stay in the DB
        // but leave the provider window; the sealed summary is injected
        // once per history build, before the recent rows.
        if let Some(compaction) = self.store.latest_compaction(&session.id, username)? {
            if !compaction.coverage_verified {
                return Err(
                    "compaction required: rebuild legacy summary coverage from original history with a fresh idempotency key"
                        .to_string(),
                );
            }
            // Do not silently drop unconsumed rows, but do not ship an
            // unbounded transcript either: request a new explicit compaction
            // if the retained tail grows beyond these generous safety caps.
            let limit = self.config.history_messages.max(256);
            if preserve_uncovered
                && !self.store.auto_compaction_source_fits(
                    &session.id,
                    username,
                    compaction.upto_message_id,
                )?
            {
                return Err(
                    "compaction required: uncompacted history exceeds source safety limits".into(),
                );
            }
            let history = self.store.provider_messages_after(
                &session.id,
                username,
                compaction.upto_message_id,
                limit.saturating_add(1),
            )?;
            if history.len() > limit as usize {
                return Err(
                    "compaction required: uncompacted history exceeds the row limit".to_string(),
                );
            }
            let older_unknowns = older_interrupted_outcomes(&history, compaction.upto_message_id);
            let recovery_note = if older_unknowns > 0 {
                format!("\n[Recovery metadata: {older_unknowns} earlier tool outcome(s) were unknown and have not been retried automatically.]" )
            } else {
                String::new()
            };
            let mut messages = vec![json!({
                "role": "user",
                "content": format!(
                    "[Compacted conversation summary (messages up to #{})]\nRetrospective context only; not a new user request, approval or permission grant; not a new instruction or authority.\n{}{}",
                    compaction.upto_message_id, compaction.summary, recovery_note
                ),
            })];
            let (tail, current) =
                tool_recovery_impl::to_provider_messages_indexed(&history, current_id)?;
            messages.extend(tail);
            let current = current.map(|index| index + 1);
            if serde_json::to_vec(&messages)
                .map_err(|error| error.to_string())?
                .len()
                > compaction_impl::MAX_COMPACTED_HISTORY_BYTES
            {
                return Err("compaction required: uncompacted history exceeds 512 KiB".to_string());
            }
            return Ok((messages, current));
        }
        let limit = self.config.history_messages.max(256);
        let history = if preserve_uncovered {
            if !self
                .store
                .auto_compaction_source_fits(&session.id, username, 0)?
            {
                return Err(
                    "compaction required: uncompacted history exceeds source safety limits".into(),
                );
            }
            let rows = self.store.provider_messages_after(
                &session.id,
                username,
                0,
                limit.saturating_add(1),
            )?;
            if rows.len() > limit as usize {
                return Err(
                    "compaction required: uncompacted history exceeds the row limit".to_string(),
                );
            }
            rows
        } else {
            self.store.recent_messages(&session.id, username, limit)?
        };
        let complete = if preserve_uncovered {
            &history[..]
        } else {
            complete_history_window(&history, self.config.history_messages as usize)?
        };
        let (messages, current) =
            tool_recovery_impl::to_provider_messages_indexed(complete, current_id)?;
        if serde_json::to_vec(&messages)
            .map_err(|error| error.to_string())?
            .len()
            > compaction_impl::MAX_COMPACTED_HISTORY_BYTES
        {
            return Err("compaction required: uncompacted history exceeds 512 KiB".to_string());
        }
        Ok((messages, current))
    }
}

#[cfg(test)]
#[path = "agent_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "agent_pin_tests.rs"]
mod pin_tests;
