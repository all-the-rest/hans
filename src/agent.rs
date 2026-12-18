use crate::agents::{self, AgentSpec};
use crate::codemode::{FunctionHook, SessionHook};
use crate::config::{AgentConfig, LimitsConfig};
use crate::config_store::ConfigStore;
use crate::db::{now_ms, Message, NewMessage, Session, Store};
use crate::provider::Provider;
use crate::ratelimit::RateLimiter;
use crate::sandbox::Sandbox;
use crate::tools::execute_tool;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[path = "agent_context.rs"]
mod context_impl;
#[path = "agent_helpers.rs"]
mod helpers_impl;
#[path = "agent_prompt.rs"]
mod prompt_impl;
#[path = "mcp_proposal_tool.rs"]
mod proposal_impl;

use helpers_impl::to_provider_messages;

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
}

/// Collect stream events until the synchronously executing VM returns. Host
/// callbacks are `Fn + 'static`, so they cannot borrow the turn's SSE emitter;
/// the caller drains this queue into that emitter immediately afterwards.
fn queued_emit(events: Arc<Mutex<Vec<Value>>>) -> impl FnMut(&Value) -> bool {
    move |event: &Value| -> bool {
        events
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(event.clone());
        true
    }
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
        }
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
    pub(crate) fn mcp_proposals(&self) -> &Arc<crate::mcp_proposals::McpProposalRegistry> {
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

    /// Persist typed blocks as a `ui` message and stream it immediately. Every
    /// caller goes through schema validation and the owner-scoped store.
    fn emit_ui(
        &self,
        session_id: &str,
        username: &str,
        blocks: Vec<ui_blocks::Block>,
        emit: &mut dyn FnMut(&Value) -> bool,
    ) -> Result<(), String> {
        ui_blocks::validate_blocks(&blocks)?;
        let text = serde_json::to_string(&blocks).map_err(|error| error.to_string())?;
        let message = self.store.add_message(
            session_id,
            username,
            NewMessage {
                role: "ui",
                content: &text,
                ..Default::default()
            },
        )?;
        if !emit(&json!({"type": "ui", "message": message})) {
            return Err("client disconnected".to_string());
        }
        Ok(())
    }

    /// Metadata-only app tool: no fetch and no runtime hashing. The admin
    /// pinned URL/version/hash when the server was configured.
    fn app_bundle_tool(
        &self,
        session_id: &str,
        username: &str,
        args: &Value,
        emit: &mut dyn FnMut(&Value) -> bool,
    ) -> Result<String, String> {
        let field = |key: &str| {
            args.get(key)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("app_bundle.{key} must be a string"))
        };
        let src = field("src")?;
        let version = field("version")?;
        let sha256 = field("sha256")?;
        ui_blocks::apps::validate_applet_metadata(Some(version), Some(sha256), src)?;
        let Some(bundle) =
            ui_blocks::apps::find_bundle(&self.config.app_bundles, src, version, sha256)
        else {
            return Err(format!(
                "app bundle is not allowlisted: no web.appBundles entry matches src={src}, version={version}, sha256={sha256}"
            ));
        };
        let requested = args
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let title = if requested.is_empty() {
            "App".to_string()
        } else {
            requested.to_string()
        };
        let height = args
            .get("height")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .filter(|value| *value > 0);
        let block = ui_blocks::Block::Applet {
            id: format!("app:{}", sha256.chars().take(12).collect::<String>()),
            title: title.clone(),
            src: bundle.src.clone(),
            height,
            fallback: None,
            version: Some(version.to_string()),
            sha256: Some(sha256.to_string()),
        };
        self.emit_ui(session_id, username, vec![block], emit)?;
        Ok(format!(
            "Pinned app \"{title}\" v{version} displayed in all connected clients."
        ))
    }

    /// Each revision is one `ui` message. Counting prior messages (not widget
    /// state) keeps revisions stable across restarts and owner-scoped.
    fn document_tool(
        &self,
        session_id: &str,
        username: &str,
        args: &Value,
        emit: &mut dyn FnMut(&Value) -> bool,
    ) -> Result<String, String> {
        let field = |key: &str| {
            args.get(key)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("document.{key} must be a string"))
        };
        let id = field("id")?.trim();
        let title = field("title")?.trim();
        let content = field("content")?;
        let prior = self.store.list_messages(session_id, username, u32::MAX)?;
        let revisions = prior
            .iter()
            .filter(|message| {
                message.role == "ui"
                    && message.blocks.as_ref().is_some_and(|blocks| {
                        blocks.iter().any(|block| {
                            matches!(block, ui_blocks::Block::Document { id: stored, .. } if stored == id)
                        })
                    })
            })
            .count();
        let revision = u32::try_from(revisions + 1).unwrap_or(u32::MAX);
        ui_blocks::apps::validate_document(id, title, revision, content)?;
        let block = ui_blocks::Block::Document {
            id: id.to_string(),
            title: title.to_string(),
            revision,
            content: content.to_string(),
        };
        self.emit_ui(session_id, username, vec![block], emit)?;
        Ok(format!("Document \"{id}\" stored as revision {revision}."))
    }

    /// Build the Code Mode callbacks for this turn. Each callback re-enters
    /// the same owner-scoped methods as the chat tools and repeats the
    /// offer-time policy check, so a script cannot widen the agent's tools.
    #[allow(clippy::too_many_arguments)]
    fn code_hooks(
        &self,
        session: &Session,
        username: &str,
        spec: &'static AgentSpec,
        depth: u32,
        cancel: &Arc<AtomicBool>,
        events: &Arc<Mutex<Vec<Value>>>,
        pins: &crate::run_pins::RunPins,
    ) -> crate::codemode::CodeHooks {
        let handle = self.clone();
        let session_id = session.id.clone();
        let username = username.to_string();
        let rate_limit: RateLimitHook = {
            let handle = handle.clone();
            let username = username.clone();
            Arc::new(move |tool: &str| {
                if let Err(retry_after_ms) = handle.limiter.check(
                    &format!("tools:{username}"),
                    handle.limits.tool_calls_per_minute,
                    60_000,
                    now_ms().max(0) as u64,
                ) {
                    Err(format!(
                        "tool rate limit exceeded for {tool}; retry in {retry_after_ms} ms"
                    ))
                } else {
                    Ok(())
                }
            })
        };

        let rename_session: SessionHook = {
            let (handle, username, rate_limit, session_id) = (
                handle.clone(),
                username.clone(),
                rate_limit.clone(),
                session_id.clone(),
            );
            Arc::new(move |args: &Value| -> Result<String, String> {
                rate_limit("rename_session")?;
                if !spec.tools.contains(&"rename_session") {
                    return Err(format!(
                        "tool 'rename_session' is not available to the {} agent",
                        spec.id
                    ));
                }
                let title = args
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                if title.is_empty() {
                    return Err("title must not be empty".to_string());
                }
                handle
                    .store
                    .rename_session(&session_id, &username, title)
                    .map(|_| format!("Session renamed to \"{title}\"."))
            })
        };

        let ui: SessionHook = {
            let (handle, username, rate_limit, events, session_id) = (
                handle.clone(),
                username.clone(),
                rate_limit.clone(),
                events.clone(),
                session_id.clone(),
            );
            Arc::new(move |args: &Value| -> Result<String, String> {
                rate_limit("ui")?;
                if !spec.tools.contains(&"ui") {
                    return Err(format!(
                        "tool 'ui' is not available to the {} agent",
                        spec.id
                    ));
                }
                let blocks = ui_blocks::parse_blocks(args.get("blocks").unwrap_or(&Value::Null))?;
                if blocks
                    .iter()
                    .any(|block| matches!(block, ui_blocks::Block::Document { .. }))
                {
                    return Err(
                        "document blocks must be delivered by the document tool".to_string()
                    );
                }
                let mut emit = queued_emit(events.clone());
                handle.emit_ui(&session_id, &username, blocks, &mut emit)?;
                Ok("Widgets displayed in all connected clients.".to_string())
            })
        };

        let app_bundle: SessionHook = {
            let (handle, username, rate_limit, events, session_id) = (
                handle.clone(),
                username.clone(),
                rate_limit.clone(),
                events.clone(),
                session_id.clone(),
            );
            Arc::new(move |args: &Value| -> Result<String, String> {
                rate_limit("app_bundle")?;
                if !crate::tools::app_tool_allowed(spec) {
                    return Err(format!(
                        "tool 'app_bundle' is not available to the {} agent",
                        spec.id
                    ));
                }
                let mut emit = queued_emit(events.clone());
                handle.app_bundle_tool(&session_id, &username, args, &mut emit)
            })
        };

        let document: SessionHook = {
            let (handle, username, rate_limit, events, session_id) = (
                handle.clone(),
                username.clone(),
                rate_limit.clone(),
                events.clone(),
                session_id.clone(),
            );
            Arc::new(move |args: &Value| -> Result<String, String> {
                rate_limit("document")?;
                if !crate::tools::app_tool_allowed(spec) {
                    return Err(format!(
                        "tool 'document' is not available to the {} agent",
                        spec.id
                    ));
                }
                let mut emit = queued_emit(events.clone());
                handle.document_tool(&session_id, &username, args, &mut emit)
            })
        };

        let task: SessionHook = {
            let (handle, username, rate_limit, cancel, events, session) = (
                handle.clone(),
                username.clone(),
                rate_limit.clone(),
                cancel.clone(),
                events.clone(),
                session.clone(),
            );
            let pins = pins.metadata_only();
            Arc::new(move |args: &Value| -> Result<String, String> {
                rate_limit("task")?;
                if !spec.can_spawn {
                    return Err(format!("the {} agent cannot spawn subagents", spec.id));
                }
                if depth >= handle.config.max_subagent_depth {
                    return Err(format!(
                        "subagent depth limit reached (agent.maxSubagentDepth = {})",
                        handle.config.max_subagent_depth
                    ));
                }
                let mut emit = queued_emit(events.clone());
                handle.run_subagent(&session, &username, args, &mut emit, &cancel, depth, &pins)
            })
        };

        let gate_hook = crate::gates::agent_gate_hook(
            handle.clone(),
            username.clone(),
            session_id.clone(),
            spec.id,
            cancel.clone(),
            events.clone(),
        );

        let invoke_function: Option<FunctionHook> = {
            let (handle, username, rate_limit, cancel, events, session_id) = (
                handle.clone(),
                username.clone(),
                rate_limit.clone(),
                cancel.clone(),
                events.clone(),
                session_id.clone(),
            );
            Some(Arc::new(move |args: &Value| -> Result<Value, String> {
                rate_limit("invoke_function")?;
                if !spec.tools.contains(&"code") {
                    return Err(format!(
                        "tool 'code' is not available to the {} agent",
                        spec.id
                    ));
                }
                if !handle.app_config.functions.enabled {
                    return Err("functions are disabled".to_string());
                }
                let name = args
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|name| !name.is_empty())
                    .ok_or_else(|| "name is required".to_string())?;
                let project = match args.get("project") {
                    None | Some(Value::Null) => "",
                    Some(Value::String(text)) => text.as_str(),
                    Some(_) => return Err("project must be a string".to_string()),
                };
                let fn_args = match args.get("args") {
                    None | Some(Value::Null) => json!({}),
                    Some(value) => value.clone(),
                };
                let host_call: crate::functions::HostCall = {
                    let sandbox = handle.sandbox.clone();
                    let username = username.clone();
                    let rate_limit = rate_limit.clone();
                    let (handle, session_id, events) =
                        (handle.clone(), session_id.clone(), events.clone());
                    Arc::new(move |tool, arguments, cancel| {
                        rate_limit(tool)?;
                        handle.gate_check_queued(
                            &username,
                            &session_id,
                            spec.id,
                            tool,
                            arguments,
                            cancel,
                            &events,
                        )?;
                        crate::tools::execute_tool_value(
                            &sandbox, &username, tool, arguments, cancel,
                        )
                    })
                };
                crate::functions::call_named(
                    &handle.store,
                    &handle.sandbox,
                    &username,
                    project,
                    name,
                    &fn_args,
                    &cancel,
                    handle.sandbox.config().code_timeout_ms,
                    &host_call,
                )
            }))
        };

        let save_function: SessionHook = {
            let (handle, username, rate_limit) =
                (handle.clone(), username.clone(), rate_limit.clone());
            Arc::new(move |args: &Value| -> Result<String, String> {
                rate_limit("save_function")?;
                if !spec.tools.contains(&"code") {
                    return Err(format!(
                        "tool 'code' is not available to the {} agent",
                        spec.id
                    ));
                }
                if !handle.app_config.functions.enabled {
                    return Err("functions are disabled".to_string());
                }
                let name = args
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "name must be a string".to_string())?;
                let project = match args.get("project") {
                    None | Some(Value::Null) => "",
                    Some(Value::String(text)) => text.as_str(),
                    Some(_) => return Err("project must be a string".to_string()),
                };
                let source = args
                    .get("source")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "source must be a string".to_string())?;
                let item = crate::functions::save_named(
                    &handle.store,
                    &username,
                    project,
                    name,
                    source,
                    handle.app_config.functions.max_per_user,
                )?;
                handle
                    .store
                    .audit_best_effort(&username, "function.save", &item.id, None);
                if project.is_empty() {
                    Ok(format!("saved function {name} as {}", item.id))
                } else {
                    Ok(format!("saved function {project}/{name} as {}", item.id))
                }
            })
        };

        let storage: Option<crate::codemode::StorageHook> = Some(crate::storage_host::chat_hook(
            handle.store.clone(),
            handle.app_config.storage.clone(),
            username.clone(),
            spec.tools.contains(&"code"),
            spec.id,
            rate_limit.clone(),
        ));

        crate::codemode::CodeHooks {
            rename_session,
            ui,
            app_bundle,
            document,
            task,
            invoke_function,
            save_function,
            storage,
            gate: Some(gate_hook),
            browser: crate::browser::agent_code_hook(
                self, session, &username, spec, cancel, rate_limit,
            ),
        }
    }

    /// Effective MCP subset for a child session: the parent's stored subset
    /// (read fresh, falling back to the turn snapshot) is a hard cap and the
    /// run pin narrows it. Never `pin.or(parent)`: a pin must not widen the
    /// parent cap.
    fn child_mcp_subset(
        &self,
        parent: &Session,
        username: &str,
        pins: &crate::run_pins::RunPins,
    ) -> Option<Vec<String>> {
        let parent_subset = self
            .store
            .get_session(&parent.id, username)
            .ok()
            .flatten()
            .map_or_else(|| parent.mcp_servers.clone(), |fresh| fresh.mcp_servers);
        crate::mcp_subset::effective(pins.mcp_servers.as_deref(), parent_subset.as_deref())
    }

    /// Silent subagent used by an automation's `send.to.subagent`: one child
    /// session per run, no parent-stream events, same owner and depth gates as
    /// the ordinary `task` path. #106: the child starts with the automation
    /// run's pinned MCP subset and prompt choice, not the parent's.
    pub fn automation_subagent(
        &self,
        parent: &Session,
        username: &str,
        agent_id: &str,
        prompt: &str,
        pins: &crate::run_pins::RunPins,
    ) -> Result<String, String> {
        let spec = agents::find(agent_id).ok_or_else(|| format!("unknown agent: {agent_id}"))?;
        let parent_spec = agents::find(&parent.agent).unwrap_or_else(agents::default_agent);
        if !parent_spec.can_spawn || !spec.can_spawn {
            return Err("subagent send requires can_spawn".to_string());
        }
        if self.config.max_subagent_depth < 1 {
            return Err("subagent depth limit reached (agent.maxSubagentDepth = 0)".to_string());
        }
        let child_mcp = self.child_mcp_subset(parent, username, pins);
        let child = self.store.create_agent_session_model_mcp(
            username,
            &title_from(prompt),
            spec.id,
            Some(&parent.id),
            None,
            child_mcp.as_deref(),
        )?;
        let Some(lock) = self.reserve(&child.id) else {
            return Err("subagent session is already running".to_string());
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let job_id = self.job_begin(&child, username, 1);
        let child_pins = pins.metadata_only();
        let result = self.run_unlocked(
            &child,
            username,
            prompt,
            &mut |_| true,
            &cancel,
            1,
            None,
            &child_pins,
        );
        self.job_finish(&job_id, &result);
        self.release(&child.id, lock);
        result
            .map(|message| message.content)
            .map_err(|error| format!("subagent failed: {error}"))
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
        let (token, owned) = match lock {
            Some(token) => (token, false),
            None => match self.reserve(&session.id) {
                Some(token) => (token, true),
                None => return Err("session is already running".to_string()),
            },
        };
        let job_id = self.job_begin(session, username, 0);
        let result = self.run_unlocked(
            session,
            username,
            text,
            emit,
            cancel,
            0,
            model_override,
            &crate::run_pins::RunPins::default(),
        );
        self.job_finish(&job_id, &result);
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
    fn build_history(&self, session: &Session, username: &str) -> Result<Vec<Value>, String> {
        let mut history =
            self.store
                .recent_messages(&session.id, username, self.config.history_messages)?;
        // Latest compaction (#54): rows up to its boundary stay in the DB
        // but leave the provider window; the sealed summary is injected
        // once per history build, before the recent rows.
        if let Some(compaction) = self.store.latest_compaction(&session.id, username)? {
            history.retain(|message| message.id > compaction.upto_message_id);
            let mut messages = vec![json!({
                "role": "user",
                "content": format!(
                    "[Compacted conversation summary (messages up to #{})]\n{}",
                    compaction.upto_message_id, compaction.summary
                ),
            })];
            messages.extend(to_provider_messages(&history));
            return Ok(messages);
        }
        Ok(to_provider_messages(&history))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_turn_inner(
        &self,
        session: &Session,
        username: &str,
        text: &str,
        emit: &mut dyn FnMut(&Value) -> bool,
        cancel: &Arc<AtomicBool>,
        depth: u32,
        model_override: Option<String>,
        run_pins: &crate::run_pins::RunPins,
    ) -> Result<Message, String> {
        // Tools always resolve inside this run: a caller hands over the pin's
        // metadata only, never definitions captured for another agent.
        let mut run_pins = run_pins.metadata_only();
        let content = text.trim();
        if content.is_empty() {
            return Err("message must not be empty".to_string());
        }
        if content.len() > 128 * 1024 {
            return Err("message exceeds 128 KiB".to_string());
        }
        // Loaded once per turn from this session only; subagents own a
        // different (goal-less) session and therefore see no goal here.
        let goal = crate::goals::load(&self.store, &session.id)?;

        let user_message = self.store.add_message(
            &session.id,
            username,
            NewMessage {
                role: "user",
                content,
                ..Default::default()
            },
        )?;
        self.publish_message_added(username, &session.id, &user_message);
        if session.title.is_empty() {
            self.store
                .rename_session(&session.id, username, &title_from(content))?;
        }
        if !emit(&json!({"type": "user", "message": user_message})) {
            return Err("client disconnected".to_string());
        }
        run_pins.absorb(self.drain_automation_inbox(session, username, emit)?);

        // The agent choice stays fixed for the session (#78); only the
        // resolved capabilities are refreshed from the snapshot per step.
        let spec = agents::find(&session.agent).unwrap_or_else(agents::default_agent);
        let (provider, effective_model) =
            self.resolve_model(session, username, model_override.as_deref())?;

        for step in 1..=self.config.max_steps {
            if cancel.load(Ordering::Relaxed) {
                return Err("aborted".to_string());
            }
            if !emit(&json!({"type": "step", "step": step})) {
                return Err("client disconnected".to_string());
            }
            run_pins.absorb(self.drain_automation_inbox(session, username, emit)?);
            // #97: a reload between steps is visible on this step. Hans has
            // no in-turn retry path; every new step resolves again from the
            // same snapshot+manager policy.
            let context = self.context_for_step_with_pins(
                session,
                username,
                depth,
                goal.as_ref(),
                effective_model.as_deref(),
                &mut run_pins,
            );
            let mut messages = vec![context.system_message.clone()];
            messages.extend(self.build_history(session, username)?);

            let (assistant, calls) = crate::agent_stream::stream_step(
                &self.store,
                &provider,
                session,
                username,
                &messages,
                &context.tools,
                cancel,
                effective_model.as_deref(),
                emit,
            )?;
            self.publish_message_added(username, &session.id, &assistant);

            if calls.is_empty() {
                if !emit(&json!({"type": "assistant", "message": assistant})) {
                    return Err("client disconnected".to_string());
                }
                // Queued prompts / automation inbox land in the transcript
                // (and stream) as this run finishes, before `done` (#57). No
                // step follows, so a delivered pin is not adopted here; the
                // next run drains it again from its message.
                self.drain_automation_inbox(session, username, emit)?;
                emit(&json!({"type": "done", "steps": step}));
                return Ok(assistant);
            }

            if !emit(&json!({"type": "assistant", "message": assistant})) {
                return Err("client disconnected".to_string());
            }

            for call in calls {
                if cancel.load(Ordering::Relaxed) {
                    return Err("aborted".to_string());
                }
                if !emit(&json!({
                    "type": "tool_call",
                    "id": call.id,
                    "name": call.name,
                    "arguments": call.arguments,
                })) {
                    return Err("client disconnected".to_string());
                }
                if let Err(retry_after_ms) = self.limiter.check(
                    &format!("tools:{username}"),
                    self.limits.tool_calls_per_minute,
                    60_000,
                    now_ms().max(0) as u64,
                ) {
                    self.store.audit_best_effort(
                        username,
                        "tool",
                        &format!("{} rate-limited", call.name),
                        None,
                    );
                    let output =
                        format!("Error: tool rate limit exceeded; retry in {retry_after_ms} ms");
                    let tool_message = self.store.add_message(
                        &session.id,
                        username,
                        NewMessage {
                            role: "tool",
                            content: &output,
                            tool_call_id: Some(&call.id),
                            name: Some(&call.name),
                            tool_ok: Some(false),
                            ..Default::default()
                        },
                    )?;
                    self.publish_message_added(username, &session.id, &tool_message);
                    if !emit(&json!({
                        "type": "tool_result",
                        "id": call.id,
                        "name": call.name,
                        "ok": false,
                        "output": output,
                        "message": tool_message,
                    })) {
                        return Err("client disconnected".to_string());
                    }
                    continue;
                }
                // Turn gate after the rate limit, before dispatch (`question`
                // exempt); an approval never widens the allowlist below.
                let mut gate_emit = |event: &Value| emit(event);
                let gate_denied =
                    self.gate_denied_for(session, username, &call, cancel, &mut gate_emit);
                let started = Instant::now();
                let result = if let Some(message) = gate_denied {
                    Err(message)
                } else if call.name == "task" {
                    if !spec.can_spawn {
                        Err(format!("the {} agent cannot spawn subagents", spec.id))
                    } else if depth >= self.config.max_subagent_depth {
                        Err(format!(
                            "subagent depth limit reached (agent.maxSubagentDepth = {})",
                            self.config.max_subagent_depth
                        ))
                    } else {
                        self.run_subagent(
                            session,
                            username,
                            &call.arguments,
                            emit,
                            cancel,
                            depth,
                            &run_pins,
                        )
                    }
                } else if call.name == "code" {
                    // Code Mode is session-bound too: its globals for session
                    // tools call back into the methods above with this turn's
                    // owner, allowlist, rate limit and cancellation flag.
                    if !spec.tools.contains(&"code") {
                        Err(format!(
                            "tool 'code' is not available to the {} agent",
                            spec.id
                        ))
                    } else {
                        let source = call
                            .arguments
                            .get("source")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let events = Arc::new(Mutex::new(Vec::new()));
                        let hooks = self
                            .code_hooks(session, username, spec, depth, cancel, &events, &run_pins);
                        let result = crate::codemode::run(
                            &self.sandbox,
                            username,
                            source,
                            self.sandbox.config(),
                            cancel,
                            Some(hooks),
                        );
                        let queued = events
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .drain(..)
                            .collect::<Vec<_>>();
                        for event in queued {
                            if !emit(&event) {
                                return Err("client disconnected".to_string());
                            }
                        }
                        result
                    }
                } else if call.name == "question" {
                    if !crate::tools::question_tool_allowed(spec) {
                        Err(format!(
                            "tool 'question' is not available to the {} agent",
                            spec.id
                        ))
                    } else {
                        let mut gate_emit = |event: &Value| emit(event);
                        self.run_question_call(session, username, &call, cancel, &mut gate_emit)
                    }
                } else if call.name == "mcp_config_propose" {
                    self.mcp_config_propose_tool(session, username, spec, &call.arguments)
                } else if call.name == "ui" {
                    // Typed widgets: validate, persist as a `role: "ui"` message
                    // and stream an event so buttons/progress appear immediately.
                    // This branch precedes the generic fallback, so enforce the
                    // agent allowlist here as well: `plan` must stay read-only.
                    if !spec.tools.contains(&"ui") {
                        Err(format!(
                            "tool 'ui' is not available to the {} agent",
                            spec.id
                        ))
                    } else {
                        let blocks = ui_blocks::parse_blocks(
                            call.arguments.get("blocks").unwrap_or(&Value::Null),
                        )?;
                        // Revisions are assigned by `document` from server
                        // state, never chosen by a caller of the generic `ui`
                        // tool. Otherwise a model could jump to r100.
                        if blocks
                            .iter()
                            .any(|block| matches!(block, ui_blocks::Block::Document { .. }))
                        {
                            Err("document blocks must be delivered by the document tool"
                                .to_string())
                        } else {
                            self.emit_ui(&session.id, username, blocks, &mut *emit)?;
                            Ok("Widgets displayed in all connected clients.".to_string())
                        }
                    }
                } else if call.name == "app_bundle" || call.name == "document" {
                    // Session-dependent helpers, dispatched here like
                    // `rename_session` rather than in the sandbox executor.
                    if !crate::tools::app_tool_allowed(spec) {
                        Err(format!(
                            "tool '{}' is not available to the {} agent",
                            call.name, spec.id
                        ))
                    } else if call.name == "app_bundle" {
                        self.app_bundle_tool(&session.id, username, &call.arguments, &mut *emit)
                    } else {
                        self.document_tool(&session.id, username, &call.arguments, &mut *emit)
                    }
                } else if call.name == "rename_session" {
                    // Session metadata is outside the sandbox, but the store
                    // method is owner-scoped and the allowlist still applies.
                    if !spec.tools.contains(&"rename_session") {
                        Err(format!(
                            "tool '{}' is not available to the {} agent",
                            call.name, spec.id
                        ))
                    } else {
                        let title = call
                            .arguments
                            .get("title")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim();
                        if title.is_empty() {
                            Err("title must not be empty".to_string())
                        } else {
                            self.store
                                .rename_session(&session.id, username, title)
                                .map(|_| format!("Session renamed to \"{title}\"."))
                        }
                    }
                } else if crate::browser::is_browser_call_name(&call.name) {
                    crate::browser::agent_call(
                        self,
                        &call.name,
                        &call.arguments,
                        username,
                        &session.id,
                        spec.id,
                        &context.permissions,
                        // Same effective subset that offered the tools: the
                        // session subset caps the run pin, never the reverse.
                        context.mcp_servers.as_deref(),
                        cancel,
                    )
                } else if call.name.starts_with(crate::mcp::PREFIX) {
                    // MCP tools are admin-configured helpers outside the sandbox.
                    // The manager enforces the per-agent allowlist and the
                    // session owner's role permission derived above.
                    self.mcp.call(
                        spec.id,
                        &call.name,
                        &call.arguments,
                        cancel,
                        &context.permissions,
                        Some(&crate::mcp::McpPrincipal {
                            username: username.to_string(),
                            session_id: Some(session.id.clone()),
                        }),
                        context.mcp_servers.as_deref(),
                    )
                } else if !spec.tools.contains(&call.name.as_str()) {
                    // The model can hallucinate a tool that was not offered.
                    // Enforce the agent policy here as well, otherwise `plan`
                    // would still be able to write by naming `write_file`.
                    Err(format!(
                        "tool '{}' is not available to the {} agent",
                        call.name, spec.id
                    ))
                } else {
                    execute_tool(&self.sandbox, username, &call.name, &call.arguments, cancel)
                };
                let (ok, output) = match result {
                    Ok(output) => (true, output),
                    Err(error) => (false, format!("Error: {error}")),
                };
                if ok && matches!(call.name.as_str(), "write_file" | "edit_file") {
                    if let Some(path) = call.arguments.get("path").and_then(Value::as_str) {
                        if let Some(jobs) = &self.jobs {
                            jobs.add_result_file_for_session(username, &session.id, path);
                        }
                    }
                }
                let audit_detail =
                    if let Some((server, tool)) = crate::mcp::parse_full_name(&call.name) {
                        format!(
                            "mcp server={server} tool={tool} ok={ok} {}ms",
                            started.elapsed().as_millis()
                        )
                    } else {
                        format!("{} ok={ok} {}ms", call.name, started.elapsed().as_millis())
                    };
                self.store
                    .audit_best_effort(username, "tool", &audit_detail, None);
                let tool_message = self.store.add_message(
                    &session.id,
                    username,
                    NewMessage {
                        role: "tool",
                        content: &output,
                        tool_call_id: Some(&call.id),
                        name: Some(&call.name),
                        tool_ok: Some(ok),
                        ..Default::default()
                    },
                )?;
                self.publish_message_added(username, &session.id, &tool_message);
                if !emit(&json!({
                    "type": "tool_result",
                    "id": call.id,
                    "name": call.name,
                    "ok": ok,
                    "output": output,
                    "message": tool_message,
                })) {
                    return Err("client disconnected".to_string());
                }
            }
        }

        let limit_message = self.store.add_message(
            &session.id,
            username,
            NewMessage {
                role: "assistant",
                content: &format!(
                    "Stopped after the configured maximum of {} tool steps.",
                    self.config.max_steps
                ),
                ..Default::default()
            },
        )?;
        self.publish_message_added(username, &session.id, &limit_message);
        if !emit(&json!({"type": "assistant", "message": limit_message})) {
            return Err("client disconnected".to_string());
        }
        // No step follows the max-steps stop either: deliver pending inbox
        // rows but do not adopt their pins in this run.
        self.drain_automation_inbox(session, username, emit)?;
        emit(&json!({"type": "done", "steps": self.config.max_steps}));
        Ok(limit_message)
    }

    /// Run a child session to completion and return its final answer as the
    /// `task` tool result. The child shares the user's workspace and the
    /// parent's cancellation flag, but has its own history and agent policy.
    #[allow(clippy::too_many_arguments)]
    fn run_subagent(
        &self,
        parent: &Session,
        username: &str,
        args: &Value,
        emit: &mut dyn FnMut(&Value) -> bool,
        cancel: &Arc<AtomicBool>,
        depth: u32,
        pins: &crate::run_pins::RunPins,
    ) -> Result<String, String> {
        let description = args
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let prompt = args
            .get("prompt")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if prompt.is_empty() {
            return Err("task.prompt must not be empty".to_string());
        }
        if prompt.len() > 128 * 1024 {
            return Err("task.prompt exceeds 128 KiB".to_string());
        }
        let agent_id = args
            .get("agent")
            .and_then(Value::as_str)
            .unwrap_or("general");
        let spec = agents::find(agent_id).ok_or_else(|| format!("unknown agent: {agent_id}"))?;
        let title = if description.is_empty() {
            title_from(prompt)
        } else {
            description.chars().take(80).collect()
        };
        let child_mcp = self.child_mcp_subset(parent, username, pins);
        let child = self.store.create_agent_session_model_mcp(
            username,
            &title,
            spec.id,
            Some(&parent.id),
            None,
            child_mcp.as_deref(),
        )?;
        if !emit(&json!({
            "type": "subagent",
            "action": "start",
            "sessionId": child.id,
            "agent": spec.id,
            "description": title,
        })) {
            return Err("client disconnected".to_string());
        }
        let Some(lock) = self.reserve(&child.id) else {
            let _ = emit(&json!({
                "type": "subagent",
                "action": "finish",
                "sessionId": child.id,
                "agent": spec.id,
                "ok": false,
            }));
            return Err("subagent session is already running".to_string());
        };

        let child_id = child.id.clone();
        // Forward only lightweight progress. The child's user/assistant
        // messages would otherwise leak into the parent's transcript twice.
        let mut forward = |event: &Value| match event.get("type").and_then(Value::as_str) {
            Some("step") => emit(&json!({
                "type": "subagent",
                "action": "step",
                "sessionId": child_id,
                "step": event.get("step"),
            })),
            Some("tool_call") => emit(&json!({
                "type": "subagent",
                "action": "tool",
                "sessionId": child_id,
                "name": event.get("name"),
            })),
            Some("tool_result") => emit(&json!({
                "type": "subagent",
                "action": "tool_result",
                "sessionId": child_id,
                "name": event.get("name"),
                "ok": event.get("ok"),
            })),
            _ => true,
        };
        // The child runs inside the parent's turn but stays interruptible on
        // its own session id from a second connected client.
        self.register_turn(&child.id, cancel);
        let job_id = self.job_begin(&child, username, depth + 1);
        let child_pins = pins.metadata_only();
        let result = self.run_unlocked(
            &child,
            username,
            prompt,
            &mut forward,
            cancel,
            depth + 1,
            None,
            &child_pins,
        );
        self.job_finish(&job_id, &result);
        self.end_turn(&child.id, cancel);
        self.release(&child.id, lock);

        match result {
            Ok(message) => {
                let _ = emit(&json!({
                    "type": "subagent",
                    "action": "finish",
                    "sessionId": child.id,
                    "agent": spec.id,
                    "ok": true,
                }));
                Ok(format!(
                    "Subagent '{}' ({}) finished in session {}.\n\n{}",
                    title, spec.id, child.id, message.content
                ))
            }
            Err(error) => {
                let _ = emit(&json!({
                    "type": "subagent",
                    "action": "finish",
                    "sessionId": child.id,
                    "agent": spec.id,
                    "ok": false,
                }));
                Err(format!("subagent failed: {error}"))
            }
        }
    }
}

#[cfg(test)]
#[path = "agent_tests.rs"]
mod tests;
