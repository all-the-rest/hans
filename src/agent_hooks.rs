//! Code Mode hook assembly kept out of `agent.rs` (ratchet). This is a child
//! module of `agent`, so it reaches the agent's private fields exactly like
//! the code it replaced.

use super::{Agent, RateLimitHook};
use crate::agents::AgentSpec;
use crate::codemode::{FunctionHook, SessionHook};
use crate::db::{now_ms, Session};
use serde_json::{json, Value};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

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
    /// Build the Code Mode callbacks for this turn. Each callback re-enters
    /// the same owner-scoped methods as the chat tools and repeats the
    /// offer-time policy check, so a script cannot widen the agent's tools.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn code_hooks(
        &self,
        session: &Session,
        username: &str,
        spec: &'static AgentSpec,
        depth: u32,
        cancel: &Arc<AtomicBool>,
        events: &Arc<Mutex<Vec<Value>>>,
        pins: &crate::run_pins::RunPins,
        context: &super::context_impl::StepContext,
    ) -> crate::codemode::CodeHooks {
        self.code_hooks_with_discovery(
            session, username, spec, depth, cancel, events, pins, context, None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn code_hooks_with_discovery(
        &self,
        session: &Session,
        username: &str,
        spec: &'static AgentSpec,
        depth: u32,
        cancel: &Arc<AtomicBool>,
        events: &Arc<Mutex<Vec<Value>>>,
        pins: &crate::run_pins::RunPins,
        context: &super::context_impl::StepContext,
        discovery: Option<crate::codemode::DiscoveryHook>,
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
                Ok("Typed UI blocks stored for supported clients.".to_string())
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
            let pins = pins.for_child();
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
                    let discovery = discovery.clone();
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
                        let value = crate::tools::execute_tool_value(
                            &sandbox, &username, tool, arguments, cancel,
                        )?;
                        if let Some(observe) = &discovery {
                            observe(tool, arguments)?;
                        }
                        Ok(value)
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

        let offered_browser = if !context.runtime_mode.opted_in()
            || context.tools.iter().any(|definition| {
                definition["function"]["name"]
                    .as_str()
                    .is_some_and(crate::browser::is_browser_call_name)
            }) {
            crate::browser::agent_code_hook(
                self,
                session,
                &username,
                spec,
                cancel,
                rate_limit.clone(),
                context.mcp_servers.as_deref(),
            )
        } else {
            None
        };
        let browser = offered_browser.map(|legacy| {
            let handle = self.clone();
            let session = session.clone();
            let username = username.clone();
            let context = context.clone();
            let pins = pins.clone();
            let cancel = cancel.clone();
            let rate_limit = rate_limit.clone();
            let events = events.clone();
            Arc::new(move |tool: &str, args: &Value| {
                match handle.runtime_authorization(&session, &username, &context, &pins, tool)? {
                    None => legacy(tool, args),
                    Some(scope) => {
                        rate_limit(tool)?;
                        handle.runtime_browser_call(
                            &session,
                            &username,
                            spec,
                            &pins,
                            &scope,
                            tool,
                            args,
                            &cancel,
                            &mut |name, args| {
                                handle.gate_check_queued(
                                    &username,
                                    &session.id,
                                    spec.id,
                                    name,
                                    args,
                                    &cancel,
                                    &events,
                                )
                            },
                        )
                    }
                }
            }) as crate::codemode::BrowserHook
        });
        crate::codemode::CodeHooks {
            rename_session,
            ui,
            app_bundle,
            document,
            publish_file: None,
            task,
            invoke_function,
            save_function,
            storage,
            gate: Some(gate_hook),
            browser,
        }
    }
}
