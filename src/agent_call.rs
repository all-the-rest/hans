//! One tool call of a step: rate limit, turn gate, dispatch, audit and the
//! tool-result message/event. Split out of `agent_turn.rs` (ratchet); a child
//! module of `agent`, so it reaches the agent's private fields like the code
//! it replaced.

use super::context_impl::StepContext;
use super::Agent;
use crate::agents::AgentSpec;
use crate::db::{now_ms, NewMessage, Session, ToolCall};
use crate::run_pins::RunPins;
use crate::tools::execute_tool;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

impl Agent {
    /// Handle one model tool call. `Err` is a transport or abort error (client
    /// disconnected, run cancelled), a store error from `add_message`/
    /// `emit_ui`, or an argument error from the `ui` tool's
    /// `ui_blocks::parse_blocks` ("invalid blocks"); a failing tool becomes a
    /// `tool_result` with `ok: false`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_tool_call(
        &self,
        session: &Session,
        username: &str,
        call: ToolCall,
        assistant_id: i64,
        spec: &'static AgentSpec,
        context: &StepContext,
        depth: u32,
        run_pins: &RunPins,
        emit: &mut dyn FnMut(&Value) -> bool,
        cancel: &Arc<AtomicBool>,
    ) -> Result<(), String> {
        let result_metadata = super::tool_recovery_impl::tool_result_metadata(assistant_id, false);
        if cancel.load(Ordering::Relaxed) {
            return Err("aborted".to_string());
        }
        if !emit(&json!({
            "type": "tool_call",
            "id": call.id,
            "name": call.name,
            "arguments": crate::mcp_proposals::echo_arguments(&call.name, &call.arguments),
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
            let output = format!("Error: tool rate limit exceeded; retry in {retry_after_ms} ms");
            let tool_message = self.store.add_message(
                &session.id,
                username,
                NewMessage {
                    role: "tool",
                    content: &output,
                    tool_call_id: Some(&call.id),
                    name: Some(&call.name),
                    tool_ok: Some(false),
                    metadata: Some(&result_metadata),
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
            return Ok(());
        }
        // Turn gate after the rate limit, before dispatch (`question`
        // exempt); an approval never widens the allowlist below.
        let mut gate_emit = |event: &Value| emit(event);
        let gate_denied = self
            .runtime_authorization(session, username, context, run_pins, &call.name)
            .err()
            .or_else(|| self.gate_denied_for(session, username, &call, cancel, &mut gate_emit));
        let started = Instant::now();
        let discovery_error = Arc::new(Mutex::new(None::<String>));
        let mut generated = None;
        let result = if let Some(message) = gate_denied {
            Err(message)
        } else if crate::runtime_capability_privacy::private_tool(&call.name) {
            self.runtime_command(
                session,
                username,
                context,
                run_pins,
                &call.name,
                &call.arguments,
            )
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
                    run_pins,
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
                let observer = if context.runtime_mode.opted_in() {
                    let handle = self.clone();
                    let session_id = session.id.clone();
                    let owner = username.to_string();
                    let error = discovery_error.clone();
                    Some(Arc::new(move |name: &str, args: &Value| {
                        if let Err(failure) =
                            handle.observe_instruction_exploration(&session_id, &owner, name, args)
                        {
                            *error.lock().unwrap_or_else(|e| e.into_inner()) = Some(failure);
                        }
                        // Observation failure must not turn a successfully
                        // executed write/edit into an apparent tool failure.
                        // Abort before the next provider step after persisting
                        // the real tool result instead.
                        Ok(())
                    }) as crate::codemode::DiscoveryHook)
                } else {
                    None
                };
                let mut hooks = self.code_hooks_with_discovery(
                    session,
                    username,
                    spec,
                    depth,
                    cancel,
                    &events,
                    run_pins,
                    context,
                    observer.clone(),
                );
                let publications = Arc::new(Mutex::new(None));
                if crate::tools::app_tool_allowed(spec) && spec.tools.contains(&"read_file") {
                    let handle = self.clone();
                    let owner = username.to_owned();
                    let cancel = cancel.clone();
                    let pending = publications.clone();
                    hooks.publish_file = Some(Arc::new(move |args: &Value| {
                        let path = args
                            .as_object()
                            .filter(|o| o.len() == 1)
                            .and_then(|o| o.get("path"))
                            .and_then(Value::as_str)
                            .ok_or("publish_file expects only {path}")?;
                        let mut pending =
                            pending.lock().map_err(|_| "file publication unavailable")?;
                        if pending.is_some() {
                            return Err("publish one file per Code Mode call".into());
                        }
                        if handle
                            .limiter
                            .check(
                                &format!("tools:{owner}"),
                                handle.limits.tool_calls_per_minute,
                                60_000,
                                now_ms().max(0) as u64,
                            )
                            .is_err()
                        {
                            return Err("tool rate limit exceeded".into());
                        }
                        let bytes = handle.sandbox.read_output_bytes(&owner, path, &cancel)?;
                        *pending = Some(crate::asset_store::GeneratedFile::for_sandbox_file(
                            path, bytes,
                        )?);
                        Ok("File selected for publication when this Code Mode call successfully completes.".into())
                    }));
                }
                let result = crate::codemode::run_with_discovery(
                    &self.sandbox,
                    username,
                    source,
                    self.sandbox.config(),
                    cancel,
                    Some(hooks),
                    observer,
                );
                if result.is_ok() && !cancel.load(Ordering::Relaxed) {
                    generated = publications
                        .lock()
                        .map_err(|_| "file publication unavailable")?
                        .take();
                }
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
                let blocks =
                    ui_blocks::parse_blocks(call.arguments.get("blocks").unwrap_or(&Value::Null))?;
                // Revisions are assigned by `document` from server
                // state, never chosen by a caller of the generic `ui`
                // tool. Otherwise a model could jump to r100.
                if blocks
                    .iter()
                    .any(|block| matches!(block, ui_blocks::Block::Document { .. }))
                {
                    Err("document blocks must be delivered by the document tool".to_string())
                } else {
                    self.emit_ui(&session.id, username, blocks, &mut *emit)?;
                    Ok("Typed UI blocks stored for supported clients.".to_string())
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
                self.document_tool_with_publication(
                    &session.id,
                    username,
                    &call.arguments,
                    &mut *emit,
                    true,
                )
                .map(|(text, publication)| {
                    generated = publication;
                    text
                })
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
            (|| -> Result<String, String> {
                let scope =
                    self.runtime_authorization(session, username, context, run_pins, &call.name)?;
                if let Some(scope) = scope.as_ref() {
                    return self.runtime_browser_call(
                        session,
                        username,
                        spec,
                        run_pins,
                        scope,
                        &call.name,
                        &call.arguments,
                        cancel,
                        &mut |tool, args| {
                            let underlying = ToolCall {
                                id: call.id.clone(),
                                name: tool.to_string(),
                                arguments: args.clone(),
                            };
                            let mut gate_emit = |event: &Value| emit(event);
                            self.gate_denied_for(
                                session,
                                username,
                                &underlying,
                                cancel,
                                &mut gate_emit,
                            )
                            .map_or(Ok(()), Err)
                        },
                    );
                }
                let permissions = context.permissions.as_slice();
                let mcp = context.mcp_servers.as_deref();
                crate::browser::agent_call(
                    self,
                    &call.name,
                    &call.arguments,
                    username,
                    &session.id,
                    spec.id,
                    permissions,
                    mcp,
                    cancel,
                )
            })()
        } else if call.name.starts_with(crate::mcp::PREFIX) {
            // MCP tools are admin-configured helpers outside the sandbox.
            // The manager enforces the per-agent allowlist and the
            // session owner's role permission derived above.
            (|| -> Result<String, String> {
                let scope =
                    self.runtime_mcp_scope(session, username, context, run_pins, &call.name)?;
                if let Some(scope) = scope.as_ref() {
                    return self.runtime_mcp_call(
                        session,
                        username,
                        spec,
                        run_pins,
                        scope,
                        &call.name,
                        &call.arguments,
                        cancel,
                    );
                }
                let permissions = context.permissions.as_slice();
                let mcp = context.mcp_servers.as_deref();
                self.mcp.call(
                    spec.id,
                    &call.name,
                    &call.arguments,
                    cancel,
                    permissions,
                    Some(&crate::mcp::McpPrincipal {
                        username: username.to_string(),
                        session_id: Some(session.id.clone()),
                    }),
                    mcp,
                )
            })()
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
        let (mut ok, mut output) = match result {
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
        let tool_message = if let Some(publication) = generated {
            let published = self.store.add_published_file_result(
                username,
                &session.id,
                NewMessage {
                    role: "tool",
                    content: &output,
                    tool_call_id: Some(&call.id),
                    name: Some(&call.name),
                    tool_ok: Some(ok),
                    metadata: Some(&result_metadata),
                    ..Default::default()
                },
                publication,
            );
            match published {
                Ok(message) => Some(message),
                Err(_) => {
                    ok = false;
                    output = if call.name == "document" {
                        "Error: document revision stored, file publication unavailable"
                    } else {
                        "Error: file publication unavailable"
                    }
                    .into();
                    None
                }
            }
        } else {
            None
        };
        let audit_detail = if let Some((server, tool)) = crate::mcp::parse_full_name(&call.name) {
            format!(
                "mcp server={server} tool={tool} ok={ok} {}ms",
                started.elapsed().as_millis()
            )
        } else {
            format!("{} ok={ok} {}ms", call.name, started.elapsed().as_millis())
        };
        self.store
            .audit_best_effort(username, "tool", &audit_detail, None);
        let tool_message = match tool_message {
            Some(message) => message,
            None => self.store.add_message(
                &session.id,
                username,
                NewMessage {
                    role: "tool",
                    content: &output,
                    tool_call_id: Some(&call.id),
                    name: Some(&call.name),
                    tool_ok: Some(ok),
                    metadata: Some(&result_metadata),
                    ..Default::default()
                },
            )?,
        };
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
        if let Some(error) = discovery_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            return Err(error);
        }
        if ok && context.runtime_mode.opted_in() {
            self.observe_instruction_exploration(
                &session.id,
                username,
                &call.name,
                &call.arguments,
            )?;
        }
        Ok(())
    }
}
