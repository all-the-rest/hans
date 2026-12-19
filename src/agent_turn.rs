//! The per-turn step loop kept out of `agent.rs` (ratchet). This is a child
//! module of `agent`, so it reaches the agent's private fields exactly like
//! the code it replaced.

use super::{title_from, Agent};
use crate::agents;
use crate::db::{now_ms, Message, NewMessage, Session};
use crate::tools::execute_tool;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

impl Agent {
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
                // row is claimed, so that pin is lost for later runs, not
                // deferred.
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
                        let hooks = self.code_hooks(
                            session,
                            username,
                            spec,
                            depth,
                            cancel,
                            &events,
                            &run_pins,
                            context.mcp_servers.as_deref(),
                        );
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
        // rows but do not adopt their pins in this run (claimed rows, so the
        // pins are lost rather than deferred).
        self.drain_automation_inbox(session, username, emit)?;
        emit(&json!({"type": "done", "steps": self.config.max_steps}));
        Ok(limit_message)
    }
}
