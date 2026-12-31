//! The per-turn step loop kept out of `agent.rs` (ratchet). This is a child
//! module of `agent`, so it reaches the agent's private fields exactly like
//! the code it replaced. One tool call is dispatched by `handle_tool_call`
//! in its own module (`agent_call.rs`).

use super::{title_from, Agent};
use crate::agents;
use crate::db::{Message, NewMessage, Session};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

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
        accepted_message: Option<crate::queue_run_store::AcceptedUserMessage>,
        assets: Option<&crate::prepared_turn_assets::PreparedTurnAssets>,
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
        // A selected attachment turn binds its actual resolved provider and
        // immutable references before any user message is accepted. Ordinary
        // text keeps its original resolution order.
        let prepared_model = if let Some(assets) = assets {
            if accepted_message.is_some() {
                return Err("durable receipt attachments are not supported".into());
            }
            let (provider, effective) =
                self.resolve_model(session, username, model_override.as_deref())?;
            let model = effective
                .as_deref()
                .ok_or("attachment turn needs a configured model")?;
            let registry = self
                .models
                .as_ref()
                .ok_or("attachment turn needs a model registry")?;
            assets.validate_for_request(&crate::prepared_turn_assets::TurnAssetContext {
                store: &self.store,
                owner: username,
                session: &session.id,
                model,
                registry,
                provider: &provider,
            })?;
            Some((provider, effective))
        } else {
            None
        };
        let asset_metadata = assets.map(|prepared| json!({"assets":prepared.metadata()}));
        let user_message = if let Some(message) = accepted_message {
            // Receipt consumer recovered prior outcomes before its atomic
            // claim; the persisted user message must not be inserted again.
            let message = message.into_message();
            if message.role != "user" || message.content != content {
                return Err("accepted receipt message mismatch".to_string());
            }
            message
        } else {
            self.recover_interrupted_tool_calls(session, username)?;
            self.store.add_message(
                &session.id,
                username,
                NewMessage {
                    role: "user",
                    content,
                    metadata: asset_metadata.as_ref(),
                    ..Default::default()
                },
            )?
        };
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
        let (provider, effective_model) = match prepared_model {
            Some(selected) => selected,
            None => self.resolve_model(session, username, model_override.as_deref())?,
        };
        let vision = assets.filter(|prepared| prepared.has_images());
        let media_estimate = vision
            .map(|prepared| prepared.encoded_image_bytes().saturating_add(4096))
            .unwrap_or(0);

        let mut auto_attempted = false;
        for step in 1..=self.config.max_steps {
            if cancel.load(Ordering::Relaxed) {
                return Err("aborted".to_string());
            }
            if !emit(&json!({"type": "step", "step": step})) {
                return Err("client disconnected".to_string());
            }
            run_pins.absorb(self.drain_automation_inbox(session, username, emit)?);
            let mut frozen = None;
            let (assistant, calls, context, prepared_instructions) = loop {
                let budget =
                    self.auto_budget(session, username, effective_model.as_deref(), &provider)?;
                // #97: a reload between steps is visible on this step. Hans has
                // only the opt-in bounded recovery path may retry; every step resolves from the
                // same snapshot+manager policy.
                if !provider.supports_runtime_capabilities()
                    && self
                        .store
                        .session_capability_state(&session.id, username)?
                        .is_some()
                {
                    return Err(
                        "runtime capabilities are not supported by this provider".to_string()
                    );
                }
                let context = self.context_for_step_with_pins(
                    session,
                    username,
                    depth,
                    effective_model.as_deref(),
                    &mut run_pins,
                );
                if matches!(
                    context.runtime_mode,
                    super::runtime_impl::RuntimeMode::Blocked
                ) {
                    return Err("runtime capability state unavailable".to_string());
                }
                if context.runtime_mode.opted_in() && !provider.supports_runtime_capabilities() {
                    return Err(
                        "runtime capabilities are not supported by this provider".to_string()
                    );
                }
                if let Some((old, old_budget, _, _)) = &frozen {
                    if budget != Some(*old_budget)
                        || !super::auto_compaction_impl::same_scope(old, &context)
                    {
                        return Err("automatic compaction recovery scope changed".into());
                    }
                }
                let prepared_instructions =
                    self.prepare_instruction_context(session, username, &context, cancel)?;
                let prepared_sources = prepared_instructions
                    .as_ref()
                    .map(|(prepared, _)| prepared.current().to_vec());
                if let Some((_, _, prior_sources, _)) = &frozen {
                    if *prior_sources != prepared_sources {
                        return Err(
                            "automatic compaction recovery instruction sources changed".into()
                        );
                    }
                }
                let mut system = context.system_message.clone();
                if let Some((_, rendered)) = &prepared_instructions {
                    let content = system["content"].as_str().ok_or("invalid system prompt")?;
                    system["content"] = Value::String(format!("{content}{rendered}"));
                }
                let mut messages = vec![system];
                let base = budget
                    .map(|b| {
                        b.estimate(&messages, &context.tools)
                            .map(|estimate| estimate.saturating_add(media_estimate))
                    })
                    .transpose()?;
                let mut vision_index = None;
                let history = self.build_history(
                    session,
                    username,
                    budget.is_some(),
                    vision.map(|_| user_message.id),
                );
                let (estimate, reason) = match history {
                    Ok((history, current)) => {
                        if vision.is_some() {
                            vision_index = Some(
                                current.ok_or("current vision message unavailable in history")?
                                    + messages.len(),
                            );
                        }
                        messages.extend(history);
                        let estimate = budget
                            .map(|b| {
                                b.estimate(&messages, &context.tools)
                                    .map(|estimate| estimate.saturating_add(media_estimate))
                            })
                            .transpose()?;
                        let reason = budget
                            .zip(estimate)
                            .filter(|(b, e)| *e > b.soft)
                            .map(|_| "model_budget");
                        (estimate, reason)
                    }
                    Err(error)
                        if budget.is_some()
                            && error.starts_with("compaction required:")
                            && !auto_attempted =>
                    {
                        (None, Some("history_limit"))
                    }
                    Err(error) => return Err(error),
                };
                if let (Some(b), Some(base), Some(reason)) = (budget, base, reason) {
                    if !auto_attempted {
                        auto_attempted = true;
                        if self.compact_for_turn(
                            session,
                            username,
                            &context,
                            &provider,
                            effective_model.as_deref(),
                            b,
                            base,
                            user_message.id,
                            cancel,
                            reason,
                            emit,
                        )? {
                            frozen = Some((context, b, prepared_sources, estimate));
                            continue;
                        }
                    }
                    if estimate.is_none_or(|e| e > b.hard) {
                        return Err("automatic compaction could not fit current model budget; original history retained".into());
                    }
                }

                // Admission recheck immediately before the provider call. The
                // durable prepared token also binds this selection revision in
                // its transaction and checks it against the completed response.
                if let super::runtime_impl::RuntimeMode::Active { revision, .. } =
                    &context.runtime_mode
                {
                    if self
                        .store
                        .session_capability_state(&session.id, username)?
                        .is_none_or(|current| current.revision != *revision)
                    {
                        return Err(
                            "runtime instruction scope changed; retry with a fresh step".into()
                        );
                    }
                }
                if let Some((_, old_budget, _, prior_estimate)) = &frozen {
                    if prior_estimate
                        .zip(estimate)
                        .is_some_and(|(previous, new)| new >= previous)
                    {
                        return Err("automatic compaction did not reduce the provider request estimate; original history retained".into());
                    }
                    if self.auto_budget(session, username, effective_model.as_deref(), &provider)?
                        != Some(*old_budget)
                    {
                        return Err("automatic compaction recovery consent or model changed".into());
                    }
                }
                if let Some(b) = budget {
                    if !emit(
                        &json!({"type":"context_estimate","estimator":"serialized UTF-8 bytes + conservative framing","estimatedInputUnits":estimate,"contextLimit":b.context_limit,"outputReserve":b.output_reserve,"softInputEstimate":b.soft}),
                    ) {
                        return Err("client disconnected".into());
                    }
                }
                // Emitting an estimate may itself observe a disconnect or
                // invite concurrent owner updates. Recheck before retrying.
                if let Some((_, old_budget, _, _)) = &frozen {
                    if self.auto_budget(session, username, effective_model.as_deref(), &provider)?
                        != Some(*old_budget)
                    {
                        return Err("automatic compaction recovery consent or model changed".into());
                    }
                }
                if cancel.load(Ordering::Relaxed) {
                    return Err("aborted".into());
                }
                if let super::runtime_impl::RuntimeMode::Active { revision, .. } =
                    &context.runtime_mode
                {
                    if self
                        .store
                        .session_capability_state(&session.id, username)?
                        .is_none_or(|current| current.revision != *revision)
                    {
                        return Err(
                            "runtime instruction scope changed; retry with a fresh step".into()
                        );
                    }
                }
                if let Some(assets) = assets {
                    let model = effective_model
                        .as_deref()
                        .ok_or("attachment turn needs a configured model")?;
                    let registry = self
                        .models
                        .as_ref()
                        .ok_or("attachment turn needs a model registry")?;
                    assets.validate_for_request(
                        &crate::prepared_turn_assets::TurnAssetContext {
                            store: &self.store,
                            owner: username,
                            session: &session.id,
                            model,
                            registry,
                            provider: &provider,
                        },
                    )?;
                }
                let native_vision = match vision {
                    Some(assets) => Some(crate::provider::NativeVisionInput {
                        assets,
                        current: vision_index.ok_or("current vision message unavailable")?,
                    }),
                    None => None,
                };
                let result = crate::agent_stream::stream_step(
                    &self.store,
                    &provider,
                    session,
                    username,
                    &messages,
                    &context.tools,
                    cancel,
                    effective_model.as_deref(),
                    budget.is_some(),
                    native_vision.as_ref(),
                    emit,
                );
                match result {
                    Ok((assistant, calls)) => {
                        break (assistant, calls, context, prepared_instructions)
                    }
                    Err(error) => {
                        if error.native_context_rejection
                            && step == 1
                            && !auto_attempted
                            && !cancel.load(Ordering::Relaxed)
                        {
                            if let (Some(b), Some(base)) = (budget, base) {
                                auto_attempted = true;
                                if self.compact_for_turn(
                                    session,
                                    username,
                                    &context,
                                    &provider,
                                    effective_model.as_deref(),
                                    b,
                                    base,
                                    user_message.id,
                                    cancel,
                                    "native_context_rejected",
                                    emit,
                                )? {
                                    frozen = Some((context, b, prepared_sources, estimate));
                                    continue;
                                }
                            }
                        }
                        return Err(error.message);
                    }
                }
            };
            self.publish_message_added(username, &session.id, &assistant);
            if cancel.load(Ordering::Relaxed) {
                return Err("aborted".to_string());
            }
            if let Some((prepared, _)) = prepared_instructions {
                if !self.store.commit_instructions(prepared, assistant.id)? {
                    return Err(
                        "instruction delivery changed; retry with fresh context".to_string()
                    );
                }
            }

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
                self.handle_tool_call(
                    session,
                    username,
                    call,
                    assistant.id,
                    spec,
                    &context,
                    depth,
                    &run_pins,
                    emit,
                    cancel,
                )?;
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
