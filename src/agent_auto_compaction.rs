//! Operator/owner opt-in, model-aware bounded automatic compaction.
use super::{context_impl::StepContext, runtime_impl::RuntimeMode, Agent};
use crate::{compaction_store::CompactOutcome, db::Session, provider::Provider};
use serde_json::{json, Value};
use std::cell::Cell;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AutoBudget {
    pub hard: u64,
    pub soft: u64,
    pub output_reserve: u64,
    pub context_limit: u64,
    model_name_bytes: u64,
}
impl AutoBudget {
    pub fn estimate(&self, messages: &[Value], tools: &[Value]) -> Result<u64, String> {
        // A conservative byte-based estimate, not provider-reported tokens.
        let len = serde_json::to_vec(&(messages, tools))
            .map_err(|e| e.to_string())?
            .len() as u64;
        Ok(len
            .saturating_add(256)
            .saturating_add(self.model_name_bytes)
            .saturating_add(32 * (messages.len() as u64 + tools.len() as u64)))
    }
    pub fn summary_limit(&self, request_base: u64, current: u64) -> Result<usize, String> {
        let room = self
            .hard
            .checked_sub(request_base.saturating_add(current).saturating_add(512))
            .ok_or("automatic compaction cannot fit current turn; original history retained")?;
        let max = room
            .saturating_div(6)
            .min(self.output_reserve.saturating_mul(4))
            .min(16 * 1024);
        if max < 128 {
            return Err(
                "automatic compaction cannot reserve summary space; original history retained"
                    .into(),
            );
        }
        Ok(max as usize)
    }
}

pub(super) struct AutoPlan<'a> {
    pub budget: AutoBudget,
    pub request_base: u64,
    pub current_start: i64,
    pub provider: &'a Arc<dyn Provider>,
    pub cancel: &'a Arc<AtomicBool>,
    pub guard: &'a dyn Fn() -> Result<(), String>,
    pub operator_default: bool,
    pub revision: Option<i64>,
    pub summary_usage: &'a Cell<(u32, u32, u64)>,
}

pub(super) fn same_scope(old: &StepContext, new: &StepContext) -> bool {
    let modes = match (&old.runtime_mode, &new.runtime_mode) {
        (RuntimeMode::Legacy, RuntimeMode::Legacy) => true,
        (
            RuntimeMode::Active {
                revision: a,
                sources: x,
            },
            RuntimeMode::Active {
                revision: b,
                sources: y,
            },
        ) => a == b && x == y,
        _ => false,
    };
    modes
        && old.system_message == new.system_message
        && old.tools == new.tools
        && old.permissions == new.permissions
        && old.mcp_servers == new.mcp_servers
        && old.runtime_registry == new.runtime_registry
        && old.runtime_leases.len() == new.runtime_leases.len()
        && old.runtime_leases.iter().all(|(id, lease)| {
            new.runtime_leases
                .get(id)
                .is_some_and(|other| lease.same_offer(other))
        })
}
impl Agent {
    pub(super) fn auto_budget(
        &self,
        session: &Session,
        owner: &str,
        model: Option<&str>,
        provider: &Arc<dyn Provider>,
    ) -> Result<Option<AutoBudget>, String> {
        let config = self.config_store.current();
        if !self
            .store
            .auto_compaction_override(&session.id, owner)?
            .unwrap_or(config.config.agent.auto_compaction)
        {
            return Ok(None);
        }
        if let (Some(registry), Some(id)) = (&self.models, model) {
            if registry
                .resolve_for_user(Some(id), owner)
                .is_none_or(|(_, current)| !Arc::ptr_eq(&current, provider))
            {
                return Err(
                    "automatic compaction selected model changed; retry with a new turn".into(),
                );
            }
        }
        let Some((context, output, name)) = self
            .models
            .as_ref()
            .and_then(|r| r.native_compaction_limits(model?, owner, provider))
        else {
            return Ok(None);
        };
        let hard = context - output;
        Ok(Some(AutoBudget {
            hard,
            soft: hard.saturating_mul(config.config.agent.auto_compaction_soft_percent as u64)
                / 100,
            output_reserve: output,
            context_limit: context,
            model_name_bytes: name as u64,
        }))
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn compact_for_turn(
        &self,
        session: &Session,
        owner: &str,
        context: &StepContext,
        provider: &Arc<dyn Provider>,
        model: Option<&str>,
        budget: AutoBudget,
        request_base: u64,
        current_start: i64,
        cancel: &Arc<AtomicBool>,
        reason: &str,
        emit: &mut dyn FnMut(&Value) -> bool,
    ) -> Result<bool, String> {
        let snapshot = self.config_store.current();
        let revision = match &context.runtime_mode {
            RuntimeMode::Active { revision, .. } => Some(*revision),
            RuntimeMode::Legacy => None,
            RuntimeMode::Blocked => return Err("runtime capability state unavailable".into()),
        };
        let guard = || {
            if cancel.load(Ordering::Relaxed) {
                return Err("aborted".into());
            }
            if self.config_store.generation() != snapshot.generation
                || self.auto_budget(session, owner, model, provider)? != Some(budget)
                || self
                    .store
                    .session_capability_state(&session.id, owner)?
                    .map(|s| s.revision)
                    != revision
            {
                return Err("automatic compaction scope changed; original history retained".into());
            }
            Ok(())
        };
        guard()?;
        if !emit(
            &json!({"type":"compaction", "status":"started", "reason":reason,"estimator":"serialized UTF-8 bytes + conservative framing","contextLimit":budget.context_limit,"outputReserve":budget.output_reserve,"softInputEstimate":budget.soft}),
        ) {
            return Err("client disconnected".into());
        }
        let summary_usage = Cell::new((0, 0, 0));
        let plan = AutoPlan {
            budget,
            request_base,
            current_start,
            provider,
            cancel,
            guard: &guard,
            operator_default: snapshot.config.agent.auto_compaction,
            revision,
            summary_usage: &summary_usage,
        };
        match self.compact_locked_with_plan(session, owner, None, Some(&plan))? {
            CompactOutcome::Created(record) => {
                self.store.audit_best_effort(
                    owner,
                    "session.auto_compact",
                    &format!("{}:{}", session.id, record.id),
                    None,
                );
                self.events.publish(
                    owner,
                    "session.compacted",
                    json!({"sessionId":session.id,"compactionId":record.id}),
                );
                if !emit(
                    &json!({"type":"compaction","status":"completed","compactionId":record.id,"uptoMessageId":record.upto_message_id,"summaryRequests":summary_usage.get().0,"summaryRequestsWithReportedInput":summary_usage.get().1,"reportedSummaryInputTokens":if summary_usage.get().1>0 {Some(summary_usage.get().2)}else{None}}),
                ) {
                    return Err("client disconnected".into());
                }
                Ok(true)
            }
            CompactOutcome::NothingToCompact => {
                if !emit(&json!({"type":"compaction","status":"not_needed"})) {
                    return Err("client disconnected".into());
                }
                Ok(false)
            }
            _ => Err("automatic compaction did not create a checkpoint".into()),
        }
    }
}
