//! Turn-gate seam: later waves may ask/deny before a tool runs or ask a
//! structured question mid-turn. No call sites yet in Wave 0.

use serde_json::Value;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

pub struct GateContext<'a> {
    pub username: &'a str,
    pub session_id: &'a str,
    pub agent: &'a str,
    pub tool: &'a str,
    pub arguments: &'a Value,
    pub cancel: &'a Arc<AtomicBool>,
}

pub enum GateDecision {
    Allow,
    Deny(String),
}

pub trait TurnGate: Send + Sync {
    fn before_tool(&self, ctx: &GateContext<'_>) -> GateDecision;
    fn ask_question(&self, ctx: &GateContext<'_>, fields: &[Value]) -> Result<Value, String>;
}

pub struct NoopGate;

impl TurnGate for NoopGate {
    fn before_tool(&self, _ctx: &GateContext<'_>) -> GateDecision {
        GateDecision::Allow
    }

    fn ask_question(&self, _ctx: &GateContext<'_>, _fields: &[Value]) -> Result<Value, String> {
        Err("question tool unavailable".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_gate_allows_and_refuses_questions() {
        let cancel = Arc::new(AtomicBool::new(false));
        let args = serde_json::json!({});
        let ctx = GateContext {
            username: "alice",
            session_id: "ses_1",
            agent: "general",
            tool: "shell",
            arguments: &args,
            cancel: &cancel,
        };
        let gate = NoopGate;
        assert!(matches!(gate.before_tool(&ctx), GateDecision::Allow));
        assert_eq!(
            gate.ask_question(&ctx, &[]).unwrap_err(),
            "question tool unavailable"
        );
    }
}
