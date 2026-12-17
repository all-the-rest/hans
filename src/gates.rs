//! Turn gates: optional per-agent permission rules (`toolGates` config)
//! and the `question` tool. When `toolGates.enabled` is false the gate
//! never asks and never denies, so behaviour is identical to no gate.
//! The `question` tool is offered to `general`/`build` regardless of
//! `toolGates.enabled` (it is inert until the agent calls it) and never
//! to `plan`. Deny is fail-closed: user deny, timeout and interrupt all
//! deny. Approval can never widen an agent's tool allowlist — the
//! existing allowlist checks run after any approval.

use crate::db::Store;
#[path = "gates_config.rs"]
mod config_impl;
use serde_json::{json, Value};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock};

pub struct GateContext<'a> {
    pub username: &'a str,
    pub session_id: &'a str,
    pub agent: &'a str,
    pub tool: &'a str,
    pub arguments: &'a Value,
    pub tool_call_id: Option<&'a str>,
    pub cancel: &'a Arc<AtomicBool>,
    pub events: Arc<crate::events::EventBus>,
    /// Client-supplied `explicitActions` markers for this one turn (#64).
    /// Empty for subagent sessions and Code Mode calls outside a marked
    /// top-level turn; never derived from user text or model output.
    pub explicit_actions: Vec<String>,
}

pub enum GateDecision {
    Allow,
    Deny(String),
}

pub trait TurnGate: Send + Sync {
    fn before_tool(
        &self,
        ctx: &GateContext<'_>,
        emit: &mut dyn FnMut(&Value) -> bool,
    ) -> GateDecision;
    fn ask_question(
        &self,
        ctx: &GateContext<'_>,
        question: &str,
        fields: &[Value],
        emit: &mut dyn FnMut(&Value) -> bool,
    ) -> Result<Value, String>;
}

pub struct NoopGate;

impl TurnGate for NoopGate {
    fn before_tool(
        &self,
        _ctx: &GateContext<'_>,
        _emit: &mut dyn FnMut(&Value) -> bool,
    ) -> GateDecision {
        GateDecision::Allow
    }
    fn ask_question(
        &self,
        _ctx: &GateContext<'_>,
        _question: &str,
        _fields: &[Value],
        _emit: &mut dyn FnMut(&Value) -> bool,
    ) -> Result<Value, String> {
        Err("question tool unavailable".to_string())
    }
}

/// One `toolGates.rules[]` entry. First matching rule wins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateRule {
    pub agent: String,
    pub tool: String,
    pub action_pattern: Option<String>,
    pub decision: GateRuleDecision,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateRuleDecision {
    Ask,
    Allow,
    Deny,
}

#[derive(Clone, Debug)]
pub struct ToolGatesConfig {
    pub enabled: bool,
    pub timeout_secs: u64,
    pub rules: Vec<GateRule>,
}

impl Default for ToolGatesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            timeout_secs: 120,
            rules: Vec::new(),
        }
    }
}

impl ToolGatesConfig {
    pub fn timeout_ms(&self) -> i64 {
        (self.timeout_secs * 1000) as i64
    }

    /// First rule matching agent, tool and (optional) action substring.
    pub fn decision_for(
        &self,
        agent: &str,
        tool: &str,
        arguments: &Value,
    ) -> Option<GateRuleDecision> {
        let action = action_string(tool, arguments);
        self.rules
            .iter()
            .find(|rule| {
                (rule.agent == "*" || rule.agent == agent)
                    && (rule.tool == "*" || rule.tool == tool)
                    && rule
                        .action_pattern
                        .as_deref()
                        .is_none_or(|pattern| action.contains(pattern))
            })
            .map(|rule| rule.decision)
    }
}

/// The string an `actionPattern` matches against, bounded to 512 chars.
pub fn action_string(tool: &str, args: &Value) -> String {
    let raw: String = if tool.starts_with("mcp__") {
        tool.to_string()
    } else {
        let key = match tool {
            "shell" => "command",
            "read_file" | "write_file" | "edit_file" | "list_files" => "path",
            "glob" | "grep" => "pattern",
            "code" => "source",
            "task" => "agent",
            // Browser action patterns must see both the tool name and the
            // value they target (url/expression/query/tabID).
            "browser_open" | "browser_navigate" => "url",
            "browser_evaluate" => "expression",
            "browser_find" => "query",
            "browser_snapshot"
            | "browser_focus"
            | "browser_close"
            | "browser_console"
            | "browser_network_list" => "tabID",
            _ => "",
        };
        let value = if key.is_empty() {
            tool.to_string()
        } else {
            let argument = args
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if crate::browser::is_browser_call_name(tool) && tool != "browser" {
                // Include the target kind so actionPattern "expression" can
                // match evaluate calls (and url/query/tabID the others).
                format!("{tool} {key} {argument}")
            } else {
                argument
            }
        };
        if tool == "code" {
            value.chars().take(200).collect()
        } else {
            value
        }
    };
    raw.chars().take(512).collect()
}

fn fail<T>(message: impl Into<String>) -> Result<T, String> {
    Err(message.into())
}

fn reject_unknown_keys(
    object: &serde_json::Map<String, Value>,
    allowed: &[&str],
    where_: &str,
) -> Result<(), String> {
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return fail(format!("{where_}.{key} is not a known key"));
        }
    }
    Ok(())
}

/// Strict `toolGates` parsing (config.rs conventions): absent = disabled
/// with the 120s default; present keys must have the right types, a rule
/// must name `decision` explicitly, and unknown keys are rejected so a
/// typo cannot silently disable a gate.
pub fn parse_tool_gates(value: Option<&Value>) -> Result<ToolGatesConfig, String> {
    let mut config = ToolGatesConfig::default();
    let Some(value) = value else {
        return Ok(config);
    };
    let object = value
        .as_object()
        .ok_or_else(|| "toolGates must be an object".to_string())?;
    reject_unknown_keys(object, &["enabled", "timeoutSecs", "rules"], "toolGates")?;
    if let Some(enabled) = object.get("enabled") {
        config.enabled = enabled
            .as_bool()
            .ok_or_else(|| "toolGates.enabled must be a boolean".to_string())?;
    }
    if let Some(timeout) = object.get("timeoutSecs") {
        let secs = timeout.as_i64().ok_or_else(|| {
            "toolGates.timeoutSecs must be an integer between 10 and 240".to_string()
        })?;
        if !(10..=240).contains(&secs) {
            return fail("toolGates.timeoutSecs must be an integer between 10 and 240");
        }
        config.timeout_secs = secs as u64;
    }
    if let Some(rules) = object.get("rules") {
        let rules = rules
            .as_array()
            .ok_or_else(|| "toolGates.rules must be an array".to_string())?;
        for (index, rule) in rules.iter().enumerate() {
            config.rules.push(parse_rule(rule, index)?);
        }
    }
    Ok(config)
}

fn parse_rule(value: &Value, index: usize) -> Result<GateRule, String> {
    let where_ = format!("toolGates.rules[{index}]");
    let object = value
        .as_object()
        .ok_or_else(|| format!("{where_} must be an object"))?;
    reject_unknown_keys(
        object,
        &["agent", "tool", "actionPattern", "decision"],
        &where_,
    )?;
    let string = |key: &str, required: bool| -> Result<Option<String>, String> {
        match object.get(key) {
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(_) => fail(format!("{where_}.{key} must be a string")),
            None if required => fail(format!("{where_}.{key} is required")),
            None => Ok(None),
        }
    };
    let agent = string("agent", true)?.unwrap();
    if agent != "*" && !crate::agents::is_valid(&agent) {
        return fail(format!(
            "{where_}.agent must be a known agent id or \"*\": {agent}"
        ));
    }
    let tool = string("tool", true)?.unwrap();
    if tool.is_empty() || tool.len() > 256 || tool.chars().any(char::is_whitespace) {
        return fail(format!(
            "{where_}.tool must be a non-empty tool name without whitespace"
        ));
    }
    let action_pattern = string("actionPattern", false)?;
    if let Some(pattern) = &action_pattern {
        if pattern.is_empty() || pattern.len() > 256 {
            return fail(format!("{where_}.actionPattern must be 1..=256 characters"));
        }
    }
    let decision = match string("decision", true)?.unwrap().as_str() {
        "ask" => GateRuleDecision::Ask,
        "allow" => GateRuleDecision::Allow,
        "deny" => GateRuleDecision::Deny,
        other => {
            return fail(format!(
                "{where_}.decision must be \"ask\", \"allow\" or \"deny\": {other}"
            ))
        }
    };
    Ok(GateRule {
        agent,
        tool,
        action_pattern,
        decision,
    })
}

/// Validate `question` tool arguments; returns the normalized fields.
pub fn parse_question_args(args: &Value) -> Result<(String, Vec<Value>), String> {
    let object = args
        .as_object()
        .ok_or_else(|| "question arguments must be an object".to_string())?;
    reject_unknown_keys(object, &["question", "fields"], "question")?;
    let question = object.get("question").and_then(Value::as_str).unwrap_or("");
    if question.trim().is_empty() || question.len() > 1024 {
        return fail("question.question must be a non-empty string of at most 1 KiB");
    }
    let raw_fields = object
        .get("fields")
        .and_then(Value::as_array)
        .ok_or_else(|| "question.fields must be an array".to_string())?;
    if raw_fields.is_empty() || raw_fields.len() > 10 {
        return fail("question.fields must contain 1..=10 fields");
    }
    let mut seen = std::collections::HashSet::new();
    let mut fields = Vec::with_capacity(raw_fields.len());
    for (index, raw) in raw_fields.iter().enumerate() {
        fields.push(parse_field(raw, index, &mut seen)?);
    }
    Ok((question.to_string(), fields))
}

fn parse_field(
    raw: &Value,
    index: usize,
    seen: &mut std::collections::HashSet<String>,
) -> Result<Value, String> {
    let where_ = format!("question.fields[{index}]");
    let object = raw
        .as_object()
        .ok_or_else(|| format!("{where_} must be an object"))?;
    reject_unknown_keys(
        object,
        &["id", "label", "type", "options", "required"],
        &where_,
    )?;
    let id = object.get("id").and_then(Value::as_str).unwrap_or("");
    let id_ok = !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !id_ok {
        return fail(format!("{where_}.id must match [A-Za-z0-9_-]{{1,32}}"));
    }
    if !seen.insert(id.to_string()) {
        return fail(format!("{where_}.id duplicates field id: {id}"));
    }
    let label = object.get("label").and_then(Value::as_str).unwrap_or("");
    if label.trim().is_empty() || label.len() > 200 {
        return fail(format!(
            "{where_}.label must be a non-empty string of at most 200 characters"
        ));
    }
    let kind = object.get("type").and_then(Value::as_str).unwrap_or("");
    if !matches!(kind, "text" | "select" | "multi") {
        return fail(format!(
            "{where_}.type must be \"text\", \"select\" or \"multi\""
        ));
    }
    let required = match object.get("required") {
        None => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => return fail(format!("{where_}.required must be a boolean")),
    };
    let mut field = json!({"id": id, "label": label, "type": kind, "required": required});
    let options = object.get("options");
    if kind == "text" {
        if options.is_some() {
            return fail(format!("{where_}.options must not be set for text fields"));
        }
    } else {
        let options = options
            .and_then(Value::as_array)
            .ok_or_else(|| format!("{where_}.options is required for {kind} fields"))?;
        if options.is_empty() || options.len() > 100 {
            return fail(format!("{where_}.options must contain 1..=100 options"));
        }
        let mut texts = Vec::with_capacity(options.len());
        for option in options {
            let text = option
                .as_str()
                .ok_or_else(|| format!("{where_}.options must be strings"))?;
            if text.is_empty() || text.len() > 200 {
                return fail(format!(
                    "{where_}.options entries must be 1..=200 characters"
                ));
            }
            texts.push(text.to_string());
        }
        field["options"] = json!(texts);
    }
    Ok(field)
}

/// Validate reply answers against the stored schema and return the
/// normalized answers (unknown ids, wrong types and missing required
/// fields are rejected; the caller must leave the form pending).
pub fn validate_answers(fields: &[Value], answers: &Value) -> Result<Value, String> {
    let object = answers
        .as_object()
        .ok_or_else(|| "answers must be an object".to_string())?;
    let mut normalized = serde_json::Map::new();
    for key in object.keys() {
        if !fields.iter().any(|field| field["id"] == *key) {
            return fail(format!("unknown field id: {key}"));
        }
    }
    for field in fields {
        let id = field["id"].as_str().unwrap_or_default();
        let required = field["required"].as_bool().unwrap_or(false);
        let Some(value) = object.get(id) else {
            if required {
                return fail(format!("field {id} is required"));
            }
            continue;
        };
        match field["type"].as_str().unwrap_or("") {
            "text" => {
                let text = value
                    .as_str()
                    .ok_or_else(|| format!("field {id} must be a string"))?;
                if text.len() > 4096 {
                    return fail(format!("field {id} exceeds 4 KiB"));
                }
                if required && text.trim().is_empty() {
                    return fail(format!("field {id} is required"));
                }
                normalized.insert(id.to_string(), value.clone());
            }
            "select" => {
                let text = value
                    .as_str()
                    .ok_or_else(|| format!("field {id} must be a string"))?;
                let options = field["options"].as_array().cloned().unwrap_or_default();
                if !options.iter().any(|option| option == text) {
                    return fail(format!("field {id} must be one of the configured options"));
                }
                normalized.insert(id.to_string(), value.clone());
            }
            "multi" => {
                let values = value
                    .as_array()
                    .ok_or_else(|| format!("field {id} must be an array"))?;
                let options = field["options"].as_array().cloned().unwrap_or_default();
                let mut picked = Vec::with_capacity(values.len());
                for entry in values {
                    let text = entry
                        .as_str()
                        .ok_or_else(|| format!("field {id} entries must be strings"))?;
                    if !options.iter().any(|option| option == text) {
                        return fail(format!(
                            "field {id} entries must be among the configured options"
                        ));
                    }
                    if picked.iter().any(|seen: &String| seen == text) {
                        return fail(format!("field {id} entries must not repeat"));
                    }
                    picked.push(text.to_string());
                }
                if required && picked.is_empty() {
                    return fail(format!("field {id} is required"));
                }
                normalized.insert(id.to_string(), value.clone());
            }
            _ => return fail(format!("field {id} has an unknown type")),
        }
    }
    Ok(Value::Object(normalized))
}

/// Choke-point helper: `None` allows, `Some(message)` denies.
#[allow(clippy::too_many_arguments)]
pub fn check_before_tool(
    gate: &dyn TurnGate,
    username: &str,
    session_id: &str,
    agent: &str,
    tool: &str,
    arguments: &Value,
    tool_call_id: Option<&str>,
    cancel: &Arc<AtomicBool>,
    events: Arc<crate::events::EventBus>,
    explicit_actions: Vec<String>,
    emit: &mut dyn FnMut(&Value) -> bool,
) -> Option<String> {
    let ctx = GateContext {
        username,
        session_id,
        agent,
        tool,
        arguments,
        tool_call_id,
        cancel,
        events,
        explicit_actions,
    };
    match gate.before_tool(&ctx, emit) {
        GateDecision::Allow => None,
        GateDecision::Deny(message) => Some(message),
    }
}

/// Code Mode / nested host-call helper: `Err` surfaces as a tool error.
#[allow(clippy::too_many_arguments)]
pub fn gate_check(
    gate: &dyn TurnGate,
    events: Arc<crate::events::EventBus>,
    username: &str,
    session_id: &str,
    agent: &str,
    tool: &str,
    arguments: &Value,
    cancel: &Arc<AtomicBool>,
    explicit_actions: Vec<String>,
    emit: &mut dyn FnMut(&Value) -> bool,
) -> Result<(), String> {
    match check_before_tool(
        gate,
        username,
        session_id,
        agent,
        tool,
        arguments,
        None,
        cancel,
        events,
        explicit_actions,
        emit,
    ) {
        None => Ok(()),
        Some(message) => Err(message),
    }
}

/// The `question` dispatch branch: strict-parse, ask, serialize answers.
#[allow(clippy::too_many_arguments)]
pub fn run_question(
    gate: &dyn TurnGate,
    username: &str,
    session_id: &str,
    agent: &str,
    tool_call_id: Option<&str>,
    cancel: &Arc<AtomicBool>,
    events: Arc<crate::events::EventBus>,
    args: &Value,
    emit: &mut dyn FnMut(&Value) -> bool,
) -> Result<String, String> {
    let (question, fields) = parse_question_args(args)?;
    let ctx = GateContext {
        username,
        session_id,
        agent,
        tool: "question",
        arguments: args,
        tool_call_id,
        cancel,
        events,
        explicit_actions: Vec::new(),
    };
    gate.ask_question(&ctx, &question, &fields, emit)
        .map(|value| value.to_string())
}

/// `Agent` glue kept here so `agent.rs` stays under the line ceiling.
/// Only the public `gate()`/`events()` accessors are used.
impl crate::agent::Agent {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn gate_check_queued(
        &self,
        username: &str,
        session_id: &str,
        agent: &str,
        tool: &str,
        args: &Value,
        cancel: &Arc<AtomicBool>,
        events: &Arc<std::sync::Mutex<Vec<Value>>>,
    ) -> Result<(), String> {
        if let Some(message) = self.surface_tool_denied(username, session_id, tool) {
            return Err(message);
        }
        let queued = events.clone();
        let mut emit = move |event: &Value| {
            queued
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push(event.clone());
            true
        };
        gate_check(
            &*self.gate(),
            self.events(),
            username,
            session_id,
            agent,
            tool,
            args,
            cancel,
            self.turn_explicit_for(session_id),
            &mut emit,
        )
    }

    /// Record this turn's client explicit-action markers (#64). Called by
    /// the HTTP layer before a top-level turn starts; cleared on turn end.
    pub(crate) fn set_turn_explicit(&self, session_id: &str, markers: Vec<String>) {
        self.turn_explicit
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(session_id.to_string(), markers);
    }

    pub(crate) fn clear_turn_explicit(&self, session_id: &str) {
        self.turn_explicit
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(session_id);
    }

    fn turn_explicit_for(&self, session_id: &str) -> Vec<String> {
        self.turn_explicit
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(session_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Surface-bound tools (`browser_*`) require an active attachment of the
    /// same owner and session; missing/replaced/foreign attachments fail with
    /// a fixed error and never fall back to an unattached execution.
    pub(crate) fn surface_tool_denied(
        &self,
        username: &str,
        session_id: &str,
        tool: &str,
    ) -> Option<String> {
        let registry = self.attachments();
        crate::attachment::authorize_surface_tool_with(
            registry.as_ref(),
            username,
            session_id,
            tool,
        )
        .err()
    }

    pub(crate) fn gate_denied_for(
        &self,
        session: &crate::db::Session,
        username: &str,
        call: &crate::db::ToolCall,
        cancel: &Arc<AtomicBool>,
        emit: &mut dyn FnMut(&Value) -> bool,
    ) -> Option<String> {
        if let Some(message) = self.surface_tool_denied(username, &session.id, &call.name) {
            return Some(message);
        }
        if call.name == "question" {
            return None;
        }
        check_before_tool(
            &*self.gate(),
            username,
            &session.id,
            &session.agent,
            &call.name,
            &call.arguments,
            Some(&call.id),
            cancel,
            self.events().clone(),
            self.turn_explicit_for(&session.id),
            emit,
        )
    }

    pub(crate) fn run_question_call(
        &self,
        session: &crate::db::Session,
        username: &str,
        call: &crate::db::ToolCall,
        cancel: &Arc<AtomicBool>,
        emit: &mut dyn FnMut(&Value) -> bool,
    ) -> Result<String, String> {
        run_question(
            &*self.gate(),
            username,
            &session.id,
            &session.agent,
            Some(&call.id),
            cancel,
            self.events().clone(),
            &call.arguments,
            emit,
        )
    }
}

pub fn agent_gate_hook(
    handle: crate::agent::Agent,
    username: String,
    session_id: String,
    agent: &'static str,
    cancel: Arc<AtomicBool>,
    events: Arc<std::sync::Mutex<Vec<Value>>>,
) -> crate::codemode::GateHook {
    Arc::new(move |tool: &str, args: &Value| {
        handle.gate_check_queued(&username, &session_id, agent, tool, args, &cancel, &events)
    })
}

/// DB-backed gate installed by `App::create`. Permission rules apply
/// only when `enabled`; question forms work regardless (the `question`
/// tool is gated by the agent allowlist, never by `toolGates`).
pub struct ConfigGate {
    store: Arc<Store>,
    /// Hot-reloadable (#97): swapped atomically from the config snapshot.
    config: RwLock<ToolGatesConfig>,
    /// Sub-second override used by timeout tests; production uses the
    /// validated `toolGates.timeoutSecs`.
    timeout_override_ms: RwLock<Option<i64>>,
}

fn bounded_detail(tool: &str, arguments: &Value) -> Value {
    let serialized = arguments.to_string();
    if serialized.len() <= 16 * 1024 {
        json!({"tool": tool, "arguments": arguments})
    } else {
        json!({"tool": tool, "arguments": {"_truncated": true, "preview": serialized.chars().take(2000).collect::<String>()}})
    }
}

impl ConfigGate {
    fn audit_rule(
        &self,
        ctx: &GateContext<'_>,
        rule: &crate::policy_store::CustomRule,
        outcome: &str,
    ) {
        self.store.audit_best_effort(
            ctx.username,
            "rule.outcome",
            &format!("{}:{}:{}:{}", rule.id, rule.mode, outcome, ctx.tool),
            None,
        );
        // #99: a standing rule that allowed the call without a prompt is
        // visible to the owner as an event, so clients can distinguish it
        // from a manual approval. Ids only - never arguments or output.
        if outcome == "allowed" {
            let mut data = json!({
                "sessionId": ctx.session_id,
                "tool": ctx.tool,
                "ruleId": rule.id,
            });
            if let Some((server, _)) = crate::mcp::parse_full_name(ctx.tool) {
                data["server"] = json!(server);
            }
            ctx.events
                .publish(ctx.username, "permission.rule_allowed", data);
        }
    }

    /// The #56 permission-request flow, optionally tagged with the custom
    /// rule that routed here (ids only in audit/events).
    fn ask_permission(
        &self,
        ctx: &GateContext<'_>,
        emit: &mut dyn FnMut(&Value) -> bool,
        rule_id: Option<&str>,
    ) -> GateDecision {
        let mut detail = bounded_detail(ctx.tool, ctx.arguments);
        if let Some(rule_id) = rule_id {
            detail["ruleId"] = json!(rule_id);
        }
        // #63: carry the MCP server + bare tool names in the ask context
        // (ids only — never arguments beyond the bounded detail above).
        if let Some((server, bare)) = crate::mcp::parse_full_name(ctx.tool) {
            detail["server"] = json!(server);
            detail["mcpTool"] = json!(bare);
        }
        let expires_at = crate::db::now_ms() + self.effective_timeout_ms();
        let request_id = match crate::gate_store::create_permission(
            &self.store,
            ctx.username,
            ctx.session_id,
            ctx.tool,
            &detail,
            expires_at,
        ) {
            Ok(id) => id,
            Err(_) => return GateDecision::Deny("permission denied".to_string()),
        };
        self.store.audit_best_effort(
            ctx.username,
            "permission.ask",
            &format!("{}:{}:{}", ctx.session_id, request_id, ctx.tool),
            None,
        );
        ctx.events.publish(
            ctx.username,
            "permission.asked",
            json!({"sessionId": ctx.session_id, "requestId": request_id, "tool": ctx.tool}),
        );
        emit(
            &json!({"type": "permission_asked", "sessionId": ctx.session_id, "requestId": request_id, "tool": ctx.tool}),
        );
        match crate::gate_store::wait_permission(&self.store, ctx, &request_id, emit) {
            crate::gate_store::PermissionOutcome::Allowed => GateDecision::Allow,
            crate::gate_store::PermissionOutcome::Denied => {
                GateDecision::Deny("permission denied".to_string())
            }
            crate::gate_store::PermissionOutcome::TimedOut => {
                GateDecision::Deny("permission denied (timed out)".to_string())
            }
            crate::gate_store::PermissionOutcome::Cancelled => {
                GateDecision::Deny("permission denied (cancelled)".to_string())
            }
        }
    }
}

impl TurnGate for ConfigGate {
    fn before_tool(
        &self,
        ctx: &GateContext<'_>,
        emit: &mut dyn FnMut(&Value) -> bool,
    ) -> GateDecision {
        // Precedence (#64): plan read-only > static config deny > owner
        // custom rules > static config ask. Rules never widen the agent
        // allowlist (checked after this gate) and never override plan.
        if ctx.agent == "plan" && crate::agents::WRITE_TOOLS.contains(&ctx.tool) {
            return GateDecision::Deny(format!(
                "tool '{}' is not available to the plan agent",
                ctx.tool
            ));
        }
        if ctx.agent == "plan" {
            if let Some((server, bare)) = crate::mcp::parse_full_name(ctx.tool) {
                let classification =
                    crate::mcp_policy_store::tool_classification(&self.store, &server, &bare);
                if classification.as_deref() != Some("read") {
                    return GateDecision::Deny(format!(
                        "tool '{}' is not available to the plan agent",
                        ctx.tool
                    ));
                }
            }
        }
        if ctx.tool == "question" {
            return GateDecision::Allow;
        }
        let config = self
            .config
            .read()
            .unwrap_or_else(|error| error.into_inner());
        let static_decision = if config.enabled {
            config.decision_for(ctx.agent, ctx.tool, ctx.arguments)
        } else {
            None
        };
        drop(config);
        if static_decision == Some(GateRuleDecision::Deny) {
            return GateDecision::Deny("permission denied by policy".to_string());
        }
        // Per-tool MCP policy (#63), before custom rules: pending/disabled
        // and `block` hard-deny; `ask` creates one #56 request (even when
        // `toolGates.enabled` is false, and even over a custom `auto`
        // rule) unless a custom `handoff` rule routes the call away.
        // When a custom rule would also ask, its id tags the same single
        // request instead of creating a duplicate.
        if let Some((server, bare)) = crate::mcp::parse_full_name(ctx.tool) {
            let mcp_initialized =
                match crate::mcp_policy_store::server_initialized(&self.store, &server) {
                    Ok(initialized) => initialized,
                    Err(_) => return GateDecision::Deny("permission denied".to_string()),
                };
            if mcp_initialized {
                match crate::mcp_policy_store::get_tool(&self.store, &server, &bare) {
                    Ok(Some(policy)) if policy.pending || !policy.enabled => {
                        return GateDecision::Deny("MCP tool is not available".to_string());
                    }
                    Ok(Some(policy)) if policy.mode == "block" => {
                        return GateDecision::Deny("MCP tool is blocked by policy".to_string());
                    }
                    Ok(Some(policy)) if policy.mode == "ask" => {
                        let rule = match crate::policy_store::evaluate(
                            &self.store,
                            ctx.username,
                            ctx.tool,
                            ctx.arguments,
                        ) {
                            Ok(rule) => rule,
                            Err(_) => return GateDecision::Deny("permission denied".to_string()),
                        };
                        match rule {
                            Some(rule) if rule.mode == "handoff" => {}
                            Some(rule) if matches!(rule.mode.as_str(), "ask" | "explicit-only") => {
                                self.audit_rule(ctx, &rule, "ask");
                                return self.ask_permission(ctx, emit, Some(&rule.id));
                            }
                            _ => return self.ask_permission(ctx, emit, None),
                        }
                    }
                    Ok(Some(_)) => {}
                    _ => return GateDecision::Deny("MCP tool is not available".to_string()),
                }
            }
        }
        let custom_rule =
            match crate::policy_store::evaluate(&self.store, ctx.username, ctx.tool, ctx.arguments)
            {
                Ok(rule) => rule,
                Err(_) => return GateDecision::Deny("permission denied".to_string()),
            };
        if let Some(rule) = custom_rule {
            match rule.mode.as_str() {
                "auto" => {
                    self.audit_rule(ctx, &rule, "allowed");
                    return GateDecision::Allow;
                }
                "explicit-only"
                    if crate::policy_store::marker_matches(
                        &rule,
                        ctx.tool,
                        &ctx.explicit_actions,
                    ) =>
                {
                    self.audit_rule(ctx, &rule, "allowed");
                    return GateDecision::Allow;
                }
                "explicit-only" => {
                    // Unmarked: fall back to asking the owner (#64).
                    self.audit_rule(ctx, &rule, "ask");
                    return self.ask_permission(ctx, emit, Some(&rule.id));
                }
                "ask" => {
                    self.audit_rule(ctx, &rule, "ask");
                    return self.ask_permission(ctx, emit, Some(&rule.id));
                }
                "handoff" => {
                    self.audit_rule(ctx, &rule, "handoff");
                    let detail = json!({
                        "tool": ctx.tool,
                        "resource": crate::policy_store::resource_string(ctx.tool, ctx.arguments),
                    });
                    let handoff_id = match crate::policy_store::create_handoff(
                        &self.store,
                        ctx.username,
                        ctx.session_id,
                        &rule.id,
                        ctx.tool,
                        &detail,
                    ) {
                        Ok(id) => id,
                        Err(_) => return GateDecision::Deny("permission denied".to_string()),
                    };
                    self.store.audit_best_effort(
                        ctx.username,
                        "handoff.create",
                        &format!("{}:{}", ctx.session_id, handoff_id),
                        None,
                    );
                    ctx.events.publish(
                        ctx.username,
                        "handoff.requested",
                        json!({"sessionId": ctx.session_id, "handoffId": handoff_id, "ruleId": rule.id}),
                    );
                    emit(
                        &json!({"type": "handoff_requested", "sessionId": ctx.session_id, "handoffId": handoff_id, "ruleId": rule.id, "tool": ctx.tool}),
                    );
                    return GateDecision::Deny(format!(
                        "handed off to the session owner (handoff {handoff_id}); tool not executed"
                    ));
                }
                _ => {}
            }
        }
        match static_decision {
            Some(GateRuleDecision::Ask) => self.ask_permission(ctx, emit, None),
            _ => GateDecision::Allow,
        }
    }

    fn ask_question(
        &self,
        ctx: &GateContext<'_>,
        question: &str,
        fields: &[Value],
        emit: &mut dyn FnMut(&Value) -> bool,
    ) -> Result<Value, String> {
        if ctx.agent == "plan" {
            return Err("plan agent is read-only".to_string());
        }
        let payload = json!({"question": question, "fields": fields});
        let expires_at = crate::db::now_ms() + self.effective_timeout_ms();
        let form_id = crate::gate_store::create_form(
            &self.store,
            ctx.username,
            ctx.session_id,
            ctx.tool_call_id,
            &payload,
            expires_at,
        )?;
        self.store.audit_best_effort(
            ctx.username,
            "form.ask",
            &format!("{}:{}", ctx.session_id, form_id),
            None,
        );
        ctx.events.publish(
            ctx.username,
            "form.asked",
            json!({
                "sessionId": ctx.session_id, "formId": form_id,
            }),
        );
        emit(
            &json!({"type": "form_asked", "sessionId": ctx.session_id, "formId": form_id, "question": question, "fields": fields}),
        );
        crate::gate_store::wait_form(&self.store, ctx, &form_id, emit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx<'a>(
        agent: &'a str,
        tool: &'a str,
        args: &'a Value,
        cancel: &'a Arc<AtomicBool>,
    ) -> GateContext<'a> {
        GateContext {
            username: "alice",
            session_id: "ses_1",
            agent,
            tool,
            arguments: args,
            tool_call_id: Some("call_1"),
            cancel,
            events: Arc::new(crate::events::EventBus::new()),
            explicit_actions: Vec::new(),
        }
    }

    #[test]
    fn noop_gate_allows_and_refuses_questions() {
        let cancel = Arc::new(AtomicBool::new(false));
        let args = json!({});
        let mut emit = |_: &Value| true;
        let gate = NoopGate;
        assert!(matches!(
            gate.before_tool(&ctx("general", "shell", &args, &cancel), &mut emit),
            GateDecision::Allow
        ));
        assert_eq!(
            gate.ask_question(
                &ctx("general", "question", &args, &cancel),
                "q?",
                &[],
                &mut emit
            )
            .unwrap_err(),
            "question tool unavailable"
        );
    }

    #[test]
    fn parse_defaults_and_strictness() {
        let default = parse_tool_gates(None).unwrap();
        assert!(!default.enabled && default.timeout_secs == 120 && default.rules.is_empty());
        let parsed = parse_tool_gates(Some(&json!({"enabled": true, "timeoutSecs": 30, "rules": [
            {"agent": "*", "tool": "shell", "actionPattern": "rm", "decision": "ask"},
            {"agent": "build", "tool": "read_file", "decision": "allow"},
        ]})))
        .unwrap();
        assert!(parsed.enabled && parsed.timeout_secs == 30 && parsed.rules.len() == 2);
        for bad in [
            json!({"enabled": "yes"}),
            json!({"timeoutSecs": 9}),
            json!({"timeoutSecs": 241}),
            json!({"timeoutSecs": 1.5}),
            json!({"bogus": true}),
            json!({"rules": [{"agent": "root", "tool": "shell", "decision": "ask"}]}),
            json!({"rules": [{"agent": "*", "tool": "shell"}]}),
            json!({"rules": [{"agent": "*", "tool": "shell", "decision": "maybe"}]}),
            json!({"rules": [{"agent": "*", "tool": "shell", "decision": "ask", "actionPattern": ""}]}),
            json!({"rules": [{"agent": "*", "tool": "shell", "decision": "ask", "extra": 1}]}),
        ] {
            assert!(parse_tool_gates(Some(&bad)).is_err(), "{bad}");
        }
        assert!(parse_tool_gates(Some(&json!({"rules": [{"agent": "*", "tool": "shell", "decision": "ask", "actionPattern": "x".repeat(257)}]}))).is_err());
    }

    #[test]
    fn first_matching_rule_wins_and_action_strings_are_bounded() {
        let config = parse_tool_gates(Some(&json!({"enabled": true, "rules": [
            {"agent": "general", "tool": "shell", "actionPattern": "echo marker", "decision": "ask"},
            {"agent": "*", "tool": "*", "decision": "deny"},
        ]}))).unwrap();
        let echo = json!({"command": "echo marker"});
        assert_eq!(
            config.decision_for("general", "shell", &echo),
            Some(GateRuleDecision::Ask)
        );
        assert_eq!(
            config.decision_for("build", "shell", &echo),
            Some(GateRuleDecision::Deny)
        );
        assert_eq!(
            config.decision_for("general", "read_file", &json!({"path": "a.txt"})),
            Some(GateRuleDecision::Deny)
        );
        assert_eq!(
            action_string("code", &json!({"source": "x".repeat(500)}))
                .chars()
                .count(),
            200
        );
        assert_eq!(
            action_string("mcp__srv__tool", &json!({})),
            "mcp__srv__tool"
        );
        assert_eq!(action_string("task", &json!({"agent": "build"})), "build");
        assert_eq!(
            action_string("glob", &json!({"pattern": "**/*.rs"})),
            "**/*.rs"
        );
    }

    #[test]
    fn browser_action_string_exposes_tool_and_target() {
        assert_eq!(
            action_string(
                "browser_navigate",
                &json!({"tabID": "t", "url": "https://example.com"})
            ),
            "browser_navigate url https://example.com"
        );
        assert_eq!(
            action_string(
                "browser_evaluate",
                &json!({"tabID": "t", "expression": "1+1"})
            ),
            "browser_evaluate expression 1+1"
        );
        assert_eq!(
            action_string("browser_find", &json!({"tabID": "t", "query": "needle"})),
            "browser_find query needle"
        );
        assert_eq!(
            action_string("browser_snapshot", &json!({"tabID": "tab-1"})),
            "browser_snapshot tabID tab-1"
        );
        assert_eq!(action_string("browser_tabs", &json!({})), "browser_tabs");
        let evaluate_gate = serde_json::json!({
            "rules": [{
                "agent": "general", "tool": "browser_evaluate",
                "actionPattern": "expression", "decision": "deny"
            }]
        });
        let config = parse_tool_gates(Some(&evaluate_gate)).unwrap();
        assert_eq!(
            config.decision_for(
                "general",
                "browser_evaluate",
                &json!({"tabID": "t", "expression": "1+1"})
            ),
            Some(GateRuleDecision::Deny)
        );
        let value = serde_json::json!({
            "enabled": true,
            "rules": [{
                "agent": "general", "tool": "browser_navigate",
                "actionPattern": "navigate", "decision": "deny"
            }]
        });
        let config = parse_tool_gates(Some(&value)).unwrap();
        assert_eq!(
            config.decision_for(
                "general",
                "browser_navigate",
                &json!({"tabID": "t", "url": "https://example.com"})
            ),
            Some(GateRuleDecision::Deny)
        );
        assert_eq!(
            config.decision_for("general", "browser_open", &json!({"url": "https://x"})),
            None
        );
    }

    #[test]
    fn question_args_and_answers_are_validated() {
        let (question, fields) = parse_question_args(&json!({"question": "Pick", "fields": [
            {"id": "color", "label": "Color", "type": "select", "options": ["red", "blue"], "required": true},
            {"id": "note", "label": "Note", "type": "text"},
            {"id": "tags", "label": "Tags", "type": "multi", "options": ["a", "b"]},
        ]})).unwrap();
        assert_eq!(question, "Pick");
        assert!(validate_answers(&fields, &json!({"color": "red", "tags": ["a", "b"]})).is_ok());
        assert!(validate_answers(&fields, &json!({"color": "green"})).is_err());
        assert!(
            validate_answers(&fields, &json!({"tags": ["a"]})).is_err(),
            "required missing"
        );
        assert!(validate_answers(&fields, &json!({"color": "red", "bogus": 1})).is_err());
        assert!(validate_answers(&fields, &json!({"color": "red", "tags": ["z"]})).is_err());
        assert!(validate_answers(&fields, &json!({"color": "red", "note": 3})).is_err());
        for bad in [
            json!({"question": "", "fields": [{"id": "a", "label": "A", "type": "text"}]}),
            json!({"question": "q", "fields": []}),
            json!({"question": "q", "fields": [{"id": "a b", "label": "A", "type": "text"}]}),
            json!({"question": "q", "fields": [{"id": "a", "label": "A", "type": "text"}, {"id": "a", "label": "B", "type": "text"}]}),
            json!({"question": "q", "fields": [{"id": "a", "label": "A", "type": "select"}]}),
            json!({"question": "q", "fields": [{"id": "a", "label": "A", "type": "text", "options": ["x"]}]}),
            json!({"question": "q", "fields": [{"id": "a", "label": "A", "type": "bogus"}]}),
        ] {
            assert!(parse_question_args(&bad).is_err(), "{bad}");
        }
    }

    fn temp_store(name: &str) -> (Arc<Store>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "hans-gates-unit-{name}-{}-{}",
            std::process::id(),
            crate::db::now_ms()
        ));
        let store = Arc::new(Store::open(&dir.join("hans.db")).unwrap());
        store
            .lock()
            .execute(
                "INSERT INTO sessions(id, username, title, agent, created_at, updated_at) VALUES ('ses_1', 'alice', 'gate', 'general', 0, 0)",
                [],
            )
            .unwrap();
        (store, dir)
    }

    #[test]
    fn plan_write_tool_is_denied_without_creating_a_request() {
        let (store, dir) = temp_store("plan");
        let config = parse_tool_gates(Some(
            &json!({"enabled": true, "rules": [{"agent": "*", "tool": "*", "decision": "ask"}]}),
        ))
        .unwrap();
        let gate = ConfigGate::new(store.clone(), config);
        let cancel = Arc::new(AtomicBool::new(false));
        let args = json!({"command": "echo hi"});
        let mut emit = |_: &Value| true;
        match gate.before_tool(&ctx("plan", "shell", &args, &cancel), &mut emit) {
            GateDecision::Deny(message) => {
                assert_eq!(message, "tool 'shell' is not available to the plan agent")
            }
            GateDecision::Allow => panic!("plan write tool must be denied"),
        }
        assert!(crate::gate_store::list_pending_permissions(
            &store,
            "alice",
            "ses_1",
            crate::db::now_ms()
        )
        .unwrap()
        .is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn plan_mcp_tools_require_read_classification() {
        let (store, dir) = temp_store("plan-mcp");
        let live = |name: &str, classification: &str| crate::mcp_policy_store::LiveTool {
            name: name.to_string(),
            description: "d".to_string(),
            schema: json!({"type": "object"}),
            classification: classification.to_string(),
        };
        crate::mcp_policy_store::sync_tools(
            &store,
            "srv",
            "alice",
            &[],
            &[live("readtool", "read"), live("writetool", "write")],
        )
        .unwrap();
        let gate = ConfigGate::new(store.clone(), ToolGatesConfig::default());
        let cancel = Arc::new(AtomicBool::new(false));
        let args = json!({});
        let mut emit = |_: &Value| true;
        assert!(matches!(
            gate.before_tool(
                &ctx("plan", "mcp__srv__readtool", &args, &cancel),
                &mut emit
            ),
            GateDecision::Allow
        ));
        for tool in ["mcp__srv__writetool", "mcp__srv__unknowntool"] {
            match gate.before_tool(&ctx("plan", tool, &args, &cancel), &mut emit) {
                GateDecision::Deny(message) => {
                    assert!(message.contains("plan agent"), "{tool}: {message}")
                }
                GateDecision::Allow => panic!("plan MCP {tool} must be denied"),
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn permission_timeout_is_fail_closed_and_expires_the_row() {
        let (store, dir) = temp_store("timeout");
        let config = parse_tool_gates(Some(&json!({"enabled": true, "rules": [{"agent": "*", "tool": "shell", "decision": "ask"}]}))).unwrap();
        let gate = ConfigGate::new(store.clone(), config);
        gate.set_timeout_ms(60);
        let cancel = Arc::new(AtomicBool::new(false));
        let args = json!({"command": "echo hi"});
        let mut emit = |_: &Value| true;
        match gate.before_tool(&ctx("general", "shell", &args, &cancel), &mut emit) {
            GateDecision::Deny(message) => assert_eq!(message, "permission denied (timed out)"),
            GateDecision::Allow => panic!("timeout must deny"),
        }
        let id = crate::gate_store::list_all_permission_ids(&store, "alice", "ses_1").unwrap();
        assert_eq!(id.len(), 1);
        assert_eq!(
            crate::gate_store::get_permission_status(&store, "alice", "ses_1", &id[0])
                .unwrap()
                .as_deref(),
            Some("expired")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn question_tool_is_offered_to_full_agents_only() {
        for id in ["general", "build"] {
            let spec = crate::agents::find(id).unwrap();
            let names: Vec<String> = crate::tools::tool_definitions_for_agent(spec, false)
                .iter()
                .filter_map(|d| d["function"]["name"].as_str().map(str::to_string))
                .collect();
            assert!(names.iter().any(|name| name == "question"), "{id}");
            assert!(crate::tools::question_tool_allowed(spec));
        }
        let plan = crate::agents::find("plan").unwrap();
        let names: Vec<String> = crate::tools::tool_definitions_for_agent(plan, false)
            .iter()
            .filter_map(|d| d["function"]["name"].as_str().map(str::to_string))
            .collect();
        assert!(!names.iter().any(|name| name == "question"));
        assert!(!crate::tools::question_tool_allowed(plan));
    }

    #[test]
    fn question_timeout_fails_closed_and_expires_the_form() {
        let (store, dir) = temp_store("qtimeout");
        let gate = ConfigGate::new(store.clone(), ToolGatesConfig::default());
        gate.set_timeout_ms(60);
        let cancel = Arc::new(AtomicBool::new(false));
        let args = json!({});
        let mut emit = |_: &Value| true;
        let fields = vec![json!({"id": "a", "label": "A", "type": "text", "required": false})];
        assert_eq!(
            gate.ask_question(
                &ctx("general", "question", &args, &cancel),
                "Q?",
                &fields,
                &mut emit
            )
            .unwrap_err(),
            "question timed out"
        );
        let forms = crate::gate_store::list_all_form_ids(&store, "alice", "ses_1").unwrap();
        assert_eq!(
            crate::gate_store::get_form(&store, "alice", "ses_1", &forms[0])
                .unwrap()
                .unwrap()
                .status,
            "expired"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn cancelled_question_expires_the_form() {
        let (store, dir) = temp_store("qcancel");
        let gate = ConfigGate::new(store.clone(), ToolGatesConfig::default());
        let cancel = Arc::new(AtomicBool::new(true));
        let args = json!({});
        let mut emit = |_: &Value| true;
        let fields = vec![json!({"id": "a", "label": "A", "type": "text", "required": false})];
        assert_eq!(
            gate.ask_question(
                &ctx("general", "question", &args, &cancel),
                "Q?",
                &fields,
                &mut emit
            )
            .unwrap_err(),
            "question cancelled"
        );
        let forms = crate::gate_store::list_all_form_ids(&store, "alice", "ses_1").unwrap();
        assert_eq!(forms.len(), 1);
        assert_eq!(
            crate::gate_store::get_form(&store, "alice", "ses_1", &forms[0])
                .unwrap()
                .unwrap()
                .status,
            "expired"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
