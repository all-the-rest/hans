//! `/automation` slash command. No client change is needed: clients
//! already route a leading `/` to the command API.

use crate::commands::CommandContext;
use serde_json::Value;

fn due_label(item: &crate::automation_store::Automation) -> String {
    if crate::mcp_event_store::event_trigger_parts(&item.trigger).is_some() {
        "event".to_string()
    } else {
        item.next_due_at.to_string()
    }
}

/// Slash-command implementation. No client change is needed: clients already
/// route a leading `/` to the command API.
pub fn command(ctx: &mut CommandContext<'_>, args: &str) -> Result<(), String> {
    let runtime = ctx
        .automation
        .as_ref()
        .ok_or_else(|| "automations are unavailable in this context".to_string())?;
    if !runtime.automation_config().enabled {
        return Err("automations are disabled (set automations.enabled)".to_string());
    }
    let mut parts = args.trim().splitn(2, char::is_whitespace);
    let action = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("").trim();
    match action {
        "list" => {
            let list = runtime.store.list_automations(ctx.username)?;
            if list.is_empty() {
                return ctx.note("no automations");
            }
            let lines: Vec<String> = list
                .iter()
                .map(|item| {
                    format!(
                        "{} [{}] {} due={}",
                        item.id,
                        item.status,
                        item.name,
                        due_label(item)
                    )
                })
                .collect();
            ctx.note(&lines.join("\n"))
        }
        "create" => {
            let body: Value = serde_json::from_str(rest)
                .map_err(|error| format!("/automation create needs a JSON object: {error}"))?;
            let item = runtime.create(ctx.username, ctx.session, &body, None)?;
            ctx.note(&format!("created {} (status {})", item.id, item.status))
        }
        "events" => {
            let server = rest.split_whitespace().next().unwrap_or("");
            let text = crate::automation_events::events_note(runtime, ctx.username, ctx.session, server)?;
            ctx.note(&text)
        }
        "status" | "pause" | "resume" | "delete" | "run" => {
            if rest.is_empty() {
                return Err(format!("/automation {action} needs an id"));
            }
            let id = rest.split_whitespace().next().unwrap_or("");
            if action == "status" {
                let item = runtime
                    .store
                    .get_automation(id, ctx.username)?
                    .ok_or_else(|| "automation not found".to_string())?;
                return ctx.note(&format!(
                    "{} [{}] {} due={} runs={} outcome={}",
                    item.id,
                    item.status,
                    item.name,
                    due_label(&item),
                    item.run_count,
                    item.last_outcome.as_deref().unwrap_or("-")
                ));
            }
            if action == "delete" {
                if !runtime.store.delete_automation(id, ctx.username)? {
                    return Err("automation not found".to_string());
                }
                runtime
                    .store
                    .audit_best_effort(ctx.username, "automation.delete", id, None);
            } else if action == "run" {
                let item = runtime.run_now(id, ctx.username, None)?;
                return ctx.note(&format!(
                    "{} outcome={}",
                    item.id,
                    item.last_outcome.as_deref().unwrap_or("-")
                ));
            } else {
                let status = if action == "pause" {
                    "paused"
                } else {
                    "active"
                };
                if !runtime
                    .store
                    .set_automation_status(id, ctx.username, status)?
                {
                    return Err("automation not found".to_string());
                }
                runtime.store.audit_best_effort(
                    ctx.username,
                    &format!("automation.{action}"),
                    id,
                    None,
                );
            }
            runtime.wake();
            ctx.note(&format!("{action} {id}"))
        }
        other => Err(format!(
            "unknown /automation action: {other} (use list|create|events|status|pause|resume|run|delete)"
        )),
    }
}
