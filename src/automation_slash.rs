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

fn short(text: &str, max: usize) -> String {
    let mut out: String = text.chars().take(max).collect();
    if out.len() < text.len() {
        out.push('…');
    }
    out
}

/// Cap for each repeated group in the `/automation stats` note: the first
/// `MAX_STATS_ITEMS` entries plus one `… (+N more)` line. Counters can have
/// `counterMaxNamesPerAutomation` entries and the event summary one group per
/// `(kind, name)`, so an uncapped note could be hundreds of lines in chat.
const MAX_STATS_ITEMS: usize = 20;

fn capped<T>(items: &[T], render: impl Fn(&T) -> String) -> Vec<String> {
    let mut lines: Vec<String> = items.iter().take(MAX_STATS_ITEMS).map(render).collect();
    if items.len() > MAX_STATS_ITEMS {
        lines.push(format!("  … (+{} more)", items.len() - MAX_STATS_ITEMS));
    }
    lines
}

fn stamp(ms: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .map(|value| value.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| ms.to_string())
}

/// Detail view in every chat client: the automation, a short code preview and
/// the counters/events its runs emitted next to it (#120).
fn stats_note(
    runtime: &crate::automations::AutomationRuntime,
    username: &str,
    id: &str,
) -> Result<String, String> {
    let item = runtime
        .store
        .get_automation(id, username)?
        .ok_or_else(|| "automation not found".to_string())?;
    let mut lines = vec![format!(
        "{} [{}] {} runs={} outcome={}",
        item.id,
        item.status,
        control_safe(&item.name),
        item.run_count,
        item.last_outcome.as_deref().unwrap_or("-")
    )];
    if let Some(source) = item
        .action
        .get("source")
        .and_then(serde_json::Value::as_str)
    {
        lines.push(format!("code:\n{}", short(&control_safe(source), 600)));
    }
    let counters = runtime.store.automation_counter_totals(username, id)?;
    lines.push("counters:".to_string());
    if counters.is_empty() {
        lines.push("  (none)".to_string());
    }
    lines.extend(capped(&counters, |counter| {
        format!(
            "  {} = {} (updated {})",
            counter.name,
            counter.total,
            stamp(counter.updated_at)
        )
    }));
    let summary = runtime
        .store
        .automation_event_summary(username, id, false)?;
    lines.push(format!("events: {}", summary.total));
    lines.extend(capped(&summary.by_name, |(kind, name, count)| {
        format!("  {kind} {name} x{count}")
    }));
    lines.push("recent:".to_string());
    let rows = runtime
        .store
        .list_automation_events(username, id, 5, None, None, None)?;
    if rows.is_empty() {
        lines.push("  (none)".to_string());
    }
    for row in rows {
        lines.push(event_line(&row));
    }
    Ok(lines.join("\n"))
}

/// Escape non-printable characters so untrusted text (automation names, code
/// previews, log messages derived from mail, files or tool output) cannot
/// carry ANSI sequences or bidi/format overrides (Cf, e.g. U+202E) to the
/// terminal. `is_control()` alone covers only Cc; `escape_debug` also escapes
/// Cf and other non-printable categories. Quotes and backslash stay literal -
/// they are printable and escaping them would only mangle the preview.
fn control_safe(text: &str) -> String {
    text.chars()
        .map(|c| {
            let escaped = c.escape_debug().to_string();
            if escaped != c.to_string() && !matches!(c, '"' | '\'' | '\\') {
                escaped
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn event_line(row: &crate::automation_observability_store::AutomationEvent) -> String {
    let mut line = format!(
        "  #{} {} {} {} run={}",
        row.id,
        stamp(row.created_at),
        row.kind,
        row.name,
        row.run_index
            .map(|run| run.to_string())
            .unwrap_or_else(|| "-".to_string())
    );
    if let Some(message) = &row.message {
        // `fields` is JSON-escaped already; the raw message is not.
        line.push_str(&format!(" message={}", short(&control_safe(message), 200)));
    }
    if row
        .fields
        .as_object()
        .is_some_and(|fields| !fields.is_empty())
    {
        line.push_str(&format!(" fields={}", short(&row.fields.to_string(), 200)));
    }
    line
}

fn observability_events_note(
    runtime: &crate::automations::AutomationRuntime,
    username: &str,
    id: &str,
) -> Result<String, String> {
    if runtime.store.get_automation(id, username)?.is_none() {
        return Err("automation not found".to_string());
    }
    let rows = runtime
        .store
        .list_automation_events(username, id, 20, None, None, None)?;
    if rows.is_empty() {
        return Ok(format!("{id}: no events"));
    }
    let mut lines = vec![format!("{id} events (newest first):")];
    lines.extend(rows.iter().map(event_line));
    Ok(lines.join("\n"))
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
        "stats" => {
            if rest.is_empty() {
                return Err("/automation stats needs an id".to_string());
            }
            let id = rest.split_whitespace().next().unwrap_or("");
            let text = stats_note(runtime, ctx.username, id)?;
            ctx.note(&text)
        }
        "events" => {
            let first = rest.split_whitespace().next().unwrap_or("");
            // An owned automation id selects the structured run events (#120);
            // any other argument keeps the MCP event-subscription note.
            if !first.is_empty() && runtime.store.get_automation(first, ctx.username)?.is_some() {
                let text = observability_events_note(runtime, ctx.username, first)?;
                return ctx.note(&text);
            }
            let server = first;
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
            "unknown /automation action: {other} (use list|create|stats|events|status|pause|resume|run|delete)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::automation_observability_store::AutomationEvent;
    use serde_json::json;

    fn row(message: Option<&str>, fields: Value) -> AutomationEvent {
        AutomationEvent {
            id: 7,
            automation_id: "aut_test".to_string(),
            run_index: Some(3),
            kind: "log".to_string(),
            name: "info".to_string(),
            level: Some("info".to_string()),
            message: message.map(str::to_string),
            fields,
            created_at: 0,
        }
    }

    #[test]
    fn event_line_escapes_control_characters_in_messages() {
        let line = event_line(&row(Some("ok \u{1b}[31mred\nnext\ttab"), json!({})));
        assert!(
            !line.contains('\u{1b}'),
            "ANSI escape must not survive: {line:?}"
        );
        assert!(
            !line.contains('\n'),
            "newline must not break the line: {line:?}"
        );
        assert!(line.contains("red"), "{line}");
        assert!(line.contains("\\u{1b}[31m"), "escaped visibly: {line}");
        // Plain unicode text is not mangled.
        let plain = event_line(&row(Some("grüße ✓"), json!({})));
        assert!(plain.contains("grüße ✓"), "{plain}");
    }

    #[test]
    fn control_safe_escapes_control_and_format_characters() {
        let text = control_safe("name\u{202e}evil\u{1b}[31m\nnext");
        assert!(
            !text.contains('\u{202e}'),
            "bidi override survives: {text:?}"
        );
        assert!(!text.contains('\u{1b}'), "ANSI escape survives: {text:?}");
        assert!(!text.contains('\n'), "newline survives: {text:?}");
        assert!(text.contains("\\u{202e}"), "{text}");
        assert!(text.contains("name"), "{text}");
        // Printable unicode, quotes and backslash are not mangled.
        assert_eq!(control_safe("grüße ✓ \"q\" \\"), "grüße ✓ \"q\" \\");
    }

    #[test]
    fn stats_groups_are_capped_with_a_remainder_line() {
        let items: Vec<u32> = (0..MAX_STATS_ITEMS as u32 + 3).collect();
        let lines = capped(&items, |value| format!("  {value}"));
        assert_eq!(lines.len(), MAX_STATS_ITEMS + 1);
        assert_eq!(lines[MAX_STATS_ITEMS], "  … (+3 more)");
        assert_eq!(capped(&items[..2], |value| format!("  {value}")).len(), 2);
    }

    #[test]
    fn event_line_renders_metadata_fields_and_bounds() {
        let line = event_line(&row(Some(&"x".repeat(1000)), json!({"decision": "spam"})));
        assert!(line.contains("#7"), "{line}");
        assert!(line.contains("run=3"), "{line}");
        assert!(line.contains("info"), "{line}");
        assert!(line.contains("fields={\"decision\":\"spam\"}"), "{line}");
        assert!(line.contains('…'), "long message is shortened: {line}");
        let no_fields = event_line(&row(None, json!({})));
        assert!(!no_fields.contains("fields="), "{no_fields}");
        assert!(!no_fields.contains("message="), "{no_fields}");
    }
}
