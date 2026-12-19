//! HTTP read surface for automation observability (#120):
//! `GET /api/automations/:id/stats` and `GET /api/automations/:id/events`.
//!
//! Owner-scoped: a foreign or unknown automation id answers the same fixed
//! `404` as every other automation route, before any query parsing. The JSON
//! shapes are the stable third-party contract documented in
//! `docs/automation-observability.md`.

use crate::automation_http::Response;
use crate::automation_observability::{valid_name, MAX_NAME_BYTES};
use crate::automation_observability_store::AutomationEvent;
use crate::http::App;
use serde_json::{json, Value};

const DEFAULT_LIMIT: i64 = 50;
const MAX_LIMIT: i64 = 200;

fn param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key).then_some(value)
    })
}

fn limit(query: &str) -> Result<i64, String> {
    match param(query, "limit") {
        None => Ok(DEFAULT_LIMIT),
        Some(raw) => match raw.parse::<i64>() {
            Ok(value) if value > 0 => Ok(value.min(MAX_LIMIT)),
            _ => Err("limit must be a positive integer".to_string()),
        },
    }
}

fn before(query: &str) -> Result<Option<i64>, String> {
    match param(query, "before") {
        None => Ok(None),
        Some(raw) => match raw.parse::<i64>() {
            Ok(value) if value > 0 => Ok(Some(value)),
            _ => Err("before must be a positive integer".to_string()),
        },
    }
}

fn bucket_day(query: &str) -> Result<bool, String> {
    match param(query, "bucket") {
        None => Ok(false),
        Some("day") => Ok(true),
        Some(_) => Err("bucket must be day".to_string()),
    }
}

fn kind(query: &str) -> Result<Option<&str>, String> {
    match param(query, "kind") {
        None => Ok(None),
        Some(value @ ("event" | "log")) => Ok(Some(value)),
        Some(_) => Err("kind must be event or log".to_string()),
    }
}

fn name(query: &str) -> Result<Option<&str>, String> {
    match param(query, "name") {
        None => Ok(None),
        Some(value) if valid_name(value, MAX_NAME_BYTES) => Ok(Some(value)),
        Some(_) => Err(format!(
            "name must match ^[A-Za-z0-9._:/-]{{1,{MAX_NAME_BYTES}}}$"
        )),
    }
}

/// UTC `YYYY-MM-DD` of an epoch-day start (buckets are whole UTC days).
pub fn date(day_start: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(day_start)
        .map(|value| value.format("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

fn not_found() -> (u16, String) {
    (404, "Not found".to_string())
}

fn event_value(event: &AutomationEvent) -> Value {
    json!({
        "id": event.id,
        "automationId": event.automation_id,
        "run": event.run_index,
        "kind": event.kind,
        "name": event.name,
        "level": event.level,
        "message": event.message,
        "fields": event.fields,
        "createdAt": event.created_at,
    })
}

pub fn stats(app: &App, id: &str, username: &str, query: &str) -> Result<Response, (u16, String)> {
    if !app
        .store
        .automation_exists(id, username)
        .map_err(|error| (500, error))?
    {
        return Err(not_found());
    }
    let bucket = bucket_day(query).map_err(|error| (400, error))?;
    let counters = app
        .store
        .automation_counter_totals(username, id)
        .map_err(|error| (500, error))?;
    let summary = app
        .store
        .automation_event_summary(username, id, bucket)
        .map_err(|error| (500, error))?;
    let mut events = json!({
        "total": summary.total,
        "byName": summary.by_name.iter().map(|(kind, name, count)| json!({
            "kind": kind, "name": name, "count": count,
        })).collect::<Vec<_>>(),
    });
    let mut body = json!({
        "automationId": id,
        "generatedAt": crate::db::now_ms(),
        "counters": counters.iter().map(|counter| json!({
            "name": counter.name,
            "total": counter.total,
            "updatedAt": counter.updated_at,
        })).collect::<Vec<_>>(),
    });
    if bucket {
        let counter_days = app
            .store
            .automation_counter_days(username, id)
            .map_err(|error| (500, error))?;
        body["counterDays"] = counter_days
            .iter()
            .map(|row| {
                json!({
                    "name": row.name,
                    "dayStart": row.day_start,
                    "date": date(row.day_start),
                    "total": row.total,
                })
            })
            .collect();
        events["byDay"] = summary
            .by_day
            .iter()
            .map(|(day_start, count)| {
                json!({
                    "dayStart": day_start, "date": date(*day_start), "count": count,
                })
            })
            .collect();
    }
    body["events"] = events;
    Ok(Response { status: 200, body })
}

pub fn events(app: &App, id: &str, username: &str, query: &str) -> Result<Response, (u16, String)> {
    if !app
        .store
        .automation_exists(id, username)
        .map_err(|error| (500, error))?
    {
        return Err(not_found());
    }
    let limit = limit(query).map_err(|error| (400, error))?;
    let before = before(query).map_err(|error| (400, error))?;
    let kind = kind(query).map_err(|error| (400, error))?;
    let name = name(query).map_err(|error| (400, error))?;
    // One extra row tells whether an older page exists: an exactly-full last
    // page answers `nextBefore: null` (the documented contract).
    let rows = app
        .store
        .list_automation_events(username, id, limit + 1, kind, name, before)
        .map_err(|error| (500, error))?;
    let has_more = rows.len() as i64 > limit;
    let rows: Vec<AutomationEvent> = rows.into_iter().take(limit as usize).collect();
    let next_before = has_more
        .then(|| rows.last().map(|event| event.id))
        .flatten();
    Ok(Response {
        status: 200,
        body: json!({
            "automationId": id,
            "data": rows.iter().map(event_value).collect::<Vec<_>>(),
            "nextBefore": next_before,
        }),
    })
}
