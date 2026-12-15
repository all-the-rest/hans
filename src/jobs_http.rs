//! `GET /api/jobs` (#59): caller-scoped, in-memory job list. Labels carry
//! no output text — only kind/session/agent-or-automation name.

use crate::automation_http::Response;
use crate::http::App;
use serde_json::{json, Value};

pub(crate) fn query_param<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == name).then_some(value)
    })
}

pub fn handle(
    app: &App,
    method: &str,
    query: &str,
    username: &str,
) -> Result<Response, (u16, String)> {
    if method != "GET" {
        return Ok(Response {
            status: 405,
            body: json!({"_tag": crate::http_io::tag_for_status(405), "message": "method not allowed"}),
        });
    }
    let limit = query_param(query, "limit")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, 200);
    let data: Vec<Value> = app
        .jobs
        .list(username, limit)
        .iter()
        .map(|job| {
            json!({
                "id": job.id,
                "kind": job.kind,
                "sessionId": job.session_id,
                "label": job.label,
                "status": job.status,
                "startedAt": job.started_at,
                "endedAt": job.ended_at,
            })
        })
        .collect();
    Ok(Response {
        status: 200,
        body: json!({"data": data}),
    })
}
