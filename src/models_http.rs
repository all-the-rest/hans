//! `GET /api/models`: sanitized model catalogue for authenticated users.
//! The catalogue never contains base URLs or API keys.

use crate::automation_http::Response;
use crate::http::App;
use serde_json::json;

pub fn handle(app: &App, method: &str, username: &str) -> Result<Response, (u16, String)> {
    if method != "GET" {
        return Ok(Response {
            status: 405,
            body: json!({"_tag": "BadRequest", "message": "method not allowed"}),
        });
    }
    Ok(Response {
        status: 200,
        body: app.models.catalogue_for_user(username),
    })
}
