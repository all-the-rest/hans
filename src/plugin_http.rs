//! Owner-scoped plugin RPC surface (issue #142).
//!
//! `GET /api/sessions/:id/plugins/{name}` maps to the plugin's `get` RPC and
//! returns its public JSON unchanged. A foreign or unknown session, an
//! unknown or disabled plugin, and a plugin without the `Rpc` capability are
//! all a uniform `404` (existence never leaks). A plugin error is a fixed
//! `500`: details stay out of the response.

use crate::http::{json_response, App, HttpError};
use crate::plugins::{Capability, PluginSession};
use serde_json::json;
use std::net::TcpStream;

type HandlerResult = Result<(), HttpError>;

pub(crate) fn get_plugin(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    session_id: &str,
    username: &str,
    plugin_name: &str,
) -> HandlerResult {
    // Owner scope first, before the plugin is even looked at.
    let Some(session) = app
        .store
        .get_session(session_id, username)
        .map_err(|e| HttpError::new(500, e))?
    else {
        return Err(HttpError::new(404, "Not found"));
    };
    let Some(plugin) = app.plugins.active(plugin_name) else {
        return Err(HttpError::new(404, "Not found"));
    };
    if !plugin.manifest().supports(Capability::Rpc) {
        return Err(HttpError::new(404, "Not found"));
    }
    let plugin_session = PluginSession::new(&app.store, &session, username, plugin);
    let value = plugin
        .rpc(&plugin_session, "get", &json!({}))
        .map_err(|_| HttpError::new(500, "plugin request failed"))?;
    json_response(stream, 200, &value, cookie)
}
