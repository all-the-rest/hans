//! Native desktop entry for the Hans Rune UI.
//!
//! All model/view code lives in `hans_rune_ui` (shared with the wasm32 web
//! client). This file only supplies the platform's `HansApi`: HTTP via `ureq`
//! with Basic auth from `HANS_URL`/`HANS_USER`/`HANS_PASSWORD`.
//!
//! `--snap out.png` and `--tree` render headlessly through Rune; see README.

#![forbid(unsafe_code)]

use base64::Engine;
use hans_rune_ui::{app_spec, ApiUpdate, HansApi, State, UpdateQueue};
use serde_json::Value;
use std::rc::Rc;

struct Api {
    base_url: String,
    auth: String,
    agent: ureq::Agent,
    queue: UpdateQueue,
}

impl Api {
    fn from_env() -> Result<Self, String> {
        let base_url =
            std::env::var("HANS_URL").unwrap_or_else(|_| "http://127.0.0.1:8787".to_string());
        let user = std::env::var("HANS_USER").map_err(|_| "HANS_USER is not set".to_string())?;
        let password =
            std::env::var("HANS_PASSWORD").map_err(|_| "HANS_PASSWORD is not set".to_string())?;
        let auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
        );
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            auth,
            agent: ureq::AgentBuilder::new()
                .timeout(std::time::Duration::from_secs(10))
                .build(),
            queue: UpdateQueue::default(),
        })
    }

    fn get(&self, path: &str) -> Result<Value, String> {
        let response = self
            .agent
            .get(&format!("{}{}", self.base_url, path))
            .set("authorization", &self.auth)
            .call()
            .map_err(|error| error.to_string())?;
        let text = response.into_string().map_err(|error| error.to_string())?;
        serde_json::from_str(&text).map_err(|error| format!("invalid JSON: {error}"))
    }

    fn sessions(&self) -> Result<Vec<hans_rune_ui::SessionSummary>, String> {
        let value = self.get("/api/sessions")?;
        serde_json::from_value(value.get("data").cloned().unwrap_or(Value::Null))
            .map_err(|error| format!("invalid session list: {error}"))
    }

    fn session(&self, id: &str) -> Result<hans_rune_ui::SessionDetail, String> {
        let value = self.get(&format!("/api/sessions/{id}"))?;
        serde_json::from_value(value).map_err(|error| format!("invalid session: {error}"))
    }
}

/// Split the text after a leading `/` into command name and arguments.
fn command_parts(rest: &str) -> (String, String) {
    match rest.find(char::is_whitespace) {
        Some(index) => (rest[..index].to_lowercase(), rest[index..].trim().to_string()),
        None => (rest.to_lowercase(), String::new()),
    }
}

impl HansApi for Api {
    fn refresh(&self, selected: Option<&str>) {
        let update = match selected {
            None => ApiUpdate::Sessions(self.sessions()),
            Some(id) => ApiUpdate::Session(id.to_string(), self.session(id)),
        };
        self.queue.push(update);
    }

    fn take(&self) -> Option<ApiUpdate> {
        self.queue.take_one()
    }

    fn send(&self, session_id: &str, content: &str) {
        let base_url = self.base_url.clone();
        let auth = self.auth.clone();
        let agent = self.agent.clone();
        let id = session_id.to_string();
        // Clients own the slash split: a command never reaches the model,
        // while `//` escapes one slash back into a normal message.
        let (path, body) = match content.trim().strip_prefix('/') {
            Some(rest) if !rest.starts_with('/') => {
                let (command, arguments) = command_parts(rest);
                (
                    format!("/api/sessions/{id}/command"),
                    serde_json::json!({ "command": command, "arguments": arguments }),
                )
            }
            Some(_) => (
                format!("/api/sessions/{id}/messages"),
                serde_json::json!({ "content": content.trim().strip_prefix('/').unwrap_or(content) }),
            ),
            None => (
                format!("/api/sessions/{id}/messages"),
                serde_json::json!({ "content": content }),
            ),
        };
        let body = body.to_string();
        // Both endpoints stream until the run finishes; fire it off so a
        // button press never blocks the UI thread. The poll refetches.
        std::thread::spawn(move || {
            let _ = agent
                .post(&format!("{base_url}{path}"))
                .set("authorization", &auth)
                .set("content-type", "application/json")
                .send_string(&body);
        });
    }
}

fn init() -> State {
    let mut state = State::new(None);
    match Api::from_env() {
        Ok(api) => {
            let api = Rc::new(api);
            let mut connected = State::new(Some(api));
            connected.reload();
            connected
        }
        Err(error) => {
            state.set_status(format!("not connected: {error}"));
            state
        }
    }
}

fn main() {
    rune::run(app_spec(init));
}
