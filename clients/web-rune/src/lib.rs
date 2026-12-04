//! Browser entry for the Hans Rune UI: a thin wasm32/WebGPU shell over the
//! very same `hans_rune_ui` crate the desktop binary uses.
//!
//! The page strips `?password=` from its address and calls `start(password)`;
//! `?server=` and `?user=` stay in the query. Requests go out through `fetch`
//! with Basic auth and their results are pushed into `ApiUpdate`s that the
//! shared `State` applies on a later frame.

#![cfg(target_arch = "wasm32")]
#![forbid(unsafe_code)]

use base64::Engine;
use hans_rune_ui::{
    valid_server_url, ApiUpdate, HansApi, ServerProfile, SessionDetail, SessionSummary, State,
    UpdateQueue,
};
use js_sys::{encode_uri_component, Function, Reflect};
use serde_json::Value;
use std::cell::RefCell;
use std::rc::Rc;
use wasm_bindgen::{prelude::wasm_bindgen, JsCast, JsValue};
use wasm_bindgen_futures::{spawn_local, JsFuture};

const DEFAULT_SERVER: &str = "http://127.0.0.1:8787";
const PROFILES_KEY: &str = "hans.rune.profiles.v1";
const ACTIVE_KEY: &str = "hans.rune.active.v1";

thread_local! {
    /// The page hands us the password after removing it from the URL; Rune's
    /// `AppSpec::init` is a plain fn pointer, so it reads this on start. It is
    /// memory-only: localStorage holds profiles, never the password.
    static PASSWORD: RefCell<Option<String>> = RefCell::new(None);
}

/// localStorage through the js-sys bindings already used by this crate; no
/// new web-sys features (or Cargo changes) are needed for a profile store.
fn storage() -> Option<JsValue> {
    let window = web_sys::window()?;
    Reflect::get(&window.into(), &JsValue::from_str("localStorage")).ok()
}

fn storage_get(key: &str) -> Option<String> {
    let store = storage()?;
    let get_item = Reflect::get(&store, &JsValue::from_str("getItem"))
        .ok()?
        .dyn_into::<Function>()
        .ok()?;
    get_item
        .call1(&store, &JsValue::from_str(key))
        .ok()?
        .as_string()
}

fn storage_set(key: &str, value: &str) {
    let Some(store) = storage() else {
        return;
    };
    if let Ok(set_item) = Reflect::get(&store, &JsValue::from_str("setItem"))
        .and_then(|value| value.dyn_into::<Function>())
    {
        let _ = set_item.call2(&store, &JsValue::from_str(key), &JsValue::from_str(value));
    }
}

fn load_profiles() -> Vec<ServerProfile> {
    let Some(text) = storage_get(PROFILES_KEY) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<ServerProfile>>(&text)
        .unwrap_or_default()
        .into_iter()
        .filter(ServerProfile::is_valid)
        .collect()
}

fn save_profiles(profiles: &[ServerProfile]) {
    if let Ok(json) = serde_json::to_string(profiles) {
        storage_set(PROFILES_KEY, &json);
    }
}

fn load_active_profile() -> Option<String> {
    storage_get(ACTIVE_KEY)
}

fn query_param(name: &str) -> Option<String> {
    let window = web_sys::window()?;
    let search = window.location().search().ok()?;
    web_sys::UrlSearchParams::new_with_str(&search)
        .ok()?
        .get(name)
        .filter(|value| !value.trim().is_empty())
}

struct WebApi {
    base_url: RefCell<String>,
    auth: RefCell<String>,
    queue: Rc<UpdateQueue>,
}

impl WebApi {
    fn from_location(
        password: Option<String>,
        profile: Option<&ServerProfile>,
    ) -> Result<Self, String> {
        let window = web_sys::window().ok_or("no browser window")?;
        let search = window.location().search().unwrap_or_default();
        let params = web_sys::UrlSearchParams::new_with_str(&search)
            .map_err(|_| "cannot read the query string".to_string())?;
        // A saved profile wins; the query string still works on a fresh
        // browser (one implicit profile) and keeps the old start URLs valid.
        let base_url = profile
            .map(|saved| saved.url.clone())
            .filter(|url| valid_server_url(url))
            .or_else(|| {
                params
                    .get("server")
                    .filter(|value| !value.trim().is_empty())
            })
            .unwrap_or_else(|| DEFAULT_SERVER.to_string());
        let user = profile
            .map(|saved| saved.username.clone())
            .filter(|value| !value.trim().is_empty())
            .or_else(|| params.get("user").filter(|value| !value.trim().is_empty()))
            .ok_or_else(|| "?user=<name> is not set".to_string())?;
        let password = password
            .filter(|value| !value.trim().is_empty())
            .or_else(|| {
                params
                    .get("password")
                    .filter(|value| !value.trim().is_empty())
            })
            .ok_or_else(|| "password is not set (use ?password= or start(password))".to_string())?;
        let auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
        );
        Ok(Self {
            base_url: RefCell::new(base_url.trim_end_matches('/').to_string()),
            auth: RefCell::new(auth),
            queue: Rc::new(UpdateQueue::default()),
        })
    }
}

async fn fetch_text(base_url: &str, auth: &str, path: &str) -> Result<String, String> {
    let window = web_sys::window().ok_or("no browser window")?;
    let headers = web_sys::Headers::new().map_err(|_| "cannot build headers".to_string())?;
    headers
        .append("authorization", auth)
        .map_err(|_| "cannot set authorization".to_string())?;
    let init = web_sys::RequestInit::new();
    init.set_method("GET");
    init.set_headers(&headers);
    let request = web_sys::Request::new_with_str_and_init(&format!("{base_url}{path}"), &init)
        .map_err(|error| format!("fetch failed: {error:?}"))?;
    let value = JsFuture::from(window.fetch_with_request(&request))
        .await
        .map_err(|error| format!("fetch failed: {error:?}"))?;
    let response = value
        .dyn_into::<web_sys::Response>()
        .map_err(|_| "fetch did not return a response".to_string())?;
    if !response.ok() {
        return Err(format!("HTTP {}", response.status()));
    }
    let text = JsFuture::from(
        response
            .text()
            .map_err(|error| format!("cannot read body: {error:?}"))?,
    )
    .await
    .map_err(|error| format!("cannot read body: {error:?}"))?;
    text.as_string()
        .ok_or_else(|| "response body is not text".to_string())
}

/// Shared POST framing for messages and slash commands. Both endpoints stream
/// the same SSE shape, so the body only needs to be drained, not parsed.
async fn post_json(
    base_url: &str,
    auth: &str,
    path: &str,
    payload: &serde_json::Value,
) -> Result<(), String> {
    let window = web_sys::window().ok_or("no browser window")?;
    let headers = web_sys::Headers::new().map_err(|_| "cannot build headers".to_string())?;
    headers
        .append("authorization", auth)
        .map_err(|_| "cannot set authorization".to_string())?;
    headers
        .append("content-type", "application/json")
        .map_err(|_| "cannot set content type".to_string())?;
    let init = web_sys::RequestInit::new();
    init.set_method("POST");
    init.set_headers(&headers);
    init.set_body(&JsValue::from_str(&payload.to_string()));
    let request = web_sys::Request::new_with_str_and_init(&format!("{base_url}{path}"), &init)
        .map_err(|error| format!("request failed: {error:?}"))?;
    let value = JsFuture::from(window.fetch_with_request(&request))
        .await
        .map_err(|error| format!("fetch failed: {error:?}"))?;
    let response = value
        .dyn_into::<web_sys::Response>()
        .map_err(|_| "fetch did not return a response".to_string())?;
    if !response.ok() {
        return Err(format!("HTTP {}", response.status()));
    }
    // Drain the SSE body so the browser does not cancel the agent run.
    let _ = JsFuture::from(
        response
            .text()
            .map_err(|error| format!("cannot read body: {error:?}"))?,
    )
    .await;
    Ok(())
}

async fn post_message(base_url: &str, auth: &str, id: &str, content: &str) -> Result<(), String> {
    let trimmed = content.trim();
    if let Some(rest) = trimmed.strip_prefix('/') {
        if rest.starts_with('/') {
            // `//text` is an escaped normal message with one slash removed.
            let escaped = trimmed.strip_prefix('/').unwrap_or(content).to_string();
            return post_json(
                base_url,
                auth,
                &format!("/api/sessions/{id}/messages"),
                &serde_json::json!({ "content": escaped }),
            )
            .await;
        }
        let (command, arguments) = match rest.find(char::is_whitespace) {
            Some(index) => (rest[..index].to_lowercase(), rest[index..].trim().to_string()),
            None => (rest.to_lowercase(), String::new()),
        };
        return post_json(
            base_url,
            auth,
            &format!("/api/sessions/{id}/command"),
            &serde_json::json!({ "command": command, "arguments": arguments }),
        )
        .await;
    }
    post_json(
        base_url,
        auth,
        &format!("/api/sessions/{id}/messages"),
        &serde_json::json!({ "content": content }),
    )
    .await
}

async fn fetch_sessions(base_url: &str, auth: &str) -> Result<Vec<SessionSummary>, String> {
    let text = fetch_text(base_url, auth, "/api/sessions").await?;
    let value: Value =
        serde_json::from_str(&text).map_err(|error| format!("invalid JSON: {error}"))?;
    serde_json::from_value(value.get("data").cloned().unwrap_or(Value::Null))
        .map_err(|error| format!("invalid session list: {error}"))
}

async fn fetch_session(base_url: &str, auth: &str, id: &str) -> Result<SessionDetail, String> {
    let text = fetch_text(
        base_url,
        auth,
        &format!("/api/sessions/{}", encode_uri_component(id)),
    )
    .await?;
    serde_json::from_str(&text).map_err(|error| format!("invalid session: {error}"))
}

impl HansApi for WebApi {
    fn refresh(&self, selected: Option<&str>) {
        let base_url = self.base_url.borrow().clone();
        let auth = self.auth.borrow().clone();
        let queue = Rc::clone(&self.queue);
        let id = selected.map(str::to_string);
        spawn_local(async move {
            let update = match id {
                None => ApiUpdate::Sessions(fetch_sessions(&base_url, &auth).await),
                Some(id) => {
                    ApiUpdate::Session(id.clone(), fetch_session(&base_url, &auth, &id).await)
                }
            };
            queue.push(update);
        });
    }

    fn take(&self) -> Option<ApiUpdate> {
        self.queue.take_one()
    }

    fn send(&self, session_id: &str, content: &str) {
        let base_url = self.base_url.borrow().clone();
        let auth = self.auth.borrow().clone();
        let id = encode_uri_component(session_id)
            .as_string()
            .unwrap_or_else(|| session_id.to_string());
        let content = content.to_string();
        spawn_local(async move {
            let _ = post_message(&base_url, &auth, &id, &content).await;
        });
    }

    fn switch_profile(&self, profile: &ServerProfile) {
        *self.base_url.borrow_mut() = profile.url.trim_end_matches('/').to_string();
        // The password stays in memory; only the non-secret profile is saved.
        let password = PASSWORD
            .with(|cell| cell.borrow().clone())
            .unwrap_or_default();
        *self.auth.borrow_mut() = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("{}:{}", profile.username, password))
        );
        let mut profiles = load_profiles();
        if let Some(saved) = profiles.iter_mut().find(|saved| saved.name == profile.name) {
            saved.last_used = profile.last_used;
        } else {
            profiles.push(profile.clone());
        }
        save_profiles(&profiles);
        storage_set(ACTIVE_KEY, &profile.name);
    }
}

fn init() -> State {
    let profiles = load_profiles();
    let active = load_active_profile();
    let password = PASSWORD
        .with(|cell| cell.borrow().clone())
        .filter(|value| !value.trim().is_empty())
        .or_else(|| query_param("password"));
    PASSWORD.with(|cell| *cell.borrow_mut() = password.clone());
    let selected = profiles
        .iter()
        .find(|profile| active.as_deref() == Some(profile.name.as_str()));
    match WebApi::from_location(password, selected) {
        Ok(api) => {
            let mut state = State::new(Some(Rc::new(api)));
            state.set_profiles(profiles, active.as_deref());
            state.reload();
            state
        }
        Err(error) => {
            let mut state = State::new(None);
            state.set_profiles(profiles, active.as_deref());
            state.set_status(format!("not connected: {error}"));
            state
        }
    }
}

/// Called once by the page after it removes the password from its address.
#[wasm_bindgen]
pub fn start(password: Option<String>) {
    rune::task::start_runners();
    PASSWORD.with(|cell| *cell.borrow_mut() = password);
    rune::run(hans_rune_ui::app_spec(init));
}
