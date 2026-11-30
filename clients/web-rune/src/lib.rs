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
use hans_rune_ui::{ApiUpdate, HansApi, SessionDetail, SessionSummary, State, UpdateQueue};
use js_sys::encode_uri_component;
use serde_json::Value;
use std::cell::RefCell;
use std::rc::Rc;
use wasm_bindgen::{prelude::wasm_bindgen, JsCast};
use wasm_bindgen_futures::{spawn_local, JsFuture};

const DEFAULT_SERVER: &str = "http://127.0.0.1:8787";

thread_local! {
    /// The page hands us the password after removing it from the URL; Rune's
    /// `AppSpec::init` is a plain fn pointer, so it reads this on start.
    static PASSWORD: RefCell<Option<String>> = RefCell::new(None);
}

struct WebApi {
    base_url: String,
    auth: String,
    queue: Rc<UpdateQueue>,
}

impl WebApi {
    fn from_location(password: Option<String>) -> Result<Self, String> {
        let window = web_sys::window().ok_or("no browser window")?;
        let search = window.location().search().unwrap_or_default();
        let params = web_sys::UrlSearchParams::new_with_str(&search)
            .map_err(|_| "cannot read the query string".to_string())?;
        let base_url = params
            .get("server")
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_SERVER.to_string());
        let user = params
            .get("user")
            .filter(|value| !value.trim().is_empty())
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
            base_url: base_url.trim_end_matches('/').to_string(),
            auth,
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
        let base_url = self.base_url.clone();
        let auth = self.auth.clone();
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
}

fn init() -> State {
    let password = PASSWORD.with(|cell| cell.borrow().clone());
    let mut state = State::new(None);
    match WebApi::from_location(password) {
        Ok(api) => {
            let mut connected = State::new(Some(Rc::new(api)));
            connected.reload();
            connected
        }
        Err(error) => {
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
