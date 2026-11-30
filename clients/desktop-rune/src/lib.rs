//! Shared model, view and polling for the Hans Rune clients.
//!
//! The desktop binary (`src/main.rs`) and the wasm32 web client
//! (`clients/web-rune`) both use this crate. It contains the session model,
//! the tree/transcript view and the refresh logic; only the API transport is
//! platform-specific and supplied through the [`HansApi`] trait. No environment
//! variables, processes or HTTP clients are read here.

#![forbid(unsafe_code)]

use rune::tok::{self, type_};
use rune::{col, el, row, text, AppSpec, Color, Cx, El, ScrollSpec, Tx};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;
use ui_blocks::{self, ActionStyle, Block, Status, ToolCallRef};

/// One row of `GET /api/sessions`.
#[derive(Clone, Debug, Deserialize)]
pub struct SessionSummary {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub agent: String,
    #[serde(rename = "parentId", default)]
    pub parent_id: Option<String>,
    #[serde(default)]
    pub updated_at: i64,
}

/// The response of `GET /api/sessions/:id`.
#[derive(Clone, Debug, Deserialize)]
pub struct SessionDetail {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub messages: Vec<Message>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Message {
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub tool_call_id: Option<String>,
    #[serde(default)]
    pub tool_calls: Option<Vec<ToolCall>>,
    /// Typed widgets supplied by the server. When absent, blocks are derived
    /// from the classic fields so older sessions still render nicely.
    #[serde(default)]
    pub blocks: Option<Vec<Block>>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ToolCall {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub arguments: Value,
}

/// One saved server connection. Passwords are deliberately absent: the
/// password belongs to the platform's secret store (env/keychain/keystore)
/// and is handed to the transport at startup, never to this model or its
/// JSON/localStorage representation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerProfile {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub username: String,
    /// Unix time in milliseconds of the last activation; `0` means never.
    #[serde(default)]
    pub last_used: u64,
}

impl ServerProfile {
    pub fn new(
        name: impl Into<String>,
        url: impl Into<String>,
        username: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            url: url.into(),
            username: username.into(),
            last_used: 0,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("profile name is empty".to_string());
        }
        if self.username.trim().is_empty() {
            return Err("profile username is empty".to_string());
        }
        if !valid_server_url(&self.url) {
            return Err("server URL must be http(s)://host[:port] without credentials".to_string());
        }
        Ok(())
    }

    pub fn is_valid(&self) -> bool {
        self.validate().is_ok()
    }
}

/// Accept only plain http(s) origins: no other scheme, no userinfo (`@`),
/// no whitespace/control characters, and a host that is not empty.
pub fn valid_server_url(value: &str) -> bool {
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Some(rest) = value
        .strip_prefix("http://")
        .or_else(|| value.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => authority,
    };
    !host.is_empty()
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.:[]".contains(&b))
}

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

/// Desktop persistence. The binary owns the path; this crate only reads and
/// writes the JSON, dropping malformed entries instead of failing to start.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_profiles(path: impl AsRef<std::path::Path>) -> Vec<ServerProfile> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(profiles) = serde_json::from_str::<Vec<ServerProfile>>(&text) else {
        return Vec::new();
    };
    profiles
        .into_iter()
        .filter(ServerProfile::is_valid)
        .collect()
}

#[cfg(not(target_arch = "wasm32"))]
pub fn save_profiles(
    path: impl AsRef<std::path::Path>,
    profiles: &[ServerProfile],
) -> Result<(), String> {
    let json = serde_json::to_string_pretty(profiles).map_err(|error| error.to_string())?;
    std::fs::write(path, json).map_err(|error| error.to_string())
}

/// A result delivered by a platform's API implementation. Native APIs answer
/// synchronously; the web API pushes the same updates when its fetches settle.
#[derive(Clone, Debug)]
pub enum ApiUpdate {
    Sessions(Result<Vec<SessionSummary>, String>),
    Session(String, Result<SessionDetail, String>),
}

/// The only platform seam: ask for data and hand completed results to the UI.
/// Implementations own their update queue so `State` stays transport-agnostic.
pub trait HansApi {
    /// Request the session list (`None`) or one transcript (`Some(id)`).
    fn refresh(&self, selected: Option<&str>);
    /// Pop the next completed request, if any.
    fn take(&self) -> Option<ApiUpdate>;
    /// Send the value of an `actions` block as an ordinary user message.
    /// Authentication, ownership and rate limits stay on the server side.
    fn send(&self, session_id: &str, content: &str);
    /// React to a profile switch in the transport (new base URL / auth).
    /// Default keeps existing single-server implementations working.
    fn switch_profile(&self, _profile: &ServerProfile) {}
}

/// A small queue helper for implementations on both platforms.
#[derive(Default)]
pub struct UpdateQueue(RefCell<VecDeque<ApiUpdate>>);

impl UpdateQueue {
    pub fn push(&self, update: ApiUpdate) {
        self.0.borrow_mut().push_back(update);
    }

    pub fn take_one(&self) -> Option<ApiUpdate> {
        self.0.borrow_mut().pop_front()
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    User,
    Assistant,
    Tool,
    Error,
    Note,
}

pub struct Line {
    pub kind: Kind,
    pub text: String,
}

#[derive(Clone)]
pub struct Row {
    pub id: String,
    pub title: String,
    pub agent: String,
    pub depth: usize,
}

/// Indent child sessions under their parent; orphans/roots come first, newest
/// root first. Subagents are ordinary sessions with a `parentId`.
pub fn build_rows(sessions: &[SessionSummary]) -> Vec<Row> {
    let mut by_parent: HashMap<String, Vec<&SessionSummary>> = HashMap::new();
    let mut roots: Vec<&SessionSummary> = Vec::new();
    for session in sessions {
        match session.parent_id.as_deref() {
            Some(parent) => by_parent
                .entry(parent.to_string())
                .or_default()
                .push(session),
            None => roots.push(session),
        }
    }
    roots.sort_by_key(|session| std::cmp::Reverse(session.updated_at));
    let mut rows = Vec::new();
    let mut seen = HashSet::new();
    fn walk(
        session: &SessionSummary,
        depth: usize,
        by_parent: &HashMap<String, Vec<&SessionSummary>>,
        seen: &mut HashSet<String>,
        rows: &mut Vec<Row>,
    ) {
        if !seen.insert(session.id.clone()) {
            return;
        }
        rows.push(Row {
            id: session.id.clone(),
            title: if session.title.is_empty() {
                "Untitled session".to_string()
            } else {
                session.title.clone()
            },
            agent: if session.agent.is_empty() {
                "general".to_string()
            } else {
                session.agent.clone()
            },
            depth,
        });
        for child in by_parent.get(&session.id).into_iter().flatten() {
            walk(child, depth + 1, by_parent, seen, rows);
        }
    }
    for root in roots {
        walk(root, 0, &by_parent, &mut seen, &mut rows);
    }
    for session in sessions {
        if !seen.contains(&session.id) {
            walk(session, 1, &by_parent, &mut seen, &mut rows);
        }
    }
    rows
}

fn truncate(value: &str, limit: usize) -> String {
    if value.chars().count() <= limit {
        return value.to_string();
    }
    let mut out: String = value.chars().take(limit).collect();
    out.push('…');
    out
}

/// Flatten a transcript into the coloured lines drawn by `main_pane`.
pub fn to_lines(detail: &SessionDetail) -> Vec<Line> {
    let mut lines = vec![Line {
        kind: Kind::Note,
        text: format!(
            "agent: {} · {} messages",
            if detail.agent.is_empty() {
                "general"
            } else {
                &detail.agent
            },
            detail.messages.len()
        ),
    }];
    for message in &detail.messages {
        match message.role.as_str() {
            "user" => lines.push(Line {
                kind: Kind::User,
                text: format!("you: {}", truncate(&message.content, 2000)),
            }),
            "assistant" => {
                if !message.content.is_empty() {
                    lines.push(Line {
                        kind: Kind::Assistant,
                        text: truncate(&message.content, 4000),
                    });
                }
                for call in message.tool_calls.iter().flatten() {
                    lines.push(Line {
                        kind: Kind::Tool,
                        text: format!(
                            "⚙ {} {}",
                            call.name,
                            truncate(&call.arguments.to_string(), 300)
                        ),
                    });
                }
            }
            "tool" => {
                let failed = message.content.starts_with("Error:");
                lines.push(Line {
                    kind: if failed { Kind::Error } else { Kind::Tool },
                    text: format!(
                        "↳ {}: {}",
                        message.name.as_deref().unwrap_or("tool"),
                        truncate(&message.content, 1500)
                    ),
                });
            }
            _ => {}
        }
    }
    lines
}

/// Typed blocks for one transcript. The server now sends `blocks` on messages;
/// for older rows we derive the same widgets from role/content/tool_calls, so
/// every client renders the same card layout without a migration.
pub fn to_blocks(detail: &SessionDetail) -> Vec<Block> {
    let mut blocks = vec![Block::Text {
        text: format!(
            "agent: {} · {} messages",
            if detail.agent.is_empty() {
                "general"
            } else {
                &detail.agent
            },
            detail.messages.len()
        ),
        sources: Vec::new(),
        language: None,
    }];
    for message in &detail.messages {
        if let Some(supplied) = &message.blocks {
            for block in supplied {
                // Model-supplied prose may still contain inline markdown links;
                // turn them into interactive citation chips like derived prose.
                if let Block::Text { text, sources, .. } = block {
                    if sources.is_empty() && text.contains("](") {
                        blocks.push(ui_blocks::text_with_sources(text));
                        continue;
                    }
                }
                blocks.push(block.clone());
            }
            continue;
        }
        let calls: Vec<ToolCallRef<'_>> = message
            .tool_calls
            .iter()
            .flatten()
            .map(|call| ToolCallRef {
                id: &call.id,
                name: &call.name,
                arguments: &call.arguments,
            })
            .collect();
        if let Some(mut derived) = ui_blocks::blocks_for_message(
            &message.role,
            &message.content,
            &calls,
            message.tool_call_id.as_deref(),
            message.name.as_deref(),
        ) {
            ui_blocks::finalize_blocks(&mut derived);
            blocks.extend(derived);
        }
    }
    blocks
}

/// All UI state, shared unchanged between desktop and web.
pub struct State {
    api: Option<Rc<dyn HansApi>>,
    status: String,
    sessions: Vec<Row>,
    /// Saved servers; empty or one entry keeps the classic single-server flow.
    profiles: Vec<ServerProfile>,
    active_profile: Option<usize>,
    selected: Option<String>,
    detail: Option<SessionDetail>,
    blocks: Vec<Block>,
    /// Tool cards whose output is expanded, keyed by block id.
    expanded: HashSet<String>,
    last_reload: f64,
    /// The id whose transcript is in flight / applied, to avoid duplicate
    /// requests while a drain processes several queued updates.
    requested_detail: Option<String>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            api: None,
            status: String::new(),
            sessions: Vec::new(),
            profiles: Vec::new(),
            active_profile: None,
            selected: None,
            detail: None,
            blocks: Vec::new(),
            expanded: HashSet::new(),
            last_reload: 0.0,
            requested_detail: None,
        }
    }
}

impl State {
    /// Build a state with an optional platform API. With `None`, callers can
    /// supply their own status (and the view still renders, e.g. in tests).
    pub fn new(api: Option<Rc<dyn HansApi>>) -> Self {
        Self {
            api,
            ..Self::default()
        }
    }

    pub fn set_status(&mut self, status: impl Into<String>) {
        self.status = status.into();
    }

    pub fn status(&self) -> &str {
        &self.status
    }

    /// Replace the saved servers. The named profile stays active if present;
    /// otherwise the first one is used. With zero or one profile this leaves
    /// the classic single-server behaviour intact.
    pub fn set_profiles(&mut self, profiles: Vec<ServerProfile>, active: Option<&str>) {
        let keep = active
            .and_then(|name| profiles.iter().position(|profile| profile.name == name))
            .or_else(|| (!profiles.is_empty()).then_some(0));
        self.active_profile = keep;
        self.profiles = profiles;
    }

    pub fn profiles(&self) -> &[ServerProfile] {
        &self.profiles
    }

    pub fn active_profile(&self) -> Option<&ServerProfile> {
        self.active_profile
            .and_then(|index| self.profiles.get(index))
    }

    /// Choose another server. The transport is told first (so its next
    /// requests use the new URL/auth), then the shared tree is reloaded.
    pub fn select_profile(&mut self, index: usize) {
        if index >= self.profiles.len() || Some(index) == self.active_profile {
            return;
        }
        self.active_profile = Some(index);
        let Some(profile) = self.profiles.get_mut(index) else {
            return;
        };
        profile.last_used = now_millis();
        let profile = profile.clone();
        if let Some(api) = self.api.clone() {
            api.switch_profile(&profile);
        }
        self.selected = None;
        self.detail = None;
        self.blocks.clear();
        self.expanded.clear();
        self.reload();
    }

    /// Ask for a fresh session list and apply whatever has already arrived.
    /// Native APIs answer before `take()` returns; web answers land on a later
    /// frame, where Rune's poll calls this again.
    pub fn reload(&mut self) {
        self.requested_detail = None;
        let Some(api) = self.api.clone() else {
            return;
        };
        api.refresh(None);
        self.drain();
    }

    /// Select a session and request its transcript. Element keys use the id,
    /// so this is also the callback behind each `session-<id>` row.
    pub fn select(&mut self, id: &str) {
        self.selected = Some(id.to_string());
        self.requested_detail = Some(id.to_string());
        let Some(api) = self.api.clone() else {
            return;
        };
        api.refresh(Some(id));
        self.drain();
    }

    /// Toggle the details of a tool card.
    pub fn toggle(&mut self, id: &str) {
        if !self.expanded.remove(id) {
            self.expanded.insert(id.to_string());
        }
    }

    /// An `actions` button: send its value as a normal user message. The
    /// platform implementation handles the HTTP call on its own thread/task.
    pub fn act(&mut self, content: &str) {
        let Some(session_id) = self.selected.clone() else {
            return;
        };
        if let Some(api) = self.api.clone() {
            api.send(&session_id, content);
        }
        self.status = format!("sent: {}", truncate(content, 60));
    }

    fn request_detail(&mut self, id: &str) {
        if self.requested_detail.as_deref() == Some(id) {
            return;
        }
        self.requested_detail = Some(id.to_string());
        self.select(id);
    }

    /// Apply all completed requests. On the web this is called from the poll
    /// (and from clicks), so an in-flight fetch shows up as soon as it settles.
    fn drain(&mut self) {
        let Some(api) = self.api.clone() else {
            return;
        };
        while let Some(update) = api.take() {
            match update {
                ApiUpdate::Sessions(Ok(sessions)) => {
                    self.sessions = build_rows(&sessions);
                    let selected = self
                        .selected
                        .clone()
                        .filter(|id| self.sessions.iter().any(|row| &row.id == id))
                        .or_else(|| self.sessions.first().map(|row| row.id.clone()));
                    self.status = format!(
                        "{} sessions · {} subagents",
                        self.sessions.iter().filter(|row| row.depth == 0).count(),
                        self.sessions.iter().filter(|row| row.depth > 0).count()
                    );
                    match selected {
                        Some(id) => self.request_detail(&id),
                        None => {
                            self.selected = None;
                            self.detail = None;
                            self.blocks.clear();
                            self.requested_detail = None;
                        }
                    }
                }
                ApiUpdate::Sessions(Err(error)) => {
                    self.status = format!("reload failed: {error}");
                }
                ApiUpdate::Session(id, Ok(detail)) => {
                    // Ignore a stale answer after the user selected another row.
                    if self.selected.as_deref() == Some(id.as_str()) {
                        self.blocks = to_blocks(&detail);
                        self.detail = Some(detail);
                    }
                }
                ApiUpdate::Session(id, Err(error)) => {
                    if self.selected.as_deref() == Some(id.as_str()) {
                        self.status = format!("open failed: {error}");
                        self.blocks = vec![Block::Text {
                            text: format!("cannot open {id}: {error}"),
                            sources: Vec::new(),
                            language: None,
                        }];
                        self.detail = None;
                    }
                }
            }
        }
    }
}

fn kind_color(kind: Kind, t: &tok::Theme) -> Color {
    match kind {
        Kind::User => tok::accent(0, true),
        Kind::Assistant => t.text,
        Kind::Tool => t.text_secondary,
        Kind::Error => rune::oklch(0.72, 0.16, 25.0),
        Kind::Note => rune::oklch(0.76, 0.1, 300.0),
    }
}

fn sidebar(state: &State, t: &tok::Theme) -> El {
    let accent = tok::accent(0, true);
    let mut list = col()
        .key("sessions")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .gap(2.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        });
    for row in &state.sessions {
        let id = row.id.clone();
        let selected = state.selected.as_deref() == Some(row.id.as_str());
        let label = format!("{}{}  [{}]", "  ".repeat(row.depth), row.title, row.agent);
        let fill = if selected { accent } else { t.card };
        let color = if selected { t.bg } else { t.text };
        list = list.child(
            el().key(format!("session-{}", row.id))
                .w_full()
                .padding(6.0)
                .radius(6.0)
                .fill(fill)
                .on_press(move |state: &mut State| state.select(&id))
                .child(text(label).font(type_::LABEL).color(color)),
        );
    }

    let mut side = col()
        .w(320.0)
        .h_full()
        .padding(12.0)
        .gap(8.0)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(text("Hans").font(type_::TITLE).color(t.text))
        .child(
            text(state.status.clone())
                .font(type_::SECTION)
                .color(t.text_secondary),
        );
    if let Some(profile) = state.active_profile() {
        side = side.child(
            text(format!(
                "server: {} · {}",
                profile.name,
                truncate(&profile.url, 48)
            ))
            .font(type_::SECTION)
            .color(t.text_secondary),
        );
    }
    side = side.child(list);
    // With one (or no) saved server there is nothing to switch, so the sidebar
    // keeps its original shape.
    if state.profiles.len() > 1 {
        for (index, profile) in state.profiles.iter().enumerate() {
            let active = Some(index) == state.active_profile;
            let fill = if active { accent } else { t.card };
            let color = if active { t.bg } else { t.text };
            side = side.child(
                el().key(format!("profile-{index}"))
                    .w_full()
                    .padding(5.0)
                    .radius(6.0)
                    .fill(fill)
                    .on_press(move |state: &mut State| state.select_profile(index))
                    .child(
                        text(format!("{} · {}", profile.name, truncate(&profile.url, 40)))
                            .font(type_::LABEL)
                            .color(color),
                    ),
            );
        }
    }
    side.child(
        el().key("reload")
            .w_full()
            .padding(6.0)
            .radius(6.0)
            .fill(t.control_off)
            .on_press(|state: &mut State| state.reload())
            .child(text("Reload").font(type_::LABEL).color(t.text)),
    )
}

/// Render one typed block as a native Rune card. Every control carries a
/// stable key so headless element-tree tests can find it, and every action
/// works identically on desktop and in the WebGPU canvas.
fn render_block(state: &State, block: &Block, index: usize, t: &tok::Theme) -> El {
    let kind = match block {
        Block::Text { .. } => "text",
        Block::Tool { .. } => "tool",
        Block::Subagent { .. } => "subagent",
        Block::Progress { .. } => "progress",
        Block::Actions { .. } => "actions",
        Block::Applet { .. } => "applet",
    };
    let key = format!("block-{kind}-{index}");
    let accent = tok::accent(0, true);
    match block {
        Block::Text {
            text: body,
            sources,
            ..
        } => {
            let tone = if body.starts_with("you: ") {
                Kind::User
            } else if body.starts_with("error:") || body.starts_with("cannot open") {
                Kind::Error
            } else {
                Kind::Note
            };
            let mut card = col()
                .key(&key)
                .w_full()
                .padding(10.0)
                .gap(6.0)
                .radius(8.0)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    rune::text(body.clone())
                        .font(type_::BODY)
                        .color(kind_color(tone, t))
                        .w_full(),
                );
            if !sources.is_empty() {
                let mut chips = row().key(format!("{key}/sources")).w_full().gap(6.0);
                for (number, source) in sources.iter().enumerate() {
                    chips = chips.child(
                        el().key(format!("{key}/source-{number}"))
                            .padding(3.0)
                            .radius(4.0)
                            .fill(t.control_off)
                            .href(source.url.clone())
                            .label(format!("source {}", source.label))
                            .child(
                                text(format!("[{}] {}", number + 1, truncate(&source.label, 48)))
                                    .font(type_::SECTION)
                                    .color(accent),
                            ),
                    );
                }
                card = card.child(chips);
            }
            card
        }
        Block::Tool {
            id,
            name,
            arguments,
            status,
            output,
            duration_ms,
        } => {
            let open = state.expanded.contains(id);
            let tone = match status {
                Status::Error => rune::oklch(0.72, 0.16, 25.0),
                Status::Done => rune::oklch(0.72, 0.14, 150.0),
                _ => t.text_secondary,
            };
            let mut card = col()
                .key(&key)
                .w_full()
                .padding(10.0)
                .gap(6.0)
                .radius(8.0)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    text(format!("⚙ {name} · {status:?}"))
                        .font(type_::LABEL.mono())
                        .color(tone),
                )
                .child(
                    text(truncate(&arguments.to_string(), 180))
                        .font(type_::SECTION.mono())
                        .color(t.text_secondary),
                );
            if let Some(ms) = duration_ms {
                card = card.child(
                    text(format!("{ms} ms"))
                        .font(type_::SECTION)
                        .color(t.text_secondary),
                );
            }
            let toggle_id = id.clone();
            card = card.child(
                el().key(format!("{key}/toggle"))
                    .role("button")
                    .padding(4.0)
                    .radius(4.0)
                    .fill(t.control_off)
                    .on_press(move |state: &mut State| state.toggle(&toggle_id))
                    .child(
                        text(if open { "Hide output" } else { "Show output" })
                            .font(type_::SECTION)
                            .color(t.text),
                    ),
            );
            if open {
                card = card.child(
                    text(truncate(output.as_deref().unwrap_or(""), 3000))
                        .font(type_::SECTION.mono())
                        .color(t.text)
                        .w_full(),
                );
            }
            card
        }
        Block::Subagent {
            session_id,
            agent,
            description,
            status,
            depth,
        } => {
            let open_id = session_id.clone();
            let label = if description.is_empty() {
                agent.clone()
            } else {
                description.clone()
            };
            col()
                .key(&key)
                .w_full()
                .padding(10.0)
                .gap(6.0)
                .radius(8.0)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    text(format!(
                        "{}↳ {label} · [{agent}] · {status:?}",
                        "  ".repeat(*depth)
                    ))
                    .font(type_::LABEL)
                    .color(tone_for_status(*status, t)),
                )
                .child(
                    el().key(format!("{key}/open"))
                        .role("button")
                        .padding(5.0)
                        .radius(5.0)
                        .fill(accent)
                        .on_press(move |state: &mut State| state.select(&open_id))
                        .child(text("Open session →").font(type_::LABEL).color(t.bg)),
                )
        }
        Block::Progress {
            id: _,
            label,
            steps,
            current,
            total,
        } => {
            let ratio = if *total > 0 {
                (*current as f32 / *total as f32).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let mut card = col()
                .key(&key)
                .w_full()
                .padding(10.0)
                .gap(6.0)
                .radius(8.0)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    text(format!("{label} · {current}/{total}"))
                        .font(type_::LABEL)
                        .color(t.text),
                )
                .child(
                    el().key(format!("{key}/track"))
                        .w(240.0)
                        .h(6.0)
                        .radius(3.0)
                        .fill(t.control_track)
                        .child(
                            el().key(format!("{key}/fill"))
                                .w(240.0 * ratio)
                                .h(6.0)
                                .radius(3.0)
                                .fill(accent),
                        ),
                );
            if !steps.is_empty() {
                let summary = steps
                    .iter()
                    .map(|step| format!("{} {}", status_glyph(step.status), step.label))
                    .collect::<Vec<_>>()
                    .join("  ·  ");
                card = card.child(
                    text(truncate(&summary, 300))
                        .font(type_::SECTION)
                        .color(t.text_secondary),
                );
            }
            card
        }
        Block::Actions {
            id: _,
            prompt,
            options,
        } => {
            let card = col()
                .key(&key)
                .w_full()
                .padding(10.0)
                .gap(6.0)
                .radius(8.0)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(text(prompt.clone()).font(type_::LABEL).color(t.text));
            let mut buttons = row().key(format!("{key}/options")).gap(6.0);
            for option in options {
                let value = option.value.clone();
                let url = option.url.clone();
                let (fill, foreground) = match option.style {
                    ActionStyle::Primary => (accent, t.bg),
                    ActionStyle::Danger => (rune::oklch(0.72, 0.16, 25.0), t.bg),
                    ActionStyle::Quiet => (t.control_off, t.text),
                };
                let button = el()
                    .key(format!("{key}/action-{}", option.id))
                    .role("button")
                    .label(option.label.clone())
                    .focusable(true)
                    .padding(5.0)
                    .radius(5.0)
                    .fill(fill)
                    .child(
                        text(option.label.clone())
                            .font(type_::LABEL)
                            .color(foreground),
                    );
                buttons = if let Some(url) = url {
                    buttons.child(button.on_press_tx(move |_: &mut State, tx: &mut Tx| {
                        let _ = tx.open_url(&url);
                    }))
                } else {
                    buttons.child(button.on_press(move |state: &mut State| state.act(&value)))
                };
            }
            card.child(buttons)
        }
        Block::Applet {
            id: _, title, src, ..
        } => col()
            .key(&key)
            .w_full()
            .padding(10.0)
            .gap(6.0)
            .radius(8.0)
            .fill(t.card)
            .border(1.0, t.card_border)
            .child(text(format!("▣ {title}")).font(type_::LABEL).color(t.text))
            .child(
                el().key(format!("{key}/open"))
                    .role("link")
                    .padding(5.0)
                    .radius(5.0)
                    .fill(t.control_off)
                    .href(src.clone())
                    .child(
                        text(truncate(src, 80))
                            .font(type_::SECTION.mono())
                            .color(accent),
                    ),
            ),
    }
}

fn status_glyph(status: Status) -> &'static str {
    match status {
        Status::Pending => "○",
        Status::Running => "◐",
        Status::Done => "●",
        Status::Error => "✕",
    }
}

fn tone_for_status(status: Status, t: &tok::Theme) -> Color {
    match status {
        Status::Error => rune::oklch(0.72, 0.16, 25.0),
        Status::Done => rune::oklch(0.72, 0.14, 150.0),
        Status::Running => tok::accent(0, true),
        Status::Pending => t.text_secondary,
    }
}

fn main_pane(state: &State, t: &tok::Theme) -> El {
    let title = match &state.detail {
        Some(detail) => format!(
            "{}  ·  {}",
            if detail.title.is_empty() {
                "Untitled session"
            } else {
                &detail.title
            },
            if detail.agent.is_empty() {
                "general"
            } else {
                &detail.agent
            }
        ),
        None => "Hans".to_string(),
    };
    let mut transcript = col()
        .key("transcript")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .gap(4.0)
        .scroll(ScrollSpec::stick_bottom());
    for (index, block) in state.blocks.iter().enumerate() {
        transcript = transcript.child(render_block(state, block, index, t));
    }

    col()
        .grow(1.0)
        .h_full()
        .min_h(0.0)
        .padding(16.0)
        .gap(10.0)
        .child(text(title).font(type_::TITLE).color(t.text))
        .child(transcript)
        .child(
            text("Subagents are indented in the list; select one to talk to it directly. Reload re-reads the server.")
                .font(type_::SECTION)
                .color(t.text_secondary),
        )
}

/// The one view used by both clients.
pub fn view(state: &State, _: &mut Cx<State>) -> El {
    let t = tok::theme(true);
    row()
        .w_full()
        .h_full()
        .fill(t.bg)
        .child(sidebar(state, &t))
        .child(main_pane(state, &t))
}

/// The shared app specification, including the 5-second tree/transcript poll.
pub fn app_spec(init: fn() -> State) -> AppSpec<State> {
    AppSpec {
        // Like opencode-rune's live activity pills: refresh the tree while the
        // window/page is open so subagent sessions appear without pressing Reload.
        poll: Some(|state: &mut State, now: f64, _: &mut Tx| {
            if now - state.last_reload < 5.0 {
                return false;
            }
            state.last_reload = now;
            state.reload();
            true
        }),
        ..AppSpec::new("Hans", (1100.0, 760.0), init, view)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::{Env, Runtime};

    #[test]
    fn profile_url_and_name_validation() {
        for url in [
            "http://localhost:8787",
            "https://hans.example",
            "http://[::1]:8787/",
            "https://host.example/path",
        ] {
            assert!(
                ServerProfile::new("home", url, "admin").is_valid(),
                "rejected {url}"
            );
        }
        for url in [
            "ftp://host",
            "host:8787",
            "http://",
            "http://user:secret@host",
            "http://bad host",
            "/relative",
        ] {
            assert!(
                !ServerProfile::new("home", url, "admin").is_valid(),
                "accepted {url}"
            );
        }
        assert!(!ServerProfile::new("", "https://host", "admin").is_valid());
        assert!(!ServerProfile::new("home", "https://host", "").is_valid());
    }

    #[test]
    fn profile_serialization_round_trip_stores_no_password() {
        let profile = ServerProfile {
            name: "lab".into(),
            url: "https://lab.example:9443".into(),
            username: "ada".into(),
            last_used: 1234,
        };
        let json = serde_json::to_string(&profile).unwrap();
        assert!(!json.to_ascii_lowercase().contains("password"), "{json}");
        assert_eq!(
            serde_json::from_str::<ServerProfile>(&json).unwrap(),
            profile
        );

        let stored = serde_json::from_str::<Vec<ServerProfile>>(
            r#"[{"name":"x","url":"http://u:secret@host","username":"ada","last_used":1}]"#,
        )
        .unwrap();
        assert!(!stored[0].is_valid());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn desktop_profile_json_round_trip_at_supplied_path() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("hans-rune-{nanos}.json"));
        let profiles = vec![ServerProfile::new("home", "https://host.example", "ada")];
        save_profiles(&path, &profiles).unwrap();
        assert_eq!(load_profiles(&path), profiles);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn profile_switching_keeps_single_profile_behaviour() {
        let mut state = fixture();
        state.set_profiles(
            vec![ServerProfile::new("only", "https://one.example", "ada")],
            None,
        );
        assert_eq!(state.active_profile().unwrap().name, "only");
        state.select_profile(0); // Already active: a no-op.
        assert_eq!(state.blocks.len(), 3);

        state.set_profiles(
            vec![
                ServerProfile::new("one", "https://one.example", "ada"),
                ServerProfile::new("two", "https://two.example", "ada"),
            ],
            Some("two"),
        );
        assert_eq!(state.active_profile().unwrap().name, "two");
        state.select_profile(0);
        assert_eq!(state.active_profile().unwrap().name, "one");
        assert!(state.active_profile().unwrap().last_used > 0);

        let env = Env {
            system_dark: true,
            scale: 1.0,
        };
        let mut runtime = Runtime::new(state, view, (1100.0, 760.0), env);
        runtime.frame(0.0);
        assert!(runtime.find("profile-0").is_some());
        assert!(runtime.find("profile-1").is_some());
        assert!(runtime.find("session-ses_parent").is_some());
    }

    /// A deterministic API: all requests are answered on `take()`. It proves
    /// the shared state's request/apply cycle without a server or a network.
    struct FixtureApi {
        queue: UpdateQueue,
        sessions: Vec<SessionSummary>,
        detail: SessionDetail,
    }

    impl HansApi for FixtureApi {
        fn refresh(&self, selected: Option<&str>) {
            match selected {
                None => self
                    .queue
                    .push(ApiUpdate::Sessions(Ok(self.sessions.clone()))),
                Some(id) => self
                    .queue
                    .push(ApiUpdate::Session(id.to_string(), Ok(self.detail.clone()))),
            }
        }

        fn take(&self) -> Option<ApiUpdate> {
            self.queue.take_one()
        }

        fn send(&self, _session_id: &str, _content: &str) {}
    }

    fn fixture_api() -> Rc<dyn HansApi> {
        Rc::new(FixtureApi {
            queue: UpdateQueue::default(),
            sessions: vec![
                SessionSummary {
                    id: "ses_parent".to_string(),
                    title: "parent session".to_string(),
                    agent: "general".to_string(),
                    parent_id: None,
                    updated_at: 2,
                },
                SessionSummary {
                    id: "ses_child".to_string(),
                    title: "child search".to_string(),
                    agent: "build".to_string(),
                    parent_id: Some("ses_parent".to_string()),
                    updated_at: 1,
                },
            ],
            detail: SessionDetail {
                title: "parent session".to_string(),
                agent: "general".to_string(),
                messages: vec![
                    Message {
                        role: "user".to_string(),
                        content: "hello".to_string(),
                        name: None,
                        tool_call_id: None,
                        tool_calls: None,
                        blocks: None,
                    },
                    Message {
                        role: "assistant".to_string(),
                        content: "world".to_string(),
                        name: None,
                        tool_call_id: None,
                        tool_calls: None,
                        blocks: None,
                    },
                ],
            },
        })
    }

    fn fixture() -> State {
        let mut state = State::new(Some(fixture_api()));
        state.reload();
        assert!(
            state.status.contains("1 sessions · 1 subagents"),
            "status={:?}",
            state.status
        );
        state
    }

    #[test]
    fn renders_sessions_subagents_and_transcript() {
        let env = Env {
            system_dark: true,
            scale: 2.0,
        };
        let mut runtime = Runtime::new(fixture(), view, (1100.0, 760.0), env);
        runtime.frame(0.0);
        assert!(runtime.find("session-ses_parent").is_some());
        assert!(runtime.find("session-ses_child").is_some());
        assert!(runtime.find("transcript").is_some());
        assert!(runtime.find("reload").is_some());
    }

    #[test]
    fn selecting_a_subagent_uses_its_own_transcript() {
        let mut state = fixture();
        state.select("ses_child");
        // The fixture returns the same detail for every id, but the selection
        // follows the click and the key carries the child's id.
        assert_eq!(state.selected.as_deref(), Some("ses_child"));
        assert_eq!(state.blocks.len(), 3);
    }

    #[test]
    fn renders_interactive_block_widgets() {
        let mut state = fixture();
        state.blocks = vec![
            Block::Tool {
                id: "c1".into(),
                name: "shell".into(),
                arguments: serde_json::json!({"command": "ls"}),
                status: Status::Done,
                output: Some("ok".into()),
                duration_ms: Some(12),
            },
            Block::Progress {
                id: "p1".into(),
                label: "Review".into(),
                steps: vec![ui_blocks::Step {
                    label: "read".into(),
                    status: Status::Done,
                }],
                current: 1,
                total: 2,
            },
            Block::Actions {
                id: "a1".into(),
                prompt: "Continue?".into(),
                options: vec![ui_blocks::Action {
                    id: "yes".into(),
                    label: "Yes".into(),
                    value: "yes".into(),
                    style: ActionStyle::Primary,
                    url: None,
                }],
            },
            Block::Subagent {
                session_id: "ses_kid".into(),
                agent: "build".into(),
                description: "inspect".into(),
                status: Status::Running,
                depth: 1,
            },
            Block::Applet {
                id: "app".into(),
                title: "Explorer".into(),
                src: "https://example.test/app".into(),
                height: None,
                fallback: None,
            },
        ];
        let env = Env {
            system_dark: true,
            scale: 2.0,
        };
        let mut runtime = Runtime::new(state, view, (1100.0, 760.0), env);
        runtime.frame(0.0);
        let keys: Vec<String> = runtime
            .elements()
            .into_iter()
            .filter_map(|element| element.key)
            .collect();
        for key in [
            "block-tool-0/toggle",
            "block-progress-1/fill",
            "block-actions-2/action-yes",
            "block-subagent-3/open",
            "block-applet-4/open",
        ] {
            assert!(
                keys.iter().any(|candidate| candidate == key),
                "missing element {key}"
            );
        }
    }

    #[test]
    fn build_rows_indents_children_and_orders_roots() {
        let rows = build_rows(&[
            SessionSummary {
                id: "old".into(),
                title: "old".into(),
                agent: String::new(),
                parent_id: None,
                updated_at: 1,
            },
            SessionSummary {
                id: "new".into(),
                title: "new".into(),
                agent: String::new(),
                parent_id: None,
                updated_at: 2,
            },
            SessionSummary {
                id: "kid".into(),
                title: "kid".into(),
                agent: String::new(),
                parent_id: Some("new".into()),
                updated_at: 3,
            },
        ]);
        let ids: Vec<(&str, usize)> = rows
            .iter()
            .map(|row| (row.id.as_str(), row.depth))
            .collect();
        assert_eq!(ids, vec![("new", 0), ("kid", 1), ("old", 0)]);
    }
}
