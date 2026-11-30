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
use serde::Deserialize;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;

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
    pub tool_calls: Option<Vec<ToolCall>>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ToolCall {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub arguments: Value,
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

/// All UI state, shared unchanged between desktop and web.
pub struct State {
    api: Option<Rc<dyn HansApi>>,
    status: String,
    sessions: Vec<Row>,
    selected: Option<String>,
    detail: Option<SessionDetail>,
    lines: Vec<Line>,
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
            selected: None,
            detail: None,
            lines: Vec::new(),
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
                            self.lines.clear();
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
                        self.lines = to_lines(&detail);
                        self.detail = Some(detail);
                    }
                }
                ApiUpdate::Session(id, Err(error)) => {
                    if self.selected.as_deref() == Some(id.as_str()) {
                        self.status = format!("open failed: {error}");
                        self.lines = vec![Line {
                            kind: Kind::Error,
                            text: format!("cannot open {id}: {error}"),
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

    col()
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
        )
        .child(list)
        .child(
            el().key("reload")
                .w_full()
                .padding(6.0)
                .radius(6.0)
                .fill(t.control_off)
                .on_press(|state: &mut State| state.reload())
                .child(text("Reload").font(type_::LABEL).color(t.text)),
        )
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
    for line in &state.lines {
        transcript = transcript.child(
            text(line.text.clone())
                .font(type_::BODY)
                .color(kind_color(line.kind, t)),
        );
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
                        tool_calls: None,
                    },
                    Message {
                        role: "assistant".to_string(),
                        content: "world".to_string(),
                        name: None,
                        tool_calls: None,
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
        assert_eq!(state.lines.len(), 3);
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
