//! Transport-agnostic UI state, shared unchanged by desktop and web.

use rune::TextEdit;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use ui_blocks::Block;

use crate::model::{ApiUpdate, HansApi, ServerProfile, SessionDetail, now_millis, truncate};
use crate::transcript::{Row, build_rows, to_blocks};

/// All UI state, shared unchanged between desktop and web.
pub struct State {
    pub(crate) api: Option<Rc<dyn HansApi>>,
    pub(crate) status: String,
    pub(crate) sessions: Vec<Row>,
    /// Saved servers; empty or one entry keeps the classic single-server flow.
    pub(crate) profiles: Vec<ServerProfile>,
    pub(crate) active_profile: Option<usize>,
    pub(crate) selected: Option<String>,
    pub(crate) detail: Option<SessionDetail>,
    pub(crate) blocks: Vec<Block>,
    /// Tool cards whose output is expanded, keyed by block id.
    pub(crate) expanded: HashSet<String>,
    /// Local `question` answers, keyed by `Block::key()`; no server widget state.
    pub(crate) answers: HashMap<String, Vec<String>>,
    /// App-owned freeform fields for question blocks, keyed by the same key.
    pub(crate) freeform: HashMap<String, TextEdit>,
    pub(crate) last_reload: f64,
    /// The id whose transcript is in flight / applied, to avoid duplicate
    /// requests while a drain processes several queued updates.
    pub(crate) requested_detail: Option<String>,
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
            answers: HashMap::new(),
            freeform: HashMap::new(),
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
        self.answers.clear();
        self.freeform.clear();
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

    /// Toggle one option of a question card. Values are kept in toggle order;
    /// the canonical answer helper puts them back into option order.
    pub fn toggle_answer(&mut self, key: &str, value: &str, multiple: bool) {
        let values = self.answers.entry(key.to_string()).or_default();
        if !multiple {
            values.clear();
            values.push(value.to_string());
            return;
        }
        if let Some(at) = values.iter().position(|candidate| candidate == value) {
            values.remove(at);
        } else {
            values.push(value.to_string());
        }
    }

    /// Serialize the local selection and send it through `HansApi::send`, the
    /// same path as `actions`. `key` is the question's stable `Block::key()`.
    pub fn answer_question(&mut self, key: &str, block: &Block) {
        let answer = {
            let selected = self.answers.get(key).cloned().unwrap_or_default();
            let freeform = self.freeform.get(key).map(|edit| edit.text.as_str());
            ui_blocks::question_answer(block, &selected, freeform)
        };
        match answer {
            Ok(values) => {
                let Block::Question { id, .. } = block else {
                    return;
                };
                self.act(&ui_blocks::question_message(id, &values));
            }
            Err(error) => self.status = format!("cannot answer: {error}"),
        }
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
                        let incoming = to_blocks(&detail);
                        // The 5-second poll re-fetches the same transcript. Only
                        // a real block change (or an explicit send/switch) may
                        // discard in-progress radio/checkbox/freeform state.
                        if incoming != self.blocks {
                            self.answers.clear();
                            self.freeform.clear();
                        }
                        self.blocks = incoming;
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
