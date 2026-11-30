//! Deterministic API fixture shared by the state and view tests.

use std::cell::RefCell;
use std::rc::Rc;

use crate::{ApiUpdate, HansApi, Message, SessionDetail, SessionSummary, State, UpdateQueue};

/// A deterministic API: all requests are answered on `take()`. It proves
/// the shared state's request/apply cycle without a server or a network.
pub(crate) struct FixtureApi {
    queue: UpdateQueue,
    sessions: Vec<SessionSummary>,
    detail: SessionDetail,
    pub(crate) sent: RefCell<Vec<(String, String)>>,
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

    fn send(&self, session_id: &str, content: &str) {
        self.sent
            .borrow_mut()
            .push((session_id.to_string(), content.to_string()));
    }
}

pub(crate) fn fixture_api() -> Rc<FixtureApi> {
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
        sent: RefCell::new(Vec::new()),
    })
}

pub(crate) fn fixture() -> State {
    let mut state = State::new(Some(fixture_api()));
    state.reload();
    assert!(
        state.status.contains("1 sessions · 1 subagents"),
        "status={:?}",
        state.status
    );
    state
}
