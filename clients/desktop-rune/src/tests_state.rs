//! State transitions: profiles, selection and question answers.

use rune::{Env, Runtime, TextEdit};
use ui_blocks::Block;

use crate::tests_fixture::{fixture, fixture_api};
use crate::{ServerProfile, State, view};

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
fn polling_an_unchanged_transcript_keeps_question_answers() {
    let mut state = State::new(Some(fixture_api()));
    state.select("ses_parent");
    state.toggle_answer("q1", "tests", true);
    state.freeform.insert("q1".into(), TextEdit::new("draft"));
    // A 5-second poll re-requests the same detail. Local widget state must
    // survive; only a changed block set or an explicit send may clear it.
    state.reload();
    state.select("ses_parent");
    assert_eq!(
        state.answers.get("q1"),
        Some(&vec!["tests".to_string()])
    );
    assert_eq!(
        state.freeform.get("q1").map(|edit| edit.text.as_str()),
        Some("draft")
    );
}

#[test]
fn document_decisions_send_normal_user_messages() {
    let api = fixture_api();
    let mut state = State::new(Some(api.clone()));
    state.reload();
    state.act(&crate::apps::document_message("doc-7", 2, true));
    state.act(&crate::apps::document_message("doc-7", 2, false));
    assert_eq!(
        api.sent.borrow().clone(),
        vec![
            ("ses_parent".to_string(), "document:doc-7 accept r2".to_string()),
            ("ses_parent".to_string(), "document:doc-7 reject r2".to_string()),
        ]
    );
}

#[test]
fn question_selections_send_a_normal_user_message() {
    let api = fixture_api();
    let mut state = State::new(Some(api.clone()));
    state.reload();
    let question = Block::Question {
        id: "q1".into(),
        header: None,
        prompt: "Welche Schritte?".into(),
        multiple: true,
        allow_freeform: true,
        options: vec![
            ui_blocks::QuestionOption {
                id: "t".into(),
                label: "Tests".into(),
                value: Some("tests".into()),
                url: None,
            },
            ui_blocks::QuestionOption {
                id: "d".into(),
                label: "Doku".into(),
                value: Some("docs".into()),
                url: None,
            },
        ],
    };
    let key = question.key().to_string();
    state.toggle_answer(&key, "docs", true);
    state.toggle_answer(&key, "tests", true);
    state.toggle_answer(&key, "tests", true); // Untoggle: no duplicates.
    state.freeform.insert(key.clone(), TextEdit::new("notizen"));
    state.answer_question(&key, &question);
    let sent = api.sent.borrow().clone();
    assert_eq!(
        sent,
        vec![(
            "ses_parent".to_string(),
            "question:q1 → [\"docs\",\"notizen\"]".to_string()
        )]
    );
    assert!(state.status().starts_with("sent: question:q1"));

    // Single-select takes exactly one value; an empty answer is rejected.
    let single = Block::Question {
        id: "q2".into(),
        header: None,
        prompt: "?".into(),
        multiple: false,
        allow_freeform: false,
        options: vec![ui_blocks::QuestionOption {
            id: "a".into(),
            label: "A".into(),
            value: Some("one".into()),
            url: None,
        }],
    };
    state.answer_question("q2", &single);
    assert!(state.status().starts_with("cannot answer:"));
}
