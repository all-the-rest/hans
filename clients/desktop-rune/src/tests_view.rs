//! Headless element-tree checks for the shared Rune view.

use rune::{Env, Runtime};
use ui_blocks::{self, ActionStyle, Block, Status};

use crate::tests_fixture::fixture;
use crate::view;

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
fn renders_interactive_block_widgets() {
    let mut state = fixture();
    state.blocks = vec![
        Block::Text {
            text: "hello".into(),
            sources: Vec::new(),
            language: None,
        },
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
        Block::Question {
            id: "q1".into(),
            header: Some("Vorgehen".into()),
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
                    id: "web".into(),
                    label: "Web".into(),
                    value: None,
                    url: Some("https://example.test".into()),
                },
            ],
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
        "block-tool-1/toggle",
        "block-progress-2/fill",
        "block-actions-3/action-yes",
        "block-subagent-4/open",
        "block-question-q1/option-t",
        "block-question-q1/freeform",
        "block-question-q1/send",
        "block-applet-6/open",
    ] {
        assert!(
            keys.iter().any(|candidate| candidate == key),
            "missing element {key}"
        );
    }
}
