//! The one Rune view used by desktop and web, plus its polling app spec.

use rune::tok::{self, type_};
use rune::{AppSpec, Cx, El, ScrollSpec, Tx, col, el, row, text};

use crate::blocks::render_block;
use crate::model::truncate;
use crate::state::State;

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
