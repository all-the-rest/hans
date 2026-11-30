//! The `question` card: local radio/checkbox/freeform state and one send path.

use rune::tok::{self, type_};
use rune::{El, col, el, text};

use ui_blocks::Block;

use crate::model::truncate;
use crate::state::State;

/// Render one `question` block. Its controls are keyed by `Block::key()` so a
/// streamed replacement keeps the same local selection state.
pub(crate) fn render_question(state: &State, block: &Block, key: &str, t: &tok::Theme) -> El {
    let Block::Question {
        header,
        prompt,
        multiple,
        allow_freeform,
        options,
        ..
    } = block
    else {
        unreachable!("render_question called for a non-question block");
    };
    let accent = tok::accent(0, true);
    let mut card = col()
        .key(key)
        .w_full()
        .padding(10.0)
        .gap(6.0)
        .radius(8.0)
        .fill(t.card)
        .border(1.0, t.card_border);
    if let Some(header) = header {
        card = card.child(
            text(header.clone())
                .font(type_::SECTION)
                .color(t.text_secondary),
        );
    }
    card = card.child(text(prompt.clone()).font(type_::LABEL).color(t.text));
    for option in options {
        let option_key = format!("{key}/option-{}", option.id);
        if let Some(url) = option.url.clone() {
            card = card.child(
                el().key(&option_key)
                    .role("link")
                    .focusable(true)
                    .padding(5.0)
                    .radius(5.0)
                    .fill(t.control_off)
                    .href(url.clone())
                    .child(
                        text(format!("↗ {}", truncate(&option.label, 48)))
                            .font(type_::LABEL)
                            .color(accent),
                    ),
            );
            continue;
        }
        let Some(value) = option.value.clone().filter(|value| !value.is_empty()) else {
            continue;
        };
        let chosen = state
            .answers
            .get(key)
            .is_some_and(|values| values.contains(&value));
        let glyph = if *multiple {
            if chosen { "☑" } else { "☐" }
        } else if chosen {
            "◉"
        } else {
            "◯"
        };
        let toggle_key = key.to_string();
        let toggle_value = value.clone();
        let is_multiple = *multiple;
        card = card.child(
            el().key(&option_key)
                .role(if *multiple { "checkbox" } else { "radio" })
                .label(option.label.clone())
                .checked(chosen)
                .focusable(true)
                .padding(5.0)
                .radius(5.0)
                .fill(t.control_off)
                .on_press(move |state: &mut State| {
                    state.toggle_answer(&toggle_key, &toggle_value, is_multiple)
                })
                .child(
                    text(format!("{glyph} {}", truncate(&option.label, 48)))
                        .font(type_::LABEL)
                        .color(if chosen { accent } else { t.text }),
                ),
        );
    }
    if *allow_freeform {
        let edit = state.freeform.get(key).cloned().unwrap_or_default();
        let edit_key = key.to_string();
        card = card.child(
            rune::text_input(&edit, type_::LABEL)
                .key(format!("{key}/freeform"))
                .label("Free-form answer")
                .placeholder("Antwort…", t.text_secondary)
                .single_line()
                .w(280.0)
                .padding(6.0)
                .radius(5.0)
                .fill(t.control_off)
                .color(t.text)
                .on_edit(rune::edit_access(move |state: &mut State| {
                    state.freeform.entry(edit_key.clone()).or_default()
                })),
        );
    }
    let send_block = block.clone();
    let send_key = key.to_string();
    card.child(
        el().key(format!("{key}/send"))
            .role("button")
            .focusable(true)
            .padding(5.0)
            .radius(5.0)
            .fill(accent)
            .on_press(move |state: &mut State| state.answer_question(&send_key, &send_block))
            .child(text("Send answer").font(type_::LABEL).color(t.bg)),
    )
}
