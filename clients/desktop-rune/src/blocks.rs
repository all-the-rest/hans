//! Canonical blocks as native Rune cards. Every control has a stable key.

use rune::tok::{self, type_};
use rune::{Color, El, Tx, col, el, row, text};
use ui_blocks::{ActionStyle, Block, Status};

use crate::apps::{applet_badge, render_document};
use crate::model::truncate;
use crate::question;
use crate::state::State;
use crate::transcript::Kind;

pub(crate) fn render_block(state: &State, block: &Block, index: usize, t: &tok::Theme) -> El {
    let kind = match block {
        Block::Text { .. } => "text",
        Block::Tool { .. } => "tool",
        Block::Subagent { .. } => "subagent",
        Block::Progress { .. } => "progress",
        Block::Actions { .. } => "actions",
        Block::Question { .. } => "question",
        Block::Applet { .. } => "applet",
        Block::Document { .. } => "document",
    };
    // Question controls carry the block's stable id; streamed frames replace
    // the same local selection state instead of creating a fresh card.
    let key = match block {
        Block::Question { .. } => format!("block-question-{}", block.key()),
        _ => format!("block-{kind}-{index}"),
    };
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
        Block::Question { .. } => question::render_question(state, block, &key, t),
        Block::Applet {
            id: _,
            title,
            src,
            version,
            sha256,
            ..
        } => {
            let mut card = col()
                .key(&key)
                .w_full()
                .padding(10.0)
                .gap(6.0)
                .radius(8.0)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(text(format!("▣ {title}")).font(type_::LABEL).color(t.text));
            // Pinned bundles carry a short, non-secret badge. Rune has no DOM:
            // this stays an external link card, never an embedded frame.
            if let Some(badge) = applet_badge(version.as_deref(), sha256.as_deref()) {
                card = card.child(
                    el().key(format!("{key}/badge")).child(
                        text(badge)
                            .font(type_::SECTION.mono())
                            .color(rune::oklch(0.72, 0.14, 150.0)),
                    ),
                );
            }
            card.child(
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
            )
        }
        Block::Document {
            id,
            title,
            revision,
            content,
        } => render_document(state, id, title, *revision, content, t),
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

fn kind_color(kind: Kind, t: &tok::Theme) -> Color {
    match kind {
        Kind::User => tok::accent(0, true),
        Kind::Assistant => t.text,
        Kind::Tool => t.text_secondary,
        Kind::Error => rune::oklch(0.72, 0.16, 25.0),
        Kind::Note => rune::oklch(0.76, 0.1, 300.0),
    }
}
