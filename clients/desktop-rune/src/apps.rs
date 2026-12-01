//! Milestone-2 widgets in the shared Rune view: document cards and the
//! version/hash badge of a vetted applet bundle. The Rune canvas has no DOM:
//! applets stay external link cards, the sandboxed iframe lives in ui.html.

use rune::tok::{self, type_};
use rune::{col, el, row, text, El};

use ui_blocks::apps::{valid_sha256, valid_version};
use ui_blocks::diff::line_diff;
use ui_blocks::Block;

use crate::model::truncate;
use crate::state::State;

/// Short, non-secret bundle badge. The src is deliberately excluded: it can
/// carry a token and is already shown by the link card itself.
pub(crate) fn applet_badge(version: Option<&str>, sha256: Option<&str>) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(version) = version.filter(|value| valid_version(value)) {
        // Versions from the allowlist often already carry a leading `v`.
        parts.push(if version.starts_with('v') || version.starts_with('V') {
            version.to_string()
        } else {
            format!("v{version}")
        });
    }
    if let Some(sha256) = sha256.filter(|value| valid_sha256(value)) {
        parts.push(format!("sha256:{}…", &sha256[..12]));
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

/// The exact ordinary user message sent by an accept/reject click.
pub(crate) fn document_message(id: &str, revision: u32, accept: bool) -> String {
    format!(
        "document:{id} {} r{revision}",
        if accept { "accept" } else { "reject" }
    )
}

/// Newest earlier revision of the same document in this transcript, if any.
fn previous_revision(state: &State, id: &str, revision: u32) -> Option<String> {
    state
        .blocks
        .iter()
        .filter_map(|block| match block {
            Block::Document {
                id: other,
                revision: other_revision,
                content,
                ..
            } if other == id && *other_revision < revision => Some((*other_revision, content)),
            _ => None,
        })
        .max_by_key(|(other_revision, _)| *other_revision)
        .map(|(_, content)| content.clone())
}

/// A document revision card with a stable `document:<id>` key. A Diff button
/// compares it to the previous revision using the shared `line_diff` helper;
/// accept/reject use `State::act`, i.e. the normal message path.
pub(crate) fn render_document(
    state: &State,
    id: &str,
    title: &str,
    revision: u32,
    content: &str,
    t: &tok::Theme,
) -> El {
    let key = format!("document:{id}");
    let accent = tok::accent(0, true);
    let preview = content.replace('\n', " ").replace('\r', " ");
    let mut card = col()
        .key(&key)
        .w_full()
        .padding(10.0)
        .gap(6.0)
        .radius(8.0)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(
            text(format!("▤ {title} · r{revision}"))
                .font(type_::LABEL)
                .color(t.text),
        )
        .child(
            text(truncate(&preview, 300))
                .font(type_::SECTION)
                .color(t.text_secondary)
                .w_full(),
        );

    let diff_key = format!("{key}/diff");
    if let Some(previous) = previous_revision(state, id, revision) {
        let open = state.expanded.contains(&diff_key);
        let toggle = diff_key.clone();
        card = card.child(
            el().key(&diff_key)
                .role("button")
                .padding(4.0)
                .radius(4.0)
                .fill(t.control_off)
                .on_press(move |state: &mut State| state.toggle(&toggle))
                .child(
                    text(if open { "Hide diff" } else { "Show diff" })
                        .font(type_::SECTION)
                        .color(t.text),
                ),
        );
        if open {
            card = card.child(
                text(truncate(&line_diff(&previous, content), 2000))
                    .font(type_::SECTION.mono())
                    .color(t.text)
                    .w_full(),
            );
        }
    }

    let accept_id = id.to_string();
    let reject_id = id.to_string();
    card.child(
        row()
            .key(format!("{key}/actions"))
            .w_full()
            .gap(6.0)
            .child(
                el().key(format!("{key}/accept"))
                    .role("button")
                    .padding(5.0)
                    .radius(5.0)
                    .fill(accent)
                    .on_press(move |state: &mut State| {
                        state.act(&document_message(&accept_id, revision, true))
                    })
                    .child(text("Accept").font(type_::LABEL).color(t.bg)),
            )
            .child(
                el().key(format!("{key}/reject"))
                    .role("button")
                    .padding(5.0)
                    .radius(5.0)
                    .fill(t.control_off)
                    .on_press(move |state: &mut State| {
                        state.act(&document_message(&reject_id, revision, false))
                    })
                    .child(
                        text("Reject")
                            .font(type_::LABEL)
                            .color(rune::oklch(0.72, 0.16, 25.0)),
                    ),
            ),
    )
}
