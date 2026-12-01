//! Small, deterministic unified-style line diff for document revisions.
//!
//! No external crate and no wall-clock or locale input: the same two strings
//! always produce the same text. Clients can show the result next to a document
//! block; the server never interprets it.

/// Lines of unchanged context on either side of a change.
pub const CONTEXT: usize = 3;
/// Above this many cell comparisons fall back to a prefix/suffix diff so a
/// huge pasted document cannot allocate a quadratic table.
const MAX_CELLS: usize = 1_000_000;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Op<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

fn operations<'a>(old: &'a [&'a str], new: &'a [&'a str]) -> Vec<Op<'a>> {
    let (n, m) = (old.len(), new.len());
    let mut prefix = 0;
    while prefix < n && prefix < m && old[prefix] == new[prefix] {
        prefix += 1;
    }
    let mut suffix = 0;
    while suffix < n - prefix && suffix < m - prefix && old[n - 1 - suffix] == new[m - 1 - suffix] {
        suffix += 1;
    }
    let mut ops = Vec::new();
    ops.extend(old[..prefix].iter().copied().map(Op::Equal));
    if (n - prefix).saturating_mul(m - prefix) > MAX_CELLS {
        // Deterministic coarse fallback: replace the whole differing middle.
        ops.extend(old[prefix..n - suffix].iter().copied().map(Op::Delete));
        ops.extend(new[prefix..m - suffix].iter().copied().map(Op::Insert));
    } else {
        ops.extend(edit_script(
            &old[prefix..n - suffix],
            &new[prefix..m - suffix],
        ));
    }
    ops.extend(old[n - suffix..].iter().copied().map(Op::Equal));
    ops
}

fn edit_script<'a>(old: &'a [&'a str], new: &'a [&'a str]) -> Vec<Op<'a>> {
    let (n, m) = (old.len(), new.len());
    let width = m + 1;
    let mut table = vec![0u32; (n + 1) * width];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            table[i * width + j] = if old[i] == new[j] {
                table[(i + 1) * width + j + 1] + 1
            } else {
                table[(i + 1) * width + j].max(table[i * width + j + 1])
            };
        }
    }
    let mut ops = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if old[i] == new[j] {
            ops.push(Op::Equal(old[i]));
            i += 1;
            j += 1;
        } else if table[(i + 1) * width + j] >= table[i * width + j + 1] {
            ops.push(Op::Delete(old[i]));
            i += 1;
        } else {
            ops.push(Op::Insert(new[j]));
            j += 1;
        }
    }
    while i < n {
        ops.push(Op::Delete(old[i]));
        i += 1;
    }
    while j < m {
        ops.push(Op::Insert(new[j]));
        j += 1;
    }
    ops
}

/// Render a readable diff. Each hunk carries up to [`CONTEXT`] unchanged lines
/// around its changes and a `@@ -old +new @@` header. Identical input yields
/// an empty string.
pub fn line_diff(old: &str, new: &str) -> String {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let ops = operations(&old_lines, &new_lines);
    if ops.iter().all(|op| matches!(op, Op::Equal(_))) {
        return String::new();
    }

    // Hunk ranges are inclusive op indices, expanded by context and merged.
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (index, op) in ops.iter().enumerate() {
        if matches!(op, Op::Equal(_)) {
            continue;
        }
        let start = index.saturating_sub(CONTEXT);
        let end = (index + CONTEXT + 1).min(ops.len());
        if let Some(last) = ranges.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        ranges.push((start, end));
    }

    let mut out = String::new();
    for (start, end) in ranges {
        let old_before = ops[..start]
            .iter()
            .filter(|op| !matches!(op, Op::Insert(_)))
            .count();
        let new_before = ops[..start]
            .iter()
            .filter(|op| !matches!(op, Op::Delete(_)))
            .count();
        let old_count = ops[start..end]
            .iter()
            .filter(|op| !matches!(op, Op::Insert(_)))
            .count();
        let new_count = ops[start..end]
            .iter()
            .filter(|op| !matches!(op, Op::Delete(_)))
            .count();
        let old_start = if old_count == 0 {
            old_before
        } else {
            old_before + 1
        };
        let new_start = if new_count == 0 {
            new_before
        } else {
            new_before + 1
        };
        out.push_str(&format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@\n"
        ));
        for op in &ops[start..end] {
            let (marker, line) = match op {
                Op::Equal(line) => (' ', *line),
                Op::Delete(line) => ('-', *line),
                Op::Insert(line) => ('+', *line),
            };
            out.push(marker);
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_text_has_no_diff() {
        assert_eq!(line_diff("a\nb\n", "a\nb\n"), "");
    }
}
