//! Bounded transcript projection shared by storage and the wire adapter.
//! Groups are already serialized, share-redacted complete turns; assembling a
//! page never re-serializes a turn or loads an unbounded transcript.

pub(crate) const MAX_WIRE: usize = 2 * 1024 * 1024;
const START: &[u8] = br#"{"messages":["#;
const MIDDLE: &[u8] = br#"],"nextBefore":"#;

pub(crate) struct TranscriptPage {
    groups: Vec<Vec<u8>>,
    cursor: Option<i64>,
}

impl TranscriptPage {
    pub(crate) fn into_json(self) -> Vec<u8> {
        let mut out = START.to_vec();
        for (i, g) in self.groups.into_iter().rev().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            out.extend(g);
        }
        out.extend(MIDDLE);
        if let Some(cursor) = self.cursor {
            out.extend(format!("\"{cursor}\"").bytes());
        } else {
            out.extend(b"null");
        }
        out.push(b'}');
        debug_assert!(out.len() <= MAX_WIRE);
        out
    }
}

#[derive(Default)]
pub(crate) struct PageAccumulator {
    groups: Vec<Vec<u8>>,
    bytes: usize,
    rows: usize,
    cursor: Option<i64>,
}

impl PageAccumulator {
    pub(crate) fn group_count(&self) -> usize {
        self.groups.len()
    }
    pub(crate) fn row_count(&self) -> usize {
        self.rows
    }
    pub(crate) fn can_push(&self, len: usize, first: i64, more: bool) -> bool {
        let delimiter = usize::from(!self.groups.is_empty());
        let cursor_len = if more { 2 + first.to_string().len() } else { 4 };
        START.len() + MIDDLE.len() + 1 + cursor_len + self.bytes + delimiter + len <= MAX_WIRE
    }
    pub(crate) fn push(&mut self, group: Vec<u8>, rows: usize, first: i64) {
        self.bytes += usize::from(!self.groups.is_empty()) + group.len();
        self.rows += rows;
        self.cursor = Some(first);
        self.groups.push(group);
    }
    pub(crate) fn finish(self, more: bool) -> TranscriptPage {
        TranscriptPage {
            groups: self.groups,
            cursor: self.cursor.filter(|_| more),
        }
    }
}

pub(crate) struct Limited(pub(crate) Vec<u8>);
impl std::io::Write for Limited {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.len() > MAX_WIRE - self.0.len() {
            return Err(std::io::Error::other("page byte budget"));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tear_pbt::prelude::*;

    #[tear_pbt::test]
    fn page_budget_matches_actual_json_length() {
        property(
            (
                gens::u32_range(1..=5000),
                gens::bool(),
                gens::u32_range(0..=2),
            ),
            |cx, (cursor, more, offset)| {
                cx.collect("transcript-wire-budget");
                let mut page = PageAccumulator::default();
                // Construct a complete JSON string row at the exact remaining wire
                // edge, including the cursor's quotes and decimal width.
                let cursor_len = if more {
                    2 + cursor.to_string().len()
                } else {
                    4
                };
                let allowed = MAX_WIRE - START.len() - MIDDLE.len() - 1 - cursor_len;
                let row_len = allowed - 1 + offset as usize;
                prop_assert_eq!(
                    page.can_push(row_len, cursor as i64, more),
                    row_len <= allowed
                );
                if row_len <= allowed {
                    let mut row = vec![b'x'; row_len];
                    row[0] = b'"';
                    row[row_len - 1] = b'"';
                    page.push(row, 1, cursor as i64);
                    let body = page.finish(more).into_json();
                    prop_assert_eq!(body.len(), MAX_WIRE - allowed + row_len);
                }
            },
        )
        .check();
    }
}
