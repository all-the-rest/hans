//! Transcript query syntax and HTTP status mapping. The storage layer accepts a
//! typed request, including an invalid-parameter marker, to preserve hidden-404
//! precedence inside the authorization/read snapshot.
use crate::db::{Store, TranscriptPageError, TranscriptPageRequest};
use crate::http_io::HttpError;

fn parse(query: &str) -> Option<TranscriptPageRequest> {
    let (mut limit, mut before) = (None, None);
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, v) = pair.split_once('=')?;
        if !v.bytes().all(|b| b.is_ascii_digit()) || v.starts_with('0') {
            return None;
        }
        match key {
            "limit" if limit.is_none() => limit = Some(v.parse().ok()?),
            "before" if before.is_none() => before = Some(v.parse().ok()?),
            _ => return None,
        }
    }
    TranscriptPageRequest::new(limit.unwrap_or(50), before)
}

pub(crate) fn page_body(
    store: &Store,
    id: &str,
    viewer: &str,
    public: bool,
    grants: bool,
    query: &str,
) -> Result<Vec<u8>, HttpError> {
    store
        .transcript_page(id, viewer, public, grants, parse(query))
        .map(|page| page.into_json())
        .map_err(|error| match error {
            TranscriptPageError::Hidden => HttpError::new(404, "Not found"),
            TranscriptPageError::InvalidParameters => {
                HttpError::new(400, "Invalid transcript page parameters")
            }
            TranscriptPageError::TurnTooLarge => {
                HttpError::new(413, "Transcript turn exceeds page limits")
            }
            TranscriptPageError::ReadFailed => HttpError::new(500, "Transcript read failed"),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tear_pbt::prelude::*;

    #[tear_pbt::test]
    fn transcript_query_keeps_decimal_bounds_and_rejects_duplicate_keys() {
        property(
            (gens::u32_range(0..=110), gens::u32_range(0..=4)),
            |cx, (number, form)| {
                cx.collect("transcript-query");
                let query = match form {
                    0 => format!("limit={number}"),
                    1 => format!("before={number}"),
                    2 => format!("limit=1&limit={number}"),
                    3 => format!("before=0{number}"),
                    _ => format!("unknown={number}"),
                };
                let expected = match form {
                    0 => (1..=100).contains(&number),
                    1 => number > 0,
                    _ => false,
                };
                prop_assert_eq!(parse(&query).is_some(), expected);
            },
        )
        .check();
    }
}
