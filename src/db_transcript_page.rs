//! Keyset pages contain complete user turns, with one optional pre-user prefix.
use crate::db::{MessageRow, Store, READABLE_SQL};
use crate::transcript_projection::{Limited, PageAccumulator, TranscriptPage, MAX_WIRE};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashSet;

const MAX_ROWS: usize = 1024;
// Bounds ciphertext reads before decryption/typed projection, including hidden fields.
const MAX_RAW: usize = 2 * MAX_WIRE;
const META: &str = "SELECT id, role='user',
    octet_length(content) + octet_length(role) + coalesce(octet_length(tool_calls),0)
    + coalesce(octet_length(tool_call_id),0) + coalesce(octet_length(name),0)
    + coalesce(octet_length(metadata),0) + coalesce(octet_length(model),0)
    + coalesce(octet_length(usage),0)
    FROM messages WHERE session_id=?1 AND id<=?2 AND role<>'assistant_draft'
    ORDER BY id DESC LIMIT ?3";
const LOAD: &str = "SELECT id, role, content, tool_calls, tool_call_id, name, metadata,
    created_at, model, usage, tool_ok FROM messages WHERE session_id=?1 AND id=?2";

#[derive(Clone, Copy)]
pub(crate) struct TranscriptPageRequest {
    limit: usize,
    before: Option<i64>,
}

impl TranscriptPageRequest {
    pub(crate) fn new(limit: usize, before: Option<i64>) -> Option<Self> {
        ((1..=100).contains(&limit) && before.is_none_or(|id| id > 0))
            .then_some(Self { limit, before })
    }
}

#[derive(Debug)]
pub(crate) enum TranscriptPageError {
    Hidden,
    InvalidParameters,
    TurnTooLarge,
    ReadFailed,
}

fn internal(_: impl std::fmt::Display) -> TranscriptPageError {
    TranscriptPageError::ReadFailed
}
struct Meta {
    id: i64,
    user: bool,
    bytes: usize,
}
impl Store {
    pub(crate) fn transcript_page(
        &self,
        id: &str,
        viewer: &str,
        public: bool,
        grants: bool,
        request: Option<TranscriptPageRequest>,
    ) -> Result<TranscriptPage, TranscriptPageError> {
        // Authorization, boundary validation and row reads share the same database snapshot.
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(internal)?;
        let sql=format!("{READABLE_SQL} SELECT username FROM sessions WHERE id=?4 AND id IN (SELECT id FROM visible)");
        let owner: String = tx
            .query_row(&sql, params![viewer, public, grants, id], |r| r.get(0))
            .optional()
            .map_err(internal)?
            .ok_or(TranscriptPageError::Hidden)?;
        // A malformed wire query is represented as None by the caller, but
        // only resolved after authorization in this same snapshot.
        let TranscriptPageRequest { limit, before } =
            request.ok_or(TranscriptPageError::InvalidParameters)?;
        if let Some(cursor) = before {
            let valid:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM messages WHERE session_id=?1 AND id=?2 AND role='user')",params![id,cursor],|r|r.get(0)).map_err(internal)?;
            if !valid {
                return Err(TranscriptPageError::InvalidParameters);
            }
        }
        let mut stmt = tx.prepare(META).map_err(internal)?;
        let meta = stmt
            .query_map(
                params![
                    id,
                    before.map_or(i64::MAX, |x| x - 1),
                    (MAX_ROWS + 1) as i64
                ],
                |row| {
                    Ok(Meta {
                        id: row.get(0)?,
                        user: row.get(1)?,
                        bytes: row.get::<_, i64>(2)?.min((MAX_RAW + 1) as i64) as usize,
                    })
                },
            )
            .map_err(internal)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(internal)?;
        let mut p = PageAccumulator::default();
        let mut raw_bytes = 0;
        for g in meta.split_inclusive(|r| r.user) {
            let first = g.last().expect("nonempty group");
            let more = first.id != meta.last().unwrap().id;
            if p.group_count() == limit {
                return Ok(p.finish(true));
            }
            raw_bytes += g.iter().map(|r| r.bytes).sum::<usize>();
            if p.row_count() + g.len() > MAX_ROWS || raw_bytes > MAX_RAW {
                if p.group_count() == 0 {
                    return Err(TranscriptPageError::TurnTooLarge);
                }
                return Ok(p.finish(true));
            }
            let Some(group) = self.project_group(&tx, id, &owner, viewer, g)? else {
                if p.group_count() == 0 {
                    return Err(TranscriptPageError::TurnTooLarge);
                }
                return Ok(p.finish(true));
            };
            if !p.can_push(group.len(), first.id, more) {
                if p.group_count() == 0 {
                    return Err(TranscriptPageError::TurnTooLarge);
                }
                return Ok(p.finish(true));
            }
            p.push(group, g.len(), first.id);
        }
        Ok(p.finish(false))
    }
    fn project_group(
        &self,
        conn: &Connection,
        id: &str,
        owner: &str,
        viewer: &str,
        group: &[Meta],
    ) -> Result<Option<Vec<u8>>, TranscriptPageError> {
        let mut rows = Vec::with_capacity(group.len());
        let mut stmt = conn.prepare_cached(LOAD).map_err(internal)?;
        for m in group.iter().rev() {
            let raw: MessageRow = stmt
                .query_row(params![id, m.id], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                        r.get(10)?,
                    ))
                })
                .map_err(internal)?;
            rows.push(self.decode_message_row(owner, raw).map_err(internal)?)
        }
        if owner != viewer {
            // Legacy tool results can omit their name. If the matching call is outside
            // this turn, do not guess whether its payload is shareable.
            let known: HashSet<_> = rows
                .iter()
                .filter_map(|m| m.tool_calls.as_ref())
                .flatten()
                .map(|c| c.id.clone())
                .collect();
            for row in &mut rows {
                if row.role == "tool"
                    && match row.tool_call_id.as_ref() {
                        Some(id) => !known.contains(id),
                        None => row.name.is_none(),
                    }
                {
                    row.content = "[Private capability operation]".to_owned();
                    row.metadata = None;
                    row.blocks = crate::db::derive_blocks(
                        &row.role,
                        &row.content,
                        row.tool_calls.as_deref(),
                        row.tool_call_id.as_deref(),
                        row.name.as_deref(),
                    );
                }
            }
            crate::runtime_capability_privacy::redact_private_capability_messages(&mut rows);
            for row in &mut rows {
                if let Some(value) = row.metadata.as_mut() {
                    crate::transcript_privacy::redact_non_owner_metadata(value)
                }
            }
        }
        let mut bytes = Limited(Vec::new());
        for (i, row) in rows.iter().enumerate() {
            if i > 0 {
                if bytes.0.len() == MAX_WIRE {
                    return Ok(None);
                }
                bytes.0.push(b',')
            }
            if let Err(e) = serde_json::to_writer(&mut bytes, row) {
                if e.is_io() {
                    return Ok(None);
                }
                return Err(internal(e));
            }
        }
        Ok(Some(bytes.0))
    }
}
