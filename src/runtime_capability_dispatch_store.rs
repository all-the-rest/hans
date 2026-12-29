//! One owner/session read for final dispatch while a negotiated transport
//! is locked. No config locks, sandbox launch, or network work.
use crate::db::Store;
use crate::runtime_capability::SessionCapabilityState;
use rusqlite::{params, OptionalExtension};

pub(crate) struct DispatchState {
    pub selection: SessionCapabilityState,
    pub agent: String,
    pub mcp_servers: Option<Vec<String>>,
}

impl Store {
    pub(crate) fn check_runtime_dispatch_state(
        &self,
        id: &str,
        owner: &str,
        check: impl FnOnce(&DispatchState) -> bool,
    ) -> Result<bool, String> {
        let conn = self.lock();
        let Some(selection) =
            crate::capability_store::read_selection_on(&conn, self.crypto(), owner, id)?
        else {
            return Ok(false);
        };
        let row: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT agent,mcp_servers FROM sessions WHERE id=?1 AND username=?2",
                params![id, owner],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((agent, stored)) = row else {
            return Ok(false);
        };
        let mcp_servers = stored
            .map(|raw| serde_json::from_str::<Vec<String>>(&raw))
            .transpose()
            .map_err(|_| "invalid session MCP cap".to_string())?;
        // Keep the session mutex through the cheap role check so a
        // concurrent selection/cap mutation cannot split that observation.
        Ok(check(&DispatchState {
            selection,
            agent,
            mcp_servers,
        }))
    }
}
