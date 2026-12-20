//! Operator-global MCP policy handover (issue #131, H2).
//!
//! `mcp_tool_servers`/`mcp_tools` are not tenant data: they describe the
//! operator's MCP servers and are sealed to `operator_owner()` (the first
//! enabled admin). Deleting an account that owns any of them must neither
//! destroy nor strand them - also when that account was disabled or demoted
//! first and therefore is no longer the *current* operator owner. This module
//! re-seals every row actually owned by the departing name to the successor:
//! ciphertexts are decrypted with the old owner AAD and re-encrypted with the
//! new one in one immediate transaction. A decrypt failure aborts the whole
//! handover before any row changes, and the caller performs it before the
//! destructive user wipe.
//!
//! The returned [`Handover`] records exactly which rows moved. A failed config
//! write rolls back only those rows: the successor's own policy rows are never
//! re-sealed to an unrelated account.

use crate::db::Store;
use rusqlite::{params, OptionalExtension, TransactionBehavior};

/// The rows one handover moved, for an exact rollback.
#[derive(Default)]
pub struct Handover {
    from: String,
    to: String,
    tools: Vec<(String, String)>,
    servers: Vec<String>,
}

impl Handover {
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty() && self.servers.is_empty()
    }

    /// Re-seal one tool row from the successor back to the departing owner,
    /// guarded by the current owner so a row that moved again stays put.
    fn restore_tool(
        &self,
        transaction: &rusqlite::Transaction<'_>,
        crypto: &crate::crypto::Crypto,
        server: &str,
        tool: &str,
        live: &str,
        approved: &str,
    ) -> Result<(), String> {
        let reseal = |sealed: &str| -> Result<String, String> {
            if sealed.is_empty() {
                return Ok(String::new());
            }
            let plain = crypto.decrypt(&self.to, sealed)?;
            crypto.encrypt(&self.from, &plain)
        };
        let live = reseal(live)?;
        let approved = reseal(approved)?;
        transaction
            .execute(
                "UPDATE mcp_tools SET owner = ?1, sealed_live = ?2, sealed_approved = ?3
                  WHERE server = ?4 AND tool = ?5 AND owner = ?6",
                params![self.from, live, approved, server, tool, self.to],
            )
            .map_err(|error| error.to_string())?;
        Ok(())
    }
}

pub fn handover_operator_rows(
    store: &Store,
    old_owner: &str,
    new_owner: &str,
) -> Result<Handover, String> {
    let mut moved = Handover {
        from: old_owner.to_string(),
        to: new_owner.to_string(),
        ..Handover::default()
    };
    if old_owner == new_owner || new_owner.is_empty() {
        return Ok(moved);
    }
    let mut conn = store.connection();
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| error.to_string())?;
    let rows: Vec<(String, String, String, String)> = {
        let mut statement = transaction
            .prepare(
                "SELECT server, tool, sealed_live, sealed_approved
                   FROM mcp_tools WHERE owner = ?1",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![old_owner], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .map_err(|error| error.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?
    };
    let crypto = store.crypto();
    for (server, tool, live, approved) in rows {
        let reseal = |sealed: &str| -> Result<String, String> {
            if sealed.is_empty() {
                return Ok(String::new());
            }
            let plain = crypto.decrypt(old_owner, sealed)?;
            crypto.encrypt(new_owner, &plain)
        };
        let live = reseal(&live)?;
        let approved = reseal(&approved)?;
        let changed = transaction
            .execute(
                "UPDATE mcp_tools SET owner = ?1, sealed_live = ?2, sealed_approved = ?3
                  WHERE server = ?4 AND tool = ?5 AND owner = ?6",
                params![new_owner, live, approved, server, tool, old_owner],
            )
            .map_err(|error| error.to_string())?;
        if changed > 0 {
            moved.tools.push((server, tool));
        }
    }
    let servers: Vec<String> = {
        let mut statement = transaction
            .prepare("SELECT server FROM mcp_tool_servers WHERE owner = ?1")
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![old_owner], |row| row.get::<_, String>(0))
            .map_err(|error| error.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?
    };
    for server in servers {
        let changed = transaction
            .execute(
                "UPDATE mcp_tool_servers SET owner = ?1 WHERE server = ?2 AND owner = ?3",
                params![new_owner, server, old_owner],
            )
            .map_err(|error| error.to_string())?;
        if changed > 0 {
            moved.servers.push(server);
        }
    }
    transaction.commit().map_err(|error| error.to_string())?;
    Ok(moved)
}

/// Undo exactly the rows recorded by [`handover_operator_rows`]: each row is
/// moved from the successor back to the departing owner only while it is
/// still owned by the successor. Rows that already belonged to the successor
/// are not part of the record and stay untouched.
pub fn rollback_operator_handover(store: &Store, moved: &Handover) -> Result<(), String> {
    if moved.is_empty() {
        return Ok(());
    }
    let mut conn = store.connection();
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| error.to_string())?;
    let crypto = store.crypto();
    for (server, tool) in &moved.tools {
        // Tools of a transferred server are handled below together with every
        // row discovered after the handover.
        if moved.servers.iter().any(|candidate| candidate == server) {
            continue;
        }
        let row: Option<(String, String)> = transaction
            .query_row(
                "SELECT sealed_live, sealed_approved FROM mcp_tools
                  WHERE server = ?1 AND tool = ?2 AND owner = ?3",
                params![server, tool, moved.to],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        if let Some((live, approved)) = row {
            moved.restore_tool(&transaction, crypto, server, tool, &live, &approved)?;
        }
    }
    for server in &moved.servers {
        // A concurrent tools/list sync between handover and rollback inserts
        // rows sealed to the successor. Restore every current tool of this
        // server, not only the recorded ones, so the server owner and its tool
        // owners can never diverge.
        let rows: Vec<(String, String, String)> = {
            let mut statement = transaction
                .prepare(
                    "SELECT tool, sealed_live, sealed_approved FROM mcp_tools
                      WHERE server = ?1 AND owner = ?2",
                )
                .map_err(|error| error.to_string())?;
            let rows = statement
                .query_map(params![server, moved.to], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .map_err(|error| error.to_string())?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())?
        };
        for (tool, live, approved) in rows {
            moved.restore_tool(&transaction, crypto, server, &tool, &live, &approved)?;
        }
        transaction
            .execute(
                "UPDATE mcp_tool_servers SET owner = ?1 WHERE server = ?2 AND owner = ?3",
                params![moved.from, server, moved.to],
            )
            .map_err(|error| error.to_string())?;
    }
    transaction.commit().map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Crypto;

    fn fixture(name: &str, seed: u8) -> (Store, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "hans-operator-handover-{name}-{}-{}",
            std::process::id(),
            crate::db::random_id("t")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        (
            Store::open_with_crypto(&dir.join("hans.db"), Crypto::new([seed; 32])).unwrap(),
            dir,
        )
    }

    fn insert(store: &Store, owner: &str, server: &str, tool: &str, live: &str) {
        let crypto = store.crypto();
        let sealed_live = crypto.encrypt(owner, live).unwrap();
        let sealed_approved = crypto.encrypt(owner, "{\"mode\":\"allow\"}").unwrap();
        let conn = store.lock();
        conn.execute(
            "INSERT INTO mcp_tool_servers (server, owner, updated_at) VALUES (?1, ?2, 1)",
            params![server, owner],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO mcp_tools (server, tool, owner, sealed_live, sealed_approved, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 1)",
            params![server, tool, owner, sealed_live, sealed_approved],
        )
        .unwrap();
    }

    #[test]
    fn operator_rows_are_resealed_to_the_successor() {
        let (store, dir) = fixture("reseal", 7);
        insert(&store, "alice", "files", "read", "{\"mode\":\"ask\"}");
        let moved = handover_operator_rows(&store, "alice", "bob").unwrap();
        assert!(!moved.is_empty());
        let crypto = store.crypto();
        let conn = store.lock();
        let (owner, sealed_live, sealed_approved): (String, String, String) = conn
            .query_row(
                "SELECT owner, sealed_live, sealed_approved FROM mcp_tools
                  WHERE server='files' AND tool='read'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(owner, "bob");
        assert_eq!(
            crypto.decrypt("bob", &sealed_live).unwrap(),
            "{\"mode\":\"ask\"}"
        );
        assert_eq!(
            crypto.decrypt("bob", &sealed_approved).unwrap(),
            "{\"mode\":\"allow\"}"
        );
        assert!(crypto.decrypt("alice", &sealed_live).is_err());
        let server_owner: String = conn
            .query_row(
                "SELECT owner FROM mcp_tool_servers WHERE server='files'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(server_owner, "bob");
        drop(conn);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rollback_restores_only_the_rows_that_moved() {
        let (store, dir) = fixture("rollback", 9);
        insert(&store, "alice", "files", "read", "{\"owner\":\"alice\"}");
        insert(&store, "bob", "other", "write", "{\"owner\":\"bob\"}");
        let moved = handover_operator_rows(&store, "alice", "bob").unwrap();
        // Bob now owns both his own row and the handed-over one.
        assert_eq!(moved.tools.len(), 1);
        assert_eq!(moved.servers.len(), 1);
        rollback_operator_handover(&store, &moved).unwrap();
        let crypto = store.crypto();
        let conn = store.lock();
        let owner_of = |server: &str, tool: &str| -> (String, String) {
            conn.query_row(
                "SELECT owner, sealed_live FROM mcp_tools WHERE server=?1 AND tool=?2",
                params![server, tool],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
        };
        let (owner, sealed) = owner_of("files", "read");
        assert_eq!(owner, "alice");
        assert_eq!(
            crypto.decrypt("alice", &sealed).unwrap(),
            "{\"owner\":\"alice\"}"
        );
        let (owner, sealed) = owner_of("other", "write");
        assert_eq!(owner, "bob", "the successor's own row must not move");
        assert_eq!(
            crypto.decrypt("bob", &sealed).unwrap(),
            "{\"owner\":\"bob\"}"
        );
        let server_owner = |server: &str| -> String {
            conn.query_row(
                "SELECT owner FROM mcp_tool_servers WHERE server=?1",
                params![server],
                |row| row.get(0),
            )
            .unwrap()
        };
        assert_eq!(server_owner("files"), "alice");
        assert_eq!(server_owner("other"), "bob");
        drop(conn);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rollback_restores_a_tool_discovered_after_the_handover() {
        let (store, dir) = fixture("discovered", 13);
        insert(&store, "alice", "files", "read", "{\"tool\":\"read\"}");
        let moved = handover_operator_rows(&store, "alice", "bob").unwrap();
        let crypto = store.crypto();
        // A concurrent `tools/list` sync inserts a new tool while the server
        // row is owned by the successor, after the handover record was taken.
        let sealed = crypto.encrypt("bob", "{\"tool\":\"new\"}").unwrap();
        store
            .lock()
            .execute(
                "INSERT INTO mcp_tools
                 (server, tool, owner, sealed_live, sealed_approved, updated_at)
                 VALUES ('files', 'new', 'bob', ?1, '', 1)",
                params![sealed],
            )
            .unwrap();
        rollback_operator_handover(&store, &moved).unwrap();
        let conn = store.lock();
        let server_owner: String = conn
            .query_row(
                "SELECT owner FROM mcp_tool_servers WHERE server='files'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(server_owner, "alice");
        let rows: Vec<(String, String, String)> = {
            let mut statement = conn
                .prepare("SELECT tool, owner, sealed_live FROM mcp_tools WHERE server='files' ORDER BY tool")
                .unwrap();
            let rows = statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .unwrap();
            rows.collect::<Result<Vec<_>, _>>().unwrap()
        };
        let pairs: Vec<(&str, &str)> = rows
            .iter()
            .map(|(tool, owner, _)| (tool.as_str(), owner.as_str()))
            .collect();
        assert_eq!(pairs, [("new", "alice"), ("read", "alice")]);
        for (tool, _, sealed) in rows {
            assert!(
                crypto.decrypt("alice", &sealed).is_ok(),
                "{tool} must be sealed to the restored owner"
            );
        }
        drop(conn);
        let _ = std::fs::remove_dir_all(dir);
    }
}
