//! Operator-global MCP policy handover (issue #131, H2).
//!
//! `mcp_tool_servers`/`mcp_tools` are not tenant data: they describe the
//! operator's MCP servers and are sealed to `operator_owner()` (the first
//! enabled admin). Deleting that admin must neither destroy nor strand them.
//! This module re-seals every row from the departing owner to the successor:
//! ciphertexts are decrypted with the old owner AAD and re-encrypted with the
//! new one in one immediate transaction. A decrypt failure aborts the whole
//! handover before any row changes, and the caller performs it before the
//! destructive user wipe.

use crate::db::Store;
use rusqlite::{params, TransactionBehavior};

pub fn handover_operator_rows(
    store: &Store,
    old_owner: &str,
    new_owner: &str,
) -> Result<(), String> {
    if old_owner == new_owner || new_owner.is_empty() {
        return Ok(());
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
        transaction
            .execute(
                "UPDATE mcp_tools SET owner = ?1, sealed_live = ?2, sealed_approved = ?3
                  WHERE server = ?4 AND tool = ?5 AND owner = ?6",
                params![new_owner, live, approved, server, tool, old_owner],
            )
            .map_err(|error| error.to_string())?;
    }
    transaction
        .execute(
            "UPDATE mcp_tool_servers SET owner = ?1 WHERE owner = ?2",
            params![new_owner, old_owner],
        )
        .map_err(|error| error.to_string())?;
    transaction.commit().map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Crypto;

    #[test]
    fn operator_rows_are_resealed_to_the_successor() {
        let dir = std::env::temp_dir().join(format!(
            "hans-operator-handover-{}-{}",
            std::process::id(),
            crate::db::random_id("t")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open_with_crypto(&dir.join("hans.db"), Crypto::new([7u8; 32])).unwrap();
        let crypto = store.crypto();
        let live = crypto.encrypt("alice", "{\"mode\":\"ask\"}").unwrap();
        let approved = crypto.encrypt("alice", "{\"mode\":\"allow\"}").unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "INSERT INTO mcp_tool_servers (server, owner, updated_at) VALUES ('files', 'alice', 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO mcp_tools (server, tool, owner, sealed_live, sealed_approved, updated_at)
                 VALUES ('files', 'read', 'alice', ?1, ?2, 1)",
                params![live, approved],
            )
            .unwrap();
        }
        handover_operator_rows(&store, "alice", "bob").unwrap();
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
}
