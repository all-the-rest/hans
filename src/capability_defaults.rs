//! Owner defaults for opt-in MCP discovery (#174). These preferences never
//! modify the existing hard MCP selection, server configuration or grants.
use crate::capability_store::{require_capability_crypto, require_encrypted_record};
use crate::crypto::Crypto;
use crate::db::Store;
use crate::runtime_capability::{CapabilityId, CapabilityKind, Exposure, MAX_SELECTION};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::collections::BTreeMap;

pub fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS capability_defaults (
            username TEXT NOT NULL,
            id TEXT NOT NULL,
            exposure TEXT NOT NULL,
            PRIMARY KEY(username,id)
        );",
    )
    .map_err(|error| error.to_string())
}

fn namespace(id: &CapabilityId) -> String {
    format!("capability-default:{}", id.as_str())
}

impl Store {
    pub fn mcp_capability_defaults(
        &self,
        owner: &str,
    ) -> Result<BTreeMap<CapabilityId, Exposure>, String> {
        require_capability_crypto(self.crypto())?;
        let conn = self.lock();
        let mut statement = conn
            .prepare("SELECT id,exposure FROM capability_defaults WHERE username=?1 ORDER BY id")
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![owner], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|error| error.to_string())?;
        rows.map(|row| {
            let (id, sealed) = row.map_err(|error| error.to_string())?;
            let id = CapabilityId::parse(&id)?;
            if id.kind() != CapabilityKind::Mcp {
                return Err("invalid MCP exposure preference".to_string());
            }
            require_encrypted_record(self.crypto(), &sealed)?;
            let plaintext = self.crypto().decrypt_ns(owner, &namespace(&id), &sealed)?;
            let exposure = serde_json::from_str(&plaintext)
                .map_err(|_| "invalid MCP exposure preference".to_string())?;
            Ok((id, exposure))
        })
        .collect()
    }

    /// The caller validates the id against the current owner/agent catalog.
    /// The row is a future-session default only, not a permission.
    pub fn set_mcp_capability_default(
        &self,
        owner: &str,
        id: &CapabilityId,
        expected: Option<Exposure>,
        exposure: Exposure,
    ) -> Result<bool, String> {
        require_capability_crypto(self.crypto())?;
        if id.kind() != CapabilityKind::Mcp {
            return Err("expected an MCP capability id".to_string());
        }
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let previous: Option<String> = tx
            .query_row(
                "SELECT exposure FROM capability_defaults WHERE username=?1 AND id=?2",
                params![owner, id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        let old = previous
            .map(|value| {
                require_encrypted_record(self.crypto(), &value)?;
                let plaintext = self.crypto().decrypt_ns(owner, &namespace(id), &value)?;
                serde_json::from_str::<Exposure>(&plaintext)
                    .map_err(|_| "invalid MCP exposure preference".to_string())
            })
            .transpose()?;
        if expected != old {
            return Ok(false);
        }
        if old == Some(exposure) {
            return Ok(true);
        }
        if old.is_none() {
            let count: i64 = tx
                .query_row(
                    "SELECT count(*) FROM capability_defaults WHERE username=?1",
                    params![owner],
                    |row| row.get(0),
                )
                .map_err(|error| error.to_string())?;
            if count >= MAX_SELECTION as i64 {
                return Err("too many MCP exposure preferences".to_string());
            }
        }
        let plaintext = serde_json::to_string(&exposure).map_err(|error| error.to_string())?;
        let sealed = self
            .crypto()
            .encrypt_ns(owner, &namespace(id), &plaintext)?;
        tx.execute(
            "INSERT INTO capability_defaults(username,id,exposure) VALUES(?1,?2,?3)
             ON CONFLICT(username,id) DO UPDATE SET exposure=excluded.exposure",
            params![owner, id.as_str(), sealed],
        )
        .map_err(|error| error.to_string())?;
        tx.commit().map_err(|error| error.to_string())?;
        Ok(true)
    }
}

pub fn rekey(tx: &Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), String> {
    let rows = {
        let mut statement = tx
            .prepare("SELECT username,id,exposure FROM capability_defaults")
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(|error| error.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?
    };
    for (owner, id, sealed) in rows {
        let namespace = namespace(&CapabilityId::parse(&id)?);
        require_encrypted_record(old, &sealed)?;
        require_capability_crypto(new)?;
        let plaintext = old.decrypt_ns(&owner, &namespace, &sealed)?;
        let replacement = new.encrypt_ns(&owner, &namespace, &plaintext)?;
        tx.execute(
            "UPDATE capability_defaults SET exposure=?1 WHERE username=?2 AND id=?3",
            params![replacement, owner, id],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn defaults_are_owner_scoped_version_checked_and_non_authoritative() {
        let path = std::env::temp_dir().join(crate::db::random_id("hans-defaults-"));
        std::fs::create_dir(&path).unwrap();
        let old = Crypto::new([2; 32]);
        let new = Crypto::new([3; 32]);
        let store = Store::open_with_crypto(&path.join("state.db"), old.clone()).unwrap();
        let id = CapabilityId::parse("mcp:user:photo").unwrap();
        assert!(store
            .set_mcp_capability_default("alice", &id, None, Exposure::Active)
            .unwrap());
        assert!(store
            .set_mcp_capability_default("bob", &id, None, Exposure::Advertised)
            .unwrap());
        assert!(!store
            .set_mcp_capability_default("alice", &id, None, Exposure::OnDemand)
            .unwrap());
        assert_eq!(
            store.mcp_capability_defaults("alice").unwrap().get(&id),
            Some(&Exposure::Active)
        );
        assert_eq!(
            store.mcp_capability_defaults("bob").unwrap().get(&id),
            Some(&Exposure::Advertised)
        );
        store.rekey(&old, &new).unwrap();
        drop(store);
        let store = Store::open_with_crypto(&path.join("state.db"), new).unwrap();
        assert_eq!(
            store.mcp_capability_defaults("alice").unwrap().get(&id),
            Some(&Exposure::Active)
        );
        crate::user_wipe::wipe_store(&store, "alice").unwrap();
        assert!(store.mcp_capability_defaults("alice").unwrap().is_empty());
        assert_eq!(
            store.mcp_capability_defaults("bob").unwrap().get(&id),
            Some(&Exposure::Advertised)
        );
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }
}
