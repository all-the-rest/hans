//! Sealed read/runtime helpers of the user MCP store (#103), split from
//! `user_mcp_store.rs` (ratchet). They decrypt rows for the runtime and
//! rekey them in place; nothing here is ever serialized.

use super::*;

fn config_from_row(
    crypto: &Crypto,
    owner: &str,
    name: &str,
    sealed_url: &str,
    description: Option<String>,
    auth: Option<String>,
) -> Result<McpServerConfig, String> {
    let url = open(crypto, owner, name, NS_URL, sealed_url)?;
    let auth = match auth {
        Some(text) if !text.is_empty() => {
            Some(auth_from_json(&open(crypto, owner, name, NS_AUTH, &text)?)?)
        }
        _ => None,
    };
    Ok(McpServerConfig {
        name: name.to_string(),
        command: None,
        args: Vec::new(),
        env: Default::default(),
        url: Some(url),
        permission: None,
        description,
        managed_by: None,
        auth,
        principal_secret: None,
        idle_ttl_seconds: Some(IDLE_TTL_SECONDS),
        sandbox: false,
        sandbox_env: Vec::new(),
        sandbox_allow_network: false,
        hardened_egress: true,
    })
}

/// Internal runtime helper: contains decrypted credentials, never serialize.
/// Used by the user-server HTTP routes (secret scrubbing) and tests.
pub(crate) fn config_for(
    store: &Store,
    owner: &str,
    name: &str,
) -> Result<Option<McpServerConfig>, String> {
    let conn = store.lock();
    let row: Option<(String, Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT url, description, auth FROM user_mcp_servers
             WHERE username = ?1 AND name = ?2",
            params![owner, name],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|error| error.to_string())?;
    match row {
        None => Ok(None),
        Some((url, description, auth)) => Ok(Some(config_from_row(
            store.crypto(),
            owner,
            name,
            &url,
            description,
            auth,
        )?)),
    }
}

/// Internal runtime helper for bootstrap/reconcile: decrypted rows for every
/// owner, keyed by owner. Never serialize or log the returned configs.
pub(crate) fn configs(store: &Store) -> Result<Vec<(String, McpServerConfig, bool)>, String> {
    let conn = store.lock();
    let mut statement = conn
        .prepare(
            "SELECT username, name, url, description, auth, enabled FROM user_mcp_servers
             ORDER BY username, name",
        )
        .map_err(|error| error.to_string())?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, i64>(5)? != 0,
            ))
        })
        .map_err(|error| error.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())?;
    let crypto = store.crypto();
    rows.into_iter()
        .map(|(owner, name, url, description, auth, enabled)| {
            config_from_row(crypto, &owner, &name, &url, description, auth)
                .map(|config| (owner, config, enabled))
        })
        .collect()
}

/// Re-encrypt every sealed field in the caller's transaction, so a failure
/// never leaves half-migrated ciphertext.
pub fn rekey(conn: &Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), String> {
    let mut statement = conn
        .prepare("SELECT username, name, url, auth FROM user_mcp_servers")
        .map_err(|error| error.to_string())?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })
        .map_err(|error| error.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())?;
    drop(statement);
    for (owner, name, url, auth) in rows {
        let url = seal(
            new,
            &owner,
            &name,
            NS_URL,
            &open(old, &owner, &name, NS_URL, &url)?,
        )?;
        let auth = match auth {
            Some(text) if !text.is_empty() => Some(seal(
                new,
                &owner,
                &name,
                NS_AUTH,
                &open(old, &owner, &name, NS_AUTH, &text)?,
            )?),
            _ => None,
        };
        conn.execute(
            "UPDATE user_mcp_servers SET url = ?3, auth = ?4
             WHERE username = ?1 AND name = ?2",
            params![owner, name, url, auth],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}
