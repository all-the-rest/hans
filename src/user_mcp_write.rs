//! Write side of the owner-scoped user MCP store (#103), split from
//! `user_mcp_store.rs` (ratchet). Every write consumes the owner sequence,
//! so a delete cannot reset the row version a proposal is bound to.

use super::*;

pub fn insert(
    store: &Store,
    owner: &str,
    new: &NewUserServer<'_>,
) -> Result<UserServerInfo, String> {
    valid_name(new.name)?;
    validate_url(new.url)?;
    valid_description(new.description)?;
    if let Some(auth) = new.auth {
        valid_auth(auth)?;
    }
    let conn = store.lock();
    let (count, existing): (i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(MAX(CASE WHEN name = ?2 THEN 1 ELSE 0 END), 0)
               FROM user_mcp_servers WHERE username = ?1",
            params![owner, new.name],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|error| error.to_string())?;
    // An existing row wins over the quota: a crash retry at exactly the cap
    // must converge on the created row, not look like a transient error.
    if existing != 0 {
        return Err("user MCP server already exists".to_string());
    }
    if count as usize >= MAX_SERVERS_PER_USER {
        return Err("user MCP server quota exceeded".to_string());
    }
    let crypto = store.crypto();
    let url = seal(crypto, owner, new.name, NS_URL, new.url)?;
    let auth = match new.auth {
        Some(auth) => Some(seal(crypto, owner, new.name, NS_AUTH, &auth_json(auth))?),
        None => None,
    };
    let created_at = now_ms();
    // `updated_at` is the row version a proposal is bound to: it comes from a
    // sequence that deletes cannot reset.
    let version = bump_version(&conn, owner, created_at)?;
    conn.execute(
        "INSERT INTO user_mcp_servers
           (username, name, url, description, auth, enabled, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            owner,
            new.name,
            url,
            new.description,
            auth,
            i64::from(new.enabled),
            created_at,
            version
        ],
    )
    .map_err(|error| {
        if error.to_string().contains("UNIQUE") {
            "user MCP server already exists".to_string()
        } else {
            error.to_string()
        }
    })?;
    Ok(UserServerInfo {
        name: new.name.to_string(),
        description: new.description.map(str::to_string),
        enabled: new.enabled,
        created_at,
        updated_at: version,
    })
}

pub fn update(
    store: &Store,
    owner: &str,
    name: &str,
    patch: &UserServerPatch<'_>,
) -> Result<Option<UserServerInfo>, String> {
    if let Some(url) = patch.url {
        validate_url(url)?;
    }
    if let Some(description) = patch.description {
        valid_description(description)?;
    }
    let conn = store.lock();
    let sealed_url = match patch.url {
        Some(url) => Some(seal(store.crypto(), owner, name, NS_URL, url)?),
        None => None,
    };
    let now = bump_version(&conn, owner, now_ms())?;
    let changed = conn
        .execute(
            "UPDATE user_mcp_servers SET
               url = COALESCE(?3, url),
               description = CASE WHEN ?4 THEN ?5 ELSE description END,
               enabled = COALESCE(?6, enabled),
               updated_at = ?7
             WHERE username = ?1 AND name = ?2",
            params![
                owner,
                name,
                sealed_url,
                patch.description.is_some(),
                patch.description.flatten(),
                patch.enabled.map(i64::from),
                now
            ],
        )
        .map_err(|error| error.to_string())?;
    if changed == 0 {
        return Ok(None);
    }
    let mut statement = conn
        .prepare(&format!(
            "SELECT {INFO_COLUMNS} FROM user_mcp_servers WHERE username = ?1 AND name = ?2"
        ))
        .map_err(|error| error.to_string())?;
    statement
        .query_row(params![owner, name], info_from_row)
        .optional()
        .map_err(|error| error.to_string())
}

/// Write-only from the API's perspective: the credential is sealed and never
/// returned. There is intentionally no public read counterpart.
pub fn set_credential(
    store: &Store,
    owner: &str,
    name: &str,
    auth: &McpAuthConfig,
) -> Result<bool, String> {
    valid_auth(auth)?;
    let conn = store.lock();
    let sealed = seal(store.crypto(), owner, name, NS_AUTH, &auth_json(auth))?;
    let version = bump_version(&conn, owner, now_ms())?;
    let changed = conn
        .execute(
            "UPDATE user_mcp_servers SET auth = ?3, updated_at = ?4
             WHERE username = ?1 AND name = ?2",
            params![owner, name, sealed, version],
        )
        .map_err(|error| error.to_string())?;
    Ok(changed != 0)
}

pub fn clear_credential(store: &Store, owner: &str, name: &str) -> Result<bool, String> {
    let conn = store.lock();
    let version = bump_version(&conn, owner, now_ms())?;
    let changed = conn
        .execute(
            "UPDATE user_mcp_servers SET auth = NULL, updated_at = ?3
             WHERE username = ?1 AND name = ?2",
            params![owner, name, version],
        )
        .map_err(|error| error.to_string())?;
    Ok(changed != 0)
}

pub fn delete(store: &Store, owner: &str, name: &str) -> Result<bool, String> {
    let conn = store.lock();
    let changed = conn
        .execute(
            "DELETE FROM user_mcp_servers WHERE username = ?1 AND name = ?2",
            params![owner, name],
        )
        .map_err(|error| error.to_string())?;
    Ok(changed != 0)
}
