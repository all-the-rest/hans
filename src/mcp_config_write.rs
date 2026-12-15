//! Pure config-file mutations for API-created MCP servers (#62).
//!
//! The handler owns IO (read the 0600 operator config, validate the mutated
//! root through the normal config parser, then atomically write it back via
//! `admin_providers::write_config_atomic`); these helpers only reshape the
//! parsed JSON root, preserving every unknown field. Errors are fixed
//! strings — no entry value (url, credential) ever appears in them.

use serde_json::{json, Map, Value};

const UPDATE_ERROR: &str = "mcp configuration could not be updated";

/// Outcome of removing one server entry from the config root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeleteOutcome {
    /// Entry carried `"managedBy": "api"` and was removed.
    Removed,
    /// Entry exists but is operator-file owned: read-only over the API.
    OperatorManaged,
    /// No entry with that name in the config file.
    NotFound,
}

fn servers_array_mut(root: &mut Value, create: bool) -> Result<&mut Vec<Value>, String> {
    let object = root
        .as_object_mut()
        .ok_or_else(|| UPDATE_ERROR.to_string())?;
    if !object.contains_key("mcp") {
        if !create {
            return Err(UPDATE_ERROR.to_string());
        }
        object.insert("mcp".to_string(), json!({}));
    }
    let mcp = object
        .get_mut("mcp")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| UPDATE_ERROR.to_string())?;
    if !mcp.contains_key("servers") {
        if !create {
            return Err(UPDATE_ERROR.to_string());
        }
        mcp.insert("servers".to_string(), json!([]));
    }
    mcp.get_mut("servers")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| UPDATE_ERROR.to_string())
}

fn entry_name(entry: &Value) -> Option<String> {
    entry
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// Append a validated server `entry` to `mcp.servers` and allowlist its name
/// for the `general` agent (created servers are `general`-only; `plan`
/// stays MCP-free). Duplicate names and malformed `mcp` sections fail.
pub fn apply_create_to_root(root: &mut Value, entry: Value) -> Result<(), String> {
    let name = entry_name(&entry).ok_or_else(|| UPDATE_ERROR.to_string())?;
    {
        let servers = servers_array_mut(root, true)?;
        if servers
            .iter()
            .any(|existing| entry_name(existing).as_deref() == Some(name.as_str()))
        {
            return Err(UPDATE_ERROR.to_string());
        }
        servers.push(entry);
    }
    let object = root
        .as_object_mut()
        .ok_or_else(|| UPDATE_ERROR.to_string())?;
    let mcp = object
        .get_mut("mcp")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| UPDATE_ERROR.to_string())?;
    if !mcp.contains_key("agents") {
        mcp.insert("agents".to_string(), json!({}));
    }
    let agents = mcp
        .get_mut("agents")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| UPDATE_ERROR.to_string())?;
    allowlist_agent(agents, &name)
}

fn allowlist_agent(agents: &mut Map<String, Value>, name: &str) -> Result<(), String> {
    match agents.get_mut("general") {
        None => {
            agents.insert("general".to_string(), json!([name]));
            Ok(())
        }
        Some(Value::Array(list)) => {
            if !list.iter().any(|entry| entry.as_str() == Some(name)) {
                list.push(json!(name));
            }
            Ok(())
        }
        Some(_) => Err(UPDATE_ERROR.to_string()),
    }
}

/// Remove one API-created server entry and prune its name from every
/// `mcp.agents` list (the config parser rejects allowlist references to
/// unknown servers, so a dangling reference would break the next load).
pub fn apply_delete_to_root(root: &mut Value, name: &str) -> Result<DeleteOutcome, String> {
    let index = {
        let servers = servers_array_mut(root, false)?;
        let Some(index) = servers
            .iter()
            .position(|entry| entry_name(entry).as_deref() == Some(name))
        else {
            return Ok(DeleteOutcome::NotFound);
        };
        if servers[index].get("managedBy").and_then(Value::as_str) != Some("api") {
            return Ok(DeleteOutcome::OperatorManaged);
        }
        index
    };
    servers_array_mut(root, false)?.remove(index);
    if let Some(agents) = root
        .get_mut("mcp")
        .and_then(Value::as_object_mut)
        .and_then(|mcp| mcp.get_mut("agents"))
        .and_then(Value::as_object_mut)
    {
        for list in agents.values_mut() {
            if let Some(list) = list.as_array_mut() {
                list.retain(|entry| entry.as_str() != Some(name));
            }
        }
    }
    Ok(DeleteOutcome::Removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_appends_and_allowlists_general() {
        let mut root = json!({"mcp": {"servers": [{"name": "op", "url": "https://x.test/mcp"}]}});
        apply_create_to_root(
            &mut root,
            json!({"name": "api1", "url": "https://y.test/mcp", "managedBy": "api"}),
        )
        .unwrap();
        assert_eq!(root["mcp"]["servers"].as_array().unwrap().len(), 2);
        assert_eq!(root["mcp"]["agents"]["general"], json!(["api1"]));
        // Duplicate create fails closed.
        assert!(apply_create_to_root(
            &mut root,
            json!({"name": "api1", "url": "https://y.test/mcp", "managedBy": "api"}),
        )
        .is_err());
    }

    #[test]
    fn delete_only_removes_api_created_and_prunes_agents() {
        let mut root = json!({"mcp": {
            "servers": [
                {"name": "op", "url": "https://x.test/mcp"},
                {"name": "api1", "url": "https://y.test/mcp", "managedBy": "api"}
            ],
            "agents": {"general": ["op", "api1"], "build": ["api1"]}
        }});
        assert_eq!(
            apply_delete_to_root(&mut root, "op").unwrap(),
            DeleteOutcome::OperatorManaged
        );
        assert_eq!(
            apply_delete_to_root(&mut root, "nope").unwrap(),
            DeleteOutcome::NotFound
        );
        assert_eq!(
            apply_delete_to_root(&mut root, "api1").unwrap(),
            DeleteOutcome::Removed
        );
        assert_eq!(root["mcp"]["servers"].as_array().unwrap().len(), 1);
        assert_eq!(root["mcp"]["agents"]["general"], json!(["op"]));
        assert_eq!(root["mcp"]["agents"]["build"], json!([]));
    }
}
