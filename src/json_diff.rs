//! Structural JSON diff shared by the MCP proposal paths (#93).
//!
//! The result is a list of dotted field paths with array indexes
//! (`mcp.servers[2].url`). Only object keys and indexes ever appear - never a
//! scalar value - so the output is safe for audit details and display.

use serde_json::Value;

/// Changed field paths between two JSON values, capped at `limit`.
///
/// Changed scalars report their own path; an added or removed object key or
/// array index reports that subtree root once (its leaves are not listed
/// individually), and recursion stops at `limit`.
pub(crate) fn diff_paths(before: &Value, after: &Value, limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    diff_into("", before, after, &mut out, limit);
    out
}

fn join(prefix: &str, segment: &str) -> String {
    if prefix.is_empty() {
        segment.to_string()
    } else {
        format!("{prefix}.{segment}")
    }
}

fn diff_into(prefix: &str, before: &Value, after: &Value, out: &mut Vec<String>, limit: usize) {
    if out.len() >= limit {
        return;
    }
    match (before, after) {
        (Value::Object(before), Value::Object(after)) => {
            for key in before.keys() {
                if !after.contains_key(key) {
                    out.push(join(prefix, key));
                    if out.len() >= limit {
                        return;
                    }
                }
            }
            for (key, after_value) in after {
                let path = join(prefix, key);
                match before.get(key) {
                    None => {
                        out.push(path);
                    }
                    Some(before_value) => diff_into(&path, before_value, after_value, out, limit),
                }
                if out.len() >= limit {
                    return;
                }
            }
        }
        (Value::Array(before), Value::Array(after)) => {
            for index in 0..before.len().max(after.len()) {
                let path = format!("{prefix}[{index}]");
                match (before.get(index), after.get(index)) {
                    (None, Some(_)) | (Some(_), None) => out.push(path),
                    (Some(before_value), Some(after_value)) => {
                        diff_into(&path, before_value, after_value, out, limit)
                    }
                    (None, None) => {}
                }
                if out.len() >= limit {
                    return;
                }
            }
        }
        (before, after) if before != after => out.push(if prefix.is_empty() {
            "value".to_string()
        } else {
            prefix.to_string()
        }),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn diff_paths_lists_keys_and_indexes_never_values() {
        let before = json!({"mcp": {"servers": [{"name": "a", "url": "https://old.example"}],
            "agents": {"general": ["a"]}}});
        let after = json!({"mcp": {"servers": [{"name": "a", "url": "https://new.example"},
            {"name": "b", "url": "https://b.example"}],
            "agents": {"general": ["a", "b"]}}});
        let paths = diff_paths(&before, &after, 32);
        assert!(
            paths.iter().any(|path| path == "mcp.servers[0].url"),
            "{paths:?}"
        );
        assert!(
            paths.iter().any(|path| path == "mcp.servers[1]"),
            "{paths:?}"
        );
        assert!(
            paths.iter().any(|path| path == "mcp.agents.general[1]"),
            "{paths:?}"
        );
        let joined = paths.join(",");
        assert!(
            !joined.contains("https://"),
            "values must never appear: {joined}"
        );
        assert!(!joined.contains("old.example"), "{joined}");
        // A removal is reported at the removed key.
        let removed = diff_paths(&after, &before, 32);
        assert!(
            removed.iter().any(|path| path == "mcp.servers[1]"),
            "{removed:?}"
        );
        // The cap is honoured.
        assert!(diff_paths(&json!({}), &after, 1).len() <= 1);
    }
}
