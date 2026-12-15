//! Internal test helper: a tiny MCP server over stdio (`hans mcp-echo`).

use serde_json::{json, Value};
use std::io::{BufRead, Write};

pub fn echo_server() -> i32 {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(request) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let id = request.get("id").cloned();
        let method = request.get("method").and_then(Value::as_str).unwrap_or("");
        let response = match method {
            "initialize" => Some(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "hans-echo", "version": env!("CARGO_PKG_VERSION")}
            })),
            "notifications/initialized" => None,
            "tools/list" => Some(json!({
                "tools": [{
                    "name": "add",
                    "description": "Add two numbers (test MCP server)",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"a": {"type": "number"}, "b": {"type": "number"}},
                        "required": ["a", "b"]
                    }
                }]
            })),
            "tools/call" => {
                let arguments = request.get("params").and_then(|p| p.get("arguments"));
                let a = arguments
                    .and_then(|a| a.get("a"))
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);
                let b = arguments
                    .and_then(|a| a.get("b"))
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);
                let text = if a.fract() == 0.0 && b.fract() == 0.0 {
                    format!("{}", (a + b) as i64)
                } else {
                    format!("{}", a + b)
                };
                Some(json!({"content": [{"type": "text", "text": text}]}))
            }
            _ => {
                if let Some(id) = id {
                    let _ = writeln!(
                        stdout,
                        "{}",
                        json!({"jsonrpc": "2.0", "id": id,
                               "error": {"code": -32601, "message": "method not found"}})
                    );
                    let _ = stdout.flush();
                }
                continue;
            }
        };
        if let (Some(id), Some(result)) = (id, response) {
            let _ = writeln!(
                stdout,
                "{}",
                json!({"jsonrpc": "2.0", "id": id, "result": result})
            );
            let _ = stdout.flush();
        }
    }
    0
}
