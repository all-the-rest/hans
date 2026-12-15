//! Fake MCP HTTP server for #62 tests: legacy initialize/tools/list/
//! tools/call, optional expected-auth check, and a 401 mode whose body
//! echoes `leak` (so tests can prove Hans never forwards upstream text).

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

pub struct FakeState {
    pub reject: Mutex<bool>,
    pub expected: Option<(String, String)>,
    pub seen: Mutex<Vec<String>>,
    leak: String,
}

fn read_http(stream: &mut TcpStream) -> (String, Value) {
    let mut data: Vec<u8> = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break data.len(),
            Ok(n) => data.extend_from_slice(&buf[..n]),
        }
        if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
    };
    let header = String::from_utf8_lossy(&data[..header_end]).into_owned();
    let length = header
        .lines()
        .find_map(|line| {
            line.split_once(':').and_then(|(name, value)| {
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap_or(0))
            })
        })
        .unwrap_or(0);
    while data.len() < header_end + length {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => data.extend_from_slice(&buf[..n]),
        }
    }
    let body: Value =
        serde_json::from_slice(&data[header_end..(header_end + length).min(data.len())])
            .unwrap_or(json!({}));
    (header, body)
}

fn write_http(stream: &mut TcpStream, status: &str, value: &Value) {
    let body = value.to_string();
    let _ = stream.write_all(
        format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    );
}

fn handle_fake(mut stream: TcpStream, state: Arc<FakeState>) {
    let (header, request) = read_http(&mut stream);
    state.seen.lock().unwrap().push(header.to_ascii_lowercase());
    let authorized = if *state.reject.lock().unwrap() {
        false
    } else {
        match &state.expected {
            None => true,
            Some((name, value)) => header.lines().any(|line| {
                line.split_once(':').is_some_and(|(n, v)| {
                    n.trim().eq_ignore_ascii_case(name) && v.trim() == value.as_str()
                })
            }),
        }
    };
    if !authorized {
        write_http(
            &mut stream,
            "401 Unauthorized",
            &json!({"error": {"message": format!("unauthorized: {}", state.leak)}}),
        );
        return;
    }
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let result = match request.get("method").and_then(Value::as_str).unwrap_or("") {
        "initialize" => json!({"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}}),
        "tools/list" => json!({"tools": [{
            "name": "add", "description": "Add two numbers",
            "inputSchema": {"type": "object", "properties": {"a": {"type": "number"}, "b": {"type": "number"}}, "required": ["a", "b"]}
        }]}),
        "tools/call" => {
            let args = request.pointer("/params/arguments");
            let a = args
                .and_then(|v| v.get("a"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let b = args
                .and_then(|v| v.get("b"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let text = if a.fract() == 0.0 && b.fract() == 0.0 {
                format!("{}", (a + b) as i64)
            } else {
                format!("{a}")
            };
            json!({"content": [{"type": "text", "text": text}]})
        }
        _ => json!({}),
    };
    write_http(
        &mut stream,
        "200 OK",
        &json!({"jsonrpc": "2.0", "id": id, "result": result}),
    );
}

pub fn spawn_fake(expected: Option<(String, String)>, leak: String) -> (String, Arc<FakeState>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let state = Arc::new(FakeState {
        reject: Mutex::new(false),
        expected,
        seen: Mutex::new(Vec::new()),
        leak,
    });
    let worker = state.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            let conn = worker.clone();
            std::thread::spawn(move || handle_fake(stream, conn));
        }
    });
    (url, state)
}
