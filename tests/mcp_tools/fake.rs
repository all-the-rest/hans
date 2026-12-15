//! Fake MCP HTTP server for #63 tests: legacy initialize/tools/list/
//! tools/call with a tool set the test can swap between refreshes and a
//! call log proving whether a tool was ever dispatched.

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

pub struct FakeState {
    tools: Mutex<Vec<Value>>,
    calls: Mutex<Vec<String>>,
}

impl FakeState {
    pub fn set_tools(&self, tools: Vec<Value>) {
        *self.tools.lock().unwrap() = tools;
    }
    pub fn call_count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

fn read_http(stream: &mut TcpStream) -> Value {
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
    serde_json::from_slice(&data[header_end..(header_end + length).min(data.len())])
        .unwrap_or(json!({}))
}

fn write_http(stream: &mut TcpStream, value: &Value) {
    let body = value.to_string();
    let _ = stream.write_all(
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    );
}

fn handle_conn(mut stream: TcpStream, state: Arc<FakeState>) {
    let request = read_http(&mut stream);
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let result = match request.get("method").and_then(Value::as_str).unwrap_or("") {
        "initialize" => json!({"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}}),
        "tools/list" => json!({"tools": state.tools.lock().unwrap().clone()}),
        "tools/call" => {
            let name = request
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let arguments = request
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or(Value::Null);
            state
                .calls
                .lock()
                .unwrap()
                .push(format!("{name}:{arguments}"));
            json!({"content": [{"type": "text", "text": format!("called {name}: {arguments}")}]})
        }
        _ => json!({}),
    };
    write_http(
        &mut stream,
        &json!({"jsonrpc": "2.0", "id": id, "result": result}),
    );
}

pub fn spawn_fake(initial_tools: Vec<Value>) -> (String, Arc<FakeState>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let state = Arc::new(FakeState {
        tools: Mutex::new(initial_tools),
        calls: Mutex::new(Vec::new()),
    });
    let worker = state.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            let conn = worker.clone();
            std::thread::spawn(move || handle_conn(stream, conn));
        }
    });
    (url, state)
}
