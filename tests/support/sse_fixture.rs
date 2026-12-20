//! Minimal SSE client for the event-stream integration tests: one open
//! connection per consumer, deadline-bounded frame reads and absence checks.
//!
//! Included from `http_fixture.rs` with
//! `#[path = "sse_fixture.rs"] mod sse;` and re-exported, so tests keep using
//! `http_fixture::Sse`.

use hans::events_http::PING_INTERVAL;
use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// Longer than the SSE ping interval, so a quiet live stream never trips the
/// read timeout before its heartbeat.
pub const READ_TIMEOUT: Duration = Duration::from_secs(PING_INTERVAL.as_secs() + 5);

/// Upper bound for one event frame: shorter than the ping interval, so a
/// stream that only delivers heartbeats fails instead of hanging forever.
pub const FRAME_TIMEOUT: Duration = Duration::from_secs(PING_INTERVAL.as_secs() - 5);

/// One open SSE connection; each connection is its own consumer.
pub struct Sse {
    stream: TcpStream,
    pending: Vec<u8>,
}

impl Sse {
    pub fn open(port: u16, headers: &[(&str, &str)], since: Option<u64>) -> Sse {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.set_read_timeout(Some(READ_TIMEOUT)).unwrap();
        let path = match since {
            Some(seq) => format!("/api/events?since={seq}"),
            None => "/api/events".to_string(),
        };
        let extra: String = headers
            .iter()
            .map(|(name, value)| format!("{name}: {value}\r\n"))
            .collect();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n{extra}\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut sse = Sse {
            stream,
            pending: Vec::new(),
        };
        let head = sse.read_frame("\r\n\r\n", Instant::now() + READ_TIMEOUT);
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        sse
    }

    /// Reads raw bytes until `marker` is complete, failing when `deadline`
    /// passes. The deadline bounds the whole frame, not one read: a trickling
    /// stream cannot extend it. The buffer stays bytes: decoding per TCP chunk
    /// would corrupt a multibyte sequence split across reads.
    fn read_frame(&mut self, marker: &str, deadline: Instant) -> String {
        let marker = marker.as_bytes();
        loop {
            if let Some(at) = self
                .pending
                .windows(marker.len())
                .position(|window| window == marker)
            {
                let end = at + marker.len();
                let frame = String::from_utf8_lossy(&self.pending[..end]).into_owned();
                self.pending.drain(..end);
                return frame;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "no frame within the deadline while waiting for {:?}; pending: {:?}",
                String::from_utf8_lossy(marker),
                String::from_utf8_lossy(&self.pending)
            );
            self.stream.set_read_timeout(Some(remaining)).unwrap();
            let mut buf = [0u8; 4096];
            match self.stream.read(&mut buf) {
                Ok(0) => panic!(
                    "stream closed while waiting for {:?}; pending: {:?}",
                    String::from_utf8_lossy(marker),
                    String::from_utf8_lossy(&self.pending)
                ),
                Ok(n) => self.pending.extend_from_slice(&buf[..n]),
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut =>
                {
                    panic!(
                        "no frame within the deadline while waiting for {:?}; pending: {:?}",
                        String::from_utf8_lossy(marker),
                        String::from_utf8_lossy(&self.pending)
                    )
                }
                Err(error) => panic!(
                    "read failed while waiting for {:?}: {error}; pending: {:?}",
                    String::from_utf8_lossy(marker),
                    String::from_utf8_lossy(&self.pending)
                ),
            }
        }
    }

    /// Next event frame as JSON (skips `: ping` comment frames), failing after
    /// [`FRAME_TIMEOUT`]: a lost event must not hang on heartbeats.
    pub fn next_event(&mut self) -> Value {
        let deadline = Instant::now() + FRAME_TIMEOUT;
        loop {
            let frame = self.read_frame("\n\n", deadline);
            for line in frame.lines() {
                if let Some(data) = line.strip_prefix("data: ") {
                    self.stream.set_read_timeout(Some(READ_TIMEOUT)).unwrap();
                    return serde_json::from_str(data).unwrap();
                }
            }
        }
    }

    /// Reads until the socket stays quiet for `window`, appending whatever
    /// arrives to the buffer, then restores [`READ_TIMEOUT`]. Returns the
    /// buffer index where the window started: callers assert only on bytes
    /// that arrived during it, never on older, already-consumed frames.
    fn read_for(&mut self, window: Duration) -> usize {
        let start = self.pending.len();
        let deadline = Instant::now() + window;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            self.stream.set_read_timeout(Some(remaining)).unwrap();
            let mut buf = [0u8; 4096];
            match self.stream.read(&mut buf) {
                Ok(0) => panic!("stream closed while draining for {window:?}"),
                Ok(n) => self.pending.extend_from_slice(&buf[..n]),
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut =>
                {
                    break
                }
                Err(error) => panic!("read failed: {error}"),
            }
        }
        self.stream.set_read_timeout(Some(READ_TIMEOUT)).unwrap();
        start
    }

    /// Asserts that no `data:` frame arrives within a short window; heartbeat
    /// comments are tolerated. Used to prove a foreign owner's event is not
    /// delivered.
    ///
    /// Timing assumption: this proves absence only for what the server would
    /// have sent within the 400 ms window. Every publish it guards against is
    /// synchronous (the HTTP request returns after the bus insert) and runs on
    /// loopback, so a delivered frame arrives far sooner. A ping comment can
    /// arrive inside the window and is harmless - only `data:` frames count.
    pub fn assert_no_event(&mut self, context: &str) {
        let start = self.read_for(Duration::from_millis(400));
        let pending = &self.pending[start..];
        assert!(
            !pending.windows(5).any(|window| window == b"data:"),
            "{context}: unexpected frame: {:?}",
            String::from_utf8_lossy(pending)
        );
    }

    /// Drains for the same short window and fails only on frames naming a
    /// `foreign` id; same-owner frames stay tolerated because one request may
    /// publish several events.
    ///
    /// Timing assumption: this proves absence only for what the server would
    /// have sent within the 400 ms window. Every publish it guards against is
    /// synchronous (the HTTP request returns after the bus insert) and runs on
    /// loopback, so a delivered frame arrives far sooner. A ping comment can
    /// arrive inside the window and carries no id, so it is harmless.
    pub fn assert_no_foreign_event(&mut self, foreign: &[&str], context: &str) {
        let start = self.read_for(Duration::from_millis(400));
        let pending = String::from_utf8_lossy(&self.pending[start..]);
        for id in foreign {
            assert!(
                !pending.contains(id),
                "{context}: foreign id {id} in {pending:?}"
            );
        }
    }
}
