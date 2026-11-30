# Legacy Node.js implementation (v0.1.0)

This directory contains the v0.1.0 Node.js implementation of Hans. It is kept
for reference and for reproducing the v0.1.0 release; it is not built or
tested by the v0.2.0 Rust project.

v0.2.0 replaces it with a single Rust binary. The parts that still matter for
compatibility are unchanged on purpose:

- scrypt password hashes (`scrypt$16384$<salt>$<hash>`),
- signed `hans_session` cookies,
- the SQLite schema (`sessions`, `messages`, `sandbox_uids`),
- the HTTP/SSE API and the web UI.

A v0.1.0 `hans.json` and database can be used by the Rust binary directly; the
removed `sandbox.helper` field is ignored (the sandbox is built into `hans`).
