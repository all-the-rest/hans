# Hans TUI (OpenTUI)

Terminal client for the Hans multi-user agent server, built with
[`@opentui/core`](https://github.com/anomalyco/opentui) — the same library used
by OpenCode. This package is independent of the Rust server; the server image
contains no Node.

## Requirements and alignment

- Node 26.4+ and the `--experimental-ffi` flag (needed by OpenTUI's native
  bindings).
- `@opentui/core` is pinned to `0.9.10`, the newest published version at the
  time of writing (upstream `anomalyco/opentui` may be ahead on `main`).
- Key routing (`ctrl+n` new session, `ctrl+a` cycle agent, `ctrl+r` reload,
  `tab` switch focus) is intentionally implemented directly in `src/tui.js`.
  `@opentui/keymap` exists but adds a dependency without benefit for this
  four-binding client; this decision is recorded in `docs/decisions.md`.

## Run

```sh
export HANS_URL=http://127.0.0.1:8787   # default
export HANS_USER=alice
export HANS_PASSWORD=...
pnpm install
pnpm start
```

The session list shows subagents indented under their parent and displays the
agent id. Selecting a subagent sends messages directly to that session. Chat
events (`user`, `step`, `assistant`, `tool_call`, `tool_result`, `subagent`,
`done`, `error`) stream over SSE.

## Tests

```sh
pnpm test      # node --test test/ — no TTY, no FFI needed
```

The 9 tests cover Basic-auth headers, config defaults/overrides, URL building,
SSE frame reassembly (including CRLF and malformed frames), the recursive
session tree, transcript formatting and HTTP error handling. A live smoke
against `hans serve` is documented in `docs/status-v0.4.0.md`.
