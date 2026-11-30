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
`ui`, `done`, `error`) stream over SSE. A `ui` frame carries blocks in
`message.blocks`; `clients/tui/src/blocks.js` applies them immediately.

### Interactive widgets

The transcript is built from typed blocks (`src/blocks.js`), not one text blob:
tool cards with collapsible output, subagent cards that open the child session,
progress bars, citation chips and action buttons. An agent can emit them with
the built-in `ui` tool; see [../../docs/ui-blocks.md](../../docs/ui-blocks.md)
for the schema and examples. `tab` cycles through the composer, session list
and any action buttons; `enter` activates the focused one. Applet cards copy
their URL to the clipboard (the terminal has no OS link launcher).

## Tests

```sh
pnpm test      # node --test test/ — no TTY, no FFI needed
```

The 17 tests cover Basic-auth headers, config defaults/overrides, URL building,
SSE frame reassembly (including CRLF and malformed frames), the recursive
session tree, transcript formatting, HTTP error handling, and the block
parser/render-plan (all six kinds, validation, stream updates and actions). A live smoke
against `hans serve` is documented in `docs/status-v0.4.0.md`.
