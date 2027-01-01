# Clients

You'll use this page when you want something other than the page the
server bundles — a terminal, a desktop window, a separately hosted web
app, or remote access through a tunnel. All clients use the same HTTP
API, the same sessions and the same auth; subagent sessions are ordinary
sessions everywhere.

The bundled web UI also carries the owner browser pane (#148): attach a
viewer (read-only) or a controller, watch the JPEG frames of the
server-side Chromium, send the whitelisted input actions and switch the
control lease. Rune clients currently expose only the wire helpers.
Third-party clients (including OpenCode) use the same documented contract:
[browser client protocol](../browser-client-protocol.md).

## Bundled web UI (default)

The single-page UI at `/` is bundled into the server binary — nothing to
install or build. It uses HTTP Basic auth (the browser prompts), then a
signed, HttpOnly session cookie. Pick a session, choose an agent, send
messages, and use `/goal …` from the composer. This is the fastest way to
start: see [Getting started](getting-started.md).

## Terminal client (TUI)

`clients/tui` is an OpenTUI terminal client (the same library OpenCode
uses). Hans itself stays a dependency-free Rust binary; Node is only
needed for this client.

```sh
export HANS_URL=http://127.0.0.1:8787   # default
export HANS_USER=alice
export HANS_PASSWORD=…
cd clients/tui && pnpm install && pnpm start
```

Requires Node 26.4+ with `--experimental-ffi`. Sessions are shown with
subagents indented under their parent; `ctrl+n` creates a session,
`ctrl+a` cycles the agent, `ctrl+r` reloads, `tab` moves focus. Details
and tests: [clients/tui/README.md](../../clients/tui/README.md).

## Desktop Rune client

`clients/desktop-rune` is a native GUI built with
[Rune](https://github.com/anomalyco/rune). It is its own Cargo workspace
(the server build never pulls Rune/wgpu/parley) and only supplies
HTTP + Basic auth from the environment:

```sh
export HANS_URL=http://127.0.0.1:8787   # default
export HANS_USER=alice
export HANS_PASSWORD=…
cd clients/desktop-rune && cargo run --release
```

It renders the same session tree (subagents indented) and transcript,
and supports headless `--snap`/`--tree` verification. No credentials are
stored by the client. Build notes (pinned Rune revision, software-Vulkan
on GPU-less hosts): [clients/desktop-rune/README.md](../../clients/desktop-rune/README.md).

## Web Rune client

`clients/web-rune` is the browser port of the same Rune view (wasm32 +
WebGPU, `fetch`/Basic auth). Desktop and web share all model/view code
via the `hans_rune_ui` library; the original embedded HTML UI remains as
a fallback. Open the built page with:

```text
/?server=http://127.0.0.1:8787&user=alice&password=<password>
```

The password is removed from the address by the page, held only in
memory, and sent as a Basic header — never stored or logged.

**CORS:** a page served from a different origin needs its **exact**
address in `web.corsOrigins`; no wildcard is accepted, and with an empty
allowlist no CORS headers are sent at all (a page served from the same
origin as `hans serve` needs no setting):

```json
"web": { "corsOrigins": ["http://localhost:8790"] }
```

Build/serve instructions: [clients/web-rune/README.md](../../clients/web-rune/README.md).

## Tunnel sidecar (optional)

`clients/tunnel` is an optional OpenTunnel sidecar that exposes a local
`hans serve` through a blind TLS tunnel: TLS terminates in the client, so
the relay sees no plaintext. It is transport only — Basic Auth, per-user
isolation and `web.corsOrigins` all remain in force, and a tunnel URL is
a public address, **not** an authentication bypass. The tunnel profile on
disk is a secret: anyone holding it can reattach the route.

```sh
cd clients/tunnel && pnpm install --frozen-lockfile
pnpm start -- --port 8080            # or --name api / --profile <name>
# env equivalents: HANS_TUNNEL_PORT, HANS_TUNNEL_ROUTE, HANS_TUNNEL_PROFILE, HANS_TUNNEL_HOST
```

Live use needs a real tunnel profile; that smoke test is tracked in
issue #14 and stays an open gate on hosts without one. See
[clients/tunnel/README.md](../../clients/tunnel/README.md).

## Retained files and explicit image input

Clients integrating file uploads and selected image analysis should use the
[retained-file API contract](../retained-files.md). It distinguishes storing an
original, making a workspace copy and sending an image to a model.

## Typed UI blocks

Transcripts are structured, not just text. Every client renders the same
typed blocks: prose with source chips, tool cards, subagent cards,
progress, action buttons, questions, applet links and documents.
`GET /api/sessions/:id` returns a `blocks` array per message, and the
`ui` tool lets an agent emit interactive widgets during a run (delivered
as an SSE `ui` event). Choosing an action or answering a question sends
an ordinary user message, so auth, ownership, rate limits and the audit
log are unchanged.

To try it, start a session and ask for a widget, e.g. "show progress and
ask me what to do next", then press the button in the TUI or click it in
Rune. Schema, payload examples and limits:
[docs/ui-blocks.md](../ui-blocks.md).

See also: [Chat, agents and commands](chat-agents-commands.md) for
sessions and slash commands, and [Access and security](access-security.md)
for who may sign in from where.
