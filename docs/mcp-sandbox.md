# Sandboxed stdio MCP servers (#77)

Status: **implemented** (decision 2026-12-16, D77-1…D77-5).
Trusted stdio and HTTP MCP servers keep their existing semantics; the
sandbox is an explicit per-server opt-in on stdio servers only.

## Configuration (operator file only, strict)

```json
"mcp": {
  "servers": [{
    "name": "local-mcp",
    "command": "python3",
    "args": ["server.py"],
    "env": {"ALLOWED": "value", "NOT_PASSED": "still-secret"},
    "sandbox": true,
    "sandboxEnv": ["ALLOWED"],
    "sandboxAllowNetwork": false,
    "idleTtlSeconds": 3600
  }]
}
```

- `sandbox` (boolean, default `false`) is stdio-only. `sandbox: true` on a
  URL server is rejected; all MCP server keys are strictly validated
  (unknown keys fail config load).
- `sandboxEnv` (array of strings, default empty) selects names from that
  server's own `env` map that may pass into the sandboxed process. Names must
  be strict POSIX identifiers (`[A-Za-z_][A-Za-z0-9_]*`); names with spaces,
  leading digits/dashes or other characters fail config load. Unknown names
  (not present in `env`), duplicates, non-strings and non-array values fail
  config load. Values not selected are never passed; ambient server
  environment variables are never inherited.
- `sandboxAllowNetwork` (boolean, default `false`) opts that single server into
  `AF_INET`/`AF_INET6` sockets (`--allow-network`). It is independent of the
  global `sandbox.allowNetwork`; default remains `AF_UNIX`-only.
- `sandboxEnv` and `sandboxAllowNetwork` are rejected unless `sandbox: true`.
- `idleTtlSeconds`: sandboxed stdio entries default to **3600** seconds when
  omitted; an explicit value (including `0` = exempt) overrides it. Trusted
  servers remain exempt unless configured, as in #79.

## Spawn and confinement

A sandboxed stdio server is started lazily on first authenticated use through
the same `hans sandbox-exec` helper as native tools, without a shell and
without the one-shot command timeout:

- The helper applies the existing resource limits, optional dedicated
  per-user UID/GID, Landlock filesystem rules (only that user's `workspace`
  and `tmp` are writable; `sandbox.sharedFolders` are **not** handed to MCP
  processes; `/proc` stays hidden) and seccomp filter.
- `argv` is `command` + `args` executed directly (no `sh -c`). Stdin/stdout
  are pipes for newline-delimited JSON-RPC; stderr is discarded.
- The child runs in its own process group and is killed as a group and reaped
  when its entry is stopped, reaped, disabled, replaced on refresh or dropped
  with the server.
- The environment is cleared to the fixed sandbox allowlist (`PATH`, `HOME` =
  workspace, `TMPDIR`, `USER`/`LOGNAME` = `hans-<user>`, `SHELL`, `TERM`,
  locale, `NO_COLOR`) plus only the `sandboxEnv`-selected values from the
  server's `env` map. Fixed names cannot be overridden. `HANS_SECRET`,
  `HANS_API_KEY`, `HANS_ENCRYPTION_KEY` and other ambient variables are never
  inherited.

## Pool and sessions (D77-1)

For each sandboxed stdio server, connections are pooled per
`(server, session_id)` rather than one singleton per server; the entry is
bound to the authenticated username and multiple sessions of the same user
get distinct processes. The authenticated principal/session from the agent
turn (#75/#78 paths) selects the entry for tool listing and `tools/call`.
Admin/direct calls without a session (for example a policy direct run) use a
deterministic username-scoped fallback entry (`user:<username>`). An entry
owns its connection, tools, backoff, `lastUsedAt` and `stoppedAt` state;
allowlist, permission gate, session MCP selection, tool policy, audit and
scrubbing are applied per call exactly as for trusted servers.

Sandboxed stdio servers offer no push events (`events/list`/streaming stay
HTTP-only). Trusted stdio/HTTP servers keep their singleton behavior,
eager startup and environment inheritance unchanged.

## Fail closed (D77-4)

If confinement is unavailable — `sandbox.runtime = "local"` (including an
`auto` fallback to local), helper binary missing/not executable, root without
a per-user UID resolver, or workspace provisioning/binding failure — the
server is marked `sandbox-unavailable`:

- tools are not offered to agents;
- calls fail with the fixed error `MCP server <name> is sandbox-unavailable`;
- inventory/detail expose `status: "sandbox-unavailable"` (and the additive
  `sandbox` / `sandboxAllowNetwork` flags) without ever exposing command, args,
  env values or URLs;
- there is **no fallback** to a trusted spawn.

Confinement availability is re-checked dynamically on inventory/detail reads,
`ensure`/selected calls, reconnect, toggles and probes (`confinement_problem()`
becoming non-`None`, for example a removed/non-executable helper). The server
persists `sandbox-unavailable` and stops every pooled sandboxed process; a
spawn that raced a concurrent transition is re-checked after the handshake and
dropped/stopped before any success is returned. A prefixed workspace/spawn
failure from a probe marks the server unavailable the same way.

Known OAuth-style `needs_auth` stays HTTP-only; sandboxed stdio process
failures keep the regular per-entry exponential backoff.

## Lifecycle, idle reaping and manual stop (D77-5)

Every pool entry has per-process backoff, `lastUsedAt`, `stoppedAt` and
connection/tool state like the #79 singleton. Idle entries are reaped lazily
from status reads/ensures (`reap_idle_servers`); a stopped entry reports
`stopped` and its next call restarts transparently. Inventory aggregates pool
state: disabled wins, then `sandbox-unavailable`, else any connected entry
means `ready`, else deterministic needs_auth / backing-off / failed / stopped
/ ready (empty available pool) precedence.

Manual admin stop (`POST /api/mcp/servers/{name}/stop`, admin-only,
audited as `mcp.server.stop` with the server name) stays unchanged for
trusted servers. For sandboxed servers it targets one pool entry and requires
a username; the optional session identifies the session entry (omit it for
the `user:<username>` fallback):

```http
POST /api/mcp/servers/local-mcp/stop?username=alice&session=ses_123
Authorization: Basic ...

# or JSON body
{"username": "alice", "session": "ses_123"}
```

The response reports `status`, `stoppedAt`, `lastUsedAt`, `idleTtlSeconds`
and the targeted `username`/`session`; a missing username is `400`, an
unknown server/entry is `404`.

## Non-goals

HTTP MCP servers remain remote unsandboxed services (#75 principal
assertion unchanged). The wire protocol and tool schemas do not change.
Trusted stdio semantics for servers without `sandbox: true` stay
byte-for-byte compatible.

## Verification

- `src/config/tests.rs::sandboxed_mcp_config_is_strict_and_defaults_safely`
  (strict keys/types, subset/duplicate validation, defaults, legacy configs).
- `tests/mcp_sandbox.rs`: real Landlock/helper stdio fake server proving
  per-session separation, username fallback, env allowlist/ambient exclusion
  and fixed-name non-override, workspace cwd/write/read confinement, default
  network denial plus per-server `sandboxAllowNetwork` opt-in, idle reap and
  per-entry manual stop, HTTP admin stop identification, fail-closed
  `local`/missing-sandbox inventory/status sanitization, trusted
  compatibility, and a root-only UID smoke test (skipped when not root).
