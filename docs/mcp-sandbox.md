# Sandboxed stdio MCP servers (#77): research + decision proposals

Status: **research delivered, implementation pending maintainer
decision.** No behaviour changes ship with this document. It
records what the existing sandbox can and cannot do today, and the
decisions a per-user sandboxed stdio mode needs before it is built.

## Verified current state

- Stdio MCP servers are long-lived singleton children of the Hans
  process (`src/mcp.rs`): started once with backoff supervision,
  inheriting the server environment and UID/filesystem view,
  shared by all users/sessions. One process per server — per-user
  rights are impossible in this shape; the pool key must change.
- Native tools run one-shot through `Sandbox::exec`
  (`src/sandbox.rs`): the `hans sandbox-exec` helper applies
  Landlock (workspace + tmp writable, `/proc` hidden), drops to
  the caller's UID, applies seccomp (AF_UNIX only unless
  `sandbox.allowNetwork`), clears the environment to a fixed
  allowlist (`PATH`, `HOME`=workspace, `TMPDIR`, `USER`/`LOGNAME`
  `hans-<user>`, `SHELL`, `TERM`, locale, `NO_COLOR`), sets cwd to the user's workspace, and
  the parent kills the process group on timeout/cancel.
- The helper itself is reusable for a long-lived child: it applies
  the sandbox in-process and then `exec`s the argv after `--`
  (`src/sandbox.rs`, helper entry). Piped stdin/stdout survive
  exec, so a stdio JSON-RPC pipe through the helper needs no helper
  protocol change — only a new spawn path in `Sandbox` (today's
  `exec` hardcodes `sh -c <command>` and a timeout kill).
- In `local` runtime there is no helper confinement at all
  (`exec` falls back to plain `sh -c`): a `sandbox: true` server
  must fail closed there, never silently run unsandboxed.
- Idle lifetime (#79) exists today for the singleton connection
  (`idleTtlSeconds`, manual stop). A per-user pool reuses exactly
  that mechanism per process; until #77 lands there is one
  process per server, not per user.

## Decisions needed (with recommendations)

- **D77-1 Pool key — per user vs per session.**
  Recommendation: **per `(server, username)`**, lazily created,
  sessions of the same user share it (matches the issue proposal
  and the sandbox's per-user workspace/UID model). Per-session
  processes multiply processes by chats and break servers that
  expect conversational continuity. Revisit only for a server
  proven stateful across sessions; the pool key is one enum.
  Consequence: `McpManager` routing must key connections by
  principal username — agent calls carry it (turn username);
  admin direct runs use the admin's username pool. Tool lists are
  per-process (`tools/list` on spawn), offered tools intersected
  with agent/role/session selection exactly as today.
- **D77-2 Environment allowlist source.**
  The sandbox clears env to its fixed allowlist; stdio servers
  today receive `mcp.servers[].env` (operator secrets by design).
  A sandboxed server must never inherit Hans-process secrets, but
  servers legitimately need their own credentials. Recommendation:
  per-server `sandboxEnv: ["NAME", ...]` naming *which* of the
  server's configured `env` entries may pass through — and only
  those, only for sandboxed spawn. No entry may name Hans's own
  `secret`/config values (they are never in server `env` by
  construction; passing a name Hans itself needs is still just
  the operator's own config value). Default: empty (fixed
  sandbox allowlist only). The fixed allowlist from
  `Sandbox::exec` applies verbatim; `HOME` is the caller workspace.
- **D77-3 Network.**
  Recommendation: default AF_UNIX-only (sandbox default); a
  per-server `sandboxAllowNetwork: true` opts into
  `--allow-network` for that process, independent of the global
  `sandbox.allowNetwork`, and is visible in MCP status. Servers
  that require egress without the flag fail visibly (connection
  errors), never silently widen.
- **D77-4 Fail-closed surface.**
  Recommendation: `sandbox: true` + unavailable confinement
  (runtime `local`, helper missing, UID allocation impossible,
  workspace binding failure) = server does not start; status
  shows the reason (new status text, e.g. `sandbox-unavailable`),
  tools are not offered, calls fail with that fixed error. Never
  fall back to trusted spawn.
- **D77-5 Lifecycle/backoff.**
  Recommendation: per-process backoff/last-used/stop state exactly
  like today's singleton supervisor, keyed by pool entry;
  `idleTtlSeconds` (#79) gains a conservative default for
  sandboxed entries only (proposal: 3600s) while trusted
  singletons stay exempt unless configured. Manual stop targets
  one pool entry (admin route gains the username of the entry);
  trusted-mode stop unchanged.

## Proposed shape (after decision)

Config (operator file only, strict): `sandbox: true`,
`sandboxEnv: ["..."]`, `sandboxAllowNetwork: bool` on a stdio
server. `Sandbox::spawn_sandboxed(username, argv, env_allowlist,
allow_network)` in `src/sandbox.rs` reusing the helper argv
construction from `exec` minus `sh -c`/timeout. Pool in
`src/mcp.rs` keyed `(server, username)` with the existing
connection/backoff/idle machinery per entry.

Acceptance mapping: the getuid/cwd/env test server runs through
the new spawn path (two users → two UIDs/workspaces, other user's
workspace and a non-allowlisted env var unreadable, interleaved
calls without cross-talk); idle reaping via #79 per entry;
architecture docs then list four modes — native sandboxed /
stdio sandboxed opt-in / stdio trusted / HTTP remote (principal
assertion #75).

## Non-goals (unchanged)

HTTP servers are not sandboxed (remote services; #75 assertion);
the wire protocol and tool schemas do not change; trusted stdio
semantics for servers without the flag stay byte-for-byte.
