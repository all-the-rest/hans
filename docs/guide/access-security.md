# Access and security

You'll use this page when you add users, grant permissions, put Hans
behind an SSO proxy, share a session, rotate encryption keys, or check
who did what in the audit log. The model-facing side of these controls is
in [Chat, agents and commands](chat-agents-commands.md); the test-backed
property list is in [docs/privacy.md](../privacy.md).

## Accounts, roles and permissions

Users live in `hans.json` (`users[]`: `username`, `passwordHash`, `role`).
Create hashes with `hans hash <password>`; usernames must match
`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`. `hans init` creates the first user as
`admin`.

Roles map a name to a permission list in `config.roles`. The built-ins
always exist and cannot be redefined: `user` has no permissions, `admin`
has `"*"`. Custom roles are additive, and `users[].role` must name a
defined role (it defaults to `user`):

```json
"roles": { "search-user": ["mcp:search"] },
"users": [
  { "username": "admin", "passwordHash": "scrypt$…", "role": "admin" },
  { "username": "dana",  "passwordHash": "scrypt$…", "role": "search-user" }
]
```

Permissions are lowercase identifiers (`^[a-z0-9][a-z0-9:_-]{0,63}$`);
`"*"` is reserved for the built-in admin wildcard. `GET /api/me` reports
your own `permissions` — never any MCP configuration values.

### The MCP permission gate

An MCP server may carry an optional `permission` (e.g. `"mcp:search"`).
Its tools are then offered to — and callable by — a session only when the
**session owner's role** holds that exact permission or `"*"`. The gate
comes from the authenticated owner, not from the model: subagents inherit
it, and a hallucinated call is rejected. Without `permission`, only the
`mcp.agents` allowlist applies (pre-existing behavior). No agent entry
means no MCP tools — `plan` stays read-only by default.

Carve-out #103 (Owner decision 2026-12-17): user-owned **web** MCP servers
are owner-implicit instead. Their tools use owner-encoded ids
`mcp__u<hex-owner>.<hex-name>__<tool>`, need no `mcp.agents` entry and carry
no `permission` field — ownership alone is the allowlist, and a foreign
owner's id is indistinguishable from an unknown server. `plan` sees no user
server. Operator-configured servers keep the permission-gate model described
above.

Agents (`general`/`build`, never `plan`) can prepare MCP configuration
changes with `mcp_config_propose`, but nothing is written until the owner
confirms the proposal over the API; operator-target proposals need the
admin role. Proposals never carry credentials, and audit/events only carry
the proposal id, field names and outcome. See
[`docs/mcp-admin.md`](../mcp-admin.md#agent-proposed-configuration-changes-93-phase-1).

Warning: MCP
servers run **outside** the per-user sandbox as trusted, operator-
configured processes; see the [README](../../README.md#mcp-servers).

## SSO behind a trusted proxy

Hans has no built-in IdP. Authentik, Keycloak or oauth2-proxy can
terminate OIDC and forward the authenticated username in a header:

```json
"sso": {
  "mode": "header",
  "headers": ["X-Forwarded-User", "Remote-User"],
  "trustedProxies": ["10.0.0.0/8", "fd00::/8"],
  "allowBasicAuth": false,
  "autoCreateUsers": false
}
```

Rules (all fail-closed):

1. A header name is honored only when the TCP peer is inside
   `trustedProxies` (CIDR list; must be non-empty in `header` mode).
2. Exactly **one** configured name must appear **exactly once**. Two
   aliases, a repeated header, or a case variant → `401`, before any
   Basic/cookie fallback, even with `allowBasicAuth: true`.
3. `sso.headers` is a non-empty list of distinct names; the legacy
   `sso.header` string still works as a one-name list. Setting both is a
   configuration error — there is no silent precedence.
4. In `header` mode password login is off unless `allowBasicAuth` is
   `true`. Forwarded users must already exist in `hans.json` unless
   `autoCreateUsers` is explicitly `true`; implicit creation is **off by
   default**, preserving the existing fail-closed behavior (unknown
   principals were already rejected). Forks or deployments that relied on
   implicit creation must opt in. Prefer explicit provisioning through
   `POST /api/admin/users`. There is no anonymous access.
5. A disabled user is rejected on every path (Basic, SSO header and an
   already-issued cookie) until an admin enables them again.

Only deploy this when the proxy is the sole path to Hans and strips any
client-supplied copies of these headers.

## Session sharing (opt-in)

`sharing` is a separate, disabled-by-default operator opt-in
(`sharing.enabled`, `sharing.allowPublic`, `sharing.allowedUsers`):

- An owner may grant **read-only** access to named configured users and,
  if `allowPublic` is set, to **all authenticated configured users** —
  never to anonymous callers. API: `GET`/`POST /api/sessions/:id/shares`,
  `PATCH /api/sessions/:id/shares/public`, `DELETE /api/sessions/:id/shares/:username`.
- `allowedUsers` is a strict list of existing usernames; unknown targets,
  duplicates and self-shares are rejected. `allowPublic` requires
  `enabled`, and the API returns `403` when sharing (or public sharing)
  is off, regardless of whether the session exists.
- Recipients see the **whole transcript**, including subagent sessions,
  but cannot write, rename, interrupt, delete or re-share it. Slash
  commands are owner-only.
- There is **no redaction, per-message scope or expiry**: a grant lasts
  until the owner revokes it or the session is deleted, and recipients
  can copy what they read. Treat sharing as publishing the transcript.
- Config changes need a restart. Existing grant rows are retained but
  inert while `enabled: false` (public flags inert while
  `allowPublic: false`); switching a flag on later makes retained rows
  effective again — review grants before enabling.

Residual risks and the tests behind them:
[docs/privacy.md](../privacy.md).

## Client attachments (control plane)

Session-bound client attachments (`attachments` config block, #89) are an
owner-only, in-memory control plane for future browser panes/remote actions —
not a browser or sandbox feature. Endpoints live under
`/api/sessions/:id/attachments`: `POST` attach with
`{"surface","version","capabilities","role"?}`, `GET` sanitized list
(`surface,id,role,connected,lastSeen`), `DELETE /:attId`, long-poll
`GET /:attId/command`, and `POST /:attId/result`.

- Only the session owner may use them; foreign/invisible ids answer `404`
  and readable sharing recipients answer `403`.
- One **controller** plus up to four **viewers** per
  `(owner, session, surface)`. `role` is `"controller"` (default) or
  `"viewer"`. A second controller attach replaces the old controller,
  invalidates its token and emits `attachment.replaced`; viewers are never
  replaced and never receive commands. A viewer can read the owner surface
  but cannot drive the browser: action/control routes require the
  controller. Hard caps are 4 viewers per key and 128 attachments per owner
  (`409` beyond them); there is no global cap across owners.
- `attachments.idleTtlSeconds` (strict block, default 300, 1..=3600) expires
  idle attachments; a peer loss detected when a command/result write fails
  marks the attachment disconnected with a documented 10 s grace. Expiry/
  detach/disconnect fail pending requests and never replay commands/results.
- Payloads are capped (capabilities ≤4 KiB, args ≤16 KiB, result body ≤64 KiB)
  and stay in memory only: never in SQLite, audit rows, logs or events. The
  event bus emits only ids/status (`attachment.attached|detached|replaced|control`).
- The headless `browser_*` tools (#91/#88) work **without** an attachment; an
  active attachment of the same owner and session is required for the
  *visible* surface (#92): frame production and the action/control HTTP
  routes. Otherwise those calls fail closed with a fixed error and no
  fallback; frame `GET` serves only already-captured owner-bound artifacts.
  See [docs/browser-surface.md](../../browser-surface.md) for the #90 sandbox
  foundation, the implemented headless surface and the visible surface.

## Browser sandbox profile (#90)

Issue #90 adds the fail-closed execution profile for browser processes;
#91/#88 add the shared **headless** tool surface on top of it. There is still
no GUI, takeover, streaming or sign-in (#92/#66 remains deferred).

The strict `browser` config block is disabled by default; unknown keys, wrong
types and out-of-range values fail startup even while disabled. Key fields:
`enabled` (bool, default `false`), `engine` (`"cdp"` default | `"mcp"`),
`server` (required iff `engine: "mcp"`), `maxTextBytes` (default 32768,
256..=262144), `idleTTL` (seconds, default 300, 1..=86400),
`maxConcurrentPerUser` (default 2, 1..=64), `maxConcurrentGlobal` (default 8,
1..=512), `prewarm` (default `false`), and `sandbox`:

```json
"browser": {
  "enabled": false,
  "engine": "cdp",
  "sandbox": {
    "enabled": true,
    "transport": "pipe",
    "binary": "/opt/browser/chrome-headless",
    "socketDir": "/run/hans-browser",
    "idleTTL": 300,
    "maxMemory": 2147483648,
    "maxProcesses": 64,
    "envAllowlist": []
  }
}
```

With `enabled: true`, `sandbox.enabled` must stay `true`, and both
`sandbox.binary` (absolute canonical existing executable, operator-pinned — no
auto-install/download/discovery) and `sandbox.socketDir` (absolute canonical
writable non-world-writable directory that must not overlap `dataDir`, DB,
config, `sharedFolders` or workspaces) are required. Specified paths are
validated even when the feature is disabled. `envAllowlist` accepts only
POSIX names and rejects `HANS_*`, secret-like (`*_KEY`, `*_SECRET`, `*_TOKEN`,
password/credential words), auth/session/agent/netrc names and `PROXY`
variables plus dynamic-loader/interpreter hook names (`LD_*`, `PYTHON*`,
`NODE_*`, `BASH_ENV`, ...); fixed `PATH`, `HOME=<profile>`,
`TMPDIR=<profile>/tmp`, `USER=hans-<username>`, `LANG=C.UTF-8` and
`NO_COLOR=1` are set by the helper, plus
`HANS_BROWSER_SOCKET=<profile>/cdp.sock` only with `transport: "socket"`
(the default `transport: "pipe"` has no socket).

There is exactly one persistent profile per user, shared by all of that
user's sessions, at `<sandbox.dataDir>/<username>/browser/profile`; session
IDs are still validated (`^[A-Za-z0-9_-]{1,128}$`) but never select the path.
In root mode the per-user base is locked down
and made root-owned `0710` (group = user GID) before any recursive chown, so
the sandbox UID cannot rename `browser/` or swap entries during migration; the
recursive handover is FD-relative (`*at`/`O_NOFOLLOW`) and never follows
symlinks. An existing `browser/` directory is only accepted when it is exactly
root:999/mode `0710` (otherwise browser startup refuses it), the profile
itself is owned by the user's dedicated sandbox UID/GID and mode `0700`, its
path is verified against the opened directory device/inode and canonical path,
and cleanup uses FD-relative `O_NOFOLLOW` deletion. With
`transport: "socket"` the only CDP socket is `<profile>/cdp.sock` (AF_UNIX,
never TCP loopback or a tool-supplied path); the default `transport: "pipe"`
uses the helper's stdin/stdout and creates no socket at all.
In socket mode the root server `lstat`s the path before connecting and refuses anything
that is not a real socket of the profile's sandbox UID (a symlink is never
followed); the path can still be swapped between that check and `connect`,
so after connecting and before sending the WebSocket handshake, the server
checks `SO_PEERCRED` and rejects a peer whose UID is not the profile's
sandbox UID - a raced foreign peer is contacted but receives zero bytes, so
a browser-planted symlink to a foreign or privileged socket fails closed
without exchanging data (fixed error text, no path or credentials echoed).
Profiles persist: idle TTL, session
delete (including descendant sessions atomically from the same DB
transaction), offline retention pruning of archived trees and server shutdown
stop the process group at most and keep the data; the next start reuses it.
The owner can delete it with `DELETE /api/sessions/:id/browser/profile`
(owner-only, foreign session `404`), and the owner-wipe hook
`App::wipe_user_data` removes it on user wipe. An owner deletion outranks
running captures: the frame pump does not restart the browser for the
attachment that was active during the deletion, and nothing starts again
until an explicit `browser_open` or a new attachment. The browser helper's
supervisor (not the server) is the child subreaper: it reaps adopted browser
descendants from the start, and after the browser itself ends the drain is
bounded, so their zombies do not count against the sandbox UID's process
limit. The server keeps ordinary child behavior and only stops the browser
process group. A 512 MiB per-user disk cap is
checked before every start and re-checked by the idle reaper (at most every
5 s per user while a ready process is live), which stops a browser that grew
past it (symlink-safe allocated-block walk including directory blocks,
bounded by a depth cap and entry budget; a transient walk error
(EMFILE/ENFILE/EIO) is retried once, then fails closed). No
browser process is started on over-cap data, though the profile directory is
opened, validated and re-secured before the cap check; over-cap data is kept,
and a running browser can exceed the cap between checks. Legacy pre-#105 session directories are pruned on first start without
touching `profile/` or following symlinks. Exactly
one browser process runs per user with serialized CDP access. Per-user/global
concurrency caps apply; sessions of one user deliberately share the profile
and process (the user is the trust boundary). `hans doctor` shows a sanitized
`browser` summary (no paths/secrets).

The `hans sandbox-exec --browser` helper refuses to run without root and
dedicated `--uid`/`--gid >= 1000`; it applies Landlock (ABI ≥ 4, writable only
the profile, read-only system runtime plus exact binary, and no workspace,
shared folders, dataDir, DB, config, secrets, `/proc`, `/dev/shm` or `/opt`
— config validation rejects those paths overlapping the read-only system
roots `/usr`, `/bin`, `/lib*`, `/etc/ssl` etc. while the CDP browser is
enabled), re-checks executable access after UID drop, seccomp
(`AF_UNIX` only unless `--allow-network`; then `AF_INET`/`AF_INET6`),
dedicated limits without the short-command `RLIMIT_CPU` kill, optional sibling
cgroup `hans-browser-<uid>`, `PR_SET_PDEATHSIG` (direct browser process on
server death; descendants rely on process-group cleanup), and a process
group killed on stop/reap/shutdown or owner deletion (the stored profile
data is not deleted by the first three). TCP bind
is denied even with network access, so CDP cannot listen on TCP. In root
deployments the shared `browser/` parent is root-owned mode `0710` with
reserved GID `999` granted only to the browser helper; sandboxed `shell`
processes have no supplementary groups and cannot traverse it to attach to a
CDP socket. Since exactly one browser process runs per user (#105), all
sessions of that user share it deliberately; there is no same-user sibling
browser process left to probe (`AF_UNIX` connect is not mediated by
Landlock, and the user is the trust boundary).

Network gates: an explicit `sandbox.allowNetwork: false` (the code default is
now `true` as of 2026-12-17) starts **no browser process** and causes no page
traffic; `local` runtime, non-root supervisors, missing
helper/UID resolver, Landlock < 4 or a disabled/missing sandbox block report
`unsupported` with a fixed error and no fallback/no profile creation. With
`allowNetwork: true`, the browser keeps the same family-only network residual
risk as `shell`: loopback, RFC1918, link-local and cloud-metadata endpoints are
reachable; there is no destination, port or URL allowlist/proxy/TLS inspection.
Profiles are secret material once an engine stores cookies/logins (never in a
workspace or `sharedFolders`; persistent per user and removed only by owner
deletion or user wipe, not by session deletion). Since exactly one browser
process runs per user, all sessions of that user share it deliberately; the
shell isolation relies on the root-owned parent and helper-only traversal
group. Details and test map:
[docs/browser-surface.md](../../browser-surface.md),
[docs/privacy.md](../../privacy.md), [docs/architecture.md](../../architecture.md).

## Headless browser tools (#91/#88)

With `browser.enabled: true`, `sandbox.allowNetwork: true` and a `browser`
permission (or the configured MCP server's permission for `engine: "mcp"`),
non-`plan` agents get ten strict tools: `browser_tabs`, `browser_open`,
`browser_navigate`, `browser_focus`, `browser_close`, `browser_snapshot`,
`browser_find`, `browser_evaluate`, `browser_console` and
`browser_network_list`. The same tools and schemas are available as Code Mode
globals. Both backends use one `BrowserManager`; MCP servers cannot publish a
second, looser `browser_*` schema.

- `engine: "cdp"` lazily starts the #90 profile (`starting→ready→failed|unsupported`
  with a bounded wait), reaps idle contexts, prewarms when configured and caps
  concurrency per user and globally. All traffic goes to the profile's `AF_UNIX`
  socket; there is no TCP listener or browser discovery.
- `engine: "mcp"` needs no local profile. `browser.server` must name an
  HTTP MCP server with `principalSecret` and `permission`; each `tools/call`
  carries a signed `(user, session, tool)` assertion and MCP policy still
  applies.
- Every page tool requires an explicit `tabID` (no implicit active tab). Tabs
  are scoped to the authenticated `(username, sessionID)`; foreign or stale
  IDs are rejected. URLs are limited to `http`/`https`/`about:blank` (no
  userinfo, `file:`, `javascript:` or `data:`), and the final URL after a
  redirect is revalidated.
- Results are capped at `browser.maxTextBytes`, scrubbed of configured secrets
  and URL credentials, and marked as **untrusted page data** before the model
  sees them. No page content reaches audit, events, the database or error
  messages; failures use fixed errors. Every gate failure and any hallucinated
  `browser_*` name is hard-rejected before a backend or profile is touched.

## Encryption at rest

Session titles, message content, tool-call payloads, goals, automation
data and stored function sources are sealed with ChaCha20-Poly1305 under
a per-user key derived (HKDF-SHA256) from the master key, bound to the
owner username as associated data — a copied row fails to decrypt under
another user.

- `encryption.key` is a base64 32-byte master key (`hans keys generate`).
  Without an explicit key it is derived from `config.secret` (still
  encrypted at rest, but rotating `secret` then makes old rows
  unreadable — prefer an explicit key). `HANS_ENCRYPTION_KEY` overrides.
- `hans keys rotate` re-encrypts the whole database and updates
  `encryption.key`: it writes a timestamped `hans.json.bak-*` **before**
  re-encrypting, migrates in one transaction, and updates the config
  atomically. `hans keys rotate --new-key <base64>` uses a chosen key.
  It refuses to run while `HANS_ENCRYPTION_KEY` is set to a different
  key, because the env override would keep winning.
- Rows written before encryption existed remain readable; rotation
  encrypts them too.

## Audit log (admins)

The append-only audit log records logins (`password`, `sso`, `failed`,
`rate-limited`), session create/update/delete, messages, tool executions,
shares, automations, functions and goal changes — **never message or
tool-output text**. SQLite triggers reject `UPDATE`/`DELETE` on it.
Admins read it at `GET /api/audit?limit=100` (limit 1–1000, default 100);
every other role gets `403`.

Abuse limits (`limits.loginPerMinute` 10, `messagesPerMinute` 60,
`toolCallsPerMinute` 240; `0` disables) return `429` with `Retry-After`;
a rate-limited tool call becomes a failed tool result the model can see.

## Config file privacy

`hans.json` holds password hashes, the server secret, the encryption key
and MCP env values, so it must be private:

- Mode `0600` (owner read/write only). `load_config` **fails closed** on
  a group/other-readable file instead of silently chmodding it — run
  `chmod 600 hans.json`.
- It must never sit inside a `sandbox.sharedFolders` entry or a user
  workspace; startup refuses those overlaps.
- No API returns the config file or passwords, and there is no endpoint
  to change a password — edit `users[]` with a fresh `hans hash` output
  and restart.

### Reloading config without a restart (admins)

After editing `hans.json`, an admin can call
`POST /api/admin/config/reload` (other roles: `403`). It re-reads and fully
validates the file first; a bad file leaves the running server untouched
(`400`). Only `mcp` (servers, agent allowlists, timeout), `models` (catalogue
entries and per-model `promptGuidance`) and `toolGates` are hot. Changes to
users, roles, permissions, secret, db, host/port,
sandbox, browser binary/socket settings, SSO or encryption are rejected with
`409` and a list of changed key names — restart the server instead. There
is deliberately no file watcher and no live user/role reload (a typo could
lock everyone out). Responses, audit rows and events contain only a
generation number, key names and an outcome, never config values.

Architecture and threat model: [docs/architecture.md](../architecture.md).
