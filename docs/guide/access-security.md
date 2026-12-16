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
means no MCP tools — `plan` stays read-only by default. Warning: MCP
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
  "allowBasicAuth": false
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
   `true`. Forwarded users must already exist in `hans.json`. There is
   no anonymous access.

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
`{"surface","version","capabilities"}`, `GET` sanitized list
(`surface,id,connected,lastSeen`), `DELETE /:attId`, long-poll
`GET /:attId/command`, and `POST /:attId/result`.

- Only the session owner may use them; foreign/invisible ids answer `404`
  and readable sharing recipients answer `403`.
- One active attachment per `(owner, session, surface)`. A second attach
  replaces it, invalidates the old token and emits `attachment.replaced`;
  the old client never auto-returns.
- `attachments.idleTtlSeconds` (strict block, default 300, 1..=3600) expires
  idle attachments; a peer loss detected when a command/result write fails
  marks the attachment disconnected with a documented 10 s grace. Expiry/
  detach/disconnect fail pending requests and never replay commands/results.
- Payloads are capped (capabilities ≤4 KiB, args ≤16 KiB, result body ≤64 KiB)
  and stay in memory only: never in SQLite, audit rows, logs or events. The
  event bus emits only ids/status (`attachment.attached|detached|replaced|control`).
- Future surface-bound tools (`browser_*`) require an active attachment of
  the same owner and session; otherwise the call fails closed with a fixed
  error and no fallback. See [docs/browser-surface.md](../../browser-surface.md)
  for the deferred browser design.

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

Architecture and threat model: [docs/architecture.md](../architecture.md).
