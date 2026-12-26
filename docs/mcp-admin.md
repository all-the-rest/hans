# MCP servers over the API (#62)

Admins can create HTTP MCP servers from the UI instead of only toggling
operator-preconfigured ones (#58 inventory). Stdio servers stay
operator-file-only.

## Who may do what

Only users with the `admin` role (the same rule as the provider-key and
MCP-toggle routes). Non-admins get `403` (`admin role required`) on every
route below, before any name lookup. Unknown names get `404`. Servers
created here are operator configuration, shared by the whole instance like
a file-configured one. **User-owned servers are separate** (#103): they are
never written to `hans.json`, are keyed by `(owner, name)` in the
`user_mcp_servers` table and are managed through the per-user routes
described in the "User-owned servers" section below.

| Route | Effect |
|---|---|
| `POST /api/mcp/servers` | Validate, persist to the operator config (0600, atomic), register runtime-disabled. `201` sanitized summary. |
| `POST /api/mcp/servers/:name/test` | Throwaway `initialize` + `tools/list` handshake; sanitized status + tool names. Never changes connection/toggle state. |
| `POST /api/mcp/servers/:name/reconnect` | Clear failure state, enable, retry the real handshake; clears `needs_auth` on success. For sandboxed stdio servers this targets the admin username's fallback pool entry. |
| `POST /api/mcp/servers/:name/stop` | Stop a live connection/process now; the next call restarts transparently. Trusted servers stop their singleton unchanged. Sandboxed stdio servers target one pool entry and require `username` plus optional `session` (query `?username=…&session=…` or JSON body `{"username": "…", "session": "…"}`; omitted session = deterministic `user:<username>` fallback); missing username answers `400`, unknown server/entry `404`. Audited as `mcp.server.stop` with the server name only. |
| `DELETE /api/mcp/servers/:name` | Only for API-created servers: removes the config entry and the runtime registration. Operator-file servers answer `409` (`server is operator-managed`). |

Test and reconnect answer `200` with a sanitized body even when the
handshake fails (`status` + fixed `error` code), because the server
record itself is healthy from Hans' point of view — the same style as
the #58 toggles. Error codes are fixed: `authentication_failed`,
`timeout`, `unavailable`. Upstream text, URLs and credentials never
appear in any response.

## Create body (strict)

```json
POST /api/mcp/servers
{
  "name": "search",
  "description": "optional, max 512 chars",
  "transport": "url",
  "url": "https://mcp.example.com/mcp",
  "auth": {"kind": "bearer", "value": "<accepted once>"}
}
```

- Unknown keys are rejected (`400`). Wrong types are `400` with a fixed
  message; no request value is echoed.
- `name`: same shape as the config parser (`valid_mcp_server_name`:
  ASCII alphanumerics, `-`, `_`, no `__`), plus at most 64 chars.
  Duplicates answer `409`.
- `transport` must be `"url"`. `"stdio"` answers a fixed `400`
  (`stdio MCP servers cannot be created over HTTP`): an HTTP request
  must never select a local executable to spawn — that would be remote
  code execution for any admin-session holder, with none of the
  operator's file-level review. Stdio remains file-only.
- `url`: at most 2048 chars, no whitespace/controls/fragment, never URL
  credentials (`user@host`). This is stricter than the operator file
  (which accepts any http(s) URL): `https` anywhere, plain `http` only
  to loopback/LAN targets (loopback, private, link-local, CGNAT,
  `localhost`, `*.local`, or a single-label intranet hostname) so a
  credential is never sent over plaintext to the public internet.
- `auth`: optional. `{"kind": "none"}` (or omitted) sends nothing.
  `{"kind": "bearer", "value": …}` sends `Authorization: Bearer <value>`.
  `{"kind": "header", "name": "X-Api-Key", "value": …}` sends that header
  (`name` optional, default `Authorization`, value then sent verbatim).
  Values are 1..4096 bytes without control characters.

## Storage

The credential is accepted once and written server-side into the
operator config file (`hans.json`, mode `0600`, atomic temp+rename like
the #60 provider keys; unknown fields preserved). A created entry looks
like:

```json
{"name": "search", "url": "https://mcp.example.com/mcp",
 "managedBy": "api", "description": "…",
 "auth": {"kind": "bearer", "value": "<value>"}}
```

`managedBy: "api"` is the marker that makes a server deletable over the
API; every inventory entry (`GET /api/mcp/servers`, including the
permission branch) emits it for API-created servers and omits it for
operator-file servers (#80), so consumers can keep remove/connect
affordances truthful across reloads. The config parser validates it
(only `"api"`), along with
`description` and `auth`, so a restart round-trips the entry.
Creation also adds the name to `mcp.agents.general` in the config (and
the runtime allowlist): `plan` stays MCP-free, `build` is unchanged.
Without a config file path (`config_path` unset) creation and deletion
answer `409` (`runtime configuration is unavailable`). There is no
environment override for MCP servers, hence no env-managed conflict.

The server starts runtime-disabled (the #58 toggle state): it appears
in `GET /api/mcp/servers` as `disabled`, connects via the existing
`POST …/connect`, and its tools then reach agents per `mcp.agents` +
the optional per-server `permission` role gate (API-created servers
carry no `permission`, so the allowlist alone decides).

Deletion removes the entry and prunes the name from every
`mcp.agents` list — the config parser rejects allowlist references to
unknown servers, so a dangling reference would break the next load.

## Test / reconnect / `needs_auth`

`…/test` runs the handshake on a throwaway connection (timeout
`min(mcp.timeoutMs, 30s)` per HTTP request) and reports the discovered
tool names (bounded, sanitized; descriptions are not returned). It does
not enable the server for any agent and does not mutate connected,
toggled, backoff or auth state.

When a real connect handshake fails with HTTP 401/403, the server's
inventory status becomes `needs_auth` (#58 statuses otherwise unchanged:
`disabled`, `ready`, `backing-off`, `failed`, `starting`). A runtime
401/403 on a tool call — or a tool result carrying the fixed `needs_auth:`
upstream-auth code (#161) — sets the same status and withdraws the tools
until a reconnect succeeds.
`…/reconnect` re-runs the handshake for real: success clears
`needs_auth` and leaves the server ready; failure keeps the record with
a fixed error code. Completing an OAuth flow is out of scope — if the
upstream rotated its token, an operator updates the credential in the
config file (or deletes and re-creates the server).

## Limits and audit

Test (`…/test`) for a sandboxed stdio server spawns a throwaway confined
process under the admin username's fallback identity and still returns the
sanitized fixed codes; when confinement is unavailable the handshake fails
closed (`unavailable`). The inventory/detail views report
`status: "sandbox-unavailable"` plus additive `sandbox`/`sandboxAllowNetwork`
flags, never command, args, env or URL. HTTP servers created over the API
remain unsandboxed.

Creation attempts are rate-limited per user (10/min, login-limiter
pattern): excess attempts answer `429` with `Retry-After` before any
validation. Test/reconnect/delete are not separately limited.

Audit actions (detail is the server name only — never URL, description
or credential): `mcp.server.create`, `mcp.server.test`,
`mcp.server.reconnect`, `mcp.server.delete`.

## Session and automation MCP subsets (#106)

A session can be narrowed to a subset of MCP servers at any time, not just at
creation. `PATCH /api/sessions/:id` accepts `mcpServers` beside
`title`/`model`/`pinned`/`archived`/`systemPrompt` (the session prompt is
free text; the automation `systemPrompt` below is the enum):

- Array of strings, de-duplicated in first-seen order, at most 64 entries;
  `null` and other shapes are a fixed `400`. (Session *creation* still
  accepts `null` as absent, meaning no selection; PATCH rejects it because
  clearing a stored selection would widen.)
- **Narrowing only.** A stored subset can never be widened or cleared back to
  "no subset"; a session without one starts from everything its owner may use.
  An empty array is the valid narrowing to *no MCP servers*.
- Every name is validated owner-scoped exactly like creation: an operator
  server must exist and pass the owner role's `permission`, an own user server
  must exist under the owner key. Unknown, foreign or stale names fail closed
  with `400` (`unknown MCP server: …`, `MCP server not permitted: …`).
- A foreign session answers `404` when it is not visible to the caller and
  `403` when it is readable through a grant or public share but not owned;
  with sharing disabled it stays `404`.
- The write is a compare-and-swap against the row the narrowing check read:
  a concurrent change answers `409` (or `404` if the row vanished) instead of
  overwriting blindly. Repeating the stored value is a no-op - no write, no
  audit row, no event.
- A real change publishes `session.updated` with `fields: ["mcpServers"]` and
  the name array only (never URL, credential or config content). The next model
  step of that session resolves the new subset; forks inherit the stored value
  and subagent children store the effective intersection below.

The **effective** subset of one step is the intersection of the stored session
subset and the run pin (`session ∩ pin`), with an absent side meaning "no
restriction": no pin and no stored subset is unrestricted within the agent
allowlist, an empty stored subset stays empty even with a non-empty pin, and a
pin can never bring back a server the session dropped. The same value gates
MCP calls and, in `engine: "mcp"` mode, the external browser backend (it is an
MCP server like any other: its tools are only offered when the subset selects
it). In `engine: "cdp"` mode browser calls are native and are not gated by the
MCP subset. Once a pin is adopted the offer is frozen on the first successful
pinned step while dispatch re-resolves each step, so a narrowing session PATCH
still tightens dispatch; a failed session read or a vanished row fails closed
and does not freeze the offer. The frozen offer is not an availability
allowlist: dispatch re-resolves the live registry, so a server that was
unreachable during catalogue discovery can recover and be dispatched even
though its tools are absent from the frozen offer (and an offered server can
be down at dispatch) - only the effective subset (session ∩ pin) stays a
hard cap either way.

Child/subagent sessions store `parent ∩ pin` - never `pin` alone and never the
union. The `systemPrompt` pin applies only to the delivered turn: a child
inherits the MCP subset but never the prompt mode, so `"default"` never strips
a child agent's own prompt.

Automation actions accept two optional run options (on the top-level action
only; a `decide` action's chosen branch inherits them and may not carry its
own - a branch with `mcpServers` or `systemPrompt` is a fixed `400`):

| Field | Values | Default |
| --- | --- | --- |
| `mcpServers` | subset of servers the automation owner may use (operator with permission or own user server), max 64 | `[]` (no MCP servers) |
| `systemPrompt` | `"default"` (standard Hans prompt) or `"agent"` (plus the target agent's prompt), any other value `400` | `"default"` |

Validation runs in `prepare` with strict types and owner scope; effective values
are persisted on the action like `notify`. At run start the subset is resolved
once against the live registry (revoked/deleted names drop out, never widen)
and pinned on the delivered inbox message together with the prompt choice. The
consuming turn keeps that pin: its MCP tool definitions are captured on the
first successful pinned step (a failed or vanished session read defers the
capture) and reused, so a config reload cannot swap them. The pin narrows
the session subset (never widens it), so a session PATCH that narrows can still
tighten dispatch mid-run. A pin delivered while the turn is already running
applies from the next step; the first pin wins, later deliveries never replace
it, and the terminal drains (success or max steps) deliver messages but adopt
nothing because no step follows - their row is claimed, so such a pin is lost
for later runs instead of being deferred.

**Migration:** an automation created before #106 has no stored options, so its
next run uses the new defaults (`[]` and `"default"`) - it no longer offers MCP
tools and no longer includes the agent-specific prompt. An inbox row already
queued before the upgrade carries no `runPins` and keeps the old per-step
behaviour. There is no automatic backfill. `plan` still sees no MCP tool, pin or
not; `systemPrompt` only selects prompt text and never changes tool policy, so
`plan` stays read-only in either mode. The `decide` provider call itself has no
tools and no Hans system prompt, so the options only affect the
prompts/branches it delivers.

## Agent-proposed configuration changes (#93, Phase 1)

`mcp_config_propose` lets an agent PREPARE a typed MCP configuration change;
it never writes. The tool is offered to `general` and `build` only - `plan`
never gets it, and the dispatch repeats that check. The owner (or an admin
for the shared operator configuration) confirms the proposal explicitly
through the HTTP API; only then is it applied through the same validated
write paths the admin and user-server routes use.

A proposal carries `target` (`operator` = the shared `hans.json`
configuration, `user` = the caller's own `user_mcp_servers` rows), `action`
(`create`/`delete` for operator, `create`/`update`/`delete` for user), the
server `name` and - depending on the action - `url`, `description` and
`enabled`. **Credentials are never part of a proposal**: an `auth` object (or
any unknown key) is rejected with a fixed error that never echoes the key,
because credentials stay write-only through the separate form
(`PUT /api/mcp/user-servers/:name/credential`, #103). A `null` description is treated as absent (unchanged); clearing a
description stays with the #103 `PATCH`. Operator-target proposals require
the `admin` role at propose time, again at approve time and to list/get them;
user-target proposals are owner-only and answer like the #103 routes while
`mcp.userServers.enabled` is the global switch.

At propose time the tool reads the current state (operator config root under
the shared config write lock, or the owner's row), builds the hypothetical
new state, and validates it: operator proposals must pass the FULL
`validate_config`, user proposals the same store and SSRF-egress validators
as the #103 API. The diff is computed against that state and reduced to
field paths/names only. A proposal is:

- **in-memory only** (decision for Phase 1: no DB schema),
- identified by a server-generated random id and a **SHA-256 content hash**
  over the typed content plus `(owner, session)`,
- bound to `(owner, hash)`: the session id is part of the hashed content, so
  any session of the same owner can confirm it while a foreign owner never
  can (the hash is not derived from the caller of the confirmation), and
- **short-lived**: 10 minutes (`410` after that); an expired entry stays as
  a tombstone for a further 10-minute grace window so the `410` remains
  observable, and is reaped (`404`) deterministically on the next registry
  access after TTL + grace. Every entry point that can observe it reaps
  (`propose`, `list`, `get`, `claim`, `deny`), and a confirmation itself
  reaps, so the answer never depends on whether an unrelated request ran
  first. An applied proposal is
  idempotent for the same window: a repeat approve answers `200` until the
  tombstone is reaped and `404` afterwards. At most 32 open entries per
  owner: applied and expired tombstones inside the grace window do not count,
  so a full tombstone slate never locks the owner out. The tombstone slate
  itself is capped at 256 per owner (oldest evicted first, which answers
  `404` like a reaped entry), so a propose loop cannot grow memory without
  limit even with a high rate and TTL.

The API view for the owner contains `id`, `hash`, `target`, `action`, `name`,
`fields`, `values`, `status`, `sessionId`, `createdAt` and `expiresAt`.
`values` is the sanitized display of the proposed values (`url`,
`description`, `enabled` - only the ones set) so the owner is not approving
blind: a proposal never carries a credential, the URL has passed the write
path's validation (no userinfo, controls or whitespace) and the description is
control-free. The content hash is deliberately shown as well: approval
repeats it and it is a non-secret integrity fingerprint, not a credential.
Audit rows and events never carry any of these values.

| Route | Effect |
|---|---|
| `GET /api/mcp/config-proposals` | Own active proposals only (`{data: [...]}`). A foreign proposal never appears. User-target entries are omitted while `mcp.userServers.enabled: false` (the fixed `403 UserServersDisabled` applies to the user routes); operator-target entries are shown only to admins. |
| `GET /api/mcp/config-proposals/:id` | One own active proposal; a foreign, unknown or expired id is the same `404` (an expired tombstone still answers the confirmation routes with `410`). A user-target proposal answers the fixed `403 UserServersDisabled` while the kill switch is off; an operator-target one answers `403 admin role required` to a non-admin. |
| `POST /api/mcp/config-proposals/:id/approve` | Body `{"hash": "<64 hex>"}`. Applies exactly once; repeats answer `200` with `status: "applied"` until the tombstone is reaped at TTL + grace. User-target approvals are gated by the kill switch, operator-target ones by the admin role (both re-checked). |
| `POST /api/mcp/config-proposals/:id/deny` | Explicit no-op: removes the proposal, changes no configuration; on an already applied proposal it answers `200 applied` and removes nothing (only until the tombstone is reaped, then `404`). A user-target deny is gated by the kill switch like approve; an operator-target deny stays available to its owner. |

The confirmation checks in this order: **state, then expiry, then hash**. A
missing/malformed hash body (wrong shape, length, non-hex or an extra key) is
a fixed `400`, before the proposal is even looked up. An already-`applied`
proposal answers `200` with `status: "applied"` until the tombstone is reaped
(a differing hash there is still `409`). A pending proposal past its TTL
answers `410` while the tombstone is retained - even with a wrong hash, the
expiry is checked first - and `404` once the grace window is over and it has
been reaped. A hash that differs from the stored one is `409` and does not
consume the proposal; a conflicting in-flight confirmation is `409`.

Tombstones are kept for the confirmation promises, not for reads: `get` only
sees active entries, so it answers `404` as soon as a proposal is expired
(before the grace window is over), while an applied one stays readable until
the TTL - `403` only for a caller who fails the read gate (kill switch for
user-target, admin role for operator-target). `approve` resolves the tombstone
first: an applied one answers `200` - the full view while the caller still
passes the read gate, otherwise status only (a differing hash is still `409`)
- and an expired one `410` even with a wrong hash. `deny` on an
applied tombstone is a `200` no-op and on an expired one `410`; the kill switch
is checked before it, but only for user-target entries, so `deny` of a
user-target tombstone answers `403` while the switch is off. Operator-target
confirmations are never gated by the kill switch: a demoted operator owner's
`deny` still answers `200`/`410`. The admin role still governs the operator
reads and a pending approve: `list` hides operator entries from non-admins,
`get` answers `403 admin role required`, and approving a pending operator
proposal answers the same `403` (it stays pending for an admin). An applied
repeat stays `200`, but only an admin gets the full view back; anyone else
gets `{id, status}`.

A confirmation that panics while applying never records an outcome: the entry
stays `applying` and the same owner's next approve/deny recovers it to pending
after 60 seconds (far below the 10-minute TTL), so the entry is never blocked
for the whole TTL. The window cannot distinguish a crash from an apply that is
merely slow, so a recovered claim may overlap one still running past 60
seconds; that is safe because every apply path re-checks the live pre-state
and converges on an already-written state instead of writing twice, and the
recovered claim's fresh fencing token ignores the late finish. Recovery is
owner-scoped (another owner's confirmation can never reset an in-flight
apply). The mutex itself is poison-recovered.

Approving re-checks the live state first. Each proposal stores a fingerprint
of the state it was computed against (the operator config entry, or the user
row's monotonic `updated_at` version): a same-named server recreated with
different content after a delete proposal, a row changed through the #103
routes, or a server created/deleted meanwhile with other content is drift,
and the proposal is discarded with a fixed `409` (`proposal no longer
applies`). An identical server that already exists - a retry after a partial
apply, or one created through the admin/#103 route - converges instead, and a
user update/delete whose store write happened before a crash converges too
when the row already carries the proposed values (or is already gone), so the
per-resource audit row is not lost. An update/delete proposal without a stored
pre-state fails closed with the same `409` (create proposals carry
`pre_state: None` by design: there is nothing to compare against), and a user
row is read under the shared config write lock so its version cannot change
between reads. A user update therefore never overwrites a newer row,
and an operator delete never removes a recreated same-named server. An
operator delete whose root entry is already gone converges on the deleted
state (a crash retry after the config write) instead of a `409` that
discards the proposal, and the per-resource audit row is still written
exactly once. Transient
store/config errors (database error, quota race) answer `500` and leave the
proposal pending for a retry; only genuine gone/changed outcomes answer
`409`. A failed per-resource audit write is treated the same way: the
proposal is not recorded as applied without its row, so a retry converges on
the already-changed state and writes it.

Operator proposals apply under the shared config write lock through
`mcp_admin`'s create/delete core (full validation, 0600 atomic write, policy
seed, runtime registration); a retry after a partial create (config written,
runtime registration missing) converges by registering the already-persisted
server instead of answering `500` on the duplicate until it is denied. The
converging path runs the same shared create invariants as the direct path
(bidirectional name reservation, policy seed, runtime registration), so a
manually created server can never bootstrap-approve its tools and the two
paths cannot drift, and it never duplicates the per-resource audit row: the
`mcp.server.create`/`mcp.user_server.create|update|delete` row is written at
most once per proposal, anchored to the proposal and the last delete of the
resource rather than to a name/time window. User proposals apply through
`user_mcp_store` and the owner reconcile; a failed reconcile never fails the
confirmation (the persisted row is the truth and the runtime converges
later).

Confirmations are rate-limited per user (10/min, login-limiter pattern,
`429` with `Retry-After`); the tool itself uses the per-user tool-call limit
plus its own 10/min proposal bucket. Audit actions are
`mcp.config_proposal.propose|approve|deny`: a propose row is
`{id}:{target}:{action}:{changed field paths}` (no server name), approve/deny
rows are `{id}:{server name}:{applied|stale|expired|denied}`. They never carry
a value, URL, description or credential. Applying a
proposal never bypasses the per-resource trail: a user-target approval writes
the same `mcp.user_server.create|update|delete` audit row and
`mcp.user_server` event (`{action, name, status}`) as the #103 routes, and an
operator-target approval writes `mcp.server.create|delete` (server name
only). The owner-routed `mcp.config_proposal` event carries
`{action, id, target, status}`. There is no pairing code in Phase 1;
cross-device pairing, if ever needed, belongs to a device UI channel, never
the chat transcript.

## User-owned servers (#103)

`mcp.userServers.enabled` (code default `true`) is the global kill switch.
An operator sets it to `false` to stop connecting and offering every
user-owned server; operator servers are unaffected. `plan` never sees a
user server. User-owned web servers are owner-implicit and automatically
active: there is no `mcp.agents` entry and no per-tool approval step, even
when the upstream tool list changes later. They are not subject to the
operator-server `permission` gate (they carry no `permission` field);
hallucinated calls are still resolved owner-scoped, so a foreign owner's id
is indistinguishable from an unknown server.

Storage is the `user_mcp_servers` table (one shared SQLite file, `username`
as the owner column): `username`, `name`, `url`, `description`, `auth`,
`enabled`, `created_at`, `updated_at`, primary key `(username, name)`.
There are deliberately **no columns** for `command`, `args`, `env`,
`permission`, `principalSecret`, `sandbox`, `sandboxEnv`,
`sandboxAllowNetwork` or `managedBy`: a user server is HTTPS-only with no
process and no per-server permission. `url` and `auth` are sealed with the
owner key and an AEAD namespace binding `(owner, name, field)`; `hans keys
rotate` re-encrypts them with every other sealed column, and the owner-wipe
hook deletes all rows for a user. Credentials are write-only: no response,
event, audit row or log contains a URL, credential, tool schema or config
value.

Owner-implicit access replaces `mcp.agents` for these servers: the owner
needs no allowlist entry and no tool approval, including when the upstream
tool list changes later. Operator names are reserved (a colliding user
create is refused), the same name may be used by different owners, and a
foreign owner's server is answered exactly like an unknown one — its
existence never leaks. Tool names are owner-encoded as
`mcp__u<hex-owner>.<hex-name>__<tool>` so a call resolves to one owner only.

Egress is hardened on both write and connect: `https` only, no userinfo or
fragment, no whitespace/controls, no private/loopback/link-local/CGNAT/
metadata literal. At connect time the host is resolved, **every** answer
must be a global unicast address, and the connection is pinned to that
address (no DNS rebinding). Redirects are disabled, proxy environment
variables are ignored, and each response is capped at 1 MiB. This path is
independent of `sandbox.allowNetwork` and documents the residual risk that
a user-controlled public endpoint can itself egress elsewhere.

### Routes

Every authenticated user manages only their own servers; no route is
admin-only and the owner is always the authenticated username, never a
request field. A foreign owner's server answers exactly like an unknown one
(uniform `404`, never `403`/`409`). With `mcp.userServers.enabled: false`
every route below answers a fixed `403 UserServersDisabled`. Base path
`/api/mcp/user-servers`:

| Route | Effect |
|---|---|
| `POST /api/mcp/user-servers` | Strict body `{name, url, description?}`. Persists, reconciles, `201` with the sanitized entry. |
| `GET /api/mcp/user-servers` | Own servers only: `{data: [{name, description, enabled, status, connected, protocolVersion, idleTtlSeconds, lastUsedAt, stoppedAt, createdAt, updatedAt}], limits: {maxServers, maxConcurrentConnections, idleTtlSeconds}}`. Never a URL or credential. |
| `PATCH /api/mcp/user-servers/:name` | Strict subset `{url?, description?, enabled?}` (`description: null` clears it). `200` sanitized entry. |
| `DELETE /api/mcp/user-servers/:name` | Removes the row, stops the live connection and reconciles. `200 {name, deleted: true}`. |
| `PUT /api/mcp/user-servers/:name/credential` | Write-only auth `{kind: "none"|"bearer"|"header", name?, value?}` (`none` clears). The value and header name never appear in a response. |
| `POST /api/mcp/user-servers/:name/test` | Throwaway handshake; sanitized `{name, status, error, protocolVersion, tools, toolCount}`. Never changes the live connection. |
| `POST /api/mcp/user-servers/:name/reconnect` | Real handshake retry on the owner's entry; a failure is a fixed error class, never upstream text. |
| `POST /api/mcp/user-servers/:name/stop` | Stops the owner's live connection now; the next call restarts transparently. |

A method mismatch on a known shape answers `405`; unknown tails and
undecodable names answer `404`. Bodies are strict: unknown keys answer one
fixed `400` (`invalid MCP server`) without echoing a value. In particular
`command`, `args`, `env`, `transport: "stdio"` (or any stdio marker),
`principalSecret`, `permission`, `sandbox*`, `managedBy` and file paths are
never accepted: a user server is HTTPS-only and has no process. `name` uses
the config shape (ASCII alphanumerics, `-`, `_`, no `__`, at most 64 chars):
an invalid name answers `400`, a collision with an operator server `409`
(`MCP server name is reserved`) and an existing own name `409`
(`user MCP server already exists`). The URL must pass the hardened egress
policy below at write time and is revalidated at connect time. Descriptions
are at most 512 characters without control characters.

### Quotas, limits and audit

10 servers per user are enforced by the store (the API answers
`409 user MCP server quota exceeded`), and the 3600 s idle TTL is applied in
the runtime config. 8 concurrent connections per user is enforced by the
runtime (`mcp::user_slots`): every live user-server connection holds one
per-owner slot for its lifetime, a connect that would exceed the cap is
refused with a fixed `409` (`test`/`reconnect`) or a fixed connect error, and
a reaped, stopped or failed connection releases its slot. `test` probes count
too, so probing cannot exceed the same budget. `GET` reports all three numbers
under `limits`.

Server writes (create/update/delete), credential writes and
test/reconnect/stop probes are rate-limited per user through the login limiter
(10/min per class): excess answers `429` with `Retry-After` before any
validation. Audit actions are
`mcp.user_server.create|update|delete|credential|test|reconnect|stop` with the
server name (and a fixed status class for test/reconnect) only — never URL,
credential or config content. The owner-routed `mcp.user_server` event carries
`{action, name, status}` only. Every persisted write is followed by a
reconcile under the shared config write lock (`App::reconcile_user_servers`,
serialized with reload and the admin writers, so a stale snapshot can never
overwrite a newer one); existing sessions re-resolve tools at their next step.
A failed reconcile never fails the request: the persisted row is the truth,
the response/audit/event are still produced and one fixed content-free warning
is logged until the next successful reconcile converges the runtime.
