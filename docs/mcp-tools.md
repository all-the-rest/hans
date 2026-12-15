# Per-tool MCP controls (#63)

Hans #58 inventories MCP servers with tool names; #63 adds the owner
controls OpenChat needs to review the *tools* of a server: a detail view
with descriptions, input schemas and explicit classifications, an
approved-snapshot lifecycle (new or changed tools start disabled until
an admin approves them), per-tool enable/mode state, and a single
permission-gated run endpoint for the UI "test" action.

## Owner model

MCP servers are operator/global configuration (#62), so tool state is
**server-global**, never per-user. Descriptions and input schemas (live
and approved copies) are sealed at rest with the operator owner's key
(AEAD AAD = operator username, the same construction as sessions). The
operator owner is the **first `admin` in the config**; with several
admins the state is shared operator state sealed to that first admin,
and every admin may mutate it (mutations decrypt with the row's owner,
never the caller's). All mutation/run routes are admin-only — a
non-admin gets `403` before any lookup. Per-user non-owner tool
policies are out of scope. Rotating the encryption key (`hans keys
rotate`) re-seals every live/approved payload. Deleting a server via
the API (#62 `DELETE /api/mcp/servers/:name`) removes its snapshot and
tool state; a user wipe does not touch this operator state (it is not
per-user data).

## Routes

All routes are under `/api/mcp/servers/:name`. Mutations and the run
endpoint are admin-only.

| Route | Who | Effect |
|---|---|---|
| `GET …/:name` | admins; non-admins need the server allowlisted for some agent **and** its `permission` (else a uniform `404`, like unknown servers) | Server status plus every live tool: `name`, bounded `description`, bounded `inputSchema`, `classification`, `enabled`, `mode`, `pending`, `approved`, `status` (`approved`/`pending-review`), `fingerprint` and the approved copy's description/classification when one exists. |
| `POST …/:name/refresh` | admin | Forces a fresh handshake + `tools/list` and diffs against the snapshot; answers the refreshed detail. Reconnect/connect obtain a fresh list and diff the same way. |
| `POST …/:name/tools/:tool/approve` | admin | Approves one tool (unknown tool → `404`). |
| `POST …/:name/approve` `{tools:[…]}` or `{all:true}` | admin | Bulk approval; `{all:true}` approves every pending tool. Strict body (unknown keys/types → `400`); any unknown tool name fails the whole call with `404` before anything mutates. |
| `PATCH …/:name/tools/:tool` `{enabled?, mode?}` | admin | Strict subset body; unknown fields/types → `400`, unknown tool → `404`. `mode` is `allow`/`ask`/`block`. A mode may be recorded while a tool is pending (it applies on approval); **enabling a pending tool fails closed with `409`** — approve first. |
| `DELETE …/:name/tools` (alias `POST …/:name/tools/reset`) | admin | Forgets the approved snapshot: every tool becomes pending-review and disabled again. This is the reset path; the next refresh does **not** bootstrap-approve. |
| `POST …/:name/tools/:tool/run` `{arguments, approved?}` | admin | Single permission-gated call (below). Rate-limited 20/min/user (`429` with `Retry-After`). |

`GET /api/mcp/servers` (#58) keeps its shape and gains additive
per-tool fields (`classification`, `enabled`, `mode`, `pending`,
`approved`, `status`) on each tool entry; schemas stay detail-only.

## Approved snapshot and diff semantics

For every tool Hans stores the live payload (scrubbed, bounded:
description ≤ 2048 chars, schema ≤ 16 KiB serialized, at most 256
tools per server) and, once approved, the approved payload. On refresh
(reconnect/connect included) live tools are diffed by exact payload
(description, schema, classification) against the approved snapshot:

- **Brand-new tool** → stored `disabled + pending-review`.
- **Changed description/schema/classification** → `pending-review`,
  disabled; the old approved copy is kept and shown as
  `approvedDescription`/`approvedClassification` until approval.
- **Unchanged approved tool** → enabled/mode state preserved.
- **Removed tool** → row and permission state dropped.

Approval copies the live payload into the snapshot, clears
pending-review and enables the tool. When a tool is first enabled or
approved without an explicit owner mode, the default is derived from
its classification: `read` → `allow`, `write` → `ask`,
`unknown` → `ask` (an owner-set mode always wins and persists).

**Bootstrap exception (operator-file servers only):** the first
successful `tools/list` for an operator-file server with no recorded
snapshot becomes the approved snapshot, enabled with mode `allow`.
Rationale: the operator who placed the server in the config has
already vouched for its initial tool set, so bootstrap preserves
pre-#63 behaviour for those servers. Every later addition or change
follows the pending-review rules above, and the classification
defaults apply at approval time. **API-created servers are seeded
with a policy server row at creation**, so their first sync is
non-bootstrap pending-review (tools start disabled until an admin
approves them) — an API caller must not bootstrap-approve tools by
creating a server. `DELETE …/tools` (reset) is the way back to
"everything pending".

## Classification honesty

`classification` is `read`, `write` or `unknown` and is derived **only**
from explicit `annotations` supplied by the server:

- `annotations.readOnlyHint == true` → `read`
- `annotations.readOnlyHint == false` or `annotations.destructiveHint == true` → `write`
- absent or conflicting hints → `unknown`

Hans never guesses from tool names or descriptions; `unknown` is a
first-class value and stays `unknown` (it merely defaults to the safer
`ask` mode on approval).

## Gate integration (agent calls)

Tool definitions offered to the model include only tools that are
approved, enabled and not `block` — pending, disabled and blocked
tools never reach the model, on top of the existing per-agent
allowlist and per-server `permission` gates. Defense in depth: a
direct (or Code Mode host) dispatch of a pending/disabled/blocked tool
fails closed with a fixed tool error before any MCP call.

Precedence inside the turn gate ([tool-gates.md](tool-gates.md),
[policy.md](policy.md)): `plan` read-only and static `deny` first,
then per-tool MCP state — pending/disabled hard-deny, `block`
hard-deny, and `ask` creates **one** #56 permission request carrying
`server` and `mcpTool` beside the bounded tool detail, even when
`toolGates.enabled` is `false` and even over a custom `auto` rule. If
a custom rule would also ask, its rule id tags that same single
request (no duplicates); a custom `handoff` rule still routes the
call away as a handoff instead. After the MCP `ask` decision, custom
rules and static `toolGates` apply as documented there. An approval
may still create a standing rule (#64) as usual.

## Run endpoint contract

`POST /api/mcp/servers/:name/tools/:tool/run` executes exactly one
already-configured live tool — never a general proxy. The body is
strict: `{arguments: {…}, approved?: bool}`; `arguments` must be an
object of at most 64 KiB, anything else is a fixed `400`. Unknown
server or tool is a fixed `404`; non-admins get `403`.

- pending/disabled tool → `409` (`message: "MCP tool is not available"`)
- `block` mode → `409` (`message: "MCP tool is blocked by policy"`)
- `ask` mode without `"approved": true` → `409`
  `{"_tag": "ApprovalRequired", "status": "approval-required", …}` —
  nothing executes. The UI asks the owner in-page and retries with
  `"approved": true`; agent-side `ask` goes through the #56 flow
  instead (above).
- `allow` (or approved `ask`) → the tool runs with the configured
  timeout; the flattened result is returned scrubbed of configured
  secrets and capped at 32 KiB.

Every attempt is audited as `mcp.tool.run` with server, tool and
outcome only (`ok`, `error`, `disabled`, `blocked`,
`approval-required`) — **never arguments or result text**, in audit
rows, logs or events. Configured secrets (url, command, args, env,
auth value/name) are scrubbed from detail descriptions/schemas and run
results even when a malicious server echoes them back; the raw
database contains neither the secrets nor sealed description text.

## Security notes

- Refresh/approve/patch/reset/run mutate operator state: admin-only,
  audited with server/tool/outcome identifiers only.
- Server payloads are bounded at parse time (tool count, name length,
  description length, schema size) so a hostile server cannot grow the
  snapshot or responses without limit.
- A disconnected server keeps its stored snapshot (detail shows the
  last live payloads); tools are offered/called only while connected,
  exactly as #58 requires.
