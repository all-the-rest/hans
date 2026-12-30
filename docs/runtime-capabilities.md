# Native runtime capabilities (v1)

Runtime capabilities are **opt-in per Hans session**. Legacy clients omit the
`capabilities` field and keep the existing offer/dispatch behavior. A model
running an external tool loop (the OpenCode connector) is explicitly unsupported.
An opted-in session can switch to another native model but not to a delegated
provider; a per-turn delegated model override is rejected before a provider call.

## Owner registry and defaults

Capability registry mutations and session create/PATCH requests with a
`capabilities` field require `Content-Type: application/json` (parameters
allowed). A browser Origin must be an exact configured `web.corsOrigins`
entry or same origin: exact request Host, with the browser's same-origin
Fetch Metadata signal for HTTPS behind TLS termination; direct HTTP also
accepts exact HTTP origin without Fetch Metadata. Older HTTPS clients lacking
that signal, or a proxy that rewrites the public Host, must configure the
exact public origin. Untrusted or opaque origins fail
before any capability write. Authenticated non-browser clients may omit Origin;
the same owner authorization still applies. Legacy session requests without
capabilities retain their existing contract.

`GET /api/capabilities` is authenticated-owner scope. It advertises contract
`version: 1`, encryption availability and native capability support for each
visible model (plus the default model), and a metadata-only catalog. It loads no
hidden tool schema, skill body or MCP connection on behalf of discovery. Existing
operator startup/connection lifecycle is unchanged.

* `POST /api/capabilities/skills`: `{"source":"---\nname: build\ndescription: Build checks\n---\nRun the package checks.","exposure":"onDemand"}`
* `GET /api/capabilities/skills/:id`: explicit owner read of the declarative
  source and metadata. No other owner can read it.
* `PATCH /api/capabilities/skills/:id`: `{"source":"...","exposure":"advertised","expectedRevision":1}`
* `DELETE /api/capabilities/skills/:id`: `{"expectedRevision":2}`
* `PATCH /api/capabilities/mcp-defaults`: `{"id":"mcp:operator:build","expectedExposure":null,"exposure":"active"}`.
  `null` initializes a preference, while subsequent updates compare the observed
  previous override. Only a currently permitted capability can become active or
  advertised; an existing unavailable override can be narrowed to `onDemand`.

The first skill source is explicit owner-approved SKILL.md text, not an arbitrary
filesystem or executable config. The supported frontmatter subset has two required
unquoted one-line fields, `name` and `description`. The body is declarative
guidance, bounded to 32 KiB per skill and 128 KiB per effective active skill set.
The registry rejects unsupported frontmatter, oversized bodies and stale revisions.
An identical revisioned update is a no-op; IDs for removed skills are never reused.

The three default exposure choices are `onDemand` (searchable but absent from
automatic context), `advertised` (compact metadata only), and `active` (eligible
for first-step injection). Denied/disabled capabilities are **neither discoverable
nor activatable**. MCP IDs are scoped by registry kind and owner context; same-name
user servers from different owners are not interchangeable. Defaults are future
session preferences, never changes to operator configuration or rights.

Encryption is mandatory for opt-in records. The existing configured master key
or secret-derived master key is used; disabled encryption or an unsealed record
fails closed. Skill bodies/metadata and selection bind owner, record, field and
revision into authenticated encryption, protecting against mixed-revision
ciphertext replay (not claiming defense against a trusted database writer
rewinding the entire database). MCP defaults are sealed to the owner and typed
ID. Generic owner index keys are not encrypted; no body or configuration
credential is included in them.

## Session API and OpenChat presets

Create a native opted-in session atomically:

```json
{
  "title": "Project",
  "agent": "general",
  "model": "native-model-id",
  "mcpServers": ["build"],
  "capabilities": {
    "version": 1,
    "workspaceRoot": "project",
    "activate": ["mcp:operator:build", "skill:approved-id"],
    "suppress": []
  }
}
```

The explicit root is a canonical directory relative to the owner's workspace,
for example `"."` or `"project"`. It is not a new filesystem grant. Aliases,
escapes and invalid paths fail closed. No activation widens `mcpServers`, which
remains the previously existing hard narrowing-only cap.

Hans snapshots the authorized global defaults into the new session, applies
explicit activate/suppress overrides and persists the whole selection in the
same transaction as the session. A suppression hides automatic metadata as well
as active instructions/schemas even when the initial default was advertised.
The suppressed capability remains discoverable under current policy. Changing
defaults later does not alter existing sessions. OpenChat owns project/group
presets and can send them on create, independent of global defaults.

`GET /api/sessions/:id/capabilities` is authenticated **owner only** (404 for
invisible, 403 for a readable non-owner). It returns support/version/mode,
current visible selected/advertised intent (not a guarantee that a server is
connected or a tool is offered), durable revision, root and metadata. Revoked
references remain dormant in the stored intent but not in the visible catalog
or projection. Generic shared session reads do not expose this selection.

PATCH using the observed revision:

```json
{
  "capabilities": {
    "version": 1,
    "expectedRevision": 1,
    "activate": [],
    "suppress": ["skill:approved-id"]
  }
}
```

`expectedRevision: null` explicitly initializes an existing legacy session
(with a required root); omission or a stale revision is rejected, and an
unchanged selection is a no-op. Current scope can be changed explicitly with
a validated `workspaceRoot` field. Model/capability/cap updates in one PATCH
share the original transaction and CAS; concurrent caps or incompatible model
changes cannot partially commit. The owner responses to create/PATCH/fork report
the committed capability version/revision. There is intentionally no opt-out
operation that resets opt-in state to unrestricted legacy behavior.

Forks copy independent currently validated references at revision 1, with the
source's root and latest hard cap; revoked owner skills and narrowed caps are
pruned. Child and automation subagent sessions get their own current agent
policy/defaults, not the parent's mutable selection or captured leases; root and
inherited hard cap are rechecked transactionally. Unsupported delegated child
providers fail explicitly.

## Model tools and current enforcement

* `find_capabilities(query, kind?)` searches only permitted metadata, returning at
  most 20 combined/kind-filtered matches and the observed selection revision.
  It never connects or activates anything.
* `set_capability_active(id, active, expectedRevision)` is idempotent and only
  modifies selection intent. The next ordinary step rebuilds the actual offer.
  `plan` and automation-pinned runs have read-only discovery, no mutation.
* Every ordinary native step resolves current owner, agent/role, approvals,
  enabled status, cap and pin. Skills are injected once in current system guidance,
  not appended to transcript history. Active MCP definitions still require the
  actual selected connection and reviewed tools; a failed connection is not a
  callable source.
* A pinned run never expands or replaces its first actual negotiated offer.
  Pinned discovery is restricted to the frozen, still-visible metadata. A live
  revocation always narrows. A raw MCP lease is ephemeral and binds the prior
  actual schema, annotations, approved revision and **registered server instance**,
  not a persisted permission or a physical transport generation. A same-instance
  reconnect with identical negotiated schema can continue; changed schemas or
  replacement instances cannot silently acquire the old pinned lease.
* Actual dispatch checks the prior offered name and raw negotiated lease,
  current role/owner/session selection and cap, and reviewed MCP policy. The
  final admission check takes place under the selected transport mutex. A change
  before admission is denied without a tool RPC; after admission an in-flight call
  may finish. The session/role observation is atomic with respect to the session
  store and registry/review are checked immediately before and after it.
* The shared browser facade preserves the native strict browser schema and
  only offers a leased, reviewed underlying MCP tool. Its normal browser gate and
  the corresponding underlying MCP permission gate both apply: if both request
  independent approval, both must succeed. Cached Code Mode hooks repeat the
  live checks.
* Capability search/toggle machine-generated arguments/results are redacted
  from shared/public transcript projections and compaction input, including
  duplicate typed blocks. Intentional user/assistant transcript text remains
  shareable; this is not a content-loss-prevention system.

The regression fixture captured actual native serialized request payloads of
14,625 bytes with zero versus 100 additional on-demand entries at the #174 E2
stage. After integrating the #175 prompt contract and #179 instruction lifecycle,
the same fixture measured 16,067 bytes versus 16,067 bytes. This is measured
fixture data, not a provider-token, cache-hit or price guarantee. Runtime source
snapshots provide the effective visible manifest for the separate #179 instruction
update lifecycle.
