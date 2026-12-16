# Browser / computer surface — evaluation and deferral (issue #66)

Status: **deferred for v0.9.0.** This document is the design-first
deliverable for #66: an evaluation of an agent browser/computer surface
(headless browser tooling, owner takeover, website sign-in handoff) and a
documented decision not to build it yet. **Nothing described here as a
future design exists in code**: there is no browser tool, no computer
surface, no takeover state or endpoint, no sign-in endpoint or form, no
screenshot/DOM artifact store, no CDP client, and no browser
configuration block. Issue #89 adds only a generic, in-memory
session-bound attachment **control plane** (ids/status, bounded JSON
command/result routing, owner-only HTTP routes and fail-closed `browser_*`
tool authorization) with no browser or frame data; see
`guide/access-security.md`. (The Playwright setup under `e2e/` drives the Hans
UI in tests only; it is not an agent surface and is not shipped in the
server image.)

Hans today deliberately has no browser or web-fetch tool (README:
"There is no new web-fetch or browser tool"). An owner can put files —
including downloaded HTML — into the session workspace and the agent can
inspect them with the existing workspace tools; with
`sandbox.allowNetwork` enabled, `shell` can use HTTP command-line tools.
Neither is a browser surface: no live rendering, DOM, screenshots,
takeover, or sign-in handling.

## Why this is deferred: the gating decision

The issue itself names the gate: the **workspace-model decision on the
OpenChat side (OpenChat #66)** — per-user Landlock directories versus
shared folders — decides where a browser profile could live, which UID
owns it, and whether any folder an agent can reach may hold logged-in
browser state. Until that decision exists, every placement choice below
is provisional, and building on a provisional placement risks baking in
a profile location that the decision then invalidates. The remaining
triggers are listed under [Future triggers](#future-triggers-all-must-hold-before-implementation).

Recommendation rationale, tied to Hans' stated guarantees:

- **One server, one shared store, one binary.** A Playwright-class
  driver plus browser binaries break the single-binary, no-Node image
  and add a pinned, CVE-bearing third-party runtime to every release.
- **Kernel-enforced per-user isolation per command.** Hans' sandbox
  starts a fresh helper process per command (`sandbox-exec`), applies
  Landlock/seccomp/UID rules, and `exec`s one command. A browser is a
  long-lived, multi-process tree (browser, GPU, network, renderer,
  storage services) with its own sandboxing — it does not fit the
  per-command helper without either a tailored seccomp/Landlock profile
  Hans does not have, or placement *outside* the sandbox as a trusted
  sidecar (the MCP/OpenCode-connector precedent), which gives up kernel
  enforcement for exactly the component that handles credentials.
- **No new egress beyond the documented `shell` trust decision.** There
  is no destination-aware egress control today (see below); a browser
  silently widens reachable destinations (redirects, subresources, DNS)
  beyond what an operator understood `allowNetwork` to mean for `shell`.
- **Credentials are a new highest-risk data class.** Hans' audit log
  never stores payloads and chat transcripts must never carry secrets;
  a sign-in surface is only safe if the no-persistence, no-transcript,
  no-model-visibility properties are designed and tested *before* the
  endpoint exists, not retrofitted.

## Sandbox reality that bounds every option

- `sandbox.allowNetwork` is fail-closed (`false` default). The seccomp
  filter checks only the socket **family**: `AF_UNIX` always;
  `AF_INET`/`AF_INET6` only with `allowNetwork`. It never checks
  destination, port, or URL. Loopback, RFC1918, link-local and cloud
  metadata endpoints (e.g. `169.254.169.254`) are reachable when it is
  on, and uploads can exfiltrate workspace data. There are no per-user
  network namespaces, no allowlist, no proxy, no TLS inspection. The
  `local` runtime has no seccomp filter at all. A browser does not
  improve any of this; claiming "loopback/metadata protections" for a
  browser tool would require new enforcement (network namespace, egress
  proxy, or firewall rules) that does not exist today.
- The helper additionally blocks syscalls a stock browser/stack may
  want (`unshare`, `mount`, `ptrace`, `io_uring`, …) and never exposes
  `/proc`. A Chromium-class browser inside these rules is unproven and
  likely incompatible without a dedicated, separately audited profile.
- Landlock rules are applied at exec and inherited; they cannot be
  widened later, which suits short commands, not a browser that must
  write profile/cache/storage state for its whole lifetime.
- Per-user UID isolation exists only when the supervisor can drop UIDs
  (Docker default). Without it, all commands share one UID and one can
  signal the server. Any browser design that assumes UID separation
  must fail closed, like the rest of Hans, when it is unavailable.

## Options compared

### (a) Headless browser sidecar behind sandbox tools

A Playwright-class sidecar service drives a headless browser; agents
reach it only through new sandbox tools that obey
`sandbox.allowNetwork` semantics (`off` ⇒ the sidecar performs no
egress for that user/session).

- **Isolation:** The only acceptable shape is one browser **profile
  per user** (or per session, see below) on the filesystem, owned by
  that user's dedicated UID, outside every workspace and outside
  `sandbox.sharedFolders`, with per-profile memory/process limits
  (RLIMITs and/or the optional per-UID cgroups) and a hard lifetime/idle
  TTL. "Sandbox tools" alone do not provide this: the sidecar is a
  long-lived process outside the per-command helper, so its Landlock/
  seccomp coverage would have to be designed (browser launched by the
  helper under a tailored profile) or honestly documented as a trusted
  external process like MCP servers — which inherit the server
  environment and are outside the per-user sandbox. That trade-off is
  the accepted-threat-model prerequisite below.
- **Profile scope:** Per-user profiles preserve logins across sessions
  but let any session (including a prompt-injected one) of that user
  drive already-authenticated sites. Per-session ephemeral profiles
  are safer and deletable at session end, at the cost of re-sign-in per
  session. Default must be ephemeral/per-session unless the workspace
  decision and a retention design say otherwise.
- **Resource cost:** High relative to Hans today. A browser tree costs
  hundreds of MiB RAM idle per concurrent profile plus renderer CPU,
  seconds of startup, and growing on-disk cache/profile state. Requires
  a concurrency cap per user and operator-wide, idle reaping, and
  pinning/updating both driver and browser binaries in the release
  image (supply-chain and size cost in every tarball/container).
- **Credential handling:** Worst case best understood: the profile
  directory is credential-equivalent material (cookies, tokens,
  storage) even if no password is ever stored. It must be treated as a
  secret: never in the workspace, never via file tools, encrypted or
  at minimum `0700`/dedicated-UID with documented backup exposure,
  deleted with the session/user, and covered by key rotation if
  encrypted. Sign-in itself follows the handoff rules below.

### (b) CDP attach to an operator-provided browser

Hans speaks the Chrome DevTools Protocol to a browser the operator runs
and configures, the same explicit-only posture as the OpenCode
connector: Hans never starts, installs, or discovers a browser.

- **Isolation:** Weakest fit. A single operator browser/profile shared
  across users destroys per-user isolation: one user's authenticated
  tabs/cookies are reachable by another user's agent. Per-user CDP
  endpoints with per-user profiles restore isolation only by making
  the operator run and secure a browser farm — the cost Hans' "no
  per-user containers/processes" guarantee exists to avoid. CDP
  endpoints are typically unauthenticated on loopback; any local
  process that can reach the port (including `shell` with
  `allowNetwork` on) could attach and take over the browser Hans
  considers private. Hans would also have no kernel control over what
  that browser reads or connects to.
- **Resource cost:** Zero in the Hans image (operator hosts the
  browser), but the operator cost is option (a)'s, moved off-image and
  off Hans' release process, with version drift against the CDP client.
- **Credential handling:** Best credential property *if* the owner
  signs in through their own browser UI: credentials never enter Hans
  at all. But Hans then cannot promise where the profile lives, how
  long cookies persist, or that screencast/screenshot artifacts (if
  any) do not capture credential fields. Hans-side promises would be
  unverifiable.

### (c) No browser tool — workspace-file inspection only (today)

- **Isolation:** Unchanged; the existing per-user Landlock/UID model
  covers everything the agent can reach.
- **Resource cost:** None.
- **Credential handling:** No credential surface exists. The honest
  limits: no live sites, no rendering/DOM/screenshots, no takeover, no
  sign-in handoff. `shell` + `allowNetwork` can fetch bytes, but that
  is the documented `shell` trust decision, not a browser.
- **Verdict:** This is the shipped reality and the v0.9.0 recommendation.

## Takeover model (future design, not built)

Specified now so a future implementation cannot improvise it:

- Exclusive-control state **per session**: `control: "agent" | "owner"`
  (default `agent` when a browser surface exists at all). The state is
  server-side, owner-scoped, and visible in the session payload
  (e.g. `GET /api/sessions/:id`) and as ids/status-only events on the
  existing event stream — never URLs with tokens, page content, or
  artifact bytes in events.
- Transitions are **owner-only** (authenticated session owner; named/
  public sharing grants are read-only and can never take over; foreign
  ids keep the existing `404`-never-`403` semantics for invisible
  sessions). The model cannot change the state; a hallucinated tool
  call is rejected server-side like every other policy gate.
- While `owner` holds control, the owner is the only writer to the
  surface. Agent attempts to drive it — including from subagent child
  sessions of the same parent — **conflict**: the tool call (or the
  turn, at the next tool boundary) fails with a conflict error the
  model can read but cannot override. The lease needs an explicit
  return-to-agent transition and a documented disconnect/expiry rule;
  silent auto-return on client disconnect must be decided in the state
  design, not left to implementation accident.
- Inspection artifacts (screenshots, DOM snapshots) are **capped**
  (bytes per artifact, artifacts per session, retention/TTL), session-
  bound and owner-scoped (foreign retrieval answers `404`), encrypted
  at rest under the owner key with AEAD binding like messages, and
  deleted with the session. Audit/event records carry ids and counts
  only, never artifact content. DOM/form content fed to the model is
  untrusted data (prompt-injection boundary, like downloaded file
  content), and form field *values* — above all password fields — must
  be scrubbed before any artifact leaves the sidecar.

## Sign-in handoff (future design, not built)

- Credentials are submitted through a **private form outside the chat
  transcript**: a dedicated, authenticated, owner-only endpoint/UI,
  never a chat message, slash command argument, tool argument, or SSE
  payload. The server hands them to the browser session in memory and
  **never shows them to the model**.
- **No persistence by any path:** not in messages, not in the database,
  not in audit entries (an audit line may record that a handoff
  occurred, with session id only), not in logs, not in error messages,
  not in events. Errors are sanitized to a fixed message.
- The endpoint is rate-limited like login, CSRF/origin-checked, and
  requires TLS in production justifications to be documented (the form
  must never be served over plaintext the operator did not choose).
- **Saved-login storage defaults to off.** Even opting in needs
  per-use explicit confirmation and a separate encrypted-credential
  design (where the secret lives, rotation coverage, deletion) — that
  design is a prerequisite, not a checkbox. Note that a persistent
  browser profile is de-facto saved login (cookies/tokens) regardless
  of password storage; choosing per-session ephemeral profiles avoids
  most of this question.
- Out of scope regardless: controlling the owner's own desktop or
  browser, password-manager integrations, cloud computer provisioning,
  MFA/passkey mediation.

## Hard rules for any future implementation

These bind any browser/takeover/sign-in work, whenever it is unblocked:

1. **No credential ever transits a chat message** — not as text, tool
   argument, UI block, automation prompt, or event payload.
2. **Takeover is owner-only and exclusive**; while the owner holds
   control, agent (and subagent) driving attempts conflict server-side.
3. **Browser egress obeys `sandbox.allowNetwork`** and is documented
   as a trust decision exactly like `shell` network access, including
   the family-only seccomp residual risk (loopback/RFC1918/metadata
   reachable). No destination-level protection may be claimed unless
   new enforcement (namespace/proxy/firewall) is actually built.
4. **No credentials in logs, audit, events, errors, or the database** —
   including sanitized-error paths and debug/artifact metadata.
5. **Artifacts are capped, session-bound, owner-scoped, encrypted at
   rest, and deleted with the session**; foreign access answers `404`.
6. **No auto-start or discovery** of external browsers, CDP endpoints,
   or Playwright/driver installs. Like the OpenCode connector, any
   external component is explicit operator configuration or nothing.
7. **Profiles are secret material** and never live in a user workspace
   or `sandbox.sharedFolders`; `plan` sessions and read-only share
   recipients never gain browser/tools write access through them.

## Future triggers (all must hold before implementation)

1. **Workspace-model decision made** on the OpenChat side (OpenChat
   #66): per-user directories vs shared folders settled, fixing where
   profiles may and may not live in Hans.
2. **Accepted sidecar threat model:** a written decision on browser
   placement — inside the helper under a tailored seccomp/Landlock
   profile, or outside as a fully trusted operator process (MCP-grade
   trust) — including environment inheritance and update/CVE ownership
   for pinned browser+driver binaries.
3. **Egress enforcement decision:** either destination-aware controls
   exist (namespace/proxy/firewall) or the operator-facing residual
   risk (loopback, RFC1918, cloud metadata, DNS rebinding/redirects)
   is accepted in writing next to `sandbox.allowNetwork`.
4. **Profile isolation & lifecycle design:** per-user vs per-session
   scope, dedicated UID/filesystem placement, concurrency and idle
   caps, disk/resource limits, deletion and backup guidance.
5. **Artifact store design:** caps, encryption/key-rotation coverage,
   retention/TTL, session-deletion cascade, form-value scrubbing.
6. **Takeover state design:** state machine, lease/return/disconnect
   semantics, session-payload and event shapes, sharing interaction.
7. **Credential-handoff endpoint design without persistence**, reviewed
   against rules 1 and 4, including the saved-login default-off
   confirmation flow if it is ever offered.
8. **Tests required before merge** (fake-backed, no real browser in CI
   required): takeover exclusivity under agent/subagent driving
   attempts, credential-absence scans over transcript/audit/logs/DB
   with a marker secret, foreign-session `404` and grantee-write
   rejection, `plan` has no browser tools, `allowNetwork=false` ⇒ no
   egress to a loopback fixture, artifact caps/foreign-`404`/deletion,
   profile not reachable via workspace file tools or shared folders.

## Decision

For v0.9.0 Hans ships option (c): no browser tool, no takeover, no
sign-in handoff. This evaluation is the documented deferral required by
#66's acceptance ("a documented deferral with the exact future
trigger"); the trigger is the checklist above, headed by the OpenChat
workspace-model decision. Revisit only when all eight items hold.
