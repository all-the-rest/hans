# Hans: Harmless Agents Need Sandboxing

Multi-user agent harness: **one server, one shared SQLite database, many users**, with a kernel-enforced sandbox per command and a confined JavaScript **Code Mode**. Hans is an independent harness — not a fork and not a wrapper around OpenCode.

- Repo: <https://github.com/all-the-rest/hans> (public)
- Status: **v0.11.1** — Rust implementation; APIs may still change
- Commission: GitHub issue #1
- v0.1.0 (Node.js) is preserved in the `v0.1.0` git tag; the current tree is Rust-only

![Hans demo: chat → agent → answer](docs/evidence/demo-videos/hans-overview.gif)

*Recorded agent flow in the real UI: signed-in user tile, empty chat → typed question → tool and subagent cards → final answer. The preview loops; download the [WebM](docs/evidence/demo-videos/hans-overview.webm) or [MP4](docs/evidence/demo-videos/hans-overview.mp4) for playback with controls.*

## What it guarantees

- **Session isolation:** every query is scoped to the authenticated user. Foreign session IDs answer `404`, never `403`, so their existence does not leak.
- **One shared store:** SQLite, not one database or one server process per user. Designed for 100+ accounts.
- **Command isolation:** every shell command, every file tool and every Code Mode host call runs through the Rust sandbox with
  - **Landlock** filesystem rules (only the user's workspace, tmp and operator-configured `sandbox.sharedFolders` are writable; `/proc` is not exposed),
  - a **seccomp** filter (`AF_UNIX` always, plus `AF_INET`/`AF_INET6` when `sandbox.allowNetwork` is on — enabled by code default, explicitly settable to `false`; `mount`, `unshare`, `ptrace`, `bpf`, `io_uring`, … are denied),
  - a **dedicated UID per user** when the supervisor has the capability to switch UIDs (the Docker image does),
  - resource limits (2 GiB address space, 256 MiB file size, 300 s CPU, 1024 files, 512 processes) and a hard command timeout.
- **Agents and subagents:** sessions run as `general`, `build` or `plan`; `plan` is read-only and cannot delegate. An agent can delegate a self-contained task with the `task` tool. The subagent gets its own session (visible to the user, with its own history and agent policy) and its final answer is returned as the tool result. Depth is capped by `agent.maxSubagentDepth`.
- **Code Mode:** model-written programs run in a **psychoscript** VM with no direct filesystem, network, process or timer access. The only way out is the schema-described host functions `shell`, `read_file`, `write_file`, `edit_file`, `list_files`, `glob`, `grep`; `shell` obeys the sandbox's network policy.
- **No per-user containers:** one Hans container hosts all users. Running 100 containers is explicitly out of scope.
- **Encryption at rest:** session titles, the per-session system prompt, message content and tool-call payloads are stored with ChaCha20-Poly1305 under a per-user key derived from the master key. Each ciphertext is bound to its owner, so a copied row fails to decrypt. `hans keys rotate` re-encrypts the whole database.
- **Abuse limits and audit:** per-address login limits, per-user message and tool-call budgets (HTTP `429` with `Retry-After`), and an append-only audit log that records logins, session changes and tool executions without message text. Admins read it at `GET /api/audit`.
- **SSO adapter:** trusted reverse proxies (Authentik, Keycloak, oauth2-proxy) can pass the authenticated username in one of several configurable headers. Only configured proxy addresses are accepted; exactly one configured name must appear exactly once; password login can be disabled. No anonymous access and no built-in IdP.
- **Per-user cgroups:** optional cgroup v2 limits (`memory.max`, `pids.max`) per sandbox UID when the supervisor delegates a writable subtree.
- **Signed update channel:** `hans update check` reads the Hans release feed; `hans update apply --yes` downloads the matching tarball, verifies SHA-256 and (when `update.publicKey` is set) an Ed25519 signature, and replaces the binary atomically.
- **Fail-closed production default:** the Docker image sets `sandbox.runtime = "landlock"` and refuses to start without a working kernel sandbox. The CLI default `auto` falls back to filesystem-only mode and says so loudly.
- **Compatibility:** v0.1.0 `hans.json` files, scrypt password hashes, signed cookies and SQLite databases are accepted unchanged. The `sandbox.helper` field is ignored; the sandbox is now built into the single binary.

### Network access and residual risk

Agent/sandbox commands have **outbound network enabled by code default** (owner decision 2026-12-17: `sandbox.allowNetwork` defaults to `true`). Set it explicitly to `false` to let `shell` use no outbound TCP; with it on, `shell` may use outbound TCP (e.g. `curl` downloads). The Code Mode VM itself still has no direct network and can only call `shell`, which follows the sandbox policy. Issue #90 adds the browser sandbox profile/configuration foundation (`browser`); issues #88/#91 add a **headless browser tool surface** on top of it (built-in CDP engine or an external HTTP-MCP backend). With `sandbox.allowNetwork: false` no browser process is ever started and no browser tool is exposed. Issue #92 adds the **owner-only visible surface**: bounded encrypted frame artifacts, remote input actions and an exclusive takeover lease over the same headless engine. Sign-in/credential handoff (#66) remains deferred — see [docs/browser-surface.md](docs/browser-surface.md).

Leaving it enabled is a deliberate trust decision: the seccomp filter checks only the socket **family**, never the destination address, port or URL. Loopback, RFC1918, link-local and cloud metadata endpoints (e.g. `169.254.169.254`) are reachable, and uploads can exfiltrate workspace data. There are no per-user network namespaces, no allowlist, no proxy and no TLS inspection. The `local` runtime has no seccomp filter at all, so network access there is unrestricted regardless of this flag. Set `sandbox.allowNetwork: false` on untrusted hosts and networks; see `docs/architecture.md` for the enforcement details. This is unchanged by shared folders. User-owned MCP servers (#103) are a separate, SSRF-hardened HTTPS path and are not gated by this flag; their global switch is `mcp.userServers.enabled`.

### Shared folders and residual risk

`sandbox.sharedFolders` is an **opt-in list of absolute directories** that every sandbox command may read *and write*. There is no per-user mapping and no content policy: **every configured folder is readable and writable by ALL sandbox users**. A user can read, overwrite or delete another user's files in these folders; they are a shared drop zone, not private storage. Never point one at secrets, the database, `hans.json`, `sandbox.dataDir`, a private workspace or another tenant's data. Validation rejects relative, non-canonical, symlinked, missing, world-writable, forbidden-root and overlapping paths and refuses to start on any error; the helper re-validates before adding the Landlock rule. With per-user UID drops, writes by several users require operator-managed POSIX ACLs on the folder — Hans never chowns or creates shared folders. The `local` runtime has no kernel boundary and **refuses to start with non-empty `sharedFolders`**; network isolation from `allowNetwork` is unchanged. File tools (`read_file`, `write_file`, `edit_file`, `glob`, `list_files`) stay workspace-relative; only `shell` (and Code Mode's `shell`) can reach a shared folder. See `docs/privacy.md` for the test-to-property mapping.

### Browser sandbox profile (#90) and headless tools (#88/#91)

The strict `browser` config block is disabled by default and is shared by the
sandbox profile (#90) and both headless tool backends (#88/#91); unknown keys,
wrong types and out-of-range values fail startup even while disabled. #90
supplies the per-user persistent execution profile, helper mode and lifecycle;
#91 adds
a small built-in CDP client speaking `AF_UNIX` to that profile, and #88 adds an
external HTTP-MCP backend. There is **no browser binary and no Playwright/Node
runtime** in the shipped image; the #92 visible surface (frames/takeover) is
implemented, sign-in handoff is not.

- Top-level keys: `enabled` (default `false`), `engine` (`"cdp"` default or
  `"mcp"`), `server` (required iff `engine` is `"mcp"`, forbidden otherwise),
  `maxTextBytes` (default 32768, 256..=262144), `idleTTL` (seconds, default
  300, 1..=86400), `maxConcurrentPerUser` (default 2, 1..=64),
  `maxConcurrentGlobal` (default 8, 1..=512), `prewarm` (default `false`),
  frame keys `frameTtlSeconds` (60 s), `frameMaxBytes` (262144),
  `frameMaxWidth` (1280), `frameFps` (5), `frameMaxPerSession` (32),
  `frameMaxBytesPerSession` (8 MiB), and `sandbox`.
- `sandbox` keys: `enabled` (default `true`), `binary` (canonical pinned
  executable), `socketDir` (canonical writable directory that must not
  overlap `sandbox.dataDir`, the database, config, `sharedFolders` or any
  workspace), `idleTTL` (default 300 s), `maxMemory` (bytes, default 2 GiB;
  an RSS cap only with a configured cgroup, otherwise a finite address-space
  backstop applies),
  `maxProcesses` (default 64), `transport` (`"pipe"` default or `"socket"`),
  `envAllowlist` (names; `HANS_*`, secret-like
  and proxy names are rejected). `enabled: true` requires `sandbox.enabled:
  true` plus `binary` and `socketDir`. There is no auto-install,
  auto-download or discovery of a browser binary.
- There is exactly one persistent profile per user, shared by all of that
  user's sessions: `<sandbox.dataDir>/<username>/browser/profile`, owned by
  the user's dedicated sandbox UID/GID with mode `0700`. The path is a
  server-side constant; session IDs are still validated
  (`^[A-Za-z0-9_-]{1,128}$`) but never select it. With the default
  `transport: "pipe"` Hans talks CDP over the helper's stdin/stdout pipe and no
  socket exists; `transport: "socket"` uses
  `<profile>/cdp.sock` (AF_UNIX, direct child, never TCP loopback and never a
  caller-supplied path). Before writing the WebSocket handshake the root
  server verifies the connected peer's UID (`SO_PEERCRED`) against the
  profile's sandbox UID; a browser-planted symlink to another user's or a
  privileged `AF_UNIX` socket fails closed before any data is sent. In root
  mode the per-user base is
  root-owned `0710` (group = user GID) so the sandbox UID cannot rename or
  replace `browser/`; cleanup uses FD-relative no-follow deletion.
  Cookies/logins persist across idle expiry, session delete, retention prune
  and server shutdown, and the next start reuses the same profile. Owner
  deletion is `DELETE /api/sessions/:id/browser/profile`; `App::wipe_user_data`
  removes everything on user wipe. A 512 MiB per-user disk cap is checked
  before every start and re-checked by the idle reaper (at most every 5 s per
  user while a ready process is live), which stops a browser that grew past
  it (symlink-safe allocated-block walk including directory blocks, bounded by
  a depth cap and entry budget; the start path fails closed on any walk error,
  while the idle reaper retries a transient walk error (EMFILE/ENFILE/EIO)
  once before failing closed). No browser process
  is started on over-cap data, though the profile directory is opened,
  validated and re-secured before the cap check; over-cap data is kept, and a
  running browser can exceed the cap between measurements. Legacy pre-#105
  session directories are pruned on every start (idempotently)
  without touching `profile/` or following symlinks; leftovers count toward
  the cap until owner deletion (which removes up to its per-run bounds) or
  manual cleanup. Exactly one
  browser process runs per user, with starts/stops serialized and CDP drives
  serialized across that user's sessions. Per-user/global concurrency caps
  apply. Sessions of one user deliberately share the profile/process (the
  user is the trust boundary).
- `hans sandbox-exec --browser` requires root plus dedicated non-zero
  `--uid`/`--gid >= 1000`, scrubs the environment to fixed `PATH`/`HOME`/
  `TMPDIR`/`USER`/`LANG`/`NO_COLOR` plus only explicitly allowlisted
  non-secret values, drops UID/GID, applies Landlock ABI ≥ 4 with write access only to
  the profile (no workspace, shared folders, dataDir, config, database,
  secrets, `/proc` or `/dev/shm`) plus read-only access to the binary's
  directory (startup validation rejects `/` and any directory containing
  those protected paths), seccomp (`AF_UNIX` only unless
  `--allow-network`, then `AF_INET`/`AF_INET6`), dedicated limits without
  the short-command `RLIMIT_CPU` kill (a finite 1 TiB `RLIMIT_AS` backstop;
  `maxMemory` caps RSS only through the optional cgroup `memory.max`),
  optional sibling cgroup
  `hans-browser-<uid>`, process-group termination on stop/reap/shutdown
  (stored profile data is kept) and `PR_SET_PDEATHSIG` (direct browser process on server death; descendants
  rely on normal process-group cleanup). Config validation rejects
  sharedFolders/dataDir/db/config overlapping the read-only system roots
  (`/usr`, `/bin`, `/lib*`, `/etc/ssl`, `/etc/fonts`, ...) while the CDP
  browser is enabled. TCP bind is denied even with network enabled, so CDP
  cannot become a TCP listener. `local` runtime, non-root supervisors, missing helper/UID
  resolver, Landlock < 4 or `sandbox.allowNetwork: false` all fail closed
  without spawning; there is no unsandboxed browser fallback.
- In root deployments the shared `browser/` parent is root-owned mode `0710`
  with reserved supplementary GID `999` (a pre-existing directory with any
  other owner/mode is refused, never adopted), granted only to the browser
  helper;
  sandboxed `shell` processes have an empty supplementary group list and
  cannot traverse it to connect to a CDP socket.
- Network honesty: with `sandbox.allowNetwork: true`, browser processes obey
  the same family-only seccomp residual risk as `shell` (loopback, RFC1918,
  link-local and cloud-metadata destinations are reachable; no destination
  filter/allowlist/proxy/TLS inspection). With `false`, no browser process
  starts at all. The persistent profile is credential-equivalent secret
  material (cookies/logins), stays outside workspaces and shared folders, is
  capped and owner-deletable, but is deliberately not encrypted at rest
  (#105). Browser processes of the same user share that user's UID; isolation
  of the `shell` path relies on the root-owned parent and helper-only
  traversal group. See [docs/browser-surface.md](docs/browser-surface.md)
  and [docs/privacy.md](docs/privacy.md).

### Headless browser tools (#88/#91)

With `browser.enabled: true`, `sandbox.allowNetwork: true`, a `browser`
permission (or `mcp:*` for the MCP backend) and a non-`plan` agent, the agent
gets exactly ten strict `browser_*` tools: `browser_tabs`, `browser_open`,
`browser_navigate`, `browser_focus`, `browser_close`, `browser_snapshot`,
`browser_find`, `browser_evaluate`, `browser_console` and
`browser_network_list`. The same tools and schemas are exposed to chat tool
calls and Code Mode globals; both backends validate arguments strictly and
share one result formatter.

- `browser.engine: "cdp"` (default) uses the #90 profile registry: lazy start
  through `hans sandbox-exec --browser`, `starting→ready→failed|unsupported`
  with a bounded wait, idle TTL, prewarm and per-user/global concurrency caps.
  The CDP channel is Hans' private pipe to the browser (Chromium
  `--remote-debugging-pipe`; legacy `transport: "socket"` uses the registry's
  `AF_UNIX` path); there is no TCP
  listener, browser discovery or download.
- `browser.engine: "mcp"` forwards to a configured HTTP MCP server named by
  `browser.server`. That server must have a `principalSecret` and a `permission`;
  every call carries signed per-call `(user, session, tool)` assertion headers,
  and no local browser profile is started. The shared schema is the only source
  of tool definitions — a server's own `browser_*` definitions are filtered out.
- Every page operation requires an explicit `tabID`; there is no implicit
  active tab. Tabs are scoped to the authenticated `(username, sessionID)`, so
  a foreign or stale `tabID` is rejected and one user cannot see another's
  tabs. URLs are restricted to `http`, `https` and `about:blank` (no userinfo,
  `file:`, `javascript:` or `data:`), including final URLs after redirects.
- Tool results are capped (`browser.maxTextBytes`), scrubbed of configured
  secrets and URL credentials, and prefixed as **untrusted page data** (prompt-
  injection boundary) before reaching the model. Page content is never written
  to the database, audit log, events or error messages; failures use fixed
  errors. The tools work without a #89 attachment and `plan` sessions get no
  browser tools. The #92 owner-only visible surface is documented below.

### Owner-only browser frames and remote actions (#92)

With `browser.enabled: true` and an active `browser` attachment of the same
owner/session (#89), the server captures scrubbed JPEG stills from the #91
engine at most `frameFps` times per second. Frames are capped at
`frameMaxBytes` (default/maximum 262144) and `frameMaxWidth`
(default/maximum 1280), sealed with the owner key into `browser_artifacts`,
and evicted by TTL (`frameTtlSeconds`, default 60) and per-session caps
(`frameMaxPerSession` 32, `frameMaxBytesPerSession` 8 MiB). All six `frame*`
keys are strict and rejected on unknown names/types/out-of-range values even
when the browser is disabled. Session deletion cascades; user wipe and key
rotation cover the rows. `browser.frame` events carry only IDs/dimensions/seq.

Owner-only routes (Basic auth or cookie, foreign ids and sharing grantees
answer `404`):

- `GET /api/sessions/:id/browser/frames/:frameID` → `image/jpeg`,
  `cache-control: no-store`; no token in the URL. Expired/ciphertext that
  fails AEAD also answers `404`.
- `POST /api/sessions/:id/browser/actions` with
  `{attachmentID, action, tabID, args}`; `action` is one of `click`, `hover`,
  `fill`, `scroll`, `press`, `select`, `focus`, `args` ≤4 KiB. No client
  `evaluate`, raw CDP or arbitrary URL is reachable; actions run through the
  #91 engine in the #90 profile.
- `GET`/`PATCH /api/sessions/:id/browser/control` →
  `{control: "agent"|"owner", leaseExpiresAt, updatedAt}`. PATCH accepts
  strict `{control, release?}`; only the session owner may take over, and
  `plan` sessions cannot. While `control=owner`, agent/subagent browser calls
  in **any session of that owner** fail with a fixed conflict (one browser per
  owner, #105). `release` returns control immediately; a
  disconnected or replaced attachment starts a 30 s grace, after which the
  lazy check returns control to `agent`. The lease is in-memory only — a
  restart resets it to `agent`. Events (`browser.control`) carry ids/status.
- `DELETE /api/sessions/:id/browser/profile` → `{deleted: true}`. Owner-only
  (foreign session `404`, `plan` `403`): stops the owner's browser process and
  removes all stored browser data for that owner (the profile is shared by all
  their sessions). This is the only HTTP deletion path; session deletion keeps
  the data.

The live WebSocket transport (#149), multiple viewer attachments per
owner/session (#150), the browser provisioning and verification guide (#152)
and the owner-only sign-in handoff (#153) build on this surface. The stable
contract for external clients, including OpenCode, is
[docs/browser-client-protocol.md](docs/browser-client-protocol.md); operator
setup is [docs/browser-provisioning.md](docs/browser-provisioning.md).

### Session sharing and residual risk

`sharing` is a separate, disabled-by-default opt-in for **per-session chat sharing** (#30). An owner may grant read-only access to named configured users and, if `allowPublic` is set, to **all authenticated configured users** — never to anonymous callers. Recipients see the whole transcript (including subagent sessions) but cannot write, rename, interrupt, delete or re-share it. `allowedUsers` is a strict list of existing usernames; unknown targets, duplicates and self-shares are rejected. The single gate is `Config::can_share_with`, and the API returns `403` when sharing (or public sharing) is off, regardless of whether the session exists.

Sharing exposes **complete transcript content**: there is no redaction, per-message scope or expiry. A grant lasts until the owner revokes it or the session is deleted; recipients can copy or forward what they read. Config changes require a server restart — existing grant rows are retained but inert while `enabled: false`, and public flags are inert while `allowPublic: false`. Enabling either flag on a later restart makes the retained rows effective again, so review grants before switching sharing on. See `docs/privacy.md` for properties and tests.

## Quick start (standalone binary)

```sh
tar xzf hans-0.8.0-linux-x86_64.tar.gz
cd hans-0.8.0-linux-x86_64
./hans init 'choose-a-password'      # writes hans.json + data paths
./hans sandbox probe                 # JSON; requires "ok": true and "abi" >= 1
./hans keys generate                 # optional: explicit encryption master key
./hans doctor
./hans serve                         # http://127.0.0.1:8787
```

The tarball contains one executable (`hans`) plus the usual README/license files. It is also the sandbox helper (`hans sandbox-exec …` is internal); there is no separate binary to install. Landlock and seccomp must be available in the kernel. The release binary is built on Debian bookworm (glibc 2.36); the Docker image carries its own userspace.

## Quick start (Docker)

```sh
docker volume create hans-data
docker run -d --name hans \
  -p 8787:8787 \
  -v hans-data:/data \
  -e HANS_ADMIN_PASSWORD='choose-a-password' \
  -e HANS_PROVIDER=openai \
  -e HANS_PROVIDER_BASE_URL='https://api.example.com/v1' \
  -e HANS_PROVIDER_MODEL='your-model' \
  -e HANS_API_KEY='sk-...' \
  --memory 4g --pids-limit 1024 \
  ghcr.io/all-the-rest/hans:0.8.0
```

On first boot the entrypoint creates `/data/hans.json` with the `admin` account. The supervisor runs as root **inside the container** only so every command gets its own unprivileged UID; agent commands never run as root, and `/proc` is not exposed to them. Use rootless Docker or user-namespace remapping so container root is not host root.

To run without container root, add `--user 1000`. Landlock and seccomp still isolate the filesystem (and network sockets by default), but all commands share one UID and a command can signal the server (a service-wide DoS). Keep the same mode on a given volume: a root-mode database/workspace is not readable by a later non-root run, and vice versa.

Recommended for production: rootless Docker (or user-namespace remapping), a read-only root filesystem with a writable `/data` volume, and `--pids-limit`/`--memory` as a container-wide backstop. The per-user boundary is Landlock + seccomp + UID, not the container.

## User guide

New to Hans? Start with the task-oriented guide in [`docs/guide/`](docs/guide/README.md):
getting started, chat/agents/commands, automations, Code Mode and persisted
functions, access and security, and the clients. The sections below this one
are the reference the guide builds on.

## Screenshots

A filled transcript on the desktop, with subagent and tool cards above the composer:

![Desktop transcript with subagent and tool cards and the composer](docs/evidence/ui-review/filled/desktop/home.png)

An applet/document card rendered on the desktop:

![Applet/document card on desktop](docs/evidence/ui-review/filled/desktop/applet.png)

The empty state before the first session:

![Empty transcript state](docs/evidence/ui-review/empty/desktop/transcript.png)

The mobile layout at 390 px, with a single Send action:

![Mobile layout at 390 px with a single Send action](docs/evidence/ui-review/filled/mobile/home.png)

Demo video: [hans overview (WebM)](docs/evidence/demo-videos/hans-overview.webm).

## Agents and subagents

Every session stores an agent id; the prompt and tool allowlist live in
`src/agents.rs` so a database row can never grant itself more rights.

| Agent | Tools | Purpose |
|---|---|---|
| `general` (default) | shell, read/write/edit/list, code, task | general work |
| `build` | same | implementation-focused prompt |
| `plan` | read_file, list_files, glob, grep (no `task`) | inspect and propose, never modify |

The `task` tool creates a child session with `parentId`, runs it with the same
cancellation flag and a separate history, and returns its final message as the
tool result. Child sessions appear in the normal session list and can be opened
and messaged directly; deleting a parent deletes its descendants. The depth
limit (`agent.maxSubagentDepth`, default 2, `0` disables subagents) is enforced
both by not offering the tool and by rejecting a hallucinated call. `plan` cannot spawn at all, so it cannot reach a more privileged agent (or its MCP servers) through `task`.

## Slash commands and goals

Clients detect a message whose first non-space character is `/` and send it to
the command endpoint instead of the message endpoint — the same split OpenCode
uses. `//text` is the client escape for a literal leading slash.

- `POST /api/sessions/:id/command` with `{"command":"goal","arguments":"…"}`.
  Owner-only; the response is the same SSE stream as a message turn and ends
  with `done`. Unknown commands answer `400` with the known list.
- `POST /api/sessions/:id/messages` is unchanged: a `/goal …` sent there is
  ordinary text and never changes state.
- `GET /api/sessions/:id` includes `goal` (`null` when none) for every reader.
- `/help` lists the commands. Native commands live in `src/commands.rs`;
  `/goal` is the shipped `goal` plugin (`plugins/goal.ps`, enabled by default),
  so it follows the same plugin command path as any operator plugin.

`/goal` stores an objective per session in the owner-bound
`session_plugin_state` row (encrypted at rest). It is shown in the web UI as a
bar with status and Pause/Resume/Verify/Clear, and injected into the system
prompt **only while active**. An active or paused goal pins the session against
retention; `plugins.goal.enabled: false` disables the mechanism and leaves the
`goal` session field `null`.

| Input | Effect |
|---|---|
| `/goal <text>` | set or replace the objective (`active`, keeps the verify command) |
| `/goal`, `/goal status` | show text, status, verify command and last check |
| `/goal pause` / `/goal resume` | pause or resume the goal |
| `/goal clear` | delete the goal |
| `/goal verify <command>` | store the verification command (invalidates a previous `verified`) |
| `/goal verify none` | remove the verification command |
| `/goal verify` | run it now: exit 0 → `verified`, otherwise → `paused` |

`verified` is written **only** by the plugin after the owner's verification
command exits 0; the model's words never change the status. After every
successfully completed turn, an active goal with a verification command is
checked automatically, so a goal is either verified green or paused. The
working agent has no goal tool and no credentials for the HTTP API, and sandbox
network access is off by default, so it cannot move the state itself.
Verification runs as the session owner in the normal sandbox (same UID and
timeout; output capped at 4 KiB) and its state changes are audited as
`plugin.goal.*`. Disable the mechanism with `plugins.goal.enabled: false`; the
`goal` session field then stays `null`.

## Automations

Automations run work in the background **without a hidden model loop**. The
feature is fail-closed: with `automations.enabled` absent or `false`, the API
answers `403`, `/automation` is inactive and no scheduler thread starts. The
only exception is the metadata-only notification receipt
(`POST /api/notifications/read`), which stays available because it touches no
automation state.

- Triggers: `{"type":"at","at":"2026-12-08T09:00:00Z"}`,
  `{"type":"every","seconds":60}` (15 s for `code`),
  `{"type":"cron","expr":"30 7 * * 1-5"}` and
  `{"type":"event","server":"web","event":"ping","args":{...}}` for MCP push
  events from HTTP servers (beta, protocol `2026-07-28`; see
  `docs/mcp-events.md`). `tz` is `UTC` (default), a fixed offset such as
  `+02:00`, or an IANA timezone such as `Europe/Berlin`; cron slots are
  converted from local wall-clock time on every run, so DST transitions are
  followed (fixed offsets remain the fallback).
- Actions: `prompt` queues text for a session (same owner only), `decide` makes
  exactly one classification call (own `decisionPrompt`, no tools/history) and
  deterministically runs the branch action for the returned label (see
  `docs/events.md`), `code` runs a
  confined psychoscript program with `{state, now, runs, args}` and may return
  `{state?, done?, send?}`, and `shell` runs one operator-authorized fixed
  command. A `code` run creates **no session and no model call**; it only
  escalates when its `send` says so (`{prompt}` steers the creating session,
  `{prompt, to:{subagent:"build"}}` starts one silent child).
- API: `POST /api/automations`, `GET /api/automations`,
  `GET /api/automations/:id`, `PATCH /api/automations/:id` (partial update;
  foreign/unknown ids `404`), `GET /api/automations/:id/runs?limit=N`
  (per-run history, newest first, default 20, cap 100),
  `POST /api/automations/:id/{pause,resume,run}`,
  `DELETE /api/automations/:id`. All routes are owner-scoped; foreign ids
  answer `404`. `GET /api/sessions/:id` reports `pendingAutomations` for the
  owner. Create takes `name`, `trigger`, `action`, `sessionId` and optional
  `tz`, `expires`, `runNow`, `args`.
- Slash command:
  `/automation list|create|stats|events|status|pause|resume|run|delete`.
  `create` takes the same JSON object as the API; `stats <id>` and
  `events <id>` show the run observability of one owned automation
  (`events` without an owned id keeps the MCP server event note). No
  client changes are needed — clients already route a leading `/` to the
  command endpoint.
- Delivery: queued prompts join an agent turn as `role: "user"` messages with
  `metadata.automation` and are mirrored into the active SSE stream. The
  deterministic id `msg_aut_<id>_<run>` makes retries idempotent. Sleeping
  sessions receive the message on their next turn (there is no always-open
  SSE connection in v1).
- Notification rule (#100): an action may carry
  `notify: {"on":"finished"|"failed"|"always","destination":"same"|"new-thread"}`
  (defaults: no notification, `same`). `new-thread` (prompt actions only)
  delivers the run result into a fresh owner session titled after the
  automation instead of the automation conversation; the delivered message
  keeps `metadata.automation` with id and run. Matching runs publish a
  metadata-only `automation.notify` event; clients acknowledge ids with
  `POST /api/notifications/read`, which publishes `notification.read` for all
  clients of that owner. The receipt route publishes metadata only and stays
  available independent of `automations.enabled`. No message content is ever
  part of a notification.

Missed `every`/`cron` slots are skipped rather than replayed; `runNow` never
changes `next_due_at`. Errors retry after five minutes, and a job whose user or
session disappeared is paused and retried after one hour. Names, actions,
arguments, state, outputs and inbox text are encrypted with the owner key and
AEAD-bound to the username. See `docs/architecture.md` and `docs/privacy.md`.

Every claimed run also leaves one sealed history row (outcome
`done`/`skipped`/`retry`), capped previews (32 KiB), and a payload-free
`automation.run.finished` event; a crashed run settles to `failed` when its
lease expires. Retention keeps the newest `automations.historyMaxPerAutomation`
runs per automation (default 100). Deleting an automation deletes its history.

Code Mode runs can also emit structured `log`/`event`/`counter` records
(`automations.observabilityEnabled`, on by default): counters are aggregates
per automation and name (never one row per increment), event/log rows carry
sealed free text and are capped per automation. They are read back through
`GET /api/automations/:id/stats` and `GET /api/automations/:id/events` (also
`/automation stats <id>` and `/automation events <id>`), and `event`/
`counter` publish `automation.event`/`automation.counter` on the owner's
event stream. See `docs/automation-observability.md` for the stable JSON
contract.

## MCP servers

For the native opt-in runtime capability contract, see [Runtime capabilities (v1)](docs/runtime-capabilities.md).

Hans can attach [Model Context Protocol](https://modelcontextprotocol.io) tools
to agents. Operator servers are configured by the operator; their tools appear
to the model as `mcp__<server>__<tool>`. Only the agents listed in `mcp.agents`
get an operator server, so `plan` stays read-only by default (no entry means no
operator MCP tools).

Authenticated users can also add **their own HTTPS MCP servers** (#103) when
`mcp.userServers.enabled` is on (code default `true`; set it to `false` for a
global kill switch). Those servers are stored per owner, not in `hans.json`;
operator names are reserved, a name may be reused by different owners, and a
foreign owner's server is indistinguishable from a nonexistent one. Ownership
is the implicit allowlist: the owner's tools are active with no approval step,
while `plan` sees none. Their tool names are owner-encoded
(`mcp__u<hex-owner>.<hex-name>__<tool>`). Credentials are write-only and sealed
under the owner key; URLs, credentials and tool schemas never appear in
responses, audit, events or logs. Egress accepts public HTTPS only (no
userinfo/fragment, no private/loopback/link-local/CGNAT/metadata addresses),
pins the resolved IP against DNS rebinding, rejects redirects, ignores proxy
environment variables and caps response bodies. Manage them over
`GET/POST /api/mcp/user-servers`, `PATCH/DELETE /api/mcp/user-servers/:name`,
`PUT .../:name/credential` and `POST .../:name/test|reconnect|stop` (every
authenticated user, strictly owner-scoped; the kill switch answers `403`).
Active quotas: 10 servers per user, 8 live connections per user (enforced at
connect time, including `test` probes; a reaped or stopped connection frees its
slot) and a 3600 s idle TTL. Details: `docs/mcp-admin.md`.

A session's MCP selection is no longer fixed at creation: `PATCH
/api/sessions/:id` accepts `mcpServers` (array of strings, de-duplicated, max
64) and can only **narrow** the stored selection (a session with no stored
subset starts from everything permitted; clearing back to "no subset" is
refused). Every name is checked owner-scoped against the live registry and the
owner's permissions, so unknown/stale names fail closed with `400`; a foreign
session answers `404` when invisible and `403` when readable but not owned. A
session without a subset keeps the legacy behaviour (agent allowlist + role
permission). The change takes effect at the next step and publishes a
metadata-only `session.updated` event (`fields: ["mcpServers"]`, server names
only) only when the value actually changes. The effective subset of a step is
`pin ∩ session`: the session is the hard cap and an automation pin narrows it
further. Automations get optional `mcpServers` (a subset, default **none**)
and `systemPrompt` (`"default"` = the configured base prompt, `"agent"` = plus
the target agent's prompt; the choice applies only to the delivered turn -
subagent children inherit the MCP subset but keep their own agent prompt);
one automation run resolves both once and pins
them on its delivered prompt, so config reloads cannot change the offered
tools and a narrowing session PATCH can only tighten dispatch (dispatch never
exceeds the offer). Automations stored
before #106 use the new defaults on their next run.

```json
"mcp": {
  "timeoutMs": 30000,
  "userServers": {"enabled": true},
  "servers": [
    {"name": "echo", "command": "hans", "args": ["mcp-echo"], "permission": "mcp:echo"}
  ],
  "agents": {"general": ["echo"]}
}
```

Each server has exactly one transport: `command`/`args`/`env` for stdio, or
`url` for HTTP (JSON-RPC POST answered with JSON or SSE `data:` frames). Both
speak `initialize`, `tools/list` and `tools/call`. HTTP servers may also
offer push events (SEP-3415) — but only when `automations.enabled` is set:
then Hans negotiates the
`io.modelcontextprotocol/events` extension and protocol `2026-07-28`, lists
event types with `events/list`, and can drive `event` automations from
`events/stream` — see `docs/mcp-events.md`. With automations disabled (the
default) every server sees the byte-identical legacy handshake, and if a
modern `initialize` fails Hans retries once with legacy. Legacy servers
simply negotiate down and keep serving tools. Trusted servers are started
eagerly with Hans; sandboxed stdio servers start lazily on first use. A
failure is logged once, the server backs off
exponentially (500 ms → 30 s) and its tools are absent until a restart
succeeds. An agent call after a crash drops the dead connection and triggers
that retry.

By default trusted MCP servers run **outside** the per-user sandbox: they are
admin-configured, trusted helper processes, not user code. They inherit the
server process environment (including `HANS_SECRET`, `HANS_API_KEY` and
`HANS_ENCRYPTION_KEY`), so treat them as fully trusted — do not install an
untrusted MCP server or point one at another user's workspace. Every call is
written to the audit log with server, tool, duration and success, never with
payloads.

Stdio servers can opt into kernel confinement per server:

```json
{"name": "local-mcp", "command": "python3", "args": ["server.py"],
 "env": {"MCP_TOKEN": "secret", "UNUSED": "hidden"},
 "sandbox": true, "sandboxEnv": ["MCP_TOKEN"],
 "sandboxAllowNetwork": false, "idleTtlSeconds": 3600}
```

`sandbox: true` runs the direct argv through the same `hans sandbox-exec`
helper as native tools (Landlock, seccomp, dedicated UID when root, process
group cleanup) with the user's workspace/tmp only and a cleared environment
plus the fixed allowlist and only the names listed in `sandboxEnv` from that
server's own `env` map. `sandboxAllowNetwork` defaults to false (AF_UNIX
only). Each `(server, session_id)` gets its own pooled process (multiple
sessions of the same user never share one; admin/direct calls without a
session use a username-scoped fallback), with per-entry backoff, `lastUsedAt`,
`stoppedAt` and a default one-hour idle TTL (`idleTtlSeconds`; explicit `0`
exempts, trusted servers stay exempt unless configured). If confinement is
unavailable — `local` runtime, missing helper, UID/workspace failure — the
server reports `sandbox-unavailable`, offers no tools and calls fail closed;
there is never a trusted fallback. Inventory/detail expose `sandbox`,
`sandboxAllowNetwork` and the status, never command/args/env/url. Manual admin
stop for a sandboxed server targets one entry via
`POST /api/mcp/servers/:name/stop` with `username` and optional `session`
(query or JSON body); trusted servers keep the unchanged singleton stop.
See `docs/mcp-sandbox.md`.

Admins can also review tools per server (`GET /api/mcp/servers/:name`:
bounded description/schema, a `read`/`write`/`unknown` classification
derived only from explicit server annotations — Hans never guesses —
plus enabled state and permission mode), approve the
last-approved tool snapshot after refreshes (new or changed tools start
`disabled + pending-review`), set per-tool modes (`allow`/`ask`/`block`;
write/unknown tools default to `ask` on approval, read to `allow`), and
run a single tool from the UI (`POST …/tools/:tool/run`, admin-only,
rate-limited, audited without arguments/results). See
`docs/mcp-tools.md`.

`hans mcp-echo` is a tiny built-in MCP server used by the test suite. MCP
`url`, `command`, `args` and `env` are operator-only configuration: no HTTP
endpoint returns them (including `/api/me`, `/api/agents` and `/api/sessions`).

Admins can also create HTTP MCP servers at runtime —
`POST /api/mcp/servers` with `{name, description?, transport: "url", url,
auth?}` — test them (`POST …/:name/test`), reconnect them
(`POST …/:name/reconnect`; an expired credential shows as `needs_auth`
in the inventory) and delete API-created ones (`DELETE …/:name`).
Creation is validated fail-closed (https anywhere, http only to
loopback/LAN, no URL credentials), rate-limited (10/min), and writes the
entry — credential included, accepted once and never returned — into the
`0600` config file marked `"managedBy": "api"`. Stdio servers remain
file-only on purpose: an HTTP request must never choose a local binary
to spawn. Operator-file servers answer `409` on delete. See
`docs/mcp-admin.md`.

Agents can also **propose** MCP configuration changes instead of writing
them (`mcp_config_propose`, offered to `general`/`build` only, never
`plan`). A proposal is typed, credential-free, validated against the
hypothetical state (full config validation for the shared operator
configuration, the #103 store/egress rules for your own servers) and kept
in memory for 10 minutes with a random id and a SHA-256 content hash bound
to `(owner, session)`. It writes nothing: the owner (or an admin for the
operator configuration) confirms it over the API -
`GET /api/mcp/config-proposals[/:id]`,
`POST /api/mcp/config-proposals/:id/approve` with `{"hash": "…"}` (idempotent;
hash mismatch `409`, expired `410`, foreign/unknown `404`) and
`POST …/:id/deny` (a no-op that only drops the proposal). Approved changes
are applied exactly once through the same validated write paths as the
routes above. Credentials are never part of a proposal: use
`PUT /api/mcp/user-servers/:name/credential`. Audit and events carry only
the proposal id, field names and outcome. See `docs/mcp-admin.md`.

## Roles and permissions

Roles map to permission lists in `config.roles`; the built-ins always exist and
cannot be redefined: `user` has no permissions, `admin` has `"*"`. Custom roles
are additive, and `users[].role` must name a defined role.

```json
"roles": {
  "search-user": ["mcp:search"]
},
"users": [
  { "username": "admin", "passwordHash": "scrypt$...", "role": "admin" },
  { "username": "dana", "passwordHash": "scrypt$...", "role": "search-user",
    "externalId": "bff-account-42", "disabled": false }
]
```

`externalId` is optional but unique when present (the provisioning idempotency
key); `disabled` keeps the account and its data but rejects every login and
cookie immediately. At least one enabled admin must remain.

An MCP server with an optional `permission` (for example `"mcp:search"`) is
offered and callable only when the session owner's role holds that exact
permission or `"*"`. Without `permission`, only the existing `mcp.agents`
allowlist applies, so older configurations keep their behavior. The gate comes
from the authenticated session owner, not from the model: subagents inherit it,
and a hallucinated tool call is rejected. `/api/me` reports the caller's
`permissions` only — never any MCP configuration values.

The config file itself must be private: `0600`, never inside a
`sandbox.sharedFolders` entry or a user workspace. `load_config` fails closed
on a group/other-readable file and on those path overlaps; no API returns the
config file (or passwords) either.

### Config reload (operator, admin API)

`POST /api/admin/config/reload` (admin only, `403` otherwise) re-reads that
`0600` file and fully validates it before anything changes. The reload is
fail-closed: on a read/parse/validation error the last valid snapshot stays
active and the endpoint answers `400` with a fixed reason. Only `mcp` (servers,
allowlists, timeout), `models` (catalogue entries and per-model
`promptGuidance`), `toolGates` and `users` are hot in this phase; any other changed
top-level key — including `providers`, `sso`, `secret`, `db`, `host`, `port`, `roles`,
`sandbox`, browser/socket config and encryption — yields `409` with
`changedKeys` and requires a restart. The snapshot is never partially swapped.
Successful responses are `200 {"generation": N, "changedKeys": [...],
"outcome": "applied"}`. Responses, audit rows (`config.reload`) and owner
events (`config.reloaded`) carry only the generation, top-level key names and
outcome — never config values, file paths or secrets. A `users` reload treats
the file as the source of truth and replaces the live directory (adds,
removes, disables and re-enables exactly what the file says). It is refused
when a *newly added* name still has residual owner data (the name-derived key
would decrypt the leftovers); existing names follow the file. Old cookies
still cannot revive a re-created name because they are bound to the password
hash. Remove accounts through the admin API (`DELETE
/api/admin/users/{name}`), not by editing the file: a name dropped by a
reload keeps its data, so the API can neither re-add it (residual `409`)
nor delete it (it is no longer a user). MCP servers are
reconciled by name/settings: unchanged connections and runtime toggles are
kept, changed servers restart disabled, removed servers leave tool offering
and the call gate. A changed `models` catalogue rebuilds the provider registry
in place under the same lock, so a new `promptGuidance` for the turn's model is
visible on the next model step and a new model/default is selected on the next
turn; reloads of only `mcp`/`toolGates` keep existing provider and session
state. Agent turns re-resolve prompt and tool definitions from the
current snapshot at every model step, while the #63 tool gate and session
owner checks keep enforcing live. There is no file watcher, SIGHUP or
auto-reload of restart-only fields. Role *definitions* (`roles` ->
permissions) are deliberately never live-reloaded (lockout risk); user
records, including each user's `role` assignment, are applied by the
explicit reload described above. The reload validates the whole document,
so at least one enabled admin must remain: the same rule that guards
startup also prevents a reload from locking the API out. See
`docs/architecture.md` §6.3 and `docs/decisions.md` #97.

## Code Mode (psychoscript)

The `code` tool runs a confined JavaScript program in the same kernel sandbox as the other tools. It is useful for batching work that would otherwise need several model round-trips:

```js
const listing = list_files({ path: "." });
const result = shell({ command: "wc -l *.txt" });
return { listing: listing.split("\n").slice(0, 10), lines: result.stdout.trim() };
```

Host functions:

| Function | Returns |
|---|---|
| `shell({ command })` | `{ stdout, stderr, code, truncated }` |
| `read_file({ path, offset?, limit? })` | file text (line window when requested) |
| `write_file({ path, content })` | `{ path, bytes }` |
| `edit_file({ path, old_text, new_text })` | `{ path, bytes }` |
| `list_files({ path? })` | `ls -la` output |
| `glob({ pattern, path?, hidden?, limit? })` | `{ files: [...] }` matching paths |
| `grep({ pattern, path?, include?, limit? })` | `{ matches: [...] }` with paths, line numbers and previews |

- There is no `fs`, `fetch`, `process`, `require` or timer API. `console.log` output is captured and returned as `logs`.
- A thrown tool error is catchable in the program; an uncaught error fails the tool call with its diagnostic and source location.
- Limits: 64 KiB program, 30 s CPU budget, 5 s between host handovers, 128 MiB heap, 256 KiB returned output (configurable under `sandbox`).
- Code Mode runs inside the server process, but its tool calls execute in the user's kernel sandbox exactly like normal tool calls. The VM itself has no ambient authority; psychoscript is vendored under `vendor/psychoscript`.

### Persisted functions

Hans automations match the persisted code-action contract verified against OpenCode v2.5.1 (`action {type: code, code, args}` with state in the database); persisted functions build on that same psychoscript runtime with named, reusable programs — the analogue of OpenCode plugin tools. The feature is fail-closed like automations: with `functions.enabled` absent or `false`, the API answers `403`, the chat and automation `invoke_function`/`save_function` globals error, and `/function` is inactive.

- A function is stored **per user**, under an optional project scope string (`project`, default `""`). Names match `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, projects use the same charset up to 100 characters, and the psychoscript source is at most 64 KiB. The source is encrypted with the owner key (AEAD-bound to the username); name and project stay plaintext identifiers. `functions.maxPerUser` (default 20) bounds new names per user; updating an existing `(project, name)` keeps its id and call counters.
- Save from chat Code Mode with `save_function({name, project?, source})` (agents with the `code` tool only, i.e. `general`/`build`), via `POST /api/functions`, or with `/function create <JSON>`. Call with `invoke_function({name, project?, args?})` from chat Code Mode or from an automation `code` action; the stored program sees the value as its `args` global and its JSON return value comes back structured.
- Depth is **0**: a stored function runs in a fresh VM with `args` plus only the seven sandbox globals (`shell`, `read_file`, `write_file`, `edit_file`, `list_files`, `glob`, `grep`), routed through the caller's host path so the per-user tool rate limit applies. It has no `invoke_function`/`save_function` globals and cannot recurse or persist further functions. Limits follow Code Mode (sandbox code timeout — the automation code timeout inside automations — heap and output from the `sandbox` config, value depth 32); successful calls increment the persisted `callCount`/`lastCalledAt`.
- API: `POST /api/functions` (upsert, returns the record including source), `GET /api/functions` (metadata only, no source), `GET /api/functions/:id` (with source), `DELETE /api/functions/:id`. All routes are owner-scoped; foreign ids answer `404`. Saves and deletes are audited as `function.save`/`function.delete` without source text. Slash command: `/function list|create|delete`.
- **Utility-function coverage (confirmed #68, 2026-12-15):** these persisted functions cover "global or automation-scoped utilities". A *global* helper is a per-user function under the default project scope (`""`) — e.g. a date/format helper saved once and called from any chat `code` program or automation with different `args`. An *automation-bound* utility is the same stored function invoked from that automation's `code` action; the binding is the call site, not a separate function type. Automation-specific data (`state`, `now`, `runs`, the automation's own `args`) is **not** visible inside the stored function unless the caller explicitly passes it via `invoke_function({..., args})` — the stored program sees only its own source and that `args` value (plus the seven sandbox globals above). Worked examples: [`docs/guide/code-mode.md`](docs/guide/code-mode.md).
- **Known limits (documented decisions, not silent assumptions):** nesting depth **0** (a stored function has no `invoke_function`/`save_function`/`code` globals and cannot call or re-save other functions); only the seven sandbox globals (`shell`, `read_file`, `write_file`, `edit_file`, `list_files`, `glob`, `grep`) — no code tool, session hooks (`task`, `ui`, …) or automation-state globals unless passed via `args`; source ≤ 64 KiB; `plan` has no `code` tool and therefore cannot `save_function`/`invoke_function` from chat; invocation is possible only where `code`/automation execution is allowed **and** `functions.enabled` is `true`; the caller's username, per-user tool-call rate limit, cancellation and kernel sandbox apply, and audit rows carry ids only (never source text).
- **OpenCode update check (2026-12-15, #68):** GitHub `releases/latest` for `anomalyco/opencode` (the former `sst/opencode` slug redirects there) still returns **`v2.5.1`** (published 2026-12-09) — the same baseline as the #44 audit, so there is no newer stable OpenCode release and **no migration is needed**. Two newer-dated tags exist but are separate components, not Hans-relevant stable releases: `process-daemon-v0.6.1` (2026-12-11, `@opencode/pty`) and the `cli-rs-v0.1.0-preview.6` pre-release (2026-12-11, the `opencode-native` Rust TUI preview). Neither changes the Plugin-SDK/`ctx.storage` semantics, Code Mode lifecycle or sandbox-global surface that Hans mirrors, and Hans vendors psychoscript pinned (`vendor/psychoscript`, commit `86d813d…`) rather than tracking an OpenCode branch. Full evidence and commands: [`docs/decisions.md`](docs/decisions.md) §45.

### Retention (#76)

A strict `retention` block controls three levels (full contract and eligibility matrices: `docs/retention.md`). Unknown keys, wrong types and `*Days: 0` with `enabled: true` fail startup. **Ebene 1** (disposable follow-up rows: old delivered/cancelled queue entries, delivered/orphaned inbox rows, finished permission/question gates, handled handoffs, superseded compactions; plus stale 24h `assistant_draft` rows in the in-server tick only) is ON by default with 14 days and runs hourly in the server independent of `automations.enabled`; pending rows are never deleted. **Ebene 2** (whole archived session trees, opt-in `enabled: false` default, `archivedDays: 90`, `maxPerDay: 10`) is archived-only with full blocker recheck and transaction per tree. **Ebene 3** (`audit_log` truncation, opt-in CLI only, default off) requires a `0600` export before deletion and restores the append-only triggers plus a payload-free tombstone. `hans prune [--dry-run|--apply] [--audit-export <path>]` runs offline (default dry-run, read-only; offline `--apply` never deletes drafts; stop the server first). `sessions.archived_at` and `session_queue.delivered_at` are maintained for eligibility and `PRAGMA secure_delete=ON` is enabled. **Honesty (D6):** retention is disk hygiene, not guaranteed erasure — backups/restore, WAL pages before a checkpoint, client caches, share recipients' copies and provider-side prompts persist (also printed by `hans doctor` as `retentionHonesty`). `sandbox_uids` and workspace files are never touched by retention.

### Persistent KV storage

Psychoscript programs can persist structured values per user (the `localStorage` analogue), in two namespaces: each automation's own (bound to its id) and a reserved `global` namespace shared by all of the owner's automations and chat `code` programs. The feature is fail-closed like functions: with `storage.enabled` absent or `false` every global fails with `storage is disabled` and the cleanup API answers `403`. Full contract: `docs/storage.md`.

- Globals: `storage_get(key)`, `storage_set(key, value)`, `storage_delete(key)`, `storage_keys()` act on the running automation's namespace (automation `code` actions only; in chat they fail with `requires an automation context`, never a silent global fallback). The explicit `storage_global_get/set/delete/keys` act on the owner's `global` namespace from both automations and chat (`general`/`build` code tool); `plan` has no `code` tool and stored functions (depth 0) get no storage globals. Values are any JSON value stored as compact JSON; `get` returns the value or `null`, `delete` whether the key existed, `keys` the sorted names. Keys match `^[A-Za-z0-9._-]{1,128}$`; no username is ever accepted as an argument.
- Deleting an automation deletes its namespace rows in the same transaction; `global` survives and is cleaned up via `GET /api/storage/global` (metadata only, no values), `DELETE /api/storage/global/:key` (`404` for unknown/foreign), `POST /api/storage/global/purge` (count only). Limits are hard errors, never truncation: value ≤ `storage.maxValueBytes` (64 KiB), keys per namespace ≤ `storage.maxKeysPerNamespace` (200), total per user ≤ `storage.maxTotalBytesPerUser` (1 MiB), all checked transactionally. Values are AEAD-sealed to owner+namespace (`hans1:<username>:<namespace>`) and re-encrypted by `hans keys rotate`; they never appear in logs, errors or audit (`storage.global.*` carries namespace/key only). No TTL, no cross-user sharing, no anonymous HTTP KV API.

## Security operations

### Encryption at rest

`encryption.key` is a base64 32-byte master key (`hans keys generate`). Per-user keys are derived with HKDF-SHA256, and message content, tool-call payloads, session titles and the per-session system prompt are sealed with ChaCha20-Poly1305 using the username as associated data. Without an explicit key the master key is derived from `config.secret`; this is encrypted at rest too, but rotating `secret` then makes old rows unreadable, so an explicit key is recommended.

```sh
hans keys generate                         # print a key; put it in encryption.key
hans keys rotate                           # new key, re-encrypt, update hans.json
hans keys rotate --new-key <base64-key>    # use a specific key
```

`hans keys rotate` writes a timestamped `hans.json.bak-*` **before** re-encrypting, runs the database migration in one transaction and updates the config atomically. It refuses to run while `HANS_ENCRYPTION_KEY` is set to a different key, because the environment override would keep winning after the rotation. Rows written before encryption remain readable; rotation encrypts them. If the config write fails after the database was re-encrypted, the command prints the new key so it can be set manually.

### Rate limits and audit log

```json
"limits": {
  "loginPerMinute": 10,
  "messagesPerMinute": 60,
  "toolCallsPerMinute": 240
}
```

Limits are token buckets in memory, keyed by client address (logins) or username (messages and tool calls). `0` disables a limit. The login bucket counts Basic auth attempts, requests without valid credentials, and **rejected** SSO identities; successful SSO requests carry no guessable credential and are therefore not throttled behind a shared proxy address. Rejected requests get `429` with `Retry-After`; a rate-limited tool call becomes a failed tool result, so the model can see and react to it. The audit log records `login` (`password`, `sso`, `failed`, `rate-limited`), `session.create`, `session.update`, `session.delete`, `message` and `tool` (`name ok=true 12ms`); SQLite triggers reject `UPDATE`/`DELETE` on `audit_log`. Successful SSO logins are written at most once per user per five minutes rather than once per request, and repeated 429s are audited at most once per address per minute. It never stores message or tool output text. Admins read it with `GET /api/audit?limit=100`; other roles get `403`.

### SSO via a trusted proxy

```json
"sso": {
  "mode": "header",
  "headers": ["X-Forwarded-User", "Remote-User"],
  "trustedProxies": ["10.0.0.0/8", "fd00::/8"],
  "allowBasicAuth": false,
  "autoCreateUsers": false
}
```

Authentik, Keycloak and oauth2-proxy can terminate OIDC and forward the username under one of several configured names. `sso.headers` is a non-empty list of distinct HTTP header names; the legacy `sso.header` string is still supported and means a single name. Specifying both `header` and `headers` is a configuration error — there is no silent precedence. A name is honored only when the TCP peer is inside `trustedProxies` **and exactly one configured name appears exactly once** in the request: two different aliases or a repeated header (including a case variant) are rejected with `401` before any Basic/cookie fallback, even with `allowBasicAuth: true`. Headers outside the configured list are ignored; there is no anonymous access. In `header` mode password login is off unless `allowBasicAuth` is `true`.

Forwarded users must already exist in `hans.json` unless `sso.autoCreateUsers` is explicitly set to `true`. Implicit creation is **off by default**, which preserves the existing fail-closed behavior: unknown forwarded principals were already rejected. It stays opt-in because it leaves orphan users behind after the upstream account disappears and cannot express disable-before-delete; deployments (or forks) that relied on implicit creation must set `autoCreateUsers` explicitly, or preferably provision users through the admin API below. Hans deliberately does not implement an IdP itself.

### Per-user cgroups (optional)

```json
"sandbox": {
  "cgroupRoot": "/sys/fs/cgroup/hans",
  "cgroupMemoryMaxBytes": 536870912,
  "cgroupPidsMax": 64
}
```

When configured, the helper (still root before it drops to the user UID) creates `<cgroupRoot>/hans-<uid>`, writes `memory.max` and `pids.max`, and moves the command into that group. The subtree must be delegated and writable; otherwise commands fail closed. Without a root supervisor the existing per-process RLIMITs remain the backstop.

### Updates

```sh
hans update check            # human-readable
hans update check --json     # machine-readable
hans update apply --yes      # download, verify, replace this binary
```

The feed defaults to `all-the-rest/hans` on GitHub. `update.apiBase` can point at a mirror. The downloaded tarball must match its `.sha256`; if `update.publicKey` (base64 Ed25519) is set, a `.sig` next to the tarball is required as well. The new binary is written next to the running one and renamed into place.

### Workspace binding

A username is bound to the inode of its workspace the first time it is used. If a restored database allocates a new UID, or the workspace directory is replaced, Hans refuses to chown the directory (`hans doctor` reports it). After verifying the directory really belongs to that user, clear the binding with `hans sandbox rebind <username>`; the next command records the new inode.

## Configuration

`hans init` writes `hans.json`; `hans hash <password>` creates password hashes.

```json
{
  "secret": "<32+ random chars>",
  "host": "127.0.0.1",
  "port": 8787,
  "db": "/data/hans.db",
  "users": [
    { "username": "admin", "passwordHash": "scrypt$...", "role": "admin" },
    { "username": "alice", "passwordHash": "scrypt$...", "role": "user" }
  ],
  "roles": {
    "search-user": ["mcp:search"]
  },
  "sandbox": {
    "runtime": "auto",
    "dataDir": "/data/sandboxes",
    "uidBase": 20000,
    "commandTimeoutMs": 120000,
    "maxOutputBytes": 65536,
    "codeTimeoutMs": 30000,
    "codeMaxOutputBytes": 262144,
    "codeMaxHeapBytes": 134217728,
    "allowNetwork": true,
    "sharedFolders": [],
    "cgroupRoot": null,
    "cgroupMemoryMaxBytes": null,
    "cgroupPidsMax": null
  },
  "provider": {
    "type": "openai",
    "baseUrl": "https://api.example.com/v1",
    "model": "your-model",
    "apiKey": "sk-..."
  },
  "agent": { "maxSteps": 16, "historyMessages": 40, "maxSubagentDepth": 2 },
  "encryption": { "key": null, "required": false },
  "limits": { "loginPerMinute": 10, "messagesPerMinute": 60, "toolCallsPerMinute": 240 },
  "sso": {
    "mode": "off",
    "headers": ["X-Forwarded-User"],
    "trustedProxies": [],
    "allowBasicAuth": false,
    "autoCreateUsers": false
  },
  "update": {
    "enabled": true,
    "repository": "all-the-rest/hans",
    "apiBase": "https://api.github.com",
    "publicKey": null
  },
  "mcp": {
    "timeoutMs": 30000,
    "servers": [
      { "name": "files", "command": "mcp-files", "args": ["--root", "/srv/shared"], "env": {}, "permission": "mcp:search" }
    ],
    "agents": { "general": ["files"], "build": ["files"] }
  },
  "sharing": {
    "enabled": false,
    "allowPublic": false,
    "allowedUsers": []
  },
  "web": {
    "corsOrigins": ["http://localhost:8790"]
  },
  "automations": {
    "enabled": false,
    "maxPerUser": 20,
    "minIntervalSecs": 60,
    "codeMinIntervalSecs": 15,
    "tickSecs": 5,
    "codeTimeoutMs": 30000,
    "historyMaxPerAutomation": 100,
    "observabilityEnabled": true,
    "eventMaxPerAutomation": 1000,
    "eventRetentionDays": 30,
    "counterMaxNamesPerAutomation": 200,
    "counterRetentionDays": 365
  },
  "functions": {
    "enabled": false,
    "maxPerUser": 20
  },
  "storage": {
    "enabled": false,
    "maxValueBytes": 65536,
    "maxKeysPerNamespace": 200,
    "maxTotalBytesPerUser": 1048576
  },
  "retention": {
    "disposable": { "enabled": true, "days": 14 },
    "sessions": { "enabled": false, "archivedDays": 90, "maxPerDay": 10 },
    "auditLog": { "enabled": false, "days": 0 }
  },
  "attachments": { "idleTtlSeconds": 300 },
  "browser": {
    "enabled": false,
    "engine": "cdp",
    "maxTextBytes": 32768,
    "idleTTL": 300,
    "maxConcurrentPerUser": 2,
    "maxConcurrentGlobal": 8,
    "prewarm": false,
    "sandbox": {
      "enabled": true,
      "idleTTL": 300,
      "maxMemory": 2147483648,
      "maxProcesses": 64,
      "envAllowlist": []
    }
  }
}
```

The database file and its WAL/SHM files are created `0600`. A newly created state directory is `0711` so dedicated sandbox UIDs can traverse to their `0700` workspaces; if you choose a custom `db`/`dataDir`, keep their parent directories traversable (for example `chmod 0711 /srv/hans`) and do not place the database inside `sandbox.dataDir`. To enable the browser sandbox profile foundation, set `"browser": {"enabled": true, ...}` with `sandbox.binary` (canonical operator-pinned executable) and `sandbox.socketDir` (canonical writable directory outside dataDir/db/config/shared folders/workspaces); enabling with `sandbox.allowNetwork: false` stays fail-closed and starts no browser process. See [docs/browser-surface.md](docs/browser-surface.md) for the full strict schema.

Environment overrides: `HANS_CONFIG`, `HANS_SECRET`, `HANS_HOST`, `HANS_PORT`, `HANS_DB`, `HANS_SANDBOX_RUNTIME`, `HANS_SANDBOX_HELPER` (test/advanced use only), `HANS_ENCRYPTION_KEY`, `HANS_PROVIDER`, `HANS_PROVIDER_BASE_URL`, `HANS_PROVIDER_MODEL`, `HANS_API_KEY`.

| `sandbox.runtime` | Behaviour |
|---|---|
| `auto` (CLI default) | Use Landlock when available, otherwise fall back to per-user directories (no kernel isolation) and log a warning. |
| `landlock` | Require Landlock; refuse to start otherwise. **Docker image default.** |
| `local` | Filesystem-only fallback for development; refuses to run as root and refuses non-empty `sharedFolders`. **Not a security boundary.** |

Providers: `openai` (any OpenAI-compatible `/chat/completions` endpoint), `anthropic` (Messages `/v1/messages` with content blocks), and `system-one`/`jev` (TypeSafe decision models: `state` + typed `questions` → typed `answers` with confidence). Jev is a decision model, not a chat model: its answer cannot bypass the agent's tool policy. `none` disables the model (the UI still works for session management), and `fake` is the deterministic provider used by the tests (it understands `shell:`, `write:` and `code:` messages). `opencode` connects to an operator-run `opencode serve` HTTP Server-API (explicit `baseUrl` + `model` only; Hans never starts or discovers an OpenCode binary, and OpenCode's own tool loop runs outside the Hans sandbox) — see `docs/opencode-connector.md`. Wire formats, config examples and key handling: `docs/provider-formats.md`.

Provider status and runtime keys: `GET /api/me` reports sanitized per-model status (`kind`, `hasApiKey`, `configured`, `default`, never key material or base URLs, plus cached OpenCode reachability). Admins can rotate/revoke a model's API key without editing files or restarting: `PUT /api/admin/providers/{modelId}/key` with `{"apiKey": "..."}` (strict body, rate-limited, persisted `0600` to the config file and applied live) and `DELETE .../key` (model becomes unconfigured), and probe all providers incl. live OpenCode reachability/version via `GET /api/admin/providers/status`. Hans onboarding is API-key-only (no OAuth). Details and threat notes: `docs/providers.md`.

User provisioning (admin only): `POST /api/admin/users` accepts `{"username", "externalId"?, "role"?, "password"?, "disabled"?}`. `externalId` is a stable upstream account id and the idempotency key: a retry with an existing id returns that user (`200`, `created: false`) instead of a duplicate; a fresh create is `201`. The retry response also carries `mismatch`, the list of requested fields (`username`, `role`, `disabled`) that differ from the returned account — the id stays authoritative, but a caller can notice a stale sync. Omitting `password` creates an SSO-only account with an unguessable random hash (never returned). `PATCH /api/admin/users/{name}` renames (`username`), changes `role`/`externalId`/`password`, or toggles `disabled`; `POST .../{name}/disable|enable` are the explicit toggles.

Name reuse is never silent. Create refuses a name that still has owner state behind it (DB rows, workspace directory, sandbox UID/binding) with `409`; the same applies to the rename target, and a `users` config reload that would add such a name is rejected too. Rename is only allowed for an identity without data (owner-keyed rows, conversations, workspace) and while the name is not referenced by any `allowedUsers` allowlist; nothing is migrated. To change the name of an account that owns data, delete it (cascading wipe) and create the new one, or keep the old name. Session cookies are bound to a fingerprint of the account's password hash, so re-creating a removed name or changing its password invalidates every cookie issued before. Re-created names still share the name-derived data key, which is why leftover data must be refused rather than inherited.

Disable fails every authentication path immediately (Basic, SSO header and already-issued cookies) but deletes no conversations; it pauses the owner's automations and stops their user MCP servers, while keeping all data. `DELETE` always cascades (no "owns data" conflict): it first builds and validates the post-delete document with every name-bound `allowedUsers` allowlist rewritten, hands operator-global MCP policy over to the successor operator owner when an admin is deleted, removes the account, then wipes runtime/DB data, purges owner-keyed in-memory state (events, jobs, attachments, MCP proposals, rate limits) and retires the sandbox UID permanently (never reused). Deleting the last allowed user of a provider or model is refused with `409`: an empty allowlist means unrestricted, so the operator must widen or remove that entry first. In-flight turns or shell jobs are not interrupted; the post-wipe residual re-check is best effort (`500` if owner rows exist at that moment), but a writer committing later re-opens the window, because the data key is derived from the name. The name stays blocked while residual rows exist; an operator must clean them up. Unknown users are `404` for admins and non-admins always get `403`; the last enabled admin can be neither disabled, demoted nor deleted. Every mutation is audited with actor, action and target only, and the config file is written atomically `0600`.

Documented boundaries (accepted, not silent): the owner-state purge is best effort against an in-flight request that inserts state after it and against a later re-add of the name (there is no owner-generation counter); a queued prompt of a just-disabled owner may still start its turn (tools are stripped at the next step, but disable is not a hard stop for already-queued work); enabling an account revives cookies issued before the disable because the cookie fingerprint is the unchanged password hash — treat disable after a compromise as requiring a password change; and the never-reuse guarantee for sandbox UIDs starts with the tombstone scheme, so a UID retired by an older build has no history row.

## Web UI and API

The single-page UI at `/` uses HTTP Basic auth (the browser prompts) and then a signed, HttpOnly session cookie.

```
GET    /api/health
GET    /api/me                           includes sanitized providers status
GET    /api/admin/providers/status       admin only; actively probes OpenCode providers
PUT    /api/admin/providers/:modelId/key admin only; set/rotate a model API key (live, persisted 0600)
DELETE /api/admin/providers/:modelId/key admin only; revoke key -> model unconfigured
GET    /api/admin/users                  admin only; sanitized user list
POST   /api/admin/users                  admin only; create (idempotent by externalId)
GET    /api/admin/users/:name            admin only
PATCH  /api/admin/users/:name            admin only; rename/role/externalId/password/disabled
DELETE /api/admin/users/:name            admin only; remove account and cascade wipe
POST   /api/admin/users/:name/disable    admin only; revoke credentials, keep data
POST   /api/admin/users/:name/enable     admin only
GET    /api/audit                        admin only, ?limit=1..1000
GET    /api/agents                       agent registry, default id
GET    /api/sessions                     ?archived=true|false, ?search=, ?parentID=
POST   /api/sessions                     { "title": "optional", "agent": "general", "systemPrompt"? } (30/min per user)
GET    /api/sessions/:id                 session + messages (agent, parentId, pinned, archived, paused, pausedAt, forkOf, systemPrompt)
GET    /api/sessions/:id/children        subagent sessions of this session
PATCH  /api/sessions/:id                 { "title"?, "model"?, "pinned"?, "archived"?, "mcpServers"?, "systemPrompt"? } (30/min per user)
DELETE /api/sessions/:id                 also deletes subagent sessions
POST   /api/sessions/:id/fork            { "beforeMessageId": 123 } -> new session (10/min per user)
POST   /api/sessions/:id/pause           owner only, no arguments -> session (paused gate, see below)
POST   /api/sessions/:id/resume          owner only, no arguments -> session
GET    /api/sessions/:id/context         { usage|null, streaming, active, model, contextLimit?, compaction|null }
POST   /api/sessions/:id/compact         { "reason"?, "idempotencyKey"? } -> compaction outcome
POST   /api/sessions/:id/messages        { "content": "...", "model"?, "queue"? }  -> SSE stream, or 202 when queued
GET    /api/sessions/:id/inbox           pending queued prompts, oldest first (owner only)
DELETE /api/sessions/:id/inbox/:entryId  cancel one pending prompt
POST   /api/sessions/:id/attachments     { "surface", "version", "capabilities" } -> { attachmentID, seq }
GET    /api/sessions/:id/attachments     sanitized list { surface, id, connected, lastSeen }
DELETE /api/sessions/:id/attachments/:id explicit detach
GET    /api/sessions/:id/attachments/:id/command  long-poll { requestID, tool, args } or 204
POST   /api/sessions/:id/attachments/:id/result   { requestID, ok, result|error }
```

The SSE stream emits `user`, `step`, `assistant`, `tool_call`, `tool_result`, `subagent`, `ui`, `done`, and `error` events. Ownership is checked before every session route. The UI is bundled into the binary.

Compaction (#54): `POST .../compact` (owner-only) summarizes every provider-visible message older than the newest `historyMessages` rows using the session's effective model (one call for a short transcript, successive bounded chunks otherwise, each including the preceding summary; user-message input capped at 100k chars per call). Only after every fragment succeeds is the sealed summary (max 16 KiB) and final coverage boundary stored durably. The recent tail starts at a user message when possible and later turns see all provider-visible rows after the boundary until the next successful compaction (if the tail exceeds the greater of 256 rows and `historyMessages`, or 512 KiB serialized provider history, a new compaction is required rather than silently dropping rows) — originals are never rewritten. A repeated `idempotencyKey` returns the stored record (200, no new call); a busy session answers `409 Conflict`; nothing older than the keep window answers `400`. `GET .../context` reports the latest persisted assistant usage in one read — consumer shape `{input, output, reasoning, cache:{read, write}}` with absent fields meaning not reported (never invented zeroes), plus `streaming` (mirrors `active`); extra fields are additive. `/compact` answers the outcome shape `{status, id, summary}` on success (`status:"compacted"`, 201; idempotent replay 200) and `{status, error}` on failure (`"conflict"`, `"nothing_to_compact"`, `"error"`).

Operator installation prompt profiles (#206) support branding, replacement, and named append layers; see [Prompt profiles](docs/prompt-profiles.md).

Session system prompt (#108): a session may carry one optional owner-provided instruction text, set at create or with `PATCH .../{"systemPrompt":"..."}` (owner-only; foreign `404`, readable non-owner `403`). It is capped at 16 KiB (UTF-8 bytes), sealed at rest with the owner key, injected into the system prompt on every step after the owner custom instructions and before the goal, and is labelled as owner-provided instructions that never override the sandbox rules, tool policy or the base prompt. It applies in every agent mode, including automation `systemPrompt:"default"`, because it is the owner's layer rather than the agent-specific part; it never grants tools (`plan` stays read-only). Subagents do not inherit it (each session row carries its own). On create, absent, `null` or `""` mean none; on PATCH, absent means unchanged, `null` is a fixed `400`, and an empty string clears it. Control characters (C0, C1 and DEL) besides newline/CR/tab are a fixed `400`; fork and key rotation only re-encrypt an existing value without re-validating, so legacy/imported content (e.g. a direct DB write) would keep them. Readable grantees and public viewers see it in the session payload like agent/model/goal; only `metadata.runPins` is stripped for them. A fork keeps the source prompt, re-sealed for the same owner instead of byte-copying the ciphertext. This session field is free text and unrelated to the automation action `systemPrompt` enum (`"default"`/`"agent"`). A changed value publishes `session.updated` with `fields:["systemPrompt"]` only (never the content) and writes a content-free `session.update` audit row; an unchanged value is a 200 no-op without event or audit. Session creation and PATCH requests are each limited to 30 per minute and user, forks to 10 (`429` with `Retry-After`).

Fork/pin/archive (#55): `POST .../fork {"beforeMessageId":N}` (integer or string id) creates a new owned session (`branchOf`/`branchBefore` markers, also exposed as `forkOf`/`forkBeforeMessageId`, title suffixed ` (fork)`, no parent) containing copies of every source message older than the boundary, re-encrypted for the owner; the source is never modified and subagent children keep pointing at the source (they are not copied or re-parented). Unknown boundary answers `400`. `pinned`/`archived` are booleans PATCHable next to `title`/`model` (strict types, unknown keys rejected; an empty body keeps the `title is required` contract). `GET /api/sessions?archived=true|false` filters (absent = all readable, invalid = `400`); archived sessions stay addressable by id.

Queued prompts (#57): while a run is active, `POST .../messages {"queue":true}` (or `"delivery":"queue"`) answers `202 {"id","status":"queued","position"}` instead of `409` (without the flag the busy error is unchanged; the flag is ignored when idle and the turn runs normally). Depth is bounded by `queue.maxDepthPerSession` (default 10) — overflow answers `409 queue is full`. Entries are sealed at rest, listed owner-only via `GET .../inbox` oldest-first and cancellable via `DELETE .../inbox/:entryId` (404 for unknown/cancelled/already-delivered). Delivery merges with the automation inbox in one order — `created_at` ascending, automation before user queue on ties, then entry id — each entry exactly once: at run/step boundaries and on the success path before `done`. Interrupt **retains** queued entries (documented choice); they drain at the next run.

Session pause (#65): `POST .../pause` / `POST .../resume` (owner-only; foreign/unknown `404`, readable non-owner `403`; empty body only, unknown fields `400`; idempotent) persist `paused`/`pausedAt` in every session payload across restarts. Pausing interrupts the active main turn (interrupted outcome, never a provider failure) and then gates the session: `POST .../messages` (even `queue:true`) and `POST .../command` answer `409 {"_tag":"Conflict","message":"session is paused"}` without persisting anything, while automation inbox deliveries and already-queued prompts are **held** and delivered exactly once by the next run after resume. Child sessions and automation schedules are unaffected. Audit `session.pause`/`session.resume` and the `session.updated` bus event (`fields:["paused"]`) carry ids only. Full semantics (pause ≠ interrupt ≠ cancel-schedule): `docs/session-pause.md`.

Client attachments (#89, control plane only): session-bound in-memory attachments keyed by `(owner, session, surface)`; one active token per key. `POST /api/sessions/:id/attachments` is owner-only (foreign `404`, readable non-owner `403`) and stores required `surface` (`[A-Za-z0-9._-]{1,64}`), `version` (1..=100) and `capabilities` (strict raw body ≤4 KiB including capabilities, never listed); attachment/request IDs are CSPRNG random (`att_…`/`atr_…`). A repeat attach replaces the old token, fails its pending commands with `attachment.replaced`, and the old token cannot return. `GET .../attachments` lists only `surface`, `id`, `connected`, `lastSeen`. `GET .../attachments/:id/command` long-polls (optional `timeoutMs`, capped at 25 s) one at-most-once `{requestID, tool, args}` or `204`; `POST .../result` accepts one `{requestID, ok, result|error}` raw body ≤64 KiB (checked before parsing) for the active token only; up to 16 undelivered plus delivered-awaiting-result commands are allowed per attachment. Command arguments and result payloads are never stored in SQLite, audit rows or events; the bus emits only IDs/status `attachment.attached|detached|replaced|control` (payload cap 8 KiB). Idle attachments expire after `attachments.idleTtlSeconds` (default 300, strict block, 1..=3600) lazily and via a lightweight server reaper; peer loss detected by a failed long-poll/result response write marks the attachment disconnected, followed by a documented 10 s grace. Tool routing for the visible browser surface requires an active attachment of the same owner and session for frame *production* (`frames.rs`) and the action/control routes, otherwise it fails closed with a fixed error and no fallback; frame `GET` serves only already-captured owner-bound artifacts, and headless `browser_*` agent tools do not require an attachment. There is no browser engine, CDP client, frame stream, persistence or sandbox change in #89; #90 adds the separate fail-closed browser sandbox profile foundation. See `docs/architecture.md` and [docs/browser-surface.md](docs/browser-surface.md).

The same API is used by three optional clients:

- `clients/tui` — an OpenTUI terminal client (`@opentui/core`, Node 26.4+ with
  `--experimental-ffi`). Sessions are shown with subagents indented; `ctrl+n`
  creates a session, `ctrl+a` cycles the agent, `ctrl+r` reloads, `tab` moves
  focus. Hans itself stays a Rust binary without Node.
- `clients/web-rune` — the browser port of the same Rune view (`wasm32` +
  WebGPU, `fetch`/Basic auth). It shares all model/view code with the desktop
  client via the `hans_rune_ui` library. A page on a different origin needs its
  exact address in `web.corsOrigins`; no wildcard is accepted. The original
  embedded HTML UI remains as a fallback.
- `clients/desktop-rune` — a native GUI built with
  [Rune](https://github.com/anomalyco/rune), its own Cargo workspace. Its
  `hans_rune_ui` library owns the model and view shared with the web client;
  the binary only supplies `ureq`/Basic auth. Renders the same session tree and
  transcript and supports headless `--snap`/`--tree` verification. See its
  README for the pinned revision and the software-Vulkan setup used on
  GPU-less hosts.
- `clients/tunnel` — an optional OpenTunnel sidecar. It exposes a local
  `hans serve` through a blind TLS tunnel (TLS terminates in the client, the
  relay sees no plaintext). Basic Auth and per-user isolation remain in force.
  Live use needs a tunnel profile; see its README and issue #14.

User data is scoped to its owner in the store, the API and the sandbox;
`docs/privacy.md` maps the negative tests to each property.

Owners can also keep standing policy: per-agent custom instructions
(`GET/PUT /api/agents/:agentId/instructions`) and custom gate rules
(`/api/rules`: `auto` / `explicit-only` / `ask` / `handoff`, with
standing rules creatable from a permission approval via `allowAsRule`).
They sit below safety, the agent allowlists and static gate denies in
the precedence stack and can never widen tools, network or sandbox
access. See `docs/policy.md`.

### Typed UI blocks in every client

Transcripts are structured, not just text. `GET /api/sessions/:id` returns a
`blocks` array per message, and the `ui` tool lets an agent emit interactive
widgets during a run (delivered as an SSE `ui` event). The canonical schema
lives in `ui-blocks/` and is documented in [docs/ui-blocks.md](docs/ui-blocks.md).
All three clients render the same eight kinds — prose with source chips, tool
cards, subagent cards, progress, action buttons, applet links, questions and
documents — using native
widgets: Rune cards on desktop/web and OpenTUI renderables in the terminal.
Choosing an action sends an ordinary user message, so auth, ownership, rate
limits and the audit log are unchanged.

To explore it, start a session and ask for a widget, e.g. “show progress and
ask me what to do next”; then press the button in the TUI or click it in the
Rune client. See [docs/ui-blocks.md](docs/ui-blocks.md) for payload examples
and the limits of applet support.

## Development

Host-target builds (`x86_64-unknown-linux-gnu`) require `clang` and `mold`
for linking (see `.cargo/config.toml`); other targets are unaffected:

```sh
sudo apt-get install -y clang mold   # Debian/Ubuntu host prerequisite
```

```sh
cargo test --all-targets           # unit + isolation + HTTP + features + CLI
(cd clients/tui && pnpm install --frozen-lockfile && pnpm test)  # OpenTUI client
(cd clients/tunnel && pnpm install --frozen-lockfile && pnpm test)  # tunnel adapter
(cd e2e && pnpm install --frozen-lockfile && pnpm exec playwright test)  # browser E2E
ratchet check --no-ratchet          # 400-line and unverified-commit gates
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
cargo build --release --locked
```

The integration suite expects Landlock (kernel 5.13+) and `sh`, `python3` and `ls`. The privileged UID, browser and MCP isolation cases need a separate ephemeral Linux runner. The unprivileged suite alone is not evidence that these cases executed. See [the privileged isolation procedure](docs/gates.md#privilegierte-linux-isolationsprüfung-182) for preconditions, unprivileged compilation and strict test execution.

Build release artifacts (tarball, checksum, Docker image):

```sh
./scripts/build-release.sh
```

The release workflow runs on a `v*` tag, requires the exact successful Main-CI, builds and smoke-tests both image variants, and publishes the standard tarball with its SHA-256. The existing `ghcr.io/all-the-rest/hans:<version>` and `:latest` tags include the embedded Web UI. External clients can instead use the distinct `ghcr.io/all-the-rest/hans:<version>-backend` tag (pin its registry digest). This backend-only variant has identical API, authentication and SSE behavior, but the authenticated `/` browser page returns 404; the HTML is not compiled into the binary. The separate TUI and the server-side UI block protocol are unchanged.

To build just the backend binary locally, use `cargo build --release --locked --no-default-features`. For the corresponding Docker image use `docker build --build-arg HANS_EMBEDDED_WEB_UI=0 -t hans:backend .`. The standalone release tarball and its updater remain the standard Web-enabled variant; use the backend image or rebuild from source instead of the standalone updater to stay backend-only.

## Layout

```
src/                 Rust implementation (single binary)
  sandbox.rs         Landlock + seccomp + per-user UID helper (same binary)
  sandbox/browser.rs internal `--browser` helper (browser profile/sandbox)
  browser_sandbox.rs browser profile registry, lifecycle, idle reaper, caps
  browser_profile_dirs.rs persistent per-user profile dirs and bounded disk-usage walk
  config_browser.rs  strict shared `browser` configuration parser
  codemode.rs        psychoscript host functions and limits
  http.rs            HTTP/SSE server, auth, rate limits, audit route
  agent.rs           provider loop, tool calls, cancellation
  db.rs              shared SQLite store, owner-scoped queries, encryption hooks
  crypto.rs          per-user keys, AEAD, key rotation
  ratelimit.rs       token buckets for login/message/tool limits
  sso.rs             configurable trusted-proxy header names and CIDR matching
  update.rs          release feed, checksum/signature verification, atomic replace
  cgroup.rs          optional per-user cgroup v2 limits
  agents.rs          built-in agent registry (prompt, tools, spawn policy)
clients/tui          OpenTUI terminal client (separate Node package)
clients/desktop-rune native Rune desktop client + shared `hans_rune_ui` library
clients/web-rune     wasm32/WebGPU web port of the shared Rune UI
vendor/psychoscript  vendored confined JavaScript VM (MIT)
assets/ui.html       bundled web UI
docs/                architecture, decisions, events, release notes
```

## License

MIT. psychoscript is MIT-licensed and vendored with its license; see `THIRD_PARTY_NOTICES.md`.
