# Browser / computer surface — evaluation, sandbox foundation and deferral

Status: **#90 browser sandbox profile, #88 external HTTP-MCP backend, #91
shared headless browser tools, #92 visible frame streaming/remote actions,
#149 live WebSocket transport, #150 multi-viewer attachments and a minimal
owner-only sign-in handoff (#153, follow-up of #66) are implemented; the
broader sign-in/takeover design (#66) remains deferred.** This document remains the
design-first deliverable for #66: an evaluation of an agent browser/computer
surface (headless browser tooling, owner takeover, website sign-in handoff)
and the documented decision not to build the *visible/takeover/sign-in*
surface yet. #90 adds the **fail-closed sandbox profile and configuration
foundation**; #92 adds the owner-visible frame/control surface; #91 adds a shared **headless tool surface** with a minimal
built-in CDP client speaking `AF_UNIX` to the #90 profile; #88 adds an
external HTTP-MCP backend behind the same schema. There is an owner-only **takeover state, frame artifact store and remote-action
endpoint (#92)**, but still **no sign-in endpoint or form**. Issue #89 adds only a generic,
in-memory session-bound attachment **control plane** (ids/status, bounded
JSON command/result routing, owner-only HTTP routes); the #92 visible
routes enforce it fail-closed (frame production, actions, control), while
headless `browser_*` agent tools need no attachment; see
`guide/access-security.md`. (The Playwright setup under `e2e/` drives the Hans
UI in tests only; it is not an agent surface and is not shipped in the server
image.)

Hans now has a **headless browser tool surface** but no web-fetch tool and no
visible/computer surface. An owner can still put files — including downloaded
HTML — into the session workspace and the agent can inspect them with the
existing workspace tools; with `sandbox.allowNetwork` enabled, `shell` can
use HTTP command-line tools. The headless tools render pages through a browser
but deliberately expose no takeover, sign-in form or screenshot artifact.

## Implemented foundation: fail-closed browser sandbox profile (#90)

#90 delivers the execution profile and profile/socket lifecycle; the shared
headless engine/tools come in #91/#88 and the visible GUI/takeover in #92
(deferred). It is disabled by default and fails closed.

**Configuration (`browser`, shared strict schema reused by #91).** The
top-level object accepts exactly `enabled` (bool, default `false`), `engine`
(`"cdp"` default or `"mcp"`), `server` (required iff `engine` is `"mcp"` and
forbidden for `"cdp"`), `maxTextBytes` (default 32768, range 256..=262144),
`idleTTL` (seconds, default 300, range 1..=86400), `maxConcurrentPerUser`
(default 2, range 1..=64), `maxConcurrentGlobal` (default 8, range
1..=512), `prewarm` (bool, default `false`) and `sandbox` (defaults below).
Unknown keys, wrong types and out-of-range values are startup errors, even
with `enabled: false`. `browser.enabled: true` requires `sandbox.enabled:
true` (there is no unsandboxed browser mode), a pinned canonical executable
`sandbox.binary` and a canonical writable `sandbox.socketDir`;
`sandbox.binary` and `sandbox.socketDir` are validated whenever specified,
even while the feature is disabled. `binary` must be absolute, canonical
(no symlink), exist, be executable, must not be writable by the sandbox
UID/GID class (group-, world- or sandbox-eligible-UID-owned paths, including
the reserved GID 999; a root-owned sticky ancestor such as `/tmp` stays exempt
for pure traversal only), and
must not overlap `sandbox.dataDir`, `sandbox.sharedFolders`, a configured
user workspace or `sandbox.socketDir`; no auto-install, auto-download or
discovery exists. The helper grants the binary's **whole directory**
read/execute (Chromium loads `icudtl.dat`, `*.pak` and locales next to the
executable), so that directory must not be sticky or world-writable either
(sticky protects entries from replacement, not from reading: `/tmp` would
expose every world-readable file), and validation also rejects `/` as that
directory and every
directory that contains `sandbox.dataDir`, `browser.sandbox.socketDir`,
`sandbox.sharedFolders`, a user workspace, the database or the config file
(fixed errors that name no path). `socketDir` must be absolute, canonical, an existing
writable non-world-writable directory and must not overlap `sandbox.dataDir`,
the database, the config file, `sandbox.sharedFolders` or a configured user
workspace. `sandbox` accepts exactly `enabled` (default `true`), `binary`,
`socketDir`, `idleTTL` (seconds, default 300, 1..=86400), `maxMemory` (bytes,
default 2 GiB, >0; enforced as the cgroup `memory.max` RSS deck only when
`sandbox.cgroupRoot` is configured - without a cgroup the browser gets just
the finite address-space backstop described below), `maxProcesses` (default
64, >0), `transport` (`"pipe"` default or `"socket"`) and `envAllowlist`
(array of unique POSIX env names; secret-like names — `HANS_*`, `*_KEY`,
`*_SECRET`, `*_TOKEN`, `*_PASSWORD`/`*_PASSWD`/`*_PASS`, `*_CREDENTIAL*`,
secret/auth/session/agent/netrc words — and any `PROXY` variable are rejected
at startup and again in the helper). `browser.sandbox.socketDir` is
operator-validated config and stays required with both transports; with the
default `transport: "pipe"` no socket is created at all (the CDP channel is
the helper's stdin/stdout pair), and only `transport: "socket"` uses the
actual `<profile>/cdp.sock` inside the per-user profile directory. The
session ID is validated at the start
boundary but never selects the path, and no caller-supplied socket path is
accepted. `hans doctor`
reports a sanitized `browser` summary (no paths or env values).

**Profile and socket path binding.** There is exactly one persistent browser
profile per user, shared by all sessions of that user:
`<sandbox.dataDir>/<username>/browser/profile`. The path is a server-side
constant and is never derived from a session ID or tool argument; session IDs
are still validated at the start boundary (`^[A-Za-z0-9_-]{1,128}$`, path
separators, `..`, dots and overlong IDs rejected) but no longer select the
profile path. With `transport: "socket"` the CDP socket is
`<profile>/cdp.sock`, a direct child of the profile and at most 107 bytes for
`AF_UNIX`; it is never TCP loopback, never discovered and never a
caller-supplied path. The default `transport: "pipe"` talks NUL-delimited CDP
JSON over the helper's stdin/stdout pipe (Chromium fds 3/4) and creates no
socket, so neither the socket path nor its length limit applies there.
In socket mode, before `connect`, the
root server `lstat`s the path and refuses anything that is not a real socket
of the profile's sandbox UID; a planted symlink is never followed. The path
can still be swapped between that check and `connect`, so a raced replacement
may be contacted - but after `connect`, and before any WebSocket handshake
byte is written, the server reads `SO_PEERCRED` and
rejects a peer whose UID is not that sandbox UID, so the raced peer receives
zero bytes:
the profile directory belongs to that UID, so a compromised browser could
otherwise turn `cdp.sock` into a symlink to another user's CDP socket or a
root-accessible `AF_UNIX` socket. The rejection message is fixed and never
echoes the path or the observed credentials. The profile is persistent,
owned by the user's dedicated sandbox UID/GID, mode `0700`, with `tmp/` inside.
An existing profile is adopted after validating that it is a real directory
with the expected owner (mode and ownership are repaired), never deleted and
recreated; a planted symlink or foreign owner is refused. In root/supervisor deployments the
per-user sandbox base is root-owned `0710` (group = user GID) before root
recursively hands workspace/tmp to the user UID (FD-relative, never following
symlinks), so a same-UID process cannot rename or replace its `browser/` entry;
the shared `browser/` parent directory is root-owned with mode `0710` and the
reserved supplementary GID `999`. A pre-existing `browser/` directory is only
accepted when it matches exactly root:999/mode `0710` (a planted or legacy
user-owned directory is refused, never adopted), and the profile path is
verified against the opened directory's device/inode and canonical path.
Only the browser helper adds that group (shell
commands run with an empty supplementary group list), so a same-UID `shell`
process cannot traverse the parent or connect to the CDP socket. Cleanup uses
directory-FD-relative `*at`/`O_NOFOLLOW` deletion (a planted symlink is
unlinked as a link, never followed).

Persistent profile data survives idle TTL expiry, session stop,
`DELETE /api/sessions/:id` (including all descendants), offline retention
pruning of archived session trees and server shutdown: those paths terminate
the browser process at most and keep cookies/logins for the next start, which
reuses the same directory. Only owner-initiated deletion removes it:
`DELETE /api/sessions/:id/browser/profile` (owner-only; a foreign session is a
uniform `404`) and `App::wipe_user_data` (the owner-wipe hook that calls
`remove_user` before removing the sandbox base tree; no user-removal HTTP
route exists yet). An owner deletion also holds implicit starts: the frame
pump does not restart the browser for the attachment that was active during
the deletion (the manager keeps the hold across the shared profile), and
nothing starts again until an explicit `browser_open` or a new attachment
(#158). The hold lives in memory only and is dropped on user removal and
server shutdown, so a later account with the same name starts normally. The
browser helper forks a supervisor that sets `PR_SET_CHILD_SUBREAPER` and
reaps its adopted Chromium descendants with `waitpid(-1)` from the start
(never a process-group match, so there is no PID-reuse race), passing the
browser's exit status through; after the browser ends the drain is bounded
(about 10 s), because a descendant that escaped the process group with
`setsid` is only best effort and must not keep the supervisor alive forever.
The server itself never becomes a subreaper and never adopts orphans of
unrelated children. `maxProcesses`
remains the hard limit against real process floods (#159). A per-user disk cap (512 MiB, matching the helper's
per-file `RLIMIT_FSIZE`) is measured over the whole `browser/` tree (allocated
blocks via an FD-relative walk that never follows symlinks, counts directory
blocks and is bounded by a depth cap and an entry budget) and checked before
every start: no browser process is started on over-cap data, although the
profile directory itself is opened, validated and re-secured first. The idle
reaper re-checks a live ready process at most every 5 s per user and stops a
browser that exceeds the cap; a transient walk error (EMFILE/ENFILE/EIO) is
retried once, then fails closed (process stopped, data
kept, profile marked failed) instead of counting as under-cap; permanent
depth/budget/validation errors fail closed without a retry. Over-cap data is
kept. A running browser can still grow past the cap between measurements (the
walk runs at most every 5 s per user). A tree that exceeds the walk depth
fails the start fail-closed and the error names manual profile-directory
cleanup; an entry-budget error can be retried (each run removes up to the
budget) or cleaned up manually. On every start (idempotently), legacy pre-#105
per-session directories under `browser/` are removed through the same
no-follow deletion (never touching `profile/` and never following symlinks);
leftover entries still count toward the cap and are removed by the owner
deletion endpoint (up to its per-run depth/entry bounds), while enumeration
errors fail the start. A per-user
lifecycle lock serializes start/stop/reap/deletion for one user, and the
browser manager's per-owner drive lock serializes CDP use across sessions of
that user, so exactly one browser process runs per user. `DELETE
/api/sessions/:id` no longer holds an exclusive browser lifecycle guard or
removes profiles; it still resolves the session tree and deletes it only if its
exact ID set is unchanged inside one `IMMEDIATE` transaction (retrying if a
descendant appeared meanwhile). Child
session creation validates the parent and inserts the child in one
`IMMEDIATE` transaction, so a concurrent parent-tree delete cannot leave an
orphan descendant after the loop.
Per-user base setup (`Sandbox::ensure`) and profile-directory
creation are serialized so concurrent first starts for the same user cannot
observe a half-secured root-owned base/parent. The
in-process registry exposes `starting`/`ready`/`failed`/`unsupported` states,
a deterministic idle reaper (`browser.sandbox.idleTTL`, default 300 s,
which also ages out failed/unsupported entries) and per-user/global
concurrency caps. The manager's in-memory context reaper uses the smaller of
`browser.idleTTL` and `browser.sandbox.idleTTL`, so a `ready` context never
outlives the process TTL; a contended owner lock only defers a reap to the
next tick instead of dropping the context.

**Helper mode `hans sandbox-exec --browser`.** Accepts `--uid`, `--gid`,
`--profile`, `--socket`, `--allow-network`, `--cdp-pipe`, `--parent-pid`,
`--cgroup-root`, `--memory-max`, `--pids-max`, repeatable `--env NAME` and
`-- <binary> args...`. The helper refuses to run unless euid is root and
`--uid`/`--gid`
are dedicated IDs `>= 1000` (no local fallback, no UID 0, no system IDs and no reserved `999`); it validates the
profile, canonical executable and env names before dropping, plus - only for
the socket transport - the direct-child socket (no existing path/symlink,
AF_UNIX length); `--socket` is not required with `--cdp-pipe`. It
chowns/chmods the profile
and `tmp/` to the dedicated UID/GID `0700`, scrubs the environment to fixed
`PATH`/`HOME=<profile>`/`TMPDIR=<profile>/tmp`/`USER=hans-<username>`/
`LANG=C.UTF-8`/`NO_COLOR=1` plus only explicitly allowlisted non-secret
values plus `HANS_BROWSER_SOCKET=<profile>/cdp.sock` (socket transport only),
drops supplementary
groups to the reserved `999` traversal group then `setgid`/`setuid`,
re-checks executable access after the drop, `chdir`s into the profile and
`exec`s the binary. The server additionally refuses to spawn if the pinned
binary or any ancestor directory is not executable/traversable by the
target UID/GID, or is writable by that UID/GID (or the reserved traversal
GID) or world-writable outside a root-owned sticky directory - except that
the binary's own directory, which is granted recursively read-only, gets no
sticky exemption. With
`--cdp-pipe` it `dup2`s stdin to fd 3 and stdout to fd 4 immediately before
`exec` (Chromium's `--remote-debugging-pipe` protocol); the server spawns the
helper with piped stdin/stdout and discarded stderr, so no `pre_exec`
file-descriptor trick is needed in the multithreaded server. It uses
dedicated limits — `RLIMIT_CORE=0`, `RLIMIT_NOFILE=4096`, `RLIMIT_FSIZE=512
MiB`, `RLIMIT_AS=1 TiB` (a finite backstop, not a usable cap: Chromium
reserves huge virtual address ranges, 2 GiB and 64 GiB empirically killed it
and 1 TiB ran; `maxMemory` is the RSS deck only via cgroup `memory.max`, and
without a cgroup only this VA backstop exists), `RLIMIT_NPROC=maxProcesses`
after the drop and
**no `RLIMIT_CPU`** (no short-command 300 s CPU kill; long-lived browsers are
stopped by the server idle TTL). With `sandbox.cgroupRoot`, browser limits go
to a sibling group `<root>/hans-browser-<uid>` so they never overwrite the
shell-command group `<root>/hans-<uid>`; missing controller files fail closed.
Landlock ABI >= 4 is required: writable access is only the profile hierarchy
(including `tmp/`), read-only system runtime plus the exact binary path and,
after the UID drop proves it is neither writable by the sandbox UID/GID class
nor sticky/world-writable, the
binary's directory (Chromium loads `icudtl.dat`, `*.pak` and locales next to
the executable; a refused directory fails closed with a fixed error that
names no path - sticky only prevents replacement, not reading). Deliberately
**no** workspace, `sandbox.sharedFolders`, `dataDir`, config, database,
secrets, `/proc` or `/dev/shm`. `/opt` is not granted as a whole, but the
binary's own directory is granted recursively - including `/opt/chrome` when
the binary lives there - after startup validation proved it is not `/` and
contains none of the protected paths above. The binary itself is still
allowed by exact path if placed elsewhere. Because Landlock cannot subtract from the
read-only system roots (`/usr`, `/bin`, `/lib*`, `/etc/ssl`, `/etc/fonts`,
`/etc/hosts`, ...), startup validation rejects `sandbox.sharedFolders`,
`dataDir`, db and config file paths overlapping those roots whenever the
built-in CDP browser is enabled. `LANDLOCK_ACCESS_NET_BIND_TCP` is
denied even with network enabled, so the CDP socket cannot be a TCP listener;
`CONNECT_TCP` is allowed only with `--allow-network`. Seccomp allows only
`AF_UNIX` by default and adds `AF_INET`/`AF_INET6` only with
`--allow-network`, while continuing to deny `mount`, `unshare`, `ptrace`,
`bpf`, `io_uring` and the other helper-blocked syscalls. `PR_SET_DUMPABLE=0`,
`PR_SET_PDEATHSIG=SIGKILL` (kills the direct browser process if the server
dies; a dedicated process-lifetime spawner thread creates browser helpers, so
a short-lived request thread cannot trigger the thread-scoped parent-death
signal while the server lives; grandchildren are not guaranteed on abrupt
server death) and process
groups terminated on normal stop/reap/session/user cleanup ensure the
browser process tree is cleaned up on normal stop.

**Chromium arguments.** Hans builds them itself (`default_browser_args`) and
takes none from tool input or an operator wrapper: `--remote-debugging-pipe`,
`--user-data-dir=<profile>`, `--headless=new`, `--no-sandbox` (Chromium's own
sandbox cannot initialize inside Hans' Landlock/seccomp/UID sandbox, which
replaces it), `--disable-dev-shm-usage`, `--disable-gpu`, `--no-first-run`,
`--no-default-browser-check`, `--no-zygote`, `--in-process-gpu` and
`--use-gl=swiftshader`. The zygote probes `/proc` (deliberately not exposed)
and dies, and the child draws another process to confine; software GL is
what lets the confined tree composite a screenshot at all. The operator pins
only the binary.

**`--no-sandbox` trade-off.** Hans' Landlock/seccomp/UID sandbox is one
domain over the whole browser tree, not a per-renderer sandbox. Chromium's
own sandbox is disabled (`--no-sandbox`) because it cannot initialize inside
that domain, so a compromised renderer is not contained by a second Chromium
boundary: it reaches the browser process and the owner's profile (cookies,
logins) under the same sandbox UID. The kernel sandbox still bounds the whole
tree to the profile plus read-only runtime, and per-user UID separation keeps
it away from other owners and the server, but the profile is
credential-equivalent and must be treated as such.

**Fail-closed gates.** `sandbox.allowNetwork: false` means no browser process
is started and no page traffic occurs. Start also refuses without creating a
profile or spawning when the browser is disabled, `browser.sandbox` is
disabled/missing its paths, the runtime is `local` (no `local` fallback even
with `allowNetwork: true`), Landlock is unavailable or ABI < 4, the helper is
missing, or the supervisor is not root / lacks a per-user UID resolver. Status
then reports `unsupported` with a fixed sanitized reason and no process is
spawned or new profile created; a pre-existing stored profile is kept, never
deleted.

**Residual risk and honesty.** `sandbox.allowNetwork` remains a family-only
seccomp decision: with it enabled, a browser process could reach loopback,
RFC1918, link-local and cloud-metadata endpoints and upload data; there is no
destination/port/URL allowlist, proxy, TLS inspection or per-user network
namespace. With it disabled, no browser process starts at all. The `local`
runtime is never used for browsers. The persistent profile holds
credential-equivalent secret material (cookies/logins) and stays outside
workspaces/shared folders; it is protected by `0700`, the dedicated UID, the
root-owned `browser/` parent and Landlock/secret-env isolation, capped at
512 MiB per user, deletable by its owner and removed on user wipe, but it is
**not encrypted at rest** (out of scope for #105) and no saved-password
feature exists. Browser processes of the same user share that user's
dedicated UID: Landlock does not mediate `AF_UNIX` connect and DAC owner
rights remain, so isolation against the sandboxed `shell` path relies on the
root-owned `browser/` parent plus the helper-only supplementary traversal
group. Because exactly one browser process runs per user, sessions of that
user share it by design (the user is the trust boundary) and there is no
same-user sibling browser process left to probe. No browser binary is shipped, installed or downloaded by Hans;
SHA-256/Ed25519 verification and CVE ownership for any future shipped sidecar
are not implemented and must be documented when such a sidecar exists.

**Tests.** `src/config_browser.rs` unit tests cover strict keys/types/bounds,
engine/server pairing, binary/socketDir path and overlap validation and
secret/proxy env rejection; `tests/browser_sandbox.rs` covers config wiring,
production fail-closed gates (`allowNetwork=false`, local/non-root/no-root
resolver), helper argument/path/env fail-closed behavior, persistent profile
survival across session deletion, owner-scoped profile deletion and user wipe;
`src/browser_sandbox_tests.rs` uses an injected fake spawner for lazy start,
state transitions, idle reaping, caps, process-group kill, profile persistence
and reuse across reap/stop/session delete/shutdown, second-session sharing,
cross-user separation, the disk cap, stale symlink refusal and user cleanup;
the root-guarded `tests/isolation.rs::browser_profile_isolation` runs a fake
Python browser under real Landlock/seccomp/UID drops to check dedicated
UIDs/GIDs, `0700` profiles, parent `0710`/reserved-group shell denial,
workspace/shared/config/db/secret/other-profile/`/proc` denials, env scrubbing,
no TCP listener, AF_UNIX CDP socket, network-family gating, one process per
user and profile retention on shutdown. Root-guarded
`tests/isolation.rs::concurrent_sandbox_ensure_first_start_is_serialized_per_user`
exercises concurrent production `Sandbox::ensure` first starts. These root
tests are skipped on unprivileged runs like `uid_isolation_applies_when_root`.

## Implemented headless tool surface (#88/#91)

Both backends expose one strict, identical tool surface to chat tool calls and
Code Mode globals. There is no second, looser schema: a configured MCP server's
own `browser_*` definitions are filtered out and the shared schema is
authoritative. The ten tools are `browser_tabs`, `browser_open`,
`browser_navigate`, `browser_focus`, `browser_close`, `browser_snapshot`,
`browser_find`, `browser_evaluate`, `browser_console` and
`browser_network_list`.

**Gates.** Tools exist only when `browser.enabled`, `sandbox.allowNetwork` and
a `browser` role permission (or the MCP server's `permission`) all hold, and
the agent is not `plan`. Every gate failure and every hallucinated `browser_*`
name is rejected with a fixed error before any backend or profile is touched.
Identity comes from the authenticated principal, never from tool arguments.

**Both backends, one surface.**

- `engine: "cdp"` (built-in): lazily resolves a #90 `BrowserProfiles` profile
  through `SandboxProfileSource`, waits `starting→ready→failed|unsupported`
  with a bounded barrier, and connects a minimal CDP client over the default
  stdio pipe (or the RFC 6455 WebSocket on `transport: "socket"` against the
  registry's `AF_UNIX` `cdp.sock`). Idle TTL, prewarm and per-user/global
  concurrency caps live in the shared manager; the slow start never holds the
  context lock, so caps are visible to concurrent calls. No profile is started
  when any gate fails.
- `engine: "mcp"` (external): validates that `browser.server` names a
  configured **HTTP** MCP server with `principalSecret` and `permission`
  (stdio servers are rejected), and forwards `mcp__<server>__<tool>` with
  signed per-call `(username, session_id, tool)` assertion headers via
  `McpManager::call`. No local browser profile or socket is required, and
  MCP policy/permissions apply to every call.

**Tabs, URLs, output.** There is no implicit active tab: every page tool
requires an explicit `tabID`. Tab state is keyed by `(username, session_id)`,
so foreign or stale tab IDs are rejected and sessions of different users
(or the same user) are isolated. Input URLs are restricted to `http`, `https`
and `about:blank` (no userinfo, `file:`, `javascript:` or `data:`); the final
URL after a redirect is revalidated before a result is released. Results are
capped at `browser.maxTextBytes`, scrubbed of configured secrets and URL
credentials, and prefixed with an **untrusted page data** notice as a
prompt-injection boundary. No page content reaches the audit log, events or
error text; failures use fixed errors. Console/network buffers and context
state are not separately persisted to SQLite — but each tool result is stored
as an ordinary `role:"tool"` chat message, so returned page text and URLs do
appear in that transcript (as with every other tool). Headless tools work
without a #89 attachment; the owner-only visible surface is #92 below.

**Tests.** `src/browser/{tools,config,cdp}.rs` unit tests cover strict schemas,
URL policy, caps/scrubbing/untrusted formatting, MCP server validation, role
permissions and RFC 6455 framing. `tests/browser_engine.rs` runs a fake
`AF_UNIX` CDP server behind the injected `ProfileSource` seam and checks
tabs/explicit `tabID`, all ten tools, isolation, caps, prewarm/reap,
`starting`/failed/unsupported states, URL policy and gate rejection.
`tests/browser_mcp.rs` runs a fake HTTP MCP server that verifies signed
principal headers and keeps tabs per principal, covering shared semantics,
principal/session separation, gate/permission/plan/`allowNetwork` rejection,
URL policy, caps/scrubbing and no-content-persistence. `tests/tear_pbt.rs`
adds property tests for the URL policy and frame round-trips. No real browser,
Node or network is used in CI.

## Implemented owner surface: frames and remote actions (#92)

#92 is the visible, owner-controlled surface on top of the unchanged #90
profile and #91 engine. It requires an active #89 attachment for surface
`browser` with the same authenticated `(owner, session)`; nothing is inferred
from tool arguments or client headers.

- **Frames.** Before each JPEG still, the engine executes a fixed script in a
  server-selected CDP isolated world. It masks native form controls, editable
  regions, embedded browsing contexts and controls in open shadow trees.
  Preparation and post-capture verification must both explicitly succeed;
  observed DOM changes or verification failure discard the still rather than
  publishing uncertain bytes. Traversal has fixed limits. This is not a DLP
  boundary: arbitrary displayed text, canvas contents, images, closed shadow
  trees and hostile rendering changes outside the observed DOM are not
  comprehensively redacted. Frames remain private owner/session artifacts.
  The engine captures a JPEG with a
  clip bounded to `browser.frameMaxWidth` (default/maximum 1280 px) and a
  quality/byte budget (`browser.frameMaxBytes`, default/maximum 256 KiB).
  The delivered JPEG can be smaller than the clip (it is capped by the
  viewport): event and HTTP metadata carry the dimensions parsed from the
  JPEG's own frame header, or an explicit `null` when it cannot be read -
  never the requested maximum (#160).
  The 200 ms server reaper schedules at most four short-lived frame workers,
  one in flight per owner, rotating eligible attachments with no queued
  backlog. Contended owner operations skip their tick; maintenance does not
  wait on a slow still. Shutdown cancels and drains workers before profile
  teardown. Before storing a completed still, the pump rechecks attachment,
  stored agent and current owner/agent authorization; a revocation during capture
  therefore discards the late artifact. This is a final snapshot check, not a
  transaction spanning authorization and storage: a revocation immediately after
  the check may still leave a bounded-TTL owner/session artifact. `FramePump` enforces `browser.frameFps` (default 5). While the owner holds control, the lease-holder attachment
  keeps producing the owner's own live view; every other attachment and
  agent is gated by the owner-wide agent check. `browser_artifacts` stores the base64 JPEG sealed with
  `encrypt_ns(username, "browser.frame", …)` (owner/namespace AEAD binding),
  with `byte_len`, dimensions, `seq`, timestamps and an FK cascade to
  `sessions`. Per-session caps (`frameMaxPerSession` 32,
  `frameMaxBytesPerSession` 8 MiB) evict the oldest frames; TTL
  (`frameTtlSeconds` 60 s) expiry, session deletion, user wipe and
  `hans keys rotate` all cover the table. `browser.frame` events carry only
  ids, dimensions and seq (well under the 8 KiB event cap), never bytes,
  URLs or page content.
- **Retrieval.** `GET /api/sessions/:id/browser/frames/:frameID` is owner-only
  (foreign ids and sharing grantees answer `404`), returns `image/jpeg` with
  `cache-control: no-store` and Basic/cookie auth only — no token in the URL.
  Missing, expired, foreign, wrong-session and undecryptable rows are one
  fixed `404`.
- **Remote actions.** `POST /api/sessions/:id/browser/actions` accepts a strict
  `{attachmentID, action, tabID, args}` object. The only verbs are `click`,
  `hover`, `fill`, `scroll`, `press`, `select` and `focus`; `args` is bounded
  to 4 KiB and checked for the same forbidden fields as the shared Rune client
  helper. There is no client `evaluate`, raw CDP method or arbitrary URL. The
  server maps verbs to fixed CDP commands and runs them through the #91 engine
  inside the #90 profile; audit rows record ids/verb/outcome only.
- **Takeover.** `GET`/`PATCH /api/sessions/:id/browser/control` exposes
  `{control: "agent"|"owner", leaseExpiresAt, updatedAt}`. Only the session
  owner can take over and `plan` sessions cannot; agent/subagent browser
  calls fail server-side with a fixed conflict while `control=owner`.
  Leases are per session, but #105 shares one browser per owner, so agent
  gating is owner-wide: any active owner lease blocks agents in all of that
  owner's sessions, while the per-owner drive lock serializes the shared
  browser. `release` returns control immediately. A disconnected or replaced
  attachment starts a 30 s grace, after which the lazy check returns to
  `agent` and emits `browser.control`. The registry is in-memory only: a
  restart resets every session to `agent`. Frame production and the
  action/control routes require an active attachment, so no client can
  drive the visible browser surface without #89; frame `GET` serves only
  already-captured owner-bound artifacts, and headless `browser_*` agent
  tools (automations, subagents) do not require an attachment.
  **Residual gate-to-drive window:** the agent gate runs before the
  per-owner drive lock is acquired, so a takeover committed between the
  gate check and the CDP request can still let one already-authorized
  capture or call through. This is inherent unless takeover itself
  participates in the drive lock and the gate is re-checked under it; the
  drive lock still serializes the actual browser use, so the window is one
  request, not concurrent browser access.
- **Client status.** The bundled web UI (`assets/ui.html`, #148) renders the
  owner pane: attach as controller (API default) or viewer, JPEG frames from the
  authenticated endpoint, click/fill/Enter/scroll actions, and the
  control toggle; it also subscribes to `GET /api/events` for
  `browser.frame`/`browser.control` metadata. `hans_rune_ui` ships pure wire
  helpers (`frame_path`, `action_body`, `control_path`/`control_body`,
  `parse_control_view`, `parse_frame_event`) with unit tests that both Rune
  clients can consume. A rendered Rune image pane is still **not**
  implemented: Rune has no verified JPEG decoding path, so desktop-rune and
  web-rune remain wire-helper-only and this is documented, not claimed as
  verified. The TUI is unchanged.

**Tests.** `tests/browser_streaming.rs` uses a fake `AF_UNIX` CDP peer and no
real browser/Node/network: scrub-before-capture, bounded dimensions/bytes,
5 fps rate limiting, owner/session-scoped decryption with wrong-key failure,
ciphertext-not-plaintext, TTL/caps/FK cascade/user wipe/rekey, event metadata
cap and marker-secret absence from events/DB/audit/frames; action whitelist,
conflict, immediate release, 30 s grace with injected clock, `plan`/grantee
rejection and foreign `404`. `src/browser/{artifacts,control,actions,frame_config}.rs`
cover the units. No raw TCP/CDP path is exposed to HTTP clients; the root
isolation test for the #90 profile remains in `tests/isolation.rs`.

## Gating decision and what remains deferred

The issue itself names the gate: the **workspace-model decision on the
OpenChat side (OpenChat #66)** — per-user Landlock directories versus
shared folders — decides where a browser profile could live, which UID
owns it, and whether any folder an agent can reach may hold logged-in
browser state. #90 already pins the persistent per-user profile under the
per-user sandbox base outside workspaces/shared folders, so the headless tools
inherit that conservative placement; the product decision for any *visible*
surface is still outstanding. The remaining triggers are listed under
[Future triggers](#future-triggers-all-must-hold-before-implementation).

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

- `sandbox.allowNetwork` is enabled by code default since the 2026-12-17
  owner decision (explicit `false` still disables it). The seccomp
  filter checks only the socket **family**: `AF_UNIX` always;
  `AF_INET`/`AF_INET6` with `allowNetwork`. It never checks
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
  the accepted-threat-model prerequisite below. **#90 now supplies this
  tailored helper/profile foundation (`--browser`), but the engine and
  tools remain unbuilt.**
- **Profile scope:** Per-user profiles preserve logins across sessions
  but let any session (including a prompt-injected one) of that user
  drive already-authenticated sites. Per-session ephemeral profiles
  would be safer and deletable at session end, at the cost of re-sign-in per
  session. #105 chose the per-user persistent profile with exactly one
  browser process per user, owner deletion, a disk cap and documented
  non-encryption at rest; the prompt-injection trade-off remains accepted
  and documented rather than silently assumed.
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
  removed only by owner deletion or user wipe (never by session
  deletion), and covered by key rotation if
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

### (c) Headless tools only — no visible/computer surface (today)

- **Isolation:** One persistent per-user profile, dedicated UID and a
  root-owned parent keep the built-in engine inside the existing per-user
  Landlock/UID model; the headless tools add explicit `tabID` scoping and
  fixed fail-closed gates.
- **Resource cost:** One browser tree per active user, bounded by
  per-user/global concurrency caps and idle TTL; no browser binary is
  shipped (the operator pins it and #90 validates it).
- **Credential handling:** No sign-in handoff and no saved-password path:
  the per-user profile persists cookies/logins (capped, owner-deletable,
  not encrypted at rest). Page text is untrusted, capped and scrubbed before
  the model sees it, and never persisted in transcript/audit/events/errors.
  The honest limits: no owner takeover, no sign-in form and no screenshot
  artifacts.
- **Verdict:** This is the shipped v0.9.0 reality — headless tools (#88/#91),
  no visible surface (#92/#66 deferred).

## Takeover model (implemented by #92; sign-in handoff by #153)

The exclusive-control state below is implemented by #92; the rules keep later
work from improvising it:

- The lease is **per session**, and so are browser contexts, but since #105
  there is one browser profile and process per owner: the per-owner drive lock
  serializes CDP use, so two sessions of the same owner may each hold
  `owner`. Agent gating is **owner-wide**: while any session of an owner holds
  `owner`, agent/subagent driving attempts in every session of that owner
  conflict. Releasing one lease does not release a sibling's.
- Exclusive-control state per session: `control: "agent" | "owner"`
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

## Sign-in handoff (#153 implements the minimal form; the rest is design)

Implemented by #153: `POST /api/sessions/:id/browser/signin` (owner-only,
controller attachment plus control lease, `plan` forbidden, 10/min) drives a
fixed sequence through the existing whitelisted actions: optional username +
Tab, password, optional Enter. The bundled web UI has a private password form
that clears the field before the request. Values are never persisted; audit
records only `browser.signin` with ids and `ok`/`failed`.

Remaining design, not built:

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
  of password storage; Hans' headless profile is persistent per user
  (#105) with owner deletion and a disk cap, so a sign-in handoff
  design must start from that reality plus an explicit at-rest
  encryption decision rather than assume ephemerality.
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
   profiles may and may not live in Hans. (#90 already pins the profile
   under the per-user sandbox base outside workspaces/shared folders, but
   the product decision for any browser engine remains.)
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
   caps, disk/resource limits, deletion and backup guidance. (#90/#105
   implement the persistent per-user profile, dedicated UID/GID,
   Landlock/seccomp/limits, idle reaper, owner deletion and user wipe;
   at-rest encryption, backup guidance and engine-side sign-in behavior
   remain for #91/#66.)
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

For v0.9.0 Hans ships the fail-closed browser foundation (#90), the shared
headless tool surface (#91/#88) and the owner-only visible surface (#92) — all
disabled by default and behind strict gates. #92 uses the #90 profile and #91
engine unchanged: frames are bounded, scrubbed, owner-bound encrypted
artifacts, and remote input verbs are routed through that engine, never raw
CDP from a client. The minimal owner-only sign-in handoff landed in #153;
the broader sign-in/takeover design (#66) remains the documented deferral:
no saved logins. The stable client contract lives in
[docs/browser-client-protocol.md](browser-client-protocol.md) and operator
setup in [docs/browser-provisioning.md](browser-provisioning.md).
