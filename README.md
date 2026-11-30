# Hans

Multi-user coding agent: **one server, one shared SQLite database, many users**, with a kernel-enforced sandbox per command and a confined JavaScript **Code Mode**. Hans is an independent agent — not a fork and not a wrapper around OpenCode.

- Repo: <https://github.com/all-the-rest/hans> (public)
- Status: **v0.3.0** — Rust implementation; APIs may still change
- Commission: GitHub issue #1
- v0.1.0 (Node.js) remains in `legacy/node` for reference

## What it guarantees

- **Session isolation:** every query is scoped to the authenticated user. Foreign session IDs answer `404`, never `403`, so their existence does not leak.
- **One shared store:** SQLite, not one database or one server process per user. Designed for 100+ accounts.
- **Command isolation:** every shell command, every file tool and every Code Mode host call runs through the Rust sandbox with
  - **Landlock** filesystem rules (only the user's workspace and tmp are writable; `/proc` is not exposed),
  - a **seccomp** filter (only `AF_UNIX` sockets may be created; `mount`, `unshare`, `ptrace`, `bpf`, `io_uring`, … are denied),
  - a **dedicated UID per user** when the supervisor has the capability to switch UIDs (the Docker image does),
  - resource limits (2 GiB address space, 256 MiB file size, 300 s CPU, 1024 files, 512 processes) and a hard command timeout.
- **Code Mode:** model-written programs run in a **psychoscript** VM with no filesystem, network, process or timer access. The only way out is the schema-described host functions `shell`, `read_file`, `write_file`, `edit_file`, `list_files`.
- **No per-user containers:** one Hans container hosts all users. Running 100 containers is explicitly out of scope.
- **Encryption at rest:** session titles, message content and tool-call payloads are stored with ChaCha20-Poly1305 under a per-user key derived from the master key. Each ciphertext is bound to its owner, so a copied row fails to decrypt. `hans keys rotate` re-encrypts the whole database.
- **Abuse limits and audit:** per-address login limits, per-user message and tool-call budgets (HTTP `429` with `Retry-After`), and an append-only audit log that records logins, session changes and tool executions without message text. Admins read it at `GET /api/audit`.
- **SSO adapter:** trusted reverse proxies (Authentik, Keycloak, oauth2-proxy) can pass the authenticated username in a header. Only configured proxy addresses are accepted; password login can be disabled.
- **Per-user cgroups:** optional cgroup v2 limits (`memory.max`, `pids.max`) per sandbox UID when the supervisor delegates a writable subtree.
- **Signed update channel:** `hans update check` reads the Hans release feed; `hans update apply --yes` downloads the matching tarball, verifies SHA-256 and (when `update.publicKey` is set) an Ed25519 signature, and replaces the binary atomically.
- **Fail-closed production default:** the Docker image sets `sandbox.runtime = "landlock"` and refuses to start without a working kernel sandbox. The CLI default `auto` falls back to filesystem-only mode and says so loudly.
- **Compatibility:** v0.1.0 `hans.json` files, scrypt password hashes, signed cookies and SQLite databases are accepted unchanged. The `sandbox.helper` field is ignored; the sandbox is now built into the single binary.

## Quick start (standalone binary)

```sh
tar xzf hans-0.3.0-linux-x86_64.tar.gz
cd hans-0.3.0-linux-x86_64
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
  ghcr.io/all-the-rest/hans:0.3.0
```

On first boot the entrypoint creates `/data/hans.json` with the `admin` account. The supervisor runs as root **inside the container** only so every command gets its own unprivileged UID; agent commands never run as root, and `/proc` is not exposed to them. Use rootless Docker or user-namespace remapping so container root is not host root.

To run without container root, add `--user 1000`. Landlock and seccomp still isolate the filesystem and network, but all commands share one UID and a command can signal the server (a service-wide DoS). Keep the same mode on a given volume: a root-mode database/workspace is not readable by a later non-root run, and vice versa.

Recommended for production: rootless Docker (or user-namespace remapping), a read-only root filesystem with a writable `/data` volume, and `--pids-limit`/`--memory` as a container-wide backstop. The per-user boundary is Landlock + seccomp + UID, not the container.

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

- There is no `fs`, `fetch`, `process`, `require` or timer API. `console.log` output is captured and returned as `logs`.
- A thrown tool error is catchable in the program; an uncaught error fails the tool call with its diagnostic and source location.
- Limits: 64 KiB program, 30 s CPU budget, 5 s between host handovers, 128 MiB heap, 256 KiB returned output (configurable under `sandbox`).
- Code Mode runs inside the server process, but its tool calls execute in the user's kernel sandbox exactly like normal tool calls. The VM itself has no ambient authority; psychoscript is vendored under `vendor/psychoscript`.

## Security operations

### Encryption at rest

`encryption.key` is a base64 32-byte master key (`hans keys generate`). Per-user keys are derived with HKDF-SHA256, and message content, tool-call payloads and session titles are sealed with ChaCha20-Poly1305 using the username as associated data. Without an explicit key the master key is derived from `config.secret`; this is encrypted at rest too, but rotating `secret` then makes old rows unreadable, so an explicit key is recommended.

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
  "header": "X-Forwarded-User",
  "trustedProxies": ["10.0.0.0/8", "fd00::/8"],
  "allowBasicAuth": false
}
```

Authentik, Keycloak and oauth2-proxy can terminate OIDC and forward the username. The header is only honored when the TCP peer is inside `trustedProxies` and appears exactly once, so a direct client cannot spoof it and a proxy that appends instead of replacing is rejected. In `header` mode password login is off unless `allowBasicAuth` is `true`; forwarded users must already exist in `hans.json`. Hans deliberately does not implement an IdP itself.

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
  "sandbox": {
    "runtime": "auto",
    "dataDir": "/data/sandboxes",
    "uidBase": 20000,
    "commandTimeoutMs": 120000,
    "maxOutputBytes": 65536,
    "codeTimeoutMs": 30000,
    "codeMaxOutputBytes": 262144,
    "codeMaxHeapBytes": 134217728,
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
  "agent": { "maxSteps": 16, "historyMessages": 40 },
  "encryption": { "key": null, "required": false },
  "limits": { "loginPerMinute": 10, "messagesPerMinute": 60, "toolCallsPerMinute": 240 },
  "sso": {
    "mode": "off",
    "header": "X-Forwarded-User",
    "trustedProxies": [],
    "allowBasicAuth": false
  },
  "update": {
    "enabled": true,
    "repository": "all-the-rest/hans",
    "apiBase": "https://api.github.com",
    "publicKey": null
  }
}
```

The database file and its WAL/SHM files are created `0600`. A newly created state directory is `0711` so dedicated sandbox UIDs can traverse to their `0700` workspaces; if you choose a custom `db`/`dataDir`, keep their parent directories traversable (for example `chmod 0711 /srv/hans`) and do not place the database inside `sandbox.dataDir`.

Environment overrides: `HANS_CONFIG`, `HANS_SECRET`, `HANS_HOST`, `HANS_PORT`, `HANS_DB`, `HANS_SANDBOX_RUNTIME`, `HANS_SANDBOX_HELPER` (test/advanced use only), `HANS_ENCRYPTION_KEY`, `HANS_PROVIDER`, `HANS_PROVIDER_BASE_URL`, `HANS_PROVIDER_MODEL`, `HANS_API_KEY`.

| `sandbox.runtime` | Behaviour |
|---|---|
| `auto` (CLI default) | Use Landlock when available, otherwise fall back to per-user directories (no kernel isolation) and log a warning. |
| `landlock` | Require Landlock; refuse to start otherwise. **Docker image default.** |
| `local` | Filesystem-only fallback for development; refuses to run as root. **Not a security boundary.** |

Providers: `openai` (any OpenAI-compatible `/chat/completions` endpoint), `none` (no model; the UI still works for session management), and `fake` (deterministic provider used by the tests; understands `shell:`, `write:` and `code:` messages).

## Web UI and API

The single-page UI at `/` uses HTTP Basic auth (the browser prompts) and then a signed, HttpOnly session cookie.

```
GET    /api/health
GET    /api/me
GET    /api/audit                        admin only, ?limit=1..1000
GET    /api/sessions
POST   /api/sessions                     { "title": "optional" }
GET    /api/sessions/:id                 session + messages
PATCH  /api/sessions/:id                 { "title": "..." }
DELETE /api/sessions/:id
POST   /api/sessions/:id/messages        { "content": "..." }  -> SSE stream
```

The SSE stream emits `user`, `step`, `assistant`, `tool_call`, `tool_result`, `done`, and `error` events. Ownership is checked before every session route. The UI is bundled into the binary.

## Development

```sh
cargo test --all-targets           # unit + isolation + HTTP + features + CLI
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
cargo build --release --locked
```

The integration suite expects Landlock (kernel 5.13+) and `sh`, `python3` and `ls`. The UID-isolation test runs only as root; Docker or `sudo` covers it:

```sh
sudo cargo test --test isolation uid_isolation
```

Build release artifacts (tarball, checksum, Docker image):

```sh
./scripts/build-release.sh
```

The release workflow runs on a `v*` tag, tests, builds, pushes `ghcr.io/all-the-rest/hans:<version>` and `:latest`, and publishes the tarball with its SHA-256.

## Layout

```
src/                 Rust implementation (single binary)
  sandbox.rs         Landlock + seccomp + per-user UID helper (same binary)
  codemode.rs        psychoscript host functions and limits
  http.rs            HTTP/SSE server, auth, rate limits, audit route
  agent.rs           provider loop, tool calls, cancellation
  db.rs              shared SQLite store, owner-scoped queries, encryption hooks
  crypto.rs          per-user keys, AEAD, key rotation
  ratelimit.rs       token buckets for login/message/tool limits
  sso.rs             trusted-proxy header adapter and CIDR matching
  update.rs          release feed, checksum/signature verification, atomic replace
  cgroup.rs          optional per-user cgroup v2 limits
vendor/psychoscript  vendored confined JavaScript VM (MIT)
assets/ui.html       bundled web UI
legacy/node          v0.1.0 Node.js implementation
docs/                architecture, decisions, release notes
```

## License

MIT. psychoscript is MIT-licensed and vendored with its license; see `THIRD_PARTY_NOTICES.md`.
