# Hans

Multi-user coding agent: **one server, one shared SQLite database, many users**, with a kernel-enforced sandbox per command and a confined JavaScript **Code Mode**. Hans is an independent agent — not a fork and not a wrapper around OpenCode.

- Repo: <https://github.com/all-the-rest/hans> (public)
- Status: **v0.2.0** — Rust implementation; APIs may still change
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
- **Fail-closed production default:** the Docker image sets `sandbox.runtime = "landlock"` and refuses to start without a working kernel sandbox. The CLI default `auto` falls back to filesystem-only mode and says so loudly.
- **Compatibility:** v0.1.0 `hans.json` files, scrypt password hashes, signed cookies and SQLite databases are accepted unchanged. The `sandbox.helper` field is ignored; the sandbox is now built into the single binary.

## Quick start (standalone binary)

```sh
tar xzf hans-0.2.0-linux-x86_64.tar.gz
cd hans-0.2.0-linux-x86_64
./hans init 'choose-a-password'      # writes hans.json + data paths
./hans sandbox probe                 # JSON; requires "ok": true and "abi" >= 1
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
  ghcr.io/all-the-rest/hans:0.2.0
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
    "codeMaxHeapBytes": 134217728
  },
  "provider": {
    "type": "openai",
    "baseUrl": "https://api.example.com/v1",
    "model": "your-model",
    "apiKey": "sk-..."
  },
  "agent": { "maxSteps": 16, "historyMessages": 40 }
}
```

The database file and its WAL/SHM files are created `0600`. A newly created state directory is `0711` so dedicated sandbox UIDs can traverse to their `0700` workspaces; if you choose a custom `db`/`dataDir`, keep their parent directories traversable (for example `chmod 0711 /srv/hans`) and do not place the database inside `sandbox.dataDir`.

Environment overrides: `HANS_CONFIG`, `HANS_SECRET`, `HANS_HOST`, `HANS_PORT`, `HANS_DB`, `HANS_SANDBOX_RUNTIME`, `HANS_SANDBOX_HELPER` (test/advanced use only), `HANS_PROVIDER`, `HANS_PROVIDER_BASE_URL`, `HANS_PROVIDER_MODEL`, `HANS_API_KEY`.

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
cargo test --all-targets           # unit + Landlock/seccomp + HTTP/ownership + Code Mode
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
  http.rs            HTTP/SSE server, auth, ownership checks
  agent.rs           provider loop, tool calls, cancellation
  db.rs              shared SQLite store, owner-scoped queries
vendor/psychoscript  vendored confined JavaScript VM (MIT)
assets/ui.html       bundled web UI
legacy/node          v0.1.0 Node.js implementation
docs/                architecture, decisions, release notes
```

## License

MIT. psychoscript is MIT-licensed and vendored with its license; see `THIRD_PARTY_NOTICES.md`.
