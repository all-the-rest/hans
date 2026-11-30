# Hans

Multi-user coding agent: **one server, one shared SQLite database, many users**, with a kernel-enforced sandbox per command. Hans is an independent agent — not a fork and not a wrapper around OpenCode.

- Repo: <https://github.com/all-the-rest/hans> (public)
- Status: **v0.1.0** — usable foundation, APIs may still change
- Kommission: GitHub-Issue #1

## What it guarantees

- **Session isolation:** every query is scoped to the authenticated user. Foreign session IDs answer `404`, never `403`, so their existence does not leak.
- **One shared store:** SQLite, not one database or one server process per user. Designed for 100+ accounts.
- **Command isolation:** every shell command and every file tool runs through `hans-sandbox` with
  - **Landlock** filesystem rules (only the user's workspace and tmp are writable),
  - a **seccomp** filter (only `AF_UNIX` sockets may be created; mount/unshare/ptrace/bpf/io_uring/… are denied),
  - a **dedicated UID per user** when the supervisor has the capability to switch UIDs (the Docker image does),
  - resource limits (2 GiB address space, 256 MiB file size, 300 s CPU) and a hard command timeout.
- **No per-user containers:** one Hans container hosts all users. Running 100 containers is explicitly out of scope.
- **Fail-closed production default:** the Docker image sets `sandbox.runtime = "landlock"` and refuses to start without a working helper. The CLI default `auto` falls back to filesystem-only mode and says so loudly.

## Quick start (standalone binary)

```sh
tar xzf hans-0.1.0-linux-x86_64.tar.gz
cd hans-0.1.0-linux-x86_64
./hans init 'choose-a-password'      # writes hans.json + data paths
./hans sandbox probe                 # JSON; requires "ok": true and "abi" >= 1
./hans doctor
./hans serve                         # http://127.0.0.1:8787
```

`hans-sandbox` must sit next to the `hans` binary (the tarball ships it there). On Linux, Landlock must be enabled in the kernel; ABI 6 is available on current kernels. The binary is built with Node 26 and needs a reasonably recent glibc (see `ldd --version`); the Docker image has no such requirement.

## Quick start (Docker)

```sh
docker build -t hans:0.1.0 .          # or pull the released image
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
  hans:0.1.0
```

On first boot the entrypoint creates `/data/hans.json` with the `admin` account. The supervisor runs as root **inside the container** only so the helper can give every command its own unprivileged UID; agent commands never run as root, and `/proc` is not exposed to them. Use rootless Docker or user-namespace remapping so container root is not host root.

To run without container root, add `--user 1000`. Landlock still isolates the filesystem, but all commands then share one UID and a command can signal the server (a service-wide DoS). Keep the same mode on a given volume: a root-mode database/workspace is not readable by a later non-root run, and vice versa.

Recommended for production: rootless Docker (or user-namespace remapping), a read-only root filesystem with a writable `/data` volume, and `--pids-limit`/`--memory` as a container-wide backstop. The per-user boundary is Landlock + seccomp + UID, not the container.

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
    "helper": "/usr/local/bin/hans-sandbox",
    "dataDir": "/data/sandboxes",
    "uidBase": 20000,
    "commandTimeoutMs": 120000,
    "maxOutputBytes": 65536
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

Environment overrides: `HANS_CONFIG`, `HANS_SECRET`, `HANS_HOST`, `HANS_PORT`, `HANS_DB`, `HANS_SANDBOX_HELPER`, `HANS_SANDBOX_RUNTIME`, `HANS_PROVIDER`, `HANS_PROVIDER_BASE_URL`, `HANS_PROVIDER_MODEL`, `HANS_API_KEY`.

| `sandbox.runtime` | Behaviour |
|---|---|
| `auto` (CLI default) | Use Landlock when the helper probes successfully, otherwise fall back to per-user directories (no kernel isolation) and log a warning. |
| `landlock` | Require the helper and a working Landlock ABI; refuse to start otherwise. **Docker image default.** |
| `local` | Filesystem-only fallback for development. **Not a security boundary.** |

Providers: `openai` (any OpenAI-compatible `/chat/completions` endpoint), `none` (no model; the UI still works for session management), and `fake` (deterministic scripted provider used by the tests).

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

The SSE stream emits `user`, `step`, `assistant`, `tool_call`, `tool_result`, `done`, and `error` events. Ownership is checked before every session route.

## Development

```sh
npm test                                        # unit + Landlock + HTTP integration
HANS_SANDBOX_HELPER=/path/to/hans-sandbox npm test
docker build -f sandbox/Dockerfile -t hans-sandbox-build sandbox   # build the helper
npm run sandbox:build
```

The test suite skips Landlock tests when no helper is available; everything else runs everywhere. Tests never need a model provider.

## Repository layout

```
bin/hans.js          CLI: init, serve, hash, doctor, sandbox probe, version
src/server.js        HTTP/SSE server, auth, ownership checks
src/agent.js         agent loop, persistence, tool dispatch
src/provider.js      OpenAI-compatible, fake and no-op providers
src/sandbox.js       Landlock/local sandbox and shared workspace plumbing
src/tools.js         shell, read_file, write_file, edit_file, list_files
src/db.js            shared SQLite schema, scoped queries, UID allocation
src/ui.js            single-page web UI
sandbox/exec.c       hans-sandbox helper (Landlock + seccomp + setuid)
Dockerfile           Hans server image (multi-stage, includes the helper)
docs/                analysis, architecture, decisions
```

## Limits (v0.1.0)

- Without root, commands of different users share one UID; Landlock still isolates the filesystem, but a command can signal the server (`kill -TERM`), which is a service-wide DoS. Run the image with its default root supervisor for per-user UIDs.
- `/proc` is never exposed to commands, even with UID isolation: world-readable `cmdline`/`status` would leak command lines across tenants.
- Resource limits are per process (2 GiB address space, 256 MiB file size, 300 s CPU), not per user. Use container-level `--memory`/`--pids-limit` as a backstop.
- Per-user `tmp` is private but persistent on disk; it is not cleaned automatically.
- A user's sandbox UID lives only in the database. Restore `hans.db` and `<dataDir>` together; a username that is deleted and re-created can otherwise inherit a new UID while an old `0700` workspace remains on disk.
- No network access for agent commands, by design. Model calls happen in the server process.
- Session content is not encrypted at rest; the database file is protected by filesystem permissions.
- SSO is not implemented; authentication is config-based Basic auth. An adapter interface is planned.
- No auto-update yet. Releases are Docker image + tarball; the update channel will point at Hans releases.

Details: [docs/architecture.md](docs/architecture.md), [docs/decisions.md](docs/decisions.md), [docs/analysis.md](docs/analysis.md).

## License

MIT — see [LICENSE](LICENSE).
