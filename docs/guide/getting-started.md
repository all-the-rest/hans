# Getting started

You'll use this when you want a working Hans server and your first chat
session. Hans is one binary (v0.8.0) serving HTTP on port 8787 by default;
there is no Node, database server or per-user container to install.

## Option A: standalone binary

1. Unpack the release tarball and enter its directory:

   ```sh
   tar xzf hans-0.8.0-linux-x86_64.tar.gz
   cd hans-0.8.0-linux-x86_64
   ```

   The tarball contains one executable (`hans`) plus README/license files.
   The same binary is also the sandbox helper — no separate binary to install.

2. Create the starter config with an admin password:

   ```sh
   ./hans init 'choose-a-password'      # writes ./hans.json (mode 0600)
   ```

   This creates one user, `admin` (role `admin`), with that password. Add
   more users later by editing `users[]`; make a password hash with
   `./hans hash <password>`.

3. Check that the kernel sandbox works on this host:

   ```sh
   ./hans sandbox probe                 # JSON; require "ok": true and "abi" >= 1
   ```

4. (Recommended) generate an explicit encryption master key and put the
   printed base64 value into `encryption.key` in `hans.json`:

   ```sh
   ./hans keys generate
   ```

   Without it, the master key is derived from `config.secret` — rotating
   `secret` would then make old rows unreadable. See
   [Access and security](access-security.md#encryption-at-rest).

5. Point Hans at a model provider. A fresh `hans.json` has
   `"provider": {"type": "none"}` (UI works, no model replies). Set
   `provider.type` (`openai`, `anthropic`, `system-one`/`jev`), `baseUrl`,
   `model` and `apiKey` in `hans.json`, or use the `HANS_PROVIDER`,
   `HANS_PROVIDER_BASE_URL`, `HANS_PROVIDER_MODEL` and `HANS_API_KEY`
   environment variables. Wire formats: [docs/provider-formats.md](../provider-formats.md).

6. Run the pre-flight check, then start the server:

   ```sh
   ./hans doctor
   ./hans serve                         # http://127.0.0.1:8787
   ```

## Option B: Docker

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

On first boot the entrypoint creates `/data/hans.json` with the `admin`
account from `HANS_ADMIN_PASSWORD`. The supervisor runs as root *inside the
container* only so every command gets its own unprivileged UID; agent
commands never run as root and `/proc` is not exposed to them. Prefer
rootless Docker or user-namespace remapping so container root is not host
root. To run without container root, add `--user 1000` — Landlock/seccomp
still isolate the filesystem (and network sockets by default), but all
commands then share one UID. Keep one mode per volume: a root-mode
database/workspace is not readable by a later non-root run, and vice versa.

## First login and first session

1. Open <http://127.0.0.1:8787> and sign in with HTTP Basic auth:
   username `admin`, password from step 2 (or `HANS_ADMIN_PASSWORD`).
   The browser then keeps a signed, HttpOnly session cookie, so you are
   not prompted again. (With SSO header mode enabled by an operator,
   there is no Hans password to enter — see
   [Access and security](access-security.md#sso-behind-a-trusted-proxy).)
2. Create a session: click **New session** in the web UI, or
   `POST /api/sessions` with `{"title": "optional", "agent": "general"}`.
   Omitting `agent` defaults to `general`; the other choices are `build`
   and `plan` — see [Chat, agents and commands](chat-agents-commands.md#pick-an-agent).
3. Pick the session, type a message, and send it. Replies stream as
   Server-Sent Events; tool calls and subagent runs appear as cards in
   the transcript.

## Where config, data and workspaces live

| What | Standalone binary | Docker |
|---|---|---|
| Config (`hans.json`) | `./hans.json` in the working directory, or `$HANS_CONFIG` | `/data/hans.json` (volume) |
| Database (SQLite) | next to the config: `./hans.db` (`config.db` / `$HANS_DB`) | `/data/hans.db` |
| Sandbox data | `./sandboxes/` next to the config (`sandbox.dataDir`) | `/data/sandboxes/` |
| Per-user workspace | `<dataDir>/<username>/workspace` | same, under `/data` |

Keep the config file at mode `0600` — Hans refuses to start if it is
group/other-readable, and it must never sit inside a workspace or a
`sandbox.sharedFolders` entry. The database file is also created `0600`.
Never place the database inside `sandbox.dataDir`.

## Next steps

- Choose between `general`, `build` and `plan`, use subagents and set a
  verifiable `/goal`: [Chat, agents and commands](chat-agents-commands.md)
- Schedule background work: [Automations](automations.md)
- Batch tool calls or save reusable programs:
  [Code Mode and persisted functions](code-mode.md)
- Add users, roles, SSO, sharing, key rotation, audit log:
  [Access and security](access-security.md)
- Use a terminal/desktop/web client instead of the bundled UI:
  [Clients](clients.md)

Full configuration reference and API list: [README](../../README.md).
Enforcement details: [docs/architecture.md](../architecture.md).
