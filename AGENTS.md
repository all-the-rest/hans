# AGENTS.md — hans

Multi-user coding agent: one server, one shared SQLite database, many
users, kernel-enforced per-user isolation and a confined Code Mode VM
(`psychoscript`). Independent harness — not a fork or wrapper around
OpenCode. Read `docs/gates.md` before touching CI, ratchet or `e2e/`;
read the README guarantees before touching sandbox, auth or sharing.

## Isolation is the product

- Owner-only sessions are scoped to the authenticated user; invisible
  foreign IDs answer `404`, never `403` (existence must not leak).
  Named grants and public sharing allow authenticated non-owners to read
  (`200`), not write (`403`). Public does not mean anonymous (`401`).
  Public toggles return `404` to non-owners when sharing is enabled,
  `403` when public sharing is disabled
  (`tests/sharing_http.rs`). One shared store, no per-user
  containers/processes — 100 containers is out of scope.
- In Landlock mode, shell commands, file tools and base Code Mode host
  calls run through the Rust sandbox: Landlock filesystem rules (only the
  user's workspace, tmp and operator-configured `sandbox.sharedFolders`
  writable; `/proc` not exposed), seccomp (only `AF_UNIX` by default;
  `AF_INET`/`AF_INET6` only with `sandbox.allowNetwork`), a dedicated UID
  per user when available, resource limits and a hard timeout.
- `sandbox.allowNetwork` is **enabled by code default** (owner decision
  2026-12-17, a deliberate departure from the earlier fail-closed default);
  operators opt out explicitly with `"allowNetwork": false`. Network access
  is a trust decision either way: seccomp checks only the socket family,
  never destination, port or URL (loopback, RFC1918 and cloud metadata
  stay reachable; uploads can exfiltrate workspace data). The `local`
  runtime has no seccomp filter at all. Set it to `false` on untrusted hosts.
- `mcp.userServers.enabled` is **enabled by code default** (same decision).
  Authenticated users may add their own HTTPS MCP servers, stored per owner
  with sealed credentials. Operator server names are reserved; `plan` sees
  no user servers; egress is SSRF-hardened (public HTTPS only, resolved IP
  pinned, no redirects, no proxy env). The flag is a global kill switch:
  `false` stops connecting and offering every user-owned server. See
  `docs/mcp-admin.md`.
- `sandbox.runtime` defaults to `auto`; if Landlock is unavailable, `auto`
  may fall back to filesystem-only `local` mode, without kernel filesystem
  or network isolation. Explicit `landlock` fails closed when unavailable;
  do not claim kernel isolation for the fallback.
- `sandbox.sharedFolders` is fail-closed: strict JSON array of absolute,
  canonical directories, validated at startup and in the helper after UID
  drop; each folder is readable/writable for **all** sandbox users.
  `local` refuses non-empty lists.
- Code Mode (`vendor/psychoscript`) has no direct filesystem, network,
  process or timer access. Base host functions (`shell`, `read_file`,
  `write_file`, `edit_file`, `list_files`, `glob`, `grep`) run through the
  sandbox; `shell` obeys its network policy. Agent turns additionally get
  session/function hooks (`rename_session`, `ui`, `app_bundle`, `document`,
  `task`, `save_function`, and conditionally `invoke_function`), dispatched
  separately with owner-scope and policy checks. Sessions run as `general`,
  `build` or `plan`; `plan` is read-only and cannot delegate.

## Multi-client gates

Fast tier (no browser; `.github/workflows/ci.yml` jobs `test`, `tui`,
`tunnel`, `rune-clients`, `ratchet`):

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
(cd ui-blocks && cargo test --locked)            # excluded from workspace
(cd clients/tui && pnpm install --frozen-lockfile && pnpm test)
(cd clients/tunnel && pnpm install --frozen-lockfile && pnpm test)
(cd clients/desktop-rune && cargo test --locked)
(cd clients/web-rune && cargo check --locked --target wasm32-unknown-unknown)
ratchet check --no-ratchet                       # CI: never writes baselines
```

For local Rust verification, check only the touched targets: use
`cargo check --locked --lib` or `cargo check --locked --tests` for compile-only
feedback and `cargo test --locked --lib <filter>` when test execution is needed.
A successful `cargo check` is not proof of native linking or test execution.
The existing `.cargo/config.toml` selects clang and mold only for
`x86_64-unknown-linux-gnu`; both must be installed for that target's links.
Keep full suites and full gate runs in CI (central `build-verify`, Rule 11).

`scripts/check.sh` bündelt diese Fast-Tier-Checks und führt danach im
`EXIT`-Trap **nur bei vollständig grünem Lauf** `scripts/target-gc.py` über
die vier unabhängigen Cargo-Targets aus, ohne den Check-Exit-Status zu
maskieren (kein täglicher Sweep, kein GC in CI; Details: `docs/target-gc.md`).

Each client carries its own lockfile; never reuse another client's
install. Slow tier: `e2e/` Playwright against a real `hans serve`
(`pnpm exec playwright test`, parallel; only the fake-provider-script
consumer holds the named lock — no `--workers=1`, no serial mode).
Screenshot captures are visual-tier only and deliberately not in CI.
The UID-isolation test runs only as root:
`sudo cargo test --test isolation uid_isolation`.

## Ratchet

`ratchet.config.jsonc` / `ratchet.baseline.json`: `source-file-max-lines`
(400-line target; the baseline may only sink — never raise it, split the
file instead), `unverified-commits` (commits without a `Verify:` footer
since 2026-11-29, ceiling 5 — every commit carries `Verify:`), and
`no-ignored-e2e-tests` (`.skip`/`.fixme` in `e2e/`, ceiling 0). Locally
`ratchet check` may pull a baseline down after a green run; CI uses
`ratchet check --no-ratchet`.

## Release restrictions

Releases build only from a `v*` tag (`.github/workflows/release.yml`:
`./scripts/build-release.sh`, tarball + SHA-256, `ghcr.io` image). The
`Dockerfile` must copy `ui-blocks/` into the build context — it is a path
dependency of the root crate, and the release build fails without it. It must
also copy `plugins/`, because `src/psycho_plugin_loader.rs` embeds
`plugins/example.ps` with `include_str!`; the release build cannot compile
without that directory.
`clients/mobile/` (iOS/Android WebView shells) has static checks only;
SDK/signing builds and real-device smokes are not gates — do not claim
them as verified.
