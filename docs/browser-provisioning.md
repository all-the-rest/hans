# Browser provisioning and verification (#152)

Hans ships **no browser binary** and never downloads, installs or discovers
one. The operator pins an executable and Hans validates it fail-closed.

## Supported engine

- Engine: a Chromium/Chrome (or headless-shell) binary that speaks the Chrome
  DevTools Protocol over `AF_UNIX` and supports
  `--remote-debugging-pipe`-free `DevToolsActivePort`-style startup on a Unix
  socket. Hans connects to `<profile>/cdp.sock`, so the binary must be able to
  listen on a Unix socket.
- There is no version allowlist yet: CDP is negotiated at runtime and an
  incompatible binary fails the start (fixed error, no page traffic). Report a
  version with `hans doctor` (see below) when filing a bug.
- No Playwright, Puppeteer or Node is used by the server.

## Configuration

```json
{
  "browser": {
    "enabled": true,
    "engine": "cdp",
    "sandbox": {
      "binary": "/opt/browser/chrome-headless-shell",
      "socketDir": "/run/hans-browser"
    }
  }
}
```

`browser.enabled` also requires `sandbox.allowNetwork` (the code default is
`true`) and a `browser` role permission for the agent. Unknown keys, wrong
types and out-of-range values are startup errors even while disabled.

The binary path must be absolute, canonical (no symlink), executable, and not
writable by the sandbox UID/GID class. `socketDir` must be an existing,
writable, non-world-writable directory outside workspaces, shared folders,
the database and the config file. See `docs/browser-surface.md` (#90) for the
full validation and the Landlock/seccomp/cgroup rules.

## Trust and CVE ownership

The pinned browser is an operator-supplied trusted component:

- Hans does not ship, sign or update it; the operator owns version pinning,
  CVE monitoring, patching and the supply chain of the binary.
- The browser runs under the per-user sandbox helper with a dedicated UID,
  Landlock, seccomp, RLIMITs and an optional cgroup, but it is still a
  complex third-party runtime. Treat the profile
  (`<dataDir>/<user>/browser/profile`) as credential-equivalent secret
  material: it holds cookies and logins, is `0700`, capped at 512 MiB per user,
  not encrypted at rest, and only the owner deletes it
  (`DELETE /api/sessions/:id/browser/profile`).
- `sandbox.allowNetwork` is a family-only decision: the browser can reach
  loopback, RFC1918, link-local and cloud-metadata endpoints when enabled.
  There is no destination allowlist, proxy or per-user network namespace.

## `hans doctor`

`hans doctor` reports a sanitized `browser` object: `enabled`, `engine`,
sandbox flags, whether binary and socket dir are configured, network state,
caps and TTLs. When a binary is configured it runs `<binary> --version` and
reports only the first dotted numeric version token (`{"detected": true,
"version": "120.0.6099.109"}`); paths, vendor text and build metadata are
dropped. Without a configured binary the field is `null`.

## Verification status

Verified on this host without a real browser:

- `tests/browser_engine.rs` and `tests/browser_streaming.rs` drive a fake
  `AF_UNIX` CDP peer through the real engine, frame pump, artifact store and
  takeover state machine.
- `tests/browser_stream_ws.rs` covers the #149 live WebSocket handshake,
  single-use ticket and controller-only action rejection.
- `e2e/tests/browser.spec.js` covers the #148 web pane attach/detach flow.

Not verified here: a real Chromium under the sandbox helper. The helper
requires root (`hans sandbox-exec --browser` refuses non-root), and this
development host runs as an unprivileged user. A real-browser smoke must run
on a root-capable deployment:

1. `hans doctor` with the pinned binary configured (version detected).
2. Start `hans serve` with `browser.enabled: true` and a `browser`-permitted
   agent.
3. Open a session in the web UI, attach as controller, take control, open a
   page, confirm a frame appears and a click action is applied.
4. Confirm `DELETE /api/sessions/:id/browser/profile` stops the process and
   removes the profile.

CI deliberately uses fake CDP only; the real-browser smoke is a manual
deployment check, not a gate.
