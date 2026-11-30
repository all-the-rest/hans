# Hans Web (Rune)

The browser client is a thin `wasm32-unknown-unknown` / WebGPU entry over the
same Rune app as the desktop client. `hans_rune_ui` (the library in
`../desktop-rune`) owns the model, `build_rows`/`to_lines`, `State`, `view` and
the 5-second poll; this crate only implements `HansApi` with `fetch` and starts
Rune. There is no duplicated view code and no Node/build step in the server.

## Configuration

Open the built page with:

```text
/?server=http://127.0.0.1:8787&user=alice&password=<password>
```

- `?server=` — Hans base URL (default `http://127.0.0.1:8787`).
- `?user=` — Hans username (required).
- `?password=` (alias `?auth_token=`) — removed from the address by
  `index.html` before the module loads and passed to `start(password)`. It is
  held only in the page's memory and sent as an `Authorization: Basic` header;
  it is never stored or logged by the client.

CORS: browsers block cross-origin `fetch` by default. Add the **exact** address
of the page to the server config before opening the client from a different
origin:

```json
"web": { "corsOrigins": ["http://localhost:8790"] }
```

Hans then answers preflight (`OPTIONS`) and API responses with
`Access-Control-Allow-Origin` for that one origin. Wildcards are rejected, and
with an empty allowlist no CORS headers are sent at all. A page served from the
same origin as `hans serve` needs no setting.

## Build

Rune is pinned to the same revision as the desktop client and the workspace
repeats the `[patch.crates-io]` block. A full bundle needs the `wasm-bindgen`
CLI at the version recorded in this workspace's `Cargo.lock` (currently
`wasm-bindgen 0.2.130`, `wasm-bindgen-futures 0.4.80`):

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version "$(awk '/^name = "wasm-bindgen"$/{f=1;next} f&&/^version = /{gsub(/"/,"",$3);print $3;exit}' Cargo.lock)" --locked
scripts/build-web.sh [out-dir]        # default: clients/web-rune/target/web
```

The script runs `cargo build --release --target wasm32-unknown-unknown`,
`wasm-bindgen --target web --out-name app`, and copies `index.html` into the
output. Serve that folder as static files (e.g. `python3 -m http.server -d
target/web` from `localhost`); the host must serve `.wasm` as
`application/wasm`. The output is entirely static — the Rust server binary
needs no Node and keeps its embedded `assets/ui.html` as a fallback.

With `wasm-bindgen` installed the full bundle was built and smoke-tested in
Chromium/WebGPU against `hans serve`; evidence:
`../../docs/evidence/rune-webgpu-smoke.json`. Without the CLI the compile gate
below still works.

## Verification

```sh
# compile gate (no wasm-bindgen CLI needed)
RUSTFLAGS="-L /tmp/rune-libs" cargo check --target wasm32-unknown-unknown -j 2

# shared GPU-free runtime test
(cd ../desktop-rune && RUSTFLAGS="-L /tmp/rune-libs" cargo test -j 2)
```

The desktop binary is also rendered headlessly (snapshot/tree) against a live
`hans serve`, which proves the shared view still shows the parent session, the
indented subagent, the transcript and Reload after the library split.
