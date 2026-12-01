# Third-party notices

## psychoscript

Hans embeds the Rust implementation of psychoscript for Code Mode.

- Project: <https://github.com/anomalyco/psychoscript>
- Vendored path: `vendor/psychoscript`
- Version: 0.1.3 (Rust crate), upstream commit `86d813dbe40e03327b05483c7cf20168f169df2d`
- License: MIT, Copyright (c) 2026 Anomaly

The full MIT text is in `vendor/psychoscript/LICENSE`.

## Clients

The optional clients under `clients/` are not part of the server binary:

- `clients/tui` depends on `@opentui/core` (MIT, Anomaly) via npm; the package
  and its platform binary are recorded in `clients/tui/package-lock.json`.
- `clients/desktop-rune` depends on Rune (MIT, Anomaly) at the pinned revision in
  its `Cargo.toml`; Rune vendors patched copies of winit, wgpu-hal, naga,
  sctk-adwaita, parley_engine and accesskit crates under their own licenses.

## Rust crates

The remaining dependencies are ordinary crates.io packages recorded in
`Cargo.lock`; their licenses are listed by `cargo metadata`. No source code
from those crates is vendored into this repository. The direct dependencies
added for v0.3.0 are:

| Crate | License |
|---|---|
| `chacha20poly1305` | MIT OR Apache-2.0 |
| `hkdf` | MIT OR Apache-2.0 |
| `ed25519-dalek` | BSD-3-Clause |
| `flate2` | MIT OR Apache-2.0 |
| `tar` | MIT OR Apache-2.0 |

The existing direct dependencies (`rusqlite`, `ureq`, `scrypt`, `hmac`, `sha2`,
`base64`, `serde`, `serde_json`, `getrandom`, `libc`, `psychoscript`) carry
MIT, Apache-2.0 or BSD-3-Clause licenses as recorded in `Cargo.lock`.

## v0.1.0 Node.js implementation

The Node.js implementation of v0.1.0 is no longer part of the source tree; it is
preserved in the `v0.1.0` git tag. That release had no runtime packages either —
only the static C sandbox helper that shipped with it.
