# Third-party notices

## psychoscript

Hans embeds the Rust implementation of psychoscript for Code Mode.

- Project: <https://github.com/anomalyco/psychoscript>
- Vendored path: `vendor/psychoscript`
- Version: 0.1.3 (Rust crate), upstream commit `86d813dbe40e03327b05483c7cf20168f169df2d`
- License: MIT, Copyright (c) 2026 Anomaly

The full MIT text is in `vendor/psychoscript/LICENSE`.

## Rust crates

The remaining dependencies are ordinary crates.io packages recorded in
`Cargo.lock`; their licenses are listed by `cargo metadata`. No source code
from those crates is vendored into this repository.

## v0.1.0 Node.js implementation

The Node.js implementation remains in `legacy/node` for reference and for the
v0.1.0 tag. It has no runtime packages either; only the static C sandbox helper
that was part of that release.
