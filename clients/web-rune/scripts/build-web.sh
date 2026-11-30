#!/usr/bin/env sh
# Build the static Rune web client: wasm32 + wasm-bindgen, no Node, no bundler.
# Usage: scripts/build-web.sh [out-dir]   (default: target/web)
set -eu

cd "$(dirname "$0")/.."
OUT="${1:-target/web}"
TARGET=target/wasm32-unknown-unknown

if ! command -v wasm-bindgen >/dev/null 2>&1; then
  echo "wasm-bindgen CLI is missing. Install the version from Cargo.lock:" >&2
  echo "  cargo install wasm-bindgen-cli --version <version in Cargo.lock> --locked" >&2
  exit 1
fi

VERSION=$(awk '/^name = "wasm-bindgen"$/{found=1; next} found && /^version = /{gsub(/"/, "", $3); print $3; exit}' Cargo.lock)
INSTALLED=$(wasm-bindgen --version | awk '{print $2}')
if [ "$INSTALLED" != "$VERSION" ]; then
  echo "wasm-bindgen $INSTALLED found, but Cargo.lock uses $VERSION." >&2
  echo "  cargo install wasm-bindgen-cli --version $VERSION --locked" >&2
  exit 1
fi

# Rune uses WebGPU (or WebGL2 with its `webgl` feature) on wasm32. The build
# itself needs no system libraries; keep this workspace's own Cargo.lock.
cargo build --release --target wasm32-unknown-unknown
wasm-bindgen --target web --out-name app --out-dir "$OUT" \
  "$TARGET/release/hans_web_rune.wasm"
cp index.html "$OUT/index.html"

# Rune's web text backend requests Inter-*.ttf relative to the page. A bundle
# without them renders but logs 404s; copy the pinned revision's assets.
RUNE_MANIFEST=$(cargo metadata --format-version 1 2>/dev/null |
  python3 -c 'import json,sys; print(next(p["manifest_path"] for p in json.load(sys.stdin)["packages"] if p["name"] == "rune" and p["source"]))')
cp "$(dirname "$RUNE_MANIFEST")/assets/web"/Inter-*.ttf "$OUT/"

echo "Static site written to $OUT (app.js, app_bg.wasm, index.html, Inter-*.ttf)."
echo "Serve it over HTTP on localhost/127.0.0.1 (or HTTPS elsewhere);"
echo "open /?server=http://127.0.0.1:8787&user=alice&password=… (see README)."
