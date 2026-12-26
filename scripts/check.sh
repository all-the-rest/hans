#!/usr/bin/env bash
# Canonical fast-tier check loop for Hans (see AGENTS.md and docs/gates.md).
#
#   scripts/check.sh    all fast-tier checks, then target GC
#
# Runs the canonical per-client checks in order. Only after a fully green run
# does scripts/target-gc.py bound the four independent Cargo target roots —
# never on a failed gate, and GC's own status never masks this script's exit
# code. No scheduled/daily sweep exists.
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

stage() {
    printf '\n==> %s\n' "$1"
}

finish() {
    local code=$?
    trap - EXIT
    if [ "$code" -eq 0 ]; then
        stage "target gc"
        python3 scripts/target-gc.py || true
    fi
    exit "$code"
}
trap finish EXIT

stage "fmt"
cargo fmt --all -- --check || exit 10

stage "clippy"
cargo clippy --locked --all-targets -- -D warnings || exit 11

stage "test (workspace)"
cargo test --locked --all-targets || exit 12

stage "test (ui-blocks)"
(cd ui-blocks && cargo test --locked) || exit 13

stage "test (clients/tui)"
(cd clients/tui && pnpm install --frozen-lockfile && pnpm test) || exit 14

stage "test (clients/tunnel)"
(cd clients/tunnel && pnpm install --frozen-lockfile && pnpm test) || exit 15

stage "test (clients/desktop-rune)"
(cd clients/desktop-rune && cargo test --locked) || exit 16

stage "check (clients/web-rune)"
(cd clients/web-rune && cargo check --locked --target wasm32-unknown-unknown) || exit 17

stage "ratchet"
ratchet check --no-ratchet || exit 18
