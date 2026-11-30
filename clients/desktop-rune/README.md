# Hans Desktop (Rune)

Native desktop client for Hans, built with
[Rune](https://github.com/anomalyco/rune). It shows the session list with
subagents indented under their parent, the selected transcript, and a Reload
button. Selecting a subagent session talks to it directly through the normal
Hans API — subagents are ordinary sessions.

Since issue #10 this directory holds both the binary and the shared library
`hans_rune_ui` (`src/lib.rs`): model, `build_rows`/`to_lines`, `State`, `view`
and the poll live there. `src/main.rs` is only the native entry (HTTP via
`ureq`, auth from the environment). The browser client in
[`../web-rune`](../web-rune) uses the same library with a `fetch`-based
`HansApi`; the desktop behaviour and element keys are unchanged.

## Configuration

```sh
export HANS_URL=http://127.0.0.1:8787   # default
export HANS_USER=alice
export HANS_PASSWORD=...
cargo run --release
```

Credentials are sent with HTTP Basic auth, exactly like the web UI. No
credentials are stored by the client.

## Build

This is its own Cargo workspace (`[workspace]` in `Cargo.toml`), so the server
build never pulls Rune, wgpu or parley. Rune is pinned by revision; the
`[patch.crates-io]` block must use the same revision.

Rune's Linux build currently needs the `libxkbcommon` development symlink. If
only the runtime library is installed, point the linker at a directory that
contains it:

```sh
mkdir -p /tmp/rune-libs
ln -sf /usr/lib/x86_64-linux-gnu/libxkbcommon.so.0.0.0 /tmp/rune-libs/libxkbcommon.so
RUSTFLAGS="-L /tmp/rune-libs" cargo build
```

## UI verification (headless)

Rune renders without a window. On a host without a GPU, use Mesa's lavapipe
software Vulkan driver:

```sh
# Debian/Ubuntu without root: extract the packages into a prefix
mkdir -p /tmp/vk-pkgs && cd /tmp/vk-pkgs
apt-get download mesa-vulkan-drivers libvulkan1 libwayland-client0 libwayland-server0
mkdir -p /tmp/vk && cd /tmp/vk
for deb in /tmp/vk-pkgs/*.deb; do dpkg-deb -x "$deb" .; done

mkdir -p /tmp/vk/icd
cat > /tmp/vk/icd/lvp.json <<'JSON'
{"ICD":{"api_version":"1.1.230","library_path":"/tmp/vk/usr/lib/x86_64-linux-gnu/libvulkan_lvp.so"},"file_format_version":"1.0.0"}
JSON

LD_LIBRARY_PATH=/tmp/vk/usr/lib/x86_64-linux-gnu \
VK_ICD_FILENAMES=/tmp/vk/icd/lvp.json \
VK_DRIVER_FILES=/tmp/vk/icd/lvp.json \
HANS_URL=http://127.0.0.1:8787 HANS_USER=alice HANS_PASSWORD=... \
cargo run -- --snap /tmp/hans-desktop.png --settle
```

The snapshot is the artifact for visual review (list, agent badges, indented
subagent, transcript). `--scenes`/`--script` can drive interactions; this app
does not define named scenes.

## Tests

```sh
cargo test
```

The tests in `src/lib.rs` drive the shared state through a deterministic
`HansApi` fixture, then build the view in Rune's `Runtime` (layout and element
tree, no GPU) and assert that the parent session, the indented subagent row,
the transcript and the Reload button exist. These are the same tests the web
client inherits through the library.
