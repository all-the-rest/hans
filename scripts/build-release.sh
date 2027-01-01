#!/usr/bin/env bash
# Build the Hans release artifacts:
#   dist/hans-<version>-linux-<arch>.tar.gz  (single executable + docs)
#   dist/hans-<version>-linux-<arch>.tar.gz.sha256
#   docker images hans:<version>, hans:latest and hans:<version>-backend
#
# The binary is extracted from the Docker image so the standalone tarball has
# the same Debian bookworm/glibc 2.36 floor as the image on every build host.
set -euo pipefail

cd "$(dirname "$0")/.."
root=$(pwd)

version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
case "$(uname -m)" in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

echo "==> Hans $version ($arch)"
rm -rf dist/release
mkdir -p dist/release "dist/release/hans-$version-linux-$arch"
bundle="dist/release/hans-$version-linux-$arch"

echo "==> building the Docker image (also the source of the release binary)"
docker build -t "hans:$version" -t hans:latest .
docker build --build-arg HANS_EMBEDDED_WEB_UI=0 -t "hans:$version-backend" .

echo "==> extracting the release binary"
cid=$(docker create "hans:$version")
trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
docker cp "$cid:/usr/local/bin/hans" "$bundle/hans"
docker rm -f "$cid" >/dev/null
trap - EXIT
chmod 0755 "$bundle/hans"
cp README.md LICENSE THIRD_PARTY_NOTICES.md "$bundle/"

echo "==> probing the shipped binary"
"$bundle/hans" version
"$bundle/hans" sandbox probe

echo "==> packing tarball"
tar -C dist/release -czf "dist/hans-$version-linux-$arch.tar.gz" "hans-$version-linux-$arch"
(
  cd dist
  sha256sum "hans-$version-linux-$arch.tar.gz" >"hans-$version-linux-$arch.tar.gz.sha256"
)

echo
echo "artifacts:"
ls -lh "dist/hans-$version-linux-$arch.tar.gz" "dist/hans-$version-linux-$arch.tar.gz.sha256"
echo "docker: hans:$version, hans:latest, hans:$version-backend"
