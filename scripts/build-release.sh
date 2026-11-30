#!/usr/bin/env bash
# Build the v0.1.0 release artifacts:
#   dist/hans-<version>-linux-<arch>.tar.gz  (single executable + helper + docs)
#   dist/hans-<version>-linux-<arch>.tar.gz.sha256
#   docker image hans:<version> and hans:latest
set -euo pipefail

cd "$(dirname "$0")/.."
root=$(pwd)

version=$(node -p "JSON.parse(require('node:fs').readFileSync('package.json','utf8')).version")
case "$(uname -m)" in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

echo "==> Hans $version ($arch)"
rm -rf dist/release
mkdir -p dist/release "dist/release/hans-$version-linux-$arch"

echo "==> building hans-sandbox (static)"
docker build -f sandbox/Dockerfile -t hans-sandbox-build sandbox >/dev/null
cid=$(docker create hans-sandbox-build)
trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
docker cp "$cid:/hans-sandbox" "dist/release/hans-$version-linux-$arch/hans-sandbox"
docker rm -f "$cid" >/dev/null
trap - EXIT
chmod 0755 "dist/release/hans-$version-linux-$arch/hans-sandbox"
"dist/release/hans-$version-linux-$arch/hans-sandbox" --probe

echo "==> bundling JavaScript"
npm exec --yes esbuild@0.25.10 -- bin/hans.js \
  --bundle --platform=node --format=cjs \
  --outfile=dist/hans.cjs --log-level=warning

cat >dist/sea-config.json <<EOF
{
  "main": "dist/hans.cjs",
  "output": "dist/hans",
  "disableExperimentalSEAWarning": true
}
EOF

echo "==> building single executable"
node --build-sea dist/sea-config.json
cp dist/hans "dist/release/hans-$version-linux-$arch/hans"
chmod 0755 "dist/release/hans-$version-linux-$arch/hans"

cp README.md LICENSE "dist/release/hans-$version-linux-$arch/"

echo "==> packing tarball"
tar -C dist/release -czf "dist/hans-$version-linux-$arch.tar.gz" "hans-$version-linux-$arch"
( cd dist && sha256sum "hans-$version-linux-$arch.tar.gz" >"hans-$version-linux-$arch.tar.gz.sha256" )

echo "==> building Docker image"
docker build -t "hans:$version" -t hans:latest .

echo
echo "artifacts:"
ls -lh "dist/hans-$version-linux-$arch.tar.gz" "dist/hans-$version-linux-$arch.tar.gz.sha256"
echo "docker: hans:$version, hans:latest"
