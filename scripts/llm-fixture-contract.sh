#!/usr/bin/env bash
set -euo pipefail

# Exact unpublished fixture source, already verified by its independent
# Docker E2E run 52576345603. Fail closed if checkout is not the selected SHA.
source=.llm-fixture-source
test "$(git -C "$source" rev-parse HEAD)" = 7fd72dedf1d77dccf078c827e3dccdcb3fcf7417
builder=golang@sha256:ac09a5f469f307e5da71e766b0bd59c9c49ea460a528cc3e6686513d64a6f1fb
runtime=ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
# Both digests observed in successful real pulls, not inferred:
# Go: llm-fixture run 52576345603; Ubuntu: issue-orchestrator job 162652408567.
docker pull "$builder"
docker tag "$builder" golang:1.25.5-alpine
docker pull "$runtime"
docker build --network=none --pull=false -t hans-contract-fixture:local "$source"
fixture_id=$(docker image inspect --format '{{.Id}}' hans-contract-fixture:local)

# Build the actual Rust harness with the existing locked dependencies.
# Network is required only for this compile/CI setup, never for model calls.
messages=$(mktemp)
net=hans-fixture-contract
cleanup() {
  local status=$?
  if (( status != 0 )); then
    docker logs fixture-openai 2>/dev/null || true
    docker logs fixture-anthropic 2>/dev/null || true
  fi
  docker rm -f fixture-openai fixture-anthropic >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -f "$messages"
}
trap cleanup EXIT
cargo +1.100.1 test --locked --test llm_fixture --no-run --message-format=json >"$messages"
binary=$(python3 - "$messages" <<'PY'
import json, sys
matching = []
for line in open(sys.argv[1]):
    event=json.loads(line)
    if event.get("reason")=="compiler-artifact" and event.get("target", {}).get("name")=="llm_fixture" and event.get("executable"):
        matching.append(event["executable"])
assert len(matching)==1, matching
print(matching[0])
PY
)
test -x "$binary"

# No published ports, no secrets, no host socket or config; only test binary
# and explicitly synthetic fixture files mounted read-only. App DB and
# local sandbox are confined to the ephemeral /tmp in the consumer.
docker network create --internal "$net"
test "$(docker network inspect --format '{{.Internal}}' "$net")" = true
common=(--pull=never --read-only --cap-drop=ALL --security-opt=no-new-privileges)
for kind in openai anthropic; do
  docker run -d --name "fixture-$kind" --network "$net" "${common[@]}" \
    -v "$PWD/tests/fixtures/llm-fixture/$kind.json:/fixture/scenario.json:ro" "$fixture_id"
done
docker run --rm --network "$net" "${common[@]}" \
  --user 65532:65532 --tmpfs /tmp:exec,mode=1777 -e HOME=/tmp \
  -v "$binary:/consumer:ro" "$runtime" \
  /consumer --ignored --nocapture --test-threads=1
