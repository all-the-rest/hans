#!/usr/bin/env bash
# Verify both exact image binaries in disposable, network-isolated containers.
set -euo pipefail
test "$#" = 2
tmp=$(mktemp -d)
containers=()
cleanup() {
  for cid in "${containers[@]}"; do
    docker rm -fv "$cid" >/dev/null 2>&1 || true
  done
  rm -rf -- "$tmp"
}
trap cleanup EXIT

check() {
  local image=$1 variant=$2 root_status=$3 cid sid code
  cid=$(docker run -d --network none --user 1000 \
    -e HANS_ADMIN_PASSWORD=variant-smoke -e HANS_PROVIDER=fake "$image")
  containers+=("$cid")
  docker cp "$cid:/usr/local/bin/hans" "$tmp/$variant"
  for _ in $(seq 1 60); do
    if docker exec "$cid" curl -fsS --max-time 2 http://127.0.0.1:8787/api/health >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  docker exec "$cid" curl -fsS --max-time 5 http://127.0.0.1:8787/api/health
  code=$(docker exec "$cid" curl -sS --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:8787/api/me)
  test "$code" = 401
  code=$(docker exec "$cid" curl -sS --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:8787/)
  test "$code" = 401
  code=$(docker exec "$cid" curl -sS --max-time 5 -u admin:variant-smoke -o /dev/null -w '%{http_code}' http://127.0.0.1:8787/)
  test "$code" = "$root_status"
  if [ "$variant" = web ]; then
    docker exec "$cid" curl -fsS --max-time 5 -u admin:variant-smoke http://127.0.0.1:8787/ > "$tmp/page"
    cmp assets/ui.html "$tmp/page"
  fi
  docker exec "$cid" curl -fsS --max-time 5 -u admin:variant-smoke http://127.0.0.1:8787/api/me |
    python3 -c 'import json,sys; assert json.load(sys.stdin)["username"] == "admin"'
  sid=$(docker exec "$cid" curl -fsS --max-time 5 -u admin:variant-smoke \
    -H 'content-type: application/json' -d '{}' http://127.0.0.1:8787/api/sessions |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
  test -n "$sid"
  docker exec "$cid" curl -fsS -i -N --max-time 60 -u admin:variant-smoke \
    -H 'content-type: application/json' -d '{"content":"variant smoke"}' \
    "http://127.0.0.1:8787/api/sessions/$sid/messages" > "$tmp/$variant.sse"
  grep -iq '^content-type: text/event-stream' "$tmp/$variant.sse"
  grep -Fq 'Echo: variant smoke' "$tmp/$variant.sse"
  grep -Fq '"type":"done"' "$tmp/$variant.sse"
}

check "$1" web 200
check "$2" backend 404
python3 - "$tmp" <<'PY'
from pathlib import Path
import sys
root = Path(sys.argv[1])
web = (root / "web").read_bytes()
backend = (root / "backend").read_bytes()
html = Path("assets/ui.html").read_bytes()
marker = b"<title>Hans</title>"
assert marker in html and marker in web
assert html in web, "Web binary does not embed the expected HTML"
assert marker not in backend and html not in backend, "Backend binary embeds the Web UI"
assert len(backend) < len(web), "Backend binary is not smaller"
print(f"Web binary {len(web)} bytes; backend binary {len(backend)} bytes; "
      f"embedded HTML {len(html)} bytes; saved {len(web)-len(backend)} bytes.")
PY
