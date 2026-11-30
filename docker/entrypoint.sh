#!/bin/sh
# First-boot bootstrap for the Hans container. The server itself never
# creates credentials silently: without a config it either uses
# HANS_ADMIN_PASSWORD or refuses to start.
set -eu

config="${HANS_CONFIG:-/data/hans.json}"

if [ ! -f "$config" ]; then
  if [ -n "${HANS_ADMIN_PASSWORD:-}" ]; then
    echo "hans: creating $config for user admin"
    node /app/bin/hans.js init --password "$HANS_ADMIN_PASSWORD" >/dev/null
  else
    echo "hans: no config at $config" >&2
    echo "hans: set HANS_ADMIN_PASSWORD to create one on first boot" >&2
    echo "hans: or mount a config file and set HANS_CONFIG" >&2
    exit 1
  fi
fi

if [ "$(id -u)" = "0" ]; then
  echo "hans: running as root — commands will use dedicated per-user UIDs"
else
  echo "hans: running as uid $(id -u) — Landlock is active, per-user UID isolation is off"
fi

exec "$@"
