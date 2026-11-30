# syntax=docker/dockerfile:1
# Hans server image: one multi-user server, many users, no container per user.
# Agent commands are confined by the hans-sandbox helper (Landlock + seccomp).

FROM alpine:3.20 AS helper
RUN apk add --no-cache gcc musl-dev linux-headers
WORKDIR /src
COPY sandbox/exec.c .
RUN gcc -O2 -static -Wall -Wextra -o /hans-sandbox exec.c \
 && /hans-sandbox --probe

FROM node:24-alpine
RUN apk add --no-cache \
      bash coreutils findutils grep sed gawk \
      git ripgrep file less ca-certificates tzdata

WORKDIR /app
COPY package.json ./
COPY bin ./bin
COPY src ./src
COPY docker/entrypoint.sh /usr/local/bin/hans-entrypoint
COPY --from=helper /hans-sandbox /usr/local/bin/hans-sandbox
RUN chmod 0755 /usr/local/bin/hans-entrypoint /usr/local/bin/hans-sandbox \
 && mkdir -p /data \
 && chown node:node /data

ENV HANS_CONFIG=/data/hans.json \
    HANS_DB=/data/hans.db \
    HANS_HOST=0.0.0.0 \
    HANS_PORT=8787 \
    HANS_SANDBOX_HELPER=/usr/local/bin/hans-sandbox \
    HANS_SANDBOX_RUNTIME=landlock

# The supervisor runs as root inside the container so the helper can give every
# command its own unprivileged UID. Agent commands never run as root. Use
# rootless Docker / user-namespace remapping to keep container root away from
# the host. Start with --user 1000 to opt out (Landlock still applies, but all
# commands then share one UID; a kill can take the server down).

VOLUME ["/data"]
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD wget -qO- http://127.0.0.1:8787/api/health >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/hans-entrypoint"]
CMD ["node", "bin/hans.js", "serve"]
