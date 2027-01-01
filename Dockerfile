# syntax=docker/dockerfile:1
# Hans server image: one multi-user server, many users, no container per user.
# Every command is confined by the Rust helper built into the hans binary.

FROM rust:1.100-bookworm AS build
WORKDIR /src
ENV CARGO_BUILD_JOBS=2
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY assets ./assets
# plugins/ is embedded into the binary with include_str! (psycho_plugin_loader);
# the release build cannot compile without it.
COPY plugins ./plugins
# ui-blocks is a path dependency of the root crate (typed UI blocks shared with
# the Rune clients); without it `cargo build --release --locked` fails to load
# the manifest. Keep this list in sync with path dependencies in Cargo.toml.
COPY ui-blocks ./ui-blocks
COPY vendor/psychoscript ./vendor/psychoscript
ARG HANS_EMBEDDED_WEB_UI=1
RUN case "$HANS_EMBEDDED_WEB_UI" in \
      1) cargo build --release --locked ;; \
      0) cargo build --release --locked --no-default-features ;; \
      *) echo "HANS_EMBEDDED_WEB_UI must be 0 or 1" >&2; exit 1 ;; \
    esac

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bash ca-certificates coreutils curl file findutils gawk git grep less \
      ripgrep sed tzdata \
 && rm -rf /var/lib/apt/lists/*

COPY --from=build /src/target/release/hans /usr/local/bin/hans
COPY docker/entrypoint.sh /usr/local/bin/hans-entrypoint
RUN chmod 0755 /usr/local/bin/hans /usr/local/bin/hans-entrypoint \
 && mkdir -p /data \
 && chown 1000:1000 /data \
 && chmod 0711 /data

ENV HANS_CONFIG=/data/hans.json \
    HANS_DB=/data/hans.db \
    HANS_HOST=0.0.0.0 \
    HANS_PORT=8787 \
    HANS_SANDBOX_RUNTIME=landlock

# The supervisor runs as root inside the container so every command gets its
# own unprivileged UID. Agent commands never run as root. Use rootless Docker
# or user-namespace remapping to keep container root away from the host. Start
# with --user 1000 to opt out (Landlock still applies, but all commands share
# one UID; a kill can take the server down).

VOLUME ["/data"]
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD curl -fsS http://127.0.0.1:8787/api/health >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/hans-entrypoint"]
CMD ["hans", "serve"]
