# Veyhost sync server image (issue #85).
#
# Build:  docker build -t veyhost-server .
# Run:    see docker-compose.yml (server + PostgreSQL), or
#         docker run -p 127.0.0.1:8787:8787 -v veyhost-data:/var/lib/veyhost veyhost-server
#         (SQLite in the volume; set VEYHOST_DATABASE_URL for PostgreSQL)

# ---- build -------------------------------------------------------
# The workspace needs Rust >= 1.100 (see Cargo.toml rust-version).
ARG RUST_IMAGE=rust:1-slim-bookworm
# Tag is in the ARG default above.
# hadolint ignore=DL3006
FROM ${RUST_IMAGE} AS build

# aws-lc-sys (rustls provider) and the bundled SQLite need a C
# toolchain + cmake/clang; ring needs perl. Nothing here ships in
# the runtime image.
# Bookworm point releases move; pinning apt versions breaks builds.
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential cmake clang pkg-config perl \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

# Cache mounts keep rebuilds fast without baking the cargo
# registry or target dir into an image layer.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --locked --release -p veyhost-server \
 && cp target/release/veyhost-server /usr/local/bin/veyhost-server

# ---- runtime -----------------------------------------------------
FROM debian:bookworm-slim

LABEL org.opencontainers.image.title="veyhost-server" \
      org.opencontainers.image.description="Veyhost zero-knowledge sync server (SQLite or PostgreSQL)" \
      org.opencontainers.image.source="https://github.com/Soozism/Veyhost"

# ca-certificates: outbound TLS trust roots. The healthcheck uses
# bash /dev/tcp, so no curl/wget is needed in the image.
# Bookworm point releases move; pinning apt versions breaks builds.
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 veyhost \
 && useradd --system --uid 10001 --gid veyhost --home-dir /var/lib/veyhost veyhost \
 && mkdir -p /var/lib/veyhost \
 && chown veyhost:veyhost /var/lib/veyhost

COPY --from=build /usr/local/bin/veyhost-server /usr/local/bin/veyhost-server

USER veyhost
WORKDIR /var/lib/veyhost
# SQLite lives here when VEYHOST_DATABASE_URL is unset; with
# PostgreSQL nothing is written to disk.
VOLUME ["/var/lib/veyhost"]

ENV VEYHOST_BIND=0.0.0.0:8787 \
    VEYHOST_DB=/var/lib/veyhost/server.db
EXPOSE 8787

# Plain-HTTP probe of /health (which also checks the database).
# If you terminate TLS in the server itself (VEYHOST_TLS_CERT/KEY),
# override this healthcheck in compose — the probe speaks HTTP.
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
  CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8787 && printf 'GET /health HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n' >&3 && head -n 1 <&3 | grep -q ' 200 '"]

STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/veyhost-server"]
