# syntax=docker/dockerfile:1

# ---- build ---------------------------------------------------------------
FROM rust:1-slim-bookworm AS builder

WORKDIR /src

# Manifests first so the dependency layer is cached independently of sources.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked --bin aegis

# ---- runtime -------------------------------------------------------------
FROM debian:bookworm-slim AS runtime

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 10001 aegis \
 && useradd --uid 10001 --gid aegis --no-create-home --shell /usr/sbin/nologin aegis \
 && install -d -o 10001 -g aegis -m 0750 /var/log/aegis

COPY --from=builder /src/target/release/aegis /usr/local/bin/aegis

# Non-root, no capabilities, read-only filesystem (see docker-compose.yml).
USER 10001:10001

EXPOSE 8787
ENTRYPOINT ["aegis"]
CMD ["--help"]
