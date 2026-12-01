# syntax=docker/dockerfile:1

# Audit worker: standard tooling, no privileges, no route to the Internet.
# Egress is expected to reach only `aegis-guard` (see docker-compose.yml).
#
# Two stages: build `aegis`, then keep only the binary and the tools. The
# orchestrator talks to this container over HTTP and asks it to run one argv
# vector at a time — this image never interprets a shell.

FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# `aegis-agent` embeds the schema with include_str!, so the file has to exist in
# the build context even though the worker never reads it.
COPY docker/postgres/init/ ./docker/postgres/init/
RUN cargo build --release --locked -p aegis-cli && strip target/release/aegis

FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

# Only what Debian bookworm actually packages. The guard also accepts ffuf,
# nuclei, httpx and nikto; none of them are in bookworm, so a derived image (or
# a host worker) has to supply them. `nikto` is absent from bookworm entirely.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      dnsutils \
      gobuster \
      jq \
      nmap \
      openssl \
      python3 \
      whatweb \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 10002 worker \
 && useradd --uid 10002 --gid worker --create-home --shell /bin/bash worker \
 && mkdir -p /workspace \
 && chown worker:worker /workspace

COPY --from=build /src/target/release/aegis /usr/local/bin/aegis

USER 10002:10002
WORKDIR /workspace

# The worker is the only process that executes anything, and it executes argv,
# never a shell. It listens on the `sandbox` network so the orchestrator can
# reach it; nothing else is attached to that network.
ENV AEGIS_SANDBOX_ALLOW_REMOTE=1
EXPOSE 8789
CMD ["aegis", "worker", "serve", \
     "--listen", "0.0.0.0:8789", \
     "--workspace", "/workspace", \
     "--proxy", "http://guard:8888"]
