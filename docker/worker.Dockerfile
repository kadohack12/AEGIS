# syntax=docker/dockerfile:1

# Audit worker: standard tooling, no privileges, no route to the Internet.
# Egress is expected to reach only `aegis-guard` (see docker-compose.yml).
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      dnsutils \
      jq \
      nmap \
      openssl \
      python3 \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 10002 worker \
 && useradd --uid 10002 --gid worker --create-home --shell /bin/bash worker

USER 10002:10002
WORKDIR /tmp

# No long-running daemon inside the worker: the orchestrator execs one command
# at a time. The container only stays alive to accept those execs.
CMD ["sleep", "infinity"]
