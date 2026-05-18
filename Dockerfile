# Multi-stage build for all BTP daemons.
# Output: 4 minimal images sharing one builder layer.
#
# Usage:
#   docker build -t btp:dev .
# Or via the compose file (recommended):
#   docker compose up

FROM rust:1.85-slim-bookworm AS builder

# System deps for reqwest+rustls (ring) and ml-kem/ml-dsa native code.
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY . .

# Build all four daemons + the CLI in release mode.
# btp lib stays at default-features (dev-ed25519 ON) here so the test
# suite passes; production deployments rebuild with --no-default-features.
RUN cargo build --release \
    -p btpd \
    -p btp-cli \
    -p btp-log-operator \
    -p btp-witness

# --- runtime image: btpd ---------------------------------------------------
FROM debian:bookworm-slim AS btpd
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 btp
COPY --from=builder /build/target/release/btpd /usr/local/bin/btpd
USER btp
EXPOSE 4434
ENTRYPOINT ["/usr/local/bin/btpd"]

# --- runtime image: btp-log-operator ---------------------------------------
FROM debian:bookworm-slim AS operator
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10002 btp
COPY --from=builder /build/target/release/btp-log-operator /usr/local/bin/btp-log-operator
USER btp
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/btp-log-operator"]

# --- runtime image: btp-witness --------------------------------------------
FROM debian:bookworm-slim AS witness
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10003 btp
COPY --from=builder /build/target/release/btp-witness /usr/local/bin/btp-witness
USER btp
EXPOSE 9443
ENTRYPOINT ["/usr/local/bin/btp-witness"]

# --- runtime image: btpctl (CLI; not a long-running service) ---------------
FROM debian:bookworm-slim AS cli
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10004 btp
COPY --from=builder /build/target/release/btpctl /usr/local/bin/btpctl
USER btp
ENTRYPOINT ["/usr/local/bin/btpctl"]
