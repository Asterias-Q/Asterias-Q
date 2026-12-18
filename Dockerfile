# ── Build stage ───────────────────────────────────────────────────────────────
FROM rust:latest AS builder

# Install nightly (required for Plonky3 STARK dependencies)
RUN rustup toolchain install nightly && rustup default nightly

WORKDIR /build
COPY . .

RUN cargo build --release -p asterias-node -p asterias-cli

# ── Runtime stage ─────────────────────────────────────────────────────────────
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/target/release/asterias-node /usr/local/bin/asterias-node
COPY --from=builder /build/target/release/asterias-cli  /usr/local/bin/asterias-cli

RUN useradd -r -s /bin/false asterias && mkdir -p /data && chown asterias:asterias /data

USER asterias
VOLUME ["/data"]

EXPOSE 7000 8080

ENTRYPOINT ["asterias-node"]
CMD ["--data-dir", "/data", "--listen", "0.0.0.0:7000", "--rpc", "0.0.0.0:8080"]
