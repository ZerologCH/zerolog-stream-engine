# syntax=docker/dockerfile:1.7
# Multi-stage hardened build for ZeroLog Stream Engine (ZSE).
# Build via docker compose (which supplies `additional_contexts.protocol`), or:
#   docker build --build-context protocol=../zerolog-stream-protocol -f deploy/Dockerfile .

FROM rust:1.85-bookworm AS builder
WORKDIR /work/zerolog-stream-engine

# Supply sibling `zerolog-stream-protocol` crate at the exact path expected by Cargo.toml
COPY --from=protocol /rust /work/zerolog-stream-protocol/rust
COPY . .

RUN cargo build --release --locked --bin zse-server --bin zse-trace

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /work/zerolog-stream-engine/target/release/zse-server /usr/local/bin/zse-server
COPY --from=builder /work/zerolog-stream-engine/target/release/zse-trace /usr/local/bin/zse-trace
COPY config/zse.example.toml /etc/zse/zse.toml

ENV ZSE_CONFIG=/etc/zse/zse.toml
ENV ZSE_BIND_ADDR=0.0.0.0:8090
EXPOSE 8090 9090

HEALTHCHECK --interval=10s --timeout=2s --retries=3 \
  CMD ["/usr/local/bin/zse-server", "--healthcheck"]

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/zse-server"]
