# Minimal non-root, read-only friendly container image for ZSE
FROM rust:1.85-slim-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --bin zse-server

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /src/target/release/zse-server /usr/local/bin/zse-server
COPY config/zse.example.toml /etc/zse/config.toml
ENV ZSE_CONFIG=/etc/zse/config.toml
USER nonroot:nonroot
EXPOSE 8090
ENTRYPOINT ["/usr/local/bin/zse-server"]
