# zerolog-stream-engine (ZSE)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**ZeroLog Stream Engine (ZSE)** is a standalone, provider-independent, high-concurrency Rust streaming engine implementing the [ZeroLog Stream Protocol (ZSP) v0.1](../zerolog-stream-protocol/spec/ZSP-v0.1.md).

ZSE runs completely standalone outside ZeroLog with built-in deterministic synthetic streaming, OpenAI (Chat Completions + Responses API + Featherless/OpenRouter quirks), Anthropic Messages, Google Gemini, AG-UI 1.0, and Vercel AI SDK UI Stream v1 adapters.

## Architecture

```
Provider ingress (Synthetic / OpenAI / Responses / Anthropic / Gemini)
  -> incremental UTF-8 parser & quirks normalizer (+ fail-closed <think> parser, PTY coalescer, live budget/loop guard)
  -> 64-shard StreamRouter (unified 128 KiB bounded per-stream log + last-owner Arc<TrackedFrame> accounting)
  -> event-driven per-connection Notify waker & 1-to-N read cursors (slow subscribers isolated via gap_unrecoverable)
  -> per-connection DRR fair scheduler + emergency kill-switch preemption (cancel / abort_all / auth.refresh)
  -> zero-copy Utf8Bytes WebSocket (/v1/ws) & unbuffered SSE (/v1/stream + /v1/control + /v1/auth/refresh)
```

Key engineering invariants:
- **`#![forbid(unsafe_code)]`** and **`#![deny(clippy::all, clippy::await_holding_lock)]`** across all workspace crates.
- **Zero-Retention Default:** RAM-only bounded logs (`privacy_disable_replay = true` disables replay completely); `Cache-Control: private, no-store, no-transform`; `X-Accel-Buffering: no`; `permessage-deflate` & HTTP compression disabled by default (CRIME/BREACH defense); closed-enum low-cardinality Prometheus `/metrics` with zero prompts, user IDs, or stream IDs.
- **Security Hardening:** Single-commit `ConnectionAuthState` (revocation always wins over refresh; immediate scope-shrink stream detach), fail-closed `RevocationStore` staleness guard, atomic `RunFence` (`cancel_gen` prevents child-spawn escapes during `abort_all`), HITL `args_sha256` & `interaction:respond` scope enforcement, RFC 8785 idempotency conflict detection, exact `Origin` allowlist + `X-ZSP-Client: 1` CSRF guard, and standalone SSRF guard blocking private/loopback/link-local/metadata/IPv4-mapped IPv6/NAT64/obfuscated IP literals with connect-time `SocketAddr` pinning.

## Quickstart (<= 3 minutes, zero API key required)

```bash
# 1. Run full unit + HTTP/SSE/WS integration tests & strict clippy
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets

# 2. Start local server (uses ephemeral dev signing secret when ZSE_SIGNING_SECRET is unset)
cargo run --release --bin zse-server

# 3. Generate and verify a deterministic ZSP trace (with automatic auth.* redaction)
cargo run --release --bin zse-trace -- generate /tmp/sample.jsonl 64 20
cargo run --release --bin zse-trace -- verify /tmp/sample.jsonl

# 4. Run full end-to-end 1,024-stream multi-topology benchmark
cargo run --release --bin zse-loadgen -- --out /tmp/zse-bench.json
```

## Measured Local Benchmark Results (Release Build)

Measured on Linux `6.12.118` (`x86_64`, 12 vCPUs, 47 GiB RAM, `rustc 1.99.1`, `ulimit -n 524288`) executing the **full production Axum WebSocket, Auth, ZSP validation, bounded log, DRR scheduler, and client `StreamTracker` code path** (zero skipped checks):

| Profile | Topology | Events/s | Engine Queue+Proc p50 / p95 / p99 | Control ACK p95 (Engine / Client RTT) | RSS (incl. in-process clients) | Drops / Gaps / Jain |
|---|---|---:|---|---|---|---|
| Core Paced + Auth Refresh + Control | `1 × 1,024` @ 20 eps/s | `20,461` | `0.216 / 0.654 / 1.674 ms` | `0.044 ms / 3.081 ms` | `32.08 MiB` | `0 / 0 / 1.000` (`auth_refresh_drops=0`) |
| Core Paced Multi-Client | `128 × 8` @ 20 eps/s | `20,499` | `0.122 / 0.385 / 0.654 ms` | — | `74.59 MiB` | `0 / 0 / 1.000` |
| Core Paced 1,024 WS Conns | `1,024 × 1` @ 20 eps/s | `19,846` | `0.309 / 0.877 / 1.458 ms` | — | `312.08 MiB` | `0 / 0 / 1.000` |
| High Throughput Burst | `16 × 64` (1,024 streams) | `119,399` | `0.325 / 1.449 / 2.761 ms` | — | `349.94 MiB` | `0 / 0 / 1.000` |
| Large Payload (2 KiB) | `16 × 8` @ 20 eps/s | `2,560` (`5.74 MB/s`) | `0.065 / 0.140 / 0.488 ms` | — | `348.62 MiB` | `0 / 0 / 1.000` |
| 1-to-N Fan-out Isolation | `256 × 4` (1 slow) | `1,403,269` (core) | — | — | `348.62 MiB` | `0` healthy drops; `256/256` slow isolated |

All profiles verified `tracked_bytes_after_purge = 0` (zero memory accounting leaks) and `min_stream_events = max_stream_events`.

## Deployment, Proxies & Runbook

- [config/zse.example.toml](./config/zse.example.toml) — Validated TOML configuration
- [deploy/proxies/](./deploy/proxies/) — Tested reference configs for Nginx, Caddy, Traefik, and Cloudflare Edge
- [deploy/Dockerfile](./deploy/Dockerfile) & [deploy/docker-compose.yml](./deploy/docker-compose.yml) — Minimal non-root, read-only container profile
- [docs/runbook/OPERATIONS.md](./docs/runbook/OPERATIONS.md) — Linux OS sizing (`nofile`, `somaxconn`), Blue/Green drain, and troubleshooting playbook

## Known Limitations (Pre-1.0)

- Long-duration **24-hour soak testing** on dedicated reference 4 vCPU / 8 GiB hardware is required before tagging `1.0.0`.
- Single-node reference architecture; multi-node SSE `POST /v1/control` requires sticky routing or a control bus (fails closed with `409 Conflict` when unowned).
- Automated and multi-agent reviews do not replace an independent human security audit prior to high-risk production deployment.

## Security & License

- Security contact: [SECURITY.md](./SECURITY.md) (`security@zerolog.ch`)
- License: MIT — see [LICENSE](./LICENSE) and [THIRD-PARTY-NOTICES.md](./THIRD-PARTY-NOTICES.md).
