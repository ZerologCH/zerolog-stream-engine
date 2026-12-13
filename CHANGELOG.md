# Changelog — zerolog-stream-engine

All notable changes to this project will be documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-13

### Added
- Negotiated `batch_frames` capability in `ServerCapabilities` / `hello.ack`: the WebSocket DRR writer coalesces consecutive ready data frames within a scheduler turn into compact normative ZSP JSON batch arrays (`<= 64` events, `<= 256 KiB`), falling back to a zero-copy single-frame send for single-item turns and always flushing before emergency control frames and write-boundary auth checks.
- `--batch-frames` benchmark flag in `zse-loadgen` for A/B throughput and queue-latency measurement.

### Changed
- **O(1) per-session active stream accounting:** replaced 64-shard full scans in `StreamRouter::session_active_stream_count` with a lock-ordered (`shard -> session_active_counts`) indexed counter maintained atomically on open, close, and purge.
- **2.83× lower p95 / 5.27× lower p99 queue latency on 1,024 multiplexed streams** (`core_paced_1x1024_auth_ctrl` with `batch_frames`: p95 `1.362 ms -> 0.481 ms`, p99 `4.120 ms -> 0.781 ms`, Jain fairness `1.000`, `33.3 MiB` RSS, `0` silent drops, `0` SHA-256 mismatches; peak throughput `152,321 ev/s`).
- Improved `RunFence::prune_with_liveness` ancestor propagation to fixed point (bounded at 64 hops) and clarified over-cap eviction ordering.

## [0.1.0-rc.3] - 2026-12-10

### Added
- Modular Rust streaming engine workspace (`zse-core`, `zse-server`, `zse-cli`, `zse-loadgen`) implementing ZSP v0.1 over WebSocket and SSE with 1,024+ core / 10,000+ stretch simultaneous active logical streams, DRR fair scheduling, emergency control lane, and 1-to-N fan-out isolation.
- 64-shard `StreamRouter` with strict per-stream, per-tenant, and global bounded memory accounting, closed-stream-first eviction, rate-limited GC & pinned-memory backoff, and exact `GapUnrecoverable` detection even when a closed stream's ring is drained to 0 frames.
- Liveness-aware `RunFence` pruning preserving active parent/child/grandchild cancel cascades and monotonic `control_seq` replay guards, plus idle unreferenced fence GC and cross-tenant/session isolation on every route and control command.
- Fail-closed HMAC auth with 128-bit CSPRNG `connection_id`, background revocation heartbeat, write-boundary revocation/expiry enforcement, Origin/CSRF protection, SSRF egress guard, provider normalizers (OpenAI, Anthropic, Gemini, AG-UI, Vercel AI), `zse-trace` CLI with automatic `auth.*` redaction, isolated ops Prometheus `/metrics`, graceful `SIGTERM` drain, distroless `deploy/Dockerfile`, and reverse-proxy reference configs.
- Workspace Cargo metadata (`repository`, workspace crate versions) and CycloneDX SBOM (`SBOM.cdx.json`, `THIRD-PARTY-NOTICES.md`).
