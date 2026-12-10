# Changelog — zerolog-stream-engine

All notable changes to this project will be documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0-rc.3] - 2026-12-10

### Added
- Modular Rust streaming engine workspace (`zse-core`, `zse-server`, `zse-cli`, `zse-loadgen`) implementing ZSP v0.1 over WebSocket and SSE with 1,024+ core / 10,000+ stretch simultaneous active logical streams, DRR fair scheduling, emergency control lane, and 1-to-N fan-out isolation.
- 64-shard `StreamRouter` with strict per-stream, per-tenant, and global bounded memory accounting, closed-stream-first eviction, rate-limited GC & pinned-memory backoff, and exact `GapUnrecoverable` detection even when a closed stream's ring is drained to 0 frames.
- Liveness-aware `RunFence` pruning preserving active parent/child/grandchild cancel cascades and monotonic `control_seq` replay guards, plus idle unreferenced fence GC and cross-tenant/session isolation on every route and control command.
- Fail-closed HMAC auth with 128-bit CSPRNG `connection_id`, background revocation heartbeat, write-boundary revocation/expiry enforcement, Origin/CSRF protection, SSRF egress guard, provider normalizers (OpenAI, Anthropic, Gemini, AG-UI, Vercel AI), `zse-trace` CLI with automatic `auth.*` redaction, isolated ops Prometheus `/metrics`, graceful `SIGTERM` drain, distroless `deploy/Dockerfile`, and reverse-proxy reference configs.
- Workspace Cargo metadata (`repository`, workspace crate versions) and CycloneDX SBOM (`SBOM.cdx.json`, `THIRD-PARTY-NOTICES.md`).
