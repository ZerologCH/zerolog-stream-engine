# ADR-0005: Unified Per-Stream Bounded Log, 1-to-N Fan-out Isolation, Memory Caps, and Scheduler Topology

- **Status:** Accepted (frozen for v0.1 after Wave 0 Independent Council review)
- **Date:** 2026-12-10
- **Scope:** `zerolog-stream-engine` (ZSE)

## Context

ZSE must sustain >= 1,024 continuously active logical streams per single-node instance (20,480–102,400+ events/s), 1-to-N multi-client fan-out with slow-consumer isolation, engine RSS <= 512 MiB (Core) / <= 1 GiB (High), and zero starvation. Independent Council review exposed key invariants: (1) per-stream buffer must exceed `>= 2 × max_frame_bytes` (`>= 128 KiB`), (2) storing both a separate replay ring and per-subscriber copies double-counts memory and complicates replay-to-live cutover, (3) viewer backpressure must NEVER pause upstream LLM execution or non-interactive PTY builds, and (4) per-tenant memory caps + clear scheduler topology are essential against cross-tenant DoS and single-core bottlenecks.

## Decision

1. **Unified Per-Stream Bounded Log with Per-Subscriber Read Cursors (Adopted Council Counter-Position):**
   - Each active logical stream owns ONE bounded RAM-only ring/log (`StreamLog`) storing immutable `Arc<TrackedFrame>` entries (serialized once in canonical JSON UTF-8), bounded by:
     - `per_stream_log_bytes`: `131072` (`128 KiB`, `= 2 × max_frame_bytes` so any legal 64 KiB frame always fits without immediate overflow!).
     - `replay_ttl_secs`: `30 s` (configurable; `0 s` disables retention post-delivery in strict privacy mode).
   - **Replay and live delivery share the exact same structure:** Every authorized subscriber holds a lightweight `SubscriberCursor { next_seq, notify }` pointing into the stream log!
     - Attaching/resuming simply sets `cursor.next_seq` atomically under the stream's short non-async lock (zero eviction race between replay check and live subscribe!).
     - A slow subscriber is simply detected when `cursor.next_seq < log.oldest_seq` (its cursor was lapped by the bounded ring). It immediately receives a best-effort bounded-deadline (`250 ms`) `error` (`class: "gap_unrecoverable"`, `retryable: false`) and detaches cleanly, while healthy subscribers continue at full speed with **0 drops** and **O(streams) payload memory** instead of O(streams × subscribers)!

2. **Execution Decoupling (Viewers NEVER Stall Upstreams):**
   - Viewer backpressure MUST NOT pause upstream LLM HTTP streams (which causes provider idle aborts while still billing) and MUST NOT pause background PTY builds.
   - Credit-based upstream flow control is strictly opt-in for single-owner interactive sessions and automatically bypassed whenever `subscribers >= 2`.

3. **Last-Owner Byte Accounting & Per-Tenant Memory Sub-Caps (Resolving Council X2, X5):**
   - Each `TrackedFrame` accounts its exact wire byte size **once** on creation and decrements atomically in `Drop` when the final `Arc` owner (log + any in-flight socket write) drops it. Integration tests assert `live_tracked_bytes == 0` after drain (leak detector).
   - **Global & Per-Tenant Caps:**
     - `global_log_cap_bytes`: `64 MiB` (configurable up to `256 MiB` for High/Scale profiles), partitioned by `per_tenant_cap_bytes` (default weighted share, e.g., `16 MiB` per tenant when multi-tenant).
     - **Deterministic global-cap eviction policy:** Never block producers under shard locks! When a tenant or global cap is exceeded, evict the oldest entries from the largest backlog belonging to the most over-quota tenant (detaching lapped subscribers with explicit `gap_unrecoverable`), protecting compliant tenants from noisy-neighbor memory DoS.
   - **Explicit Resource Limits:** Hard configurable caps on `max_connections` (4,096), `max_connections_per_tenant`, `max_streams_per_session`, `max_subscriptions_per_connection`, `max_subagent_depth` (64), per-connection write buffer (`64 KiB`), and `per_frame_send_deadline_ms` (`2000 ms`, closes dead slow sockets cleanly).

4. **Multi-Core Scheduler Topology & Async Safety:**
   - **No global single-core bottleneck & no lock guards across `.await`:**
     - **Ingest / Admission layer:** Per-tenant & per-session concurrency tokens and fair admission quotas across Tokio worker threads.
     - **Per-connection Writer task:** Runs **Deficit Round Robin (DRR)** across all streams subscribed on that connection (`quantum_bytes = 16384`, `max_events_per_turn = 64`, deficit reset to 0 when stream queue empties so idle streams cannot hoard burst credits), with emergency kill-switch lane (`control.cancel`, `control.abort_all`, `auth.refresh`) polled before data turns.
   - `#![deny(clippy::await_holding_lock)]` enforced in CI so no `Mutex`/`RwLock`/`DashMap` guard is ever held across `.await`.
   - Fairness benchmarks report BOTH **Jain's index (`>= 0.95` across 1 s windows)** AND **min / p01 per-stream delivery counts** (preventing hidden starvation).

## Council Counter-Positions (Independent Wave 0 Challenge)

- **Claude Opus 5.5 (`claude-opus-5-5`, Independent Council):**
  - *Counter-position:* Proposed replacing redundant replay-ring + per-subscriber-queue copies with **one unified bounded per-stream log with per-subscriber read cursors** (O(streams) memory, atomic replay/live equivalence), decoupling execution completely from viewer backpressure, stating the multi-core scheduler topology (per-connection DRR + ingest tenant quotas instead of a single global scheduler task), raising per-stream capacity to `>= 2 × max_frame_bytes` (`128 KiB`), adding per-tenant memory caps + global eviction rules, and resetting DRR deficit when empty.
  - *Resolution:* Adopted the unified per-stream bounded log + cursor architecture, execution decoupling, per-tenant caps, `128 KiB` stream log cap, and multi-core scheduler topology in full!
