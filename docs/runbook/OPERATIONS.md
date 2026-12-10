# ZeroLog Stream Engine (ZSE) — Operations Runbook

## 1. Linux Host & OS Sizing (1,024–10,000+ Concurrent Streams)

Verify before deploying high-concurrency workloads:

```bash
# File descriptors (>= 65536 for 1k–10k streams + upstream pools)
ulimit -n 65536

# Kernel listen backlog & ephemeral port range
sysctl -w net.core.somaxconn=4096
sysctl -w net.ipv4.ip_local_port_range="10240 65535"
sysctl -w net.ipv4.tcp_tw_reuse=1
sysctl -w net.ipv4.tcp_keepalive_time=60
sysctl -w net.ipv4.tcp_keepalive_intvl=10
sysctl -w net.ipv4.tcp_keepalive_probes=6
```

### Zero-Retention Host Hardening
- Disable core dumps (`LimitCORE=0` in systemd, `ulimit -c 0`) so RAM-only replay rings are never written to disk on crash.
- Run on encrypted or disabled swap (`swapoff -a` where RAM headroom permits) — ZSE drops and zeroizes sensitive buffers in process memory, which does not substitute for OS swap controls.
- Bind `/metrics` strictly to internal localhost (`ops_bind_addr = "127.0.0.1:9091"`).

## 2. Graceful Drain & Blue/Green Rollout
1. Send `SIGTERM` to `zse-server`.
2. `/readyz` flips immediately to **`503 Service Unavailable`** while `/healthz` stays `200`.
3. Load balancer deregisters the draining slot while in-flight runs finish or emit `stream.reset` (`reason: "handover"`).
4. Clients reconnect to the active slot and resume cleanly via paginated `resume.request` or `state.snapshot`.

## 3. Troubleshooting Playbook

| Symptom | Likely Root Cause | Verification & Fix |
|---|---|---|
| SSE chunks arrive in 4–8 KiB bursts instead of live deltas | Reverse proxy buffering or edge compression enabled | Check `X-Accel-Buffering: no`, `Cache-Control: private, no-store, no-transform`; disable Nginx `proxy_buffering`/`gzip`, Traefik `buffering`, and Cloudflare compression on `/v1/*`. |
| Idle WebSockets drop at ~100 s | Cloudflare idle timeout exceeded | Confirm `heartbeat_ms <= 25000` (default `10000`) and check `zse_connections_total`. |
| Rising `zse_gaps_total` on healthy network | Slow subscriber lapped or `per_stream_log_bytes` too small for burst rate | Inspect `zse_tracked_log_bytes` and `zse_frames_evicted_total`; verify client drains socket promptly and `state.snapshot` checkpoints are enabled. |
| `EMFILE` / connection failures at ~1,000 clients | `ulimit -n` stuck at default 1024 | Raise `LimitNOFILE=65536` in systemd / Docker ulimits; monitor `zse_process_open_fds`. |
| All attaches returning `503 revocation_feed_stale` | Revocation store heartbeat exceeded `max_revocation_feed_staleness_secs` (fail-closed T-19) | Restore auth/revocation feed connectivity; ZSE intentionally refuses fail-open operation. |
| `409 Conflict` on SSE `POST /v1/control` | Load balancer routed control POST to a node that does not own `connection_id` | Enable sticky routing on `connection_id` or switch client to WebSocket (`/v1/ws`). |
