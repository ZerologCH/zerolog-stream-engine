# Cloudflare Edge Reference Notes for ZSE

1. **WebSocket Idle Timeout (100 seconds):**
   - Cloudflare closes idle WebSocket connections after 100 s of inactivity.
   - ZSE defaults to `heartbeat_ms = 10000` (10 s, configurable up to 25 s) so active connections stay well beneath the 100 s threshold.
2. **HTTP/3 Edge vs. Origin:**
   - Enabling HTTP/3 (QUIC) at Cloudflare Edge applies to Browser ↔ Cloudflare Edge.
   - Cloudflare Edge ↔ Origin still speaks HTTP/1.1 or HTTP/2; do **not** assume HTTP/3 or WebTransport end-to-end to the origin.
3. **Bypass Cache & Disable Edge Compression (CRIME/BREACH T-14 & Unbuffered SSE):**
   - Create a Cloudflare Cache Rule matching `URI Path starts with /v1/` → **Bypass cache**.
   - Create a Compression Rule matching `URI Path starts with /v1/` → **Disable automatic Gzip/Brotli** so SSE frames flush immediately and secret + untrusted content are never co-compressed.
4. **Sticky Routing for SSE `POST /v1/control`:**
   - Multi-node deployments using SSE + `POST /v1/control` must route by session/connection affinity or enable a control bus; otherwise `POST /v1/control` fails closed with `409 Conflict` rather than silently losing cancellations.
5. **Never Expose `/metrics` Through Cloudflare:**
   - Restrict `/metrics` at origin firewall / internal ops bind (`ops_bind_addr = "127.0.0.1:9091"`).
