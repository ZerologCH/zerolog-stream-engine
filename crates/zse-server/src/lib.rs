#![forbid(unsafe_code)]
#![deny(clippy::all, clippy::await_holding_lock)]

//! ZeroLog Stream Engine (ZSE) HTTP, SSE, and WebSocket Server.

use axum::body::Bytes;
use axum::extract::ws::{Message, Utf8Bytes, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, ORIGIN};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, Notify};
use tokio_stream::wrappers::ReceiverStream;
use zerolog_stream_protocol::{
    decode_envelope_str, encode_envelope, negotiate, ClientHello, DecimalU64, Envelope,
    ProtocolLimits, ServerCapabilities,
};
use zse_core::accounting::{MemoryAccounting, TrackedFrame};
use zse_core::auth::{
    generate_random_id, now_unix_ms, AuthError, AuthService, ConnectionAuthState,
    ResumeTokenClaims, RevocationStore, SessionClaims,
};
use zse_core::config::EngineConfig;
use zse_core::fence::{HitlResolution, IdempotencyCheck, IdempotencyStore, RunFence};
use zse_core::log_router::{ResumeDecision, StreamMeta, StreamRouter};
use zse_core::metrics::EngineMetrics;
use zse_core::normalizer::{
    to_ag_ui_sse, to_vercel_ui_sse, BudgetVerdict, LiveBudgetGuard, PtyCoalescer,
    StreamingThinkParser, ThinkSegment,
};
use zse_core::scheduler::{ConnectionScheduler, ScheduledItem};

pub struct ActiveConnectionHandle {
    pub auth_state: Arc<ConnectionAuthState>,
    pub emergency_tx: mpsc::Sender<String>,
    pub pause_tx: mpsc::Sender<(String, bool)>,
    pub detach_tx: mpsc::Sender<String>,
}

/// RAII guard guaranteeing atomic global + per-tenant connection slot release and
/// `connections` registry removal on every possible exit path (fixes B6 / TOCTOU / leaks).
struct ConnectionSlotGuard {
    state: Arc<AppState>,
    tenant_id: String,
    conn_id: Option<String>,
}

impl ConnectionSlotGuard {
    fn attach_conn_id(&mut self, conn_id: String) {
        self.conn_id = Some(conn_id);
    }
}

impl Drop for ConnectionSlotGuard {
    fn drop(&mut self) {
        if let Some(ref cid) = self.conn_id {
            let mut conns = self.state.connections.lock().expect("connections mutex");
            conns.remove(cid);
        }
        {
            let mut tc = self
                .state
                .tenant_connections
                .lock()
                .expect("tenant_connections mutex");
            if let Some(count) = tc.get_mut(&self.tenant_id) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    tc.remove(&self.tenant_id);
                }
            }
        }
        self.state
            .metrics
            .active_clients
            .fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct AppState {
    pub config: EngineConfig,
    pub accounting: Arc<MemoryAccounting>,
    pub router: Arc<StreamRouter>,
    pub auth: Arc<AuthService>,
    pub revocations: Arc<RevocationStore>,
    pub idempotency: Arc<IdempotencyStore>,
    pub metrics: Arc<EngineMetrics>,
    pub draining: AtomicBool,
    pub drain_tx: broadcast::Sender<()>,
    pub fences: Mutex<HashMap<(String, String), Arc<RunFence>>>,
    pub connections: Mutex<HashMap<String, ActiveConnectionHandle>>,
    pub tenant_connections: Mutex<HashMap<String, usize>>,
}

impl AppState {
    pub fn new(config: EngineConfig, signing_secret: Vec<u8>) -> Arc<Self> {
        let accounting = MemoryAccounting::new();
        let router = StreamRouter::new(
            accounting.clone(),
            config.limits.clone(),
            config.privacy_disable_replay,
        );
        let revocations = RevocationStore::new(config.limits.max_revocation_feed_staleness_secs);
        let auth = AuthService::new(signing_secret, revocations.clone());
        let idempotency = IdempotencyStore::new(
            config.limits.max_idempotency_keys_per_session,
            config.limits.idempotency_ttl_secs,
        );
        let metrics = EngineMetrics::new();
        let (drain_tx, _) = broadcast::channel(16);

        Arc::new(Self {
            config,
            accounting,
            router,
            auth,
            revocations,
            idempotency,
            metrics,
            draining: AtomicBool::new(false),
            drain_tx,
            fences: Mutex::new(HashMap::new()),
            connections: Mutex::new(HashMap::new()),
            tenant_connections: Mutex::new(HashMap::new()),
        })
    }

    /// Start background revocation feed heartbeat (standalone mode) and periodic state GC.
    pub fn spawn_background_tasks(self: &Arc<Self>) {
        if self.config.enable_local_revocation_heartbeat {
            let rev = self.revocations.clone();
            let interval_secs = (self.config.limits.max_revocation_feed_staleness_secs / 3).max(1);
            let mut drain_rx = self.drain_tx.subscribe();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(interval_secs));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = tick.tick() => {
                            rev.heartbeat_feed();
                        }
                        _ = drain_rx.recv() => break,
                    }
                }
            });
        }

        // Periodic GC: purge closed streams past replay TTL, prune expired idempotency keys & idle fences
        let gc_state = Arc::clone(self);
        let gc_interval_secs = if self.config.privacy_disable_replay {
            1
        } else if self.config.limits.replay_ttl_secs == 0 {
            30
        } else {
            (self.config.limits.replay_ttl_secs / 2).clamp(1, 30)
        };
        let mut drain_rx = self.drain_tx.subscribe();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(gc_interval_secs));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        let max_age = if gc_state.config.privacy_disable_replay {
                            Duration::from_secs(1)
                        } else if gc_state.config.limits.replay_ttl_secs == 0 {
                            Duration::from_secs(60)
                        } else {
                            Duration::from_secs(gc_state.config.limits.replay_ttl_secs)
                        };
                        gc_state.router.purge_closed_streams(max_age);
                        gc_state.idempotency.purge_expired();
                        let now_ms = now_unix_ms();
                        let fence_idle_ttl_ms = gc_state
                            .config
                            .limits
                            .idempotency_ttl_secs
                            .max(60)
                            .saturating_mul(1_000);
                        let fence_snapshot: Vec<Arc<RunFence>> = {
                            let fences = gc_state.fences.lock().expect("fences mutex");
                            fences.values().cloned().collect()
                        };
                        for f in &fence_snapshot {
                            f.prune_with_liveness(8_192, |sid| {
                                gc_state.router.is_stream_open(sid)
                            });
                        }
                        drop(fence_snapshot);
                        let mut fences = gc_state.fences.lock().expect("fences mutex");
                        fences.retain(|(tid, sid), f| {
                            Arc::strong_count(f) > 1
                                || f.has_pending_hitl()
                                || gc_state.router.session_active_stream_count(tid, sid) > 0
                                || f.idle_ms(now_ms) < fence_idle_ttl_ms
                        });
                        if fences.capacity() > 256 && fences.len().saturating_mul(4) < fences.capacity() {
                            let target = fences.len().max(64);
                            fences.shrink_to(target);
                        }
                    }
                    _ = drain_rx.recv() => break,
                }
            }
        });
    }

    /// Atomically acquire both global and per-tenant connection slots (closes TOCTOU + T-17).
    fn try_acquire_connection_slot(
        self: &Arc<Self>,
        tenant_id: &str,
    ) -> Option<ConnectionSlotGuard> {
        let mut tc = self
            .tenant_connections
            .lock()
            .expect("tenant_connections mutex");
        let total: usize = tc.values().sum();
        if total >= self.config.limits.max_connections {
            return None;
        }
        let tenant_cur = tc.get(tenant_id).copied().unwrap_or(0);
        if tenant_cur >= self.config.limits.max_connections_per_tenant {
            return None;
        }
        tc.insert(tenant_id.to_string(), tenant_cur + 1);
        self.metrics.active_clients.fetch_add(1, Ordering::Relaxed);
        Some(ConnectionSlotGuard {
            state: Arc::clone(self),
            tenant_id: tenant_id.to_string(),
            conn_id: None,
        })
    }

    /// Per-`(tenant_id, session_id)` RunFence preventing cross-tenant session_id collisions!
    pub fn fence_for_session(&self, tenant_id: &str, session_id: &str) -> Arc<RunFence> {
        let mut map = self.fences.lock().expect("fences mutex");
        map.entry((tenant_id.to_string(), session_id.to_string()))
            .or_insert_with(RunFence::new)
            .clone()
    }

    pub fn start_drain(&self) {
        self.draining.store(true, Ordering::Release);
        let _ = self.drain_tx.send(());
    }

    pub fn server_capabilities(&self) -> ServerCapabilities {
        ServerCapabilities {
            versions: vec![1],
            codecs: vec!["json".into()],
            supported_features: vec![
                "paginated_resume".into(),
                "in_band_auth_refresh".into(),
                "terminal_coalescing".into(),
                "batch_frames".into(),
            ],
            max_frame_bytes: self.config.limits.max_frame_bytes,
            min_heartbeat_ms: 1_000,
            max_heartbeat_ms: 60_000,
        }
    }

    fn mint_initial_resume_token(&self, claims: &SessionClaims, conn_id: &str) -> String {
        self.auth.mint_resume_token(&ResumeTokenClaims {
            tenant_id: claims.tenant_id.clone(),
            session_id: claims.session_id.clone(),
            subject_id: claims.subject_id.clone(),
            run_scope_hash: format!("conn:{conn_id}"),
            jti: generate_random_id("rt", 16),
            exp_ms: now_unix_ms() + 60_000,
        })
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/v1/ws", get(ws_handler))
        .route("/v1/stream", post(sse_post_handler).get(sse_get_handler))
        .route("/v1/control", post(control_post_handler))
        .route("/v1/auth/refresh", post(auth_refresh_post_handler))
        .route("/v1/compat/ag-ui", get(compat_ag_ui_handler))
        .route("/v1/compat/vercel", get(compat_vercel_handler));

    // Only expose `/metrics` on public listener if no dedicated `ops_bind_addr` is configured
    if state.config.ops_bind_addr.is_none() {
        router = router.route("/metrics", get(metrics_handler));
    }

    // Gate synthetic load-generator endpoint strictly behind explicit opt-in flag (fixes B3!)
    if state.config.enable_synthetic_routes {
        router = router.route("/v1/synthetic/start", post(synthetic_start_handler));
    }

    router.with_state(state)
}

/// Dedicated internal ops router for `ops_bind_addr` (`/metrics`, `/healthz`, `/readyz`).
pub fn build_ops_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics_handler))
        .with_state(state)
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok\n")
}

async fn readyz(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    if state.draining.load(Ordering::Acquire) {
        return (StatusCode::SERVICE_UNAVAILABLE, "draining\n");
    }
    if state.revocations.check_feed_fresh().is_err() {
        return (StatusCode::SERVICE_UNAVAILABLE, "revocation_feed_stale\n");
    }
    (StatusCode::OK, "ready\n")
}

async fn metrics_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let body = state
        .metrics
        .render_prometheus(&state.router, &state.accounting);
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("private, no-store, no-transform"),
    );
    (StatusCode::OK, headers, body)
}

/// Extract Bearer token strictly from Authorization header; reject tokens in URL query (T-03).
fn authenticate_request(
    state: &AppState,
    headers: &HeaderMap,
    raw_query: &HashMap<String, String>,
    require_csrf_on_origin: bool,
) -> Result<SessionClaims, (StatusCode, &'static str)> {
    if raw_query.contains_key("token") || raw_query.contains_key("access_token") {
        return Err((
            StatusCode::BAD_REQUEST,
            "Credentials in URL query parameters are forbidden.",
        ));
    }

    // Exact Origin allowlist check whenever Origin header is present (CSWSH / CSRF T-13)
    if let Some(origin) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) {
        if !state
            .config
            .allowed_origins
            .iter()
            .any(|allowed| allowed == origin)
        {
            state
                .metrics
                .origin_blocked_total
                .fetch_add(1, Ordering::Relaxed);
            return Err((StatusCode::FORBIDDEN, "Origin not allowed."));
        }
        if require_csrf_on_origin
            && headers.get("x-zsp-client").and_then(|v| v.to_str().ok()) != Some("1")
        {
            return Err((StatusCode::FORBIDDEN, "Missing X-ZSP-Client header."));
        }
    }

    let raw_hdr = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or((StatusCode::UNAUTHORIZED, "Missing Authorization header."))?;
    let (scheme, token) = raw_hdr
        .split_once(' ')
        .ok_or((StatusCode::UNAUTHORIZED, "Invalid Authorization header."))?;
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
        return Err((StatusCode::UNAUTHORIZED, "Expected Bearer token."));
    }

    state.auth.verify_session_token(token).map_err(|e| match e {
        AuthError::RevocationFeedStale => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Authentication service temporarily unavailable.",
        ),
        _ => (StatusCode::UNAUTHORIZED, "Authentication rejected."),
    })
}

fn try_make_conn_envelope(event_type: &str, payload: Value) -> Option<String> {
    let env = Envelope {
        v: 1,
        stream_id: "_conn".into(),
        run_id: "_conn".into(),
        epoch: DecimalU64::ZERO,
        seq: DecimalU64::ZERO,
        event_type: event_type.into(),
        payload,
        root_run_id: None,
        parent_stream_id: None,
        agent_id: None,
        message_id: None,
        tool_call_id: None,
        ts_ms: Some(now_unix_ms()),
        traceparent: None,
        idempotency_key: None,
    };
    encode_envelope(&env, ProtocolLimits::default())
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
}

fn make_conn_envelope(event_type: &str, payload: Value) -> String {
    try_make_conn_envelope(event_type, payload).unwrap_or_else(|| {
        r#"{"v":1,"stream_id":"_conn","run_id":"_conn","epoch":"0","seq":"0","type":"error","payload":{"code":"ZSP_E_INTERNAL","class":"fatal_session","retryable":false,"message":"Control envelope encoding failed.","scope":"connection"}}"#
            .to_string()
    })
}

/// Coalesces 1..=N validated ZSP JSON frames into a single zero-copy WebSocket text payload
/// (standalone object for len==1, normative ZSP JSON array batch for len>1).
fn encode_coalesced_ws_payload(pending: &mut Vec<Utf8Bytes>, exact_bytes: usize) -> Utf8Bytes {
    if pending.len() == 1 {
        return pending.pop().expect("non-empty batch");
    }
    let mut out = String::with_capacity(exact_bytes.max(2));
    out.push('[');
    for (idx, frame) in pending.drain(..).enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(frame.as_str());
    }
    out.push(']');
    out.into()
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if state.draining.load(Ordering::Acquire) {
        return (StatusCode::SERVICE_UNAVAILABLE, "Server draining").into_response();
    }
    let claims = match authenticate_request(&state, &headers, &query, false) {
        Ok(c) => c,
        Err((status, msg)) => return (status, msg).into_response(),
    };
    let Some(slot_guard) = state.try_acquire_connection_slot(&claims.tenant_id) else {
        return (StatusCode::TOO_MANY_REQUESTS, "Max connections reached").into_response();
    };

    ws.max_message_size(state.config.limits.max_frame_bytes)
        .on_upgrade(move |socket| handle_ws_connection(socket, state, claims, slot_guard))
}

async fn handle_ws_connection(
    socket: WebSocket,
    state: Arc<AppState>,
    claims: SessionClaims,
    mut slot_guard: ConnectionSlotGuard,
) {
    state
        .metrics
        .ws_connections_total
        .fetch_add(1, Ordering::Relaxed);

    // Unguessable 128-bit CSPRNG connection_id (closes B2 predictability!)
    let conn_id = generate_random_id("conn", 16);
    let auth_state = ConnectionAuthState::new(conn_id.clone(), 1, claims.clone());
    let fence = state.fence_for_session(&claims.tenant_id, &claims.session_id);

    let (mut ws_tx, mut ws_rx) = socket.split();

    // Pre-auth/handshake deadline <= 5s and <= 4 KiB frame cap (ADR-0002 / T-17)
    let hello_timeout = Duration::from_millis(state.config.limits.pre_auth_deadline_ms);
    let hello_msg = match tokio::time::timeout(hello_timeout, ws_rx.next()).await {
        Ok(Some(Ok(Message::Text(txt)))) => txt,
        _ => {
            let _ = ws_tx.send(Message::Close(None)).await;
            return;
        }
    };
    if hello_msg.len() > state.config.limits.pre_auth_max_frame_bytes {
        let err_json = make_conn_envelope(
            "error",
            json!({
                "code": "ZSP_E_PREAUTH_LIMIT",
                "class": "fatal_session",
                "retryable": false,
                "message": "Pre-auth hello exceeds 4 KiB limit.",
                "scope": "connection"
            }),
        );
        let _ = ws_tx.send(Message::Text(err_json.into())).await;
        let _ = ws_tx.send(Message::Close(None)).await;
        return;
    }

    let limits = ProtocolLimits {
        max_frame_bytes: state.config.limits.max_frame_bytes,
        ..ProtocolLimits::default()
    };
    let hello_env = match decode_envelope_str(&hello_msg, limits) {
        Ok(e) if e.event_type == "hello" => e,
        _ => {
            let err_json = make_conn_envelope(
                "error",
                json!({
                    "code": "ZSP_E_EXPECTED_HELLO",
                    "class": "fatal_session",
                    "retryable": false,
                    "message": "First frame must be a valid ZSP v1 hello.",
                    "scope": "connection"
                }),
            );
            let _ = ws_tx.send(Message::Text(err_json.into())).await;
            let _ = ws_tx.send(Message::Close(None)).await;
            return;
        }
    };

    let client_hello: ClientHello = match serde_json::from_value(hello_env.payload) {
        Ok(h) => h,
        Err(_) => {
            let err_json = make_conn_envelope(
                "error",
                json!({
                    "code": "ZSP_E_INVALID_HELLO",
                    "class": "fatal_session",
                    "retryable": false,
                    "message": "Malformed hello capability payload.",
                    "scope": "connection"
                }),
            );
            let _ = ws_tx.send(Message::Text(err_json.into())).await;
            let _ = ws_tx.send(Message::Close(None)).await;
            return;
        }
    };

    let negotiated = match negotiate(&state.server_capabilities(), &client_hello) {
        Ok(n) => n,
        Err(err_payload) => {
            let err_json = make_conn_envelope(
                "error",
                serde_json::to_value(&err_payload).unwrap_or(json!({})),
            );
            let _ = ws_tx.send(Message::Text(err_json.into())).await;
            let _ = ws_tx.send(Message::Close(None)).await;
            return;
        }
    };

    let mut hello_ack_payload = json!({
        "version": negotiated.version,
        "codec": negotiated.codec,
        "accepted_features": negotiated.accepted_features,
        "max_frame_bytes": negotiated.max_frame_bytes,
        "heartbeat_ms": negotiated.heartbeat_ms,
        "auth_refresh_mode": negotiated.auth_refresh_mode,
        "connection_id": conn_id,
        "connection_gen": "1",
        "auth_gen": "1",
        "server_time_ms": now_unix_ms(),
        "resume_supported": !state.config.privacy_disable_replay
    });
    if !state.config.privacy_disable_replay {
        hello_ack_payload["resume_token"] =
            json!(state.mint_initial_resume_token(&claims, &conn_id));
    }

    let ack_json = make_conn_envelope("hello.ack", hello_ack_payload);
    if ws_tx.send(Message::Text(ack_json.into())).await.is_err() {
        return;
    }

    let (emergency_tx, mut emergency_rx) = mpsc::channel::<String>(256);
    let (sub_tx, mut sub_rx) = mpsc::channel::<zse_core::log_router::SubscriberCursor>(2048);
    let (pause_tx, mut pause_rx) = mpsc::channel::<(String, bool)>(256);
    let (detach_tx, mut detach_rx) = mpsc::channel::<String>(256);

    {
        let mut conns = state.connections.lock().expect("connections mutex");
        conns.insert(
            conn_id.clone(),
            ActiveConnectionHandle {
                auth_state: auth_state.clone(),
                emergency_tx: emergency_tx.clone(),
                pause_tx: pause_tx.clone(),
                detach_tx: detach_tx.clone(),
            },
        );
    }
    slot_guard.attach_conn_id(conn_id.clone());

    // Spawn incoming client frame reader task
    let rx_state = state.clone();
    let rx_auth = auth_state.clone();
    let rx_fence = fence.clone();
    let rx_em_tx = emergency_tx.clone();
    let rx_sub_tx = sub_tx.clone();
    let rx_pause_tx = pause_tx.clone();
    let rx_detach_tx = detach_tx.clone();
    let rx_conn_id = conn_id.clone();

    let reader_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_rx.next().await {
            let txt = match msg {
                Message::Text(t) => t.to_string(),
                Message::Close(_) => break,
                _ => continue,
            };
            let env = match decode_envelope_str(&txt, limits) {
                Ok(e) => e,
                Err(err) => {
                    let e_json = make_conn_envelope(
                        "error",
                        json!({
                            "code": "ZSP_E_DECODE_FAILED",
                            "class": "fatal_session",
                            "retryable": false,
                            "message": format!("Invalid ZSP frame: {}", err.golden_tag()),
                            "scope": "connection"
                        }),
                    );
                    let _ = rx_em_tx.send(e_json).await;
                    break;
                }
            };

            let snap = rx_auth.snapshot();
            match env.event_type.as_str() {
                "x_zse.subscribe" => {
                    if let Some(sids) = env.payload.get("streams").and_then(|v| v.as_array()) {
                        let from_begin = env
                            .payload
                            .get("from_beginning")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true);
                        for sid_v in sids {
                            if let Some(sid) = sid_v.as_str() {
                                if let Some(cur) = rx_state.router.subscribe(
                                    sid,
                                    &snap.claims.tenant_id,
                                    &snap.claims.session_id,
                                    &snap.claims.scopes,
                                    from_begin,
                                ) {
                                    let _ = rx_sub_tx.send(cur).await;
                                } else {
                                    let err_json = make_conn_envelope(
                                        "error",
                                        json!({
                                            "code": "ZSP_E_POLICY_BLOCKED",
                                            "class": "policy_blocked",
                                            "retryable": false,
                                            "message": "Stream access denied.",
                                            "scope": "stream"
                                        }),
                                    );
                                    let _ = rx_em_tx.send(err_json).await;
                                }
                            }
                        }
                    }
                }
                "resume.request" => {
                    let idem_key = env.idempotency_key.as_deref().unwrap_or("");
                    if !idem_key.is_empty() {
                        match rx_state.idempotency.check(
                            &snap.claims.tenant_id,
                            &snap.claims.session_id,
                            idem_key,
                            "resume.request",
                            &env.payload,
                        ) {
                            IdempotencyCheck::Cached(cached) => {
                                let _ = rx_em_tx.send(cached).await;
                                continue;
                            }
                            IdempotencyCheck::Conflict => {
                                let err = make_conn_envelope(
                                    "error",
                                    json!({
                                        "code": "ZSP_E_IDEMPOTENCY_CONFLICT",
                                        "class": "policy_blocked",
                                        "retryable": false,
                                        "message": "Resume idempotency key reused with a different payload.",
                                        "scope": "session"
                                    }),
                                );
                                let _ = rx_em_tx.send(err).await;
                                continue;
                            }
                            IdempotencyCheck::CapacityExceeded => {
                                let err = make_conn_envelope(
                                    "error",
                                    json!({
                                        "code": "ZSP_E_IDEMPOTENCY_CAP",
                                        "class": "rate_limited",
                                        "retryable": true,
                                        "retry_after_ms": 1000,
                                        "message": "Session idempotency store capacity reached.",
                                        "scope": "session"
                                    }),
                                );
                                let _ = rx_em_tx.send(err).await;
                                continue;
                            }
                            IdempotencyCheck::Fresh => {}
                        }
                    }

                    let page_idx = env.payload["page_index"].as_u64().unwrap_or(0) as u32;
                    let rt = env.payload["resume_token"].as_str().unwrap_or("");
                    let token_ok = rx_state
                        .auth
                        .verify_and_consume_resume_token(rt, &snap.claims)
                        .is_ok();
                    let mut results = Vec::new();
                    if let Some(cursors) = env.payload["cursors"].as_array() {
                        for c in cursors {
                            let sid = c["stream_id"].as_str().unwrap_or("");
                            let ep = c["epoch"]
                                .as_str()
                                .and_then(|s| s.parse::<u64>().ok())
                                .unwrap_or(1);
                            let last = c["last_seq"]
                                .as_str()
                                .and_then(|s| s.parse::<u64>().ok())
                                .unwrap_or(0);
                            if !token_ok {
                                results
                                    .push(json!({ "stream_id": sid, "status": "policy_blocked" }));
                                continue;
                            }
                            let (dec, maybe_cur) = rx_state.router.resume_stream(
                                sid,
                                &snap.claims.tenant_id,
                                &snap.claims.session_id,
                                &snap.claims.scopes,
                                ep,
                                last,
                            );
                            if let Some(cur) = maybe_cur {
                                let _ = rx_sub_tx.send(cur).await;
                            }
                            match dec {
                                ResumeDecision::Replayed {
                                    epoch,
                                    from_seq,
                                    to_seq,
                                } => results.push(json!({
                                    "stream_id": sid,
                                    "status": "replayed",
                                    "epoch": epoch.to_string(),
                                    "from_seq": from_seq.to_string(),
                                    "to_seq": to_seq.to_string()
                                })),
                                ResumeDecision::Snapshot {
                                    epoch,
                                    snapshot_seq,
                                } => results.push(json!({
                                    "stream_id": sid,
                                    "status": "snapshot",
                                    "epoch": epoch.to_string(),
                                    "from_seq": snapshot_seq.to_string()
                                })),
                                ResumeDecision::GapUnrecoverable => results.push(json!({
                                    "stream_id": sid,
                                    "status": "gap_unrecoverable"
                                })),
                                ResumeDecision::PolicyBlocked => results.push(json!({
                                    "stream_id": sid,
                                    "status": "policy_blocked"
                                })),
                            }
                        }
                    }

                    // Only mint a rotated resume_token when the incoming token succeeded!
                    let mut res_payload = json!({
                        "page_index": page_idx,
                        "results": results
                    });
                    if token_ok && !rx_state.config.privacy_disable_replay {
                        let next_rt = rx_state.mint_initial_resume_token(&snap.claims, &rx_conn_id);
                        res_payload["next_resume_token"] = json!(next_rt);
                    }
                    let res_json = make_conn_envelope("resume.result", res_payload);
                    if !idem_key.is_empty() && token_ok {
                        rx_state.idempotency.record(
                            &snap.claims.tenant_id,
                            &snap.claims.session_id,
                            idem_key,
                            "resume.request",
                            &env.payload,
                            &res_json,
                        );
                    }
                    let _ = rx_em_tx.send(res_json).await;
                }
                "auth.refresh" => {
                    let expected_gen = env.payload["expected_auth_gen"]
                        .as_str()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    let new_tok = env.payload["token"].as_str().unwrap_or("");
                    match rx_auth.commit_refresh(&rx_state.auth, new_tok, expected_gen) {
                        Ok(outcome) => {
                            rx_state
                                .metrics
                                .auth_refresh_ok
                                .fetch_add(1, Ordering::Relaxed);
                            let revoked_sids = rx_state.router.streams_missing_scope(
                                &snap.claims.tenant_id,
                                &snap.claims.session_id,
                                &outcome.new_scopes,
                            );
                            for sid in revoked_sids {
                                let _ = rx_detach_tx.send(sid).await;
                            }
                            let ack = make_conn_envelope(
                                "auth.ack",
                                json!({
                                    "auth_gen": outcome.new_auth_gen.to_string(),
                                    "expires_at_ms": outcome.new_expires_at_ms
                                }),
                            );
                            let _ = rx_em_tx.send(ack).await;
                        }
                        Err(e) => {
                            rx_state
                                .metrics
                                .auth_refresh_fail
                                .fetch_add(1, Ordering::Relaxed);
                            let cls = if e == AuthError::Revoked {
                                "auth_revoked"
                            } else {
                                "auth_expired"
                            };
                            let err_json = make_conn_envelope(
                                "error",
                                json!({
                                    "code": "ZSP_E_AUTH_REFRESH_FAILED",
                                    "class": cls,
                                    "retryable": false,
                                    "message": "Authentication refresh failed.",
                                    "scope": "session",
                                    "reauth_required": true
                                }),
                            );
                            let _ = rx_em_tx.send(err_json).await;
                            if e == AuthError::Revoked {
                                rx_fence.abort_all();
                                break;
                            }
                        }
                    }
                }
                "control.cancel" | "control.abort_all" | "control.pause" | "control.resume"
                | "control.steer" => {
                    let t0 = Instant::now();
                    let idem_key = env.idempotency_key.as_deref().unwrap_or("");
                    let ack_reply = handle_control_command(
                        &rx_state,
                        &snap.claims,
                        &rx_fence,
                        &env.event_type,
                        idem_key,
                        &env.payload,
                        Some(&rx_pause_tx),
                    )
                    .await;
                    rx_state
                        .metrics
                        .observe_control_ack_us(t0.elapsed().as_micros() as u64);
                    let _ = rx_em_tx.send(ack_reply).await;
                }
                "interaction.response" => {
                    if !snap.claims.has_scope("interaction:respond") {
                        let err_json = make_conn_envelope(
                            "error",
                            json!({
                                "code": "ZSP_E_INTERACTION_FORBIDDEN",
                                "class": "policy_blocked",
                                "retryable": false,
                                "message": "Observer lacks interaction:respond scope.",
                                "scope": "stream"
                            }),
                        );
                        let _ = rx_em_tx.send(err_json).await;
                        continue;
                    }
                    let int_id = env.payload["interaction_id"].as_str().unwrap_or("");
                    let nonce = env.payload["interaction_nonce"].as_str().unwrap_or("");
                    let hash = env.payload.get("args_sha256").and_then(|v| v.as_str());
                    let dec = env.payload["decision"].as_str().unwrap_or("deny");

                    // Verify interaction belongs to the target stream AND caller owns that stream!
                    let expected_stream = rx_fence.pending_hitl_stream(int_id);
                    if expected_stream.as_deref() != Some(env.stream_id.as_str())
                        || !rx_state.router.assert_stream_owner(
                            &env.stream_id,
                            &snap.claims.tenant_id,
                            &snap.claims.session_id,
                        )
                    {
                        let err_json = make_conn_envelope(
                            "error",
                            json!({
                                "code": "ZSP_E_INTERACTION_REJECTED",
                                "class": "policy_blocked",
                                "retryable": false,
                                "message": "Interaction stream ownership mismatch.",
                                "scope": "stream"
                            }),
                        );
                        let _ = rx_em_tx.send(err_json).await;
                        continue;
                    }

                    match rx_fence.resolve_hitl(int_id, nonce, hash, dec) {
                        HitlResolution::Resolved {
                            interaction_id,
                            outcome,
                            source,
                        } => {
                            let _ = rx_state.router.publish_payload(
                                &env.stream_id,
                                "interaction.resolved",
                                json!({
                                    "interaction_id": interaction_id,
                                    "outcome": outcome,
                                    "source": source,
                                    "by_subject": snap.claims.subject_id
                                }),
                                None,
                                None,
                                None,
                            );
                        }
                        _ => {
                            let err_json = make_conn_envelope(
                                "error",
                                json!({
                                    "code": "ZSP_E_INTERACTION_REJECTED",
                                    "class": "policy_blocked",
                                    "retryable": false,
                                    "message": "Interaction rejected.",
                                    "scope": "stream"
                                }),
                            );
                            let _ = rx_em_tx.send(err_json).await;
                        }
                    }
                }
                _ => {}
            }
        }
    });

    // Main event-driven DRR writer pump for this WebSocket connection
    let mut scheduler = ConnectionScheduler::new(
        state.config.limits.drr_quantum_bytes,
        state.config.limits.drr_max_events_per_turn,
    );
    let hb_dur = Duration::from_millis(negotiated.heartbeat_ms);
    let mut heartbeat_tick = tokio::time::interval_at(tokio::time::Instant::now() + hb_dur, hb_dur);
    heartbeat_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let send_deadline = Duration::from_millis(state.config.limits.per_frame_send_deadline_ms);
    let batch_frames_enabled = negotiated
        .accepted_features
        .iter()
        .any(|f| f == "batch_frames");
    let proto_limits = ProtocolLimits::default();
    let max_batch_events = proto_limits.max_batch_events;
    let max_batch_bytes = proto_limits
        .max_batch_bytes
        .min(negotiated.max_frame_bytes.saturating_mul(4));
    let conn_wake = Arc::new(Notify::new());
    let mut drain_rx = state.drain_tx.subscribe();
    let mut rev_watchdog = tokio::time::interval(Duration::from_millis(100));
    rev_watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if let Err(auth_err) = auth_state.check_write_boundary(&state.revocations) {
            state
                .metrics
                .auth_revocations_enforced
                .fetch_add(1, Ordering::Relaxed);
            let cls = if auth_err == AuthError::Revoked {
                fence.abort_all();
                "auth_revoked"
            } else {
                "auth_expired"
            };
            let term = make_conn_envelope(
                "error",
                json!({
                    "code": "ZSP_E_AUTH_TERMINATED",
                    "class": cls,
                    "retryable": false,
                    "message": "Session authentication expired or revoked.",
                    "scope": "session",
                    "reauth_required": true
                }),
            );
            let _ = tokio::time::timeout(
                Duration::from_millis(250),
                ws_tx.send(Message::Text(term.into())),
            )
            .await;
            let _ =
                tokio::time::timeout(Duration::from_millis(100), ws_tx.send(Message::Close(None)))
                    .await;
            break;
        }

        while let Ok(cur) = sub_rx.try_recv() {
            if scheduler.subscription_count() < state.config.limits.max_subscriptions_per_connection
            {
                state
                    .router
                    .register_connection_waker(&cur.stream_id, &conn_wake);
                scheduler.add_subscription(cur);
            } else {
                let err = make_conn_envelope(
                    "error",
                    json!({
                        "code": "ZSP_E_SUBSCRIPTION_LIMIT",
                        "class": "rate_limited",
                        "retryable": true,
                        "retry_after_ms": 1000,
                        "message": "Connection subscription cap reached.",
                        "scope": "connection"
                    }),
                );
                scheduler.push_emergency(err);
            }
        }
        while let Ok((sid, paused)) = pause_rx.try_recv() {
            scheduler.set_paused(&sid, paused);
        }
        while let Ok(sid) = detach_rx.try_recv() {
            scheduler.remove_subscription(&sid);
        }
        while let Ok(em) = emergency_rx.try_recv() {
            scheduler.push_emergency(em);
        }

        let items = scheduler.next_turn(&state.router);
        if !items.is_empty() {
            let mut closed_transport = false;
            let mut fed_any = false;
            // Hold TrackedFrame Arcs until flush() completes so last-owner memory accounting
            // accurately covers frames sitting inside the WebSocket write buffer (Opus #7)!
            let mut in_flight_frames: Vec<Arc<TrackedFrame>> = Vec::with_capacity(items.len());
            let mut pending_batch: Vec<Utf8Bytes> = if batch_frames_enabled {
                Vec::with_capacity(items.len().min(max_batch_events))
            } else {
                Vec::new()
            };
            let mut pending_batch_bytes: usize = 0;

            for item in items {
                // Drain any newly arrived emergency control frames immediately (flushing pending data batch first).
                while let Ok(em) = emergency_rx.try_recv() {
                    if !pending_batch.is_empty() {
                        if auth_state.check_write_boundary(&state.revocations).is_err() {
                            closed_transport = true;
                            break;
                        }
                        let payload =
                            encode_coalesced_ws_payload(&mut pending_batch, pending_batch_bytes);
                        pending_batch_bytes = 0;
                        match tokio::time::timeout(
                            send_deadline,
                            ws_tx.feed(Message::Text(payload)),
                        )
                        .await
                        {
                            Ok(Ok(())) => fed_any = true,
                            _ => {
                                closed_transport = true;
                                break;
                            }
                        }
                    }
                    if auth_state.check_write_boundary(&state.revocations).is_err() {
                        closed_transport = true;
                        break;
                    }
                    match tokio::time::timeout(send_deadline, ws_tx.feed(Message::Text(em.into())))
                        .await
                    {
                        Ok(Ok(())) => fed_any = true,
                        _ => {
                            closed_transport = true;
                            break;
                        }
                    }
                }
                if closed_transport {
                    break;
                }
                if auth_state.check_write_boundary(&state.revocations).is_err() {
                    closed_transport = true;
                    break;
                }
                match item {
                    ScheduledItem::DataFrame(frame) => {
                        state.metrics.observe_scheduler_lag_us(
                            frame.enqueued_at.elapsed().as_micros() as u64,
                        );
                        let bytes = frame.wire_json.clone();
                        in_flight_frames.push(frame);
                        let wire_utf8 = match Utf8Bytes::try_from(bytes) {
                            Ok(u) if !u.is_empty() => u,
                            _ => continue,
                        };
                        if batch_frames_enabled {
                            let added_bytes = if pending_batch.is_empty() {
                                2 + wire_utf8.len()
                            } else {
                                1 + wire_utf8.len()
                            };
                            if !pending_batch.is_empty()
                                && (pending_batch.len() >= max_batch_events
                                    || pending_batch_bytes.saturating_add(added_bytes)
                                        > max_batch_bytes)
                            {
                                let payload = encode_coalesced_ws_payload(
                                    &mut pending_batch,
                                    pending_batch_bytes,
                                );
                                pending_batch_bytes = 0;
                                match tokio::time::timeout(
                                    send_deadline,
                                    ws_tx.feed(Message::Text(payload)),
                                )
                                .await
                                {
                                    Ok(Ok(())) => fed_any = true,
                                    _ => {
                                        closed_transport = true;
                                        break;
                                    }
                                }
                                if auth_state.check_write_boundary(&state.revocations).is_err() {
                                    closed_transport = true;
                                    break;
                                }
                            }
                            if wire_utf8.len().saturating_add(2) > max_batch_bytes {
                                match tokio::time::timeout(
                                    send_deadline,
                                    ws_tx.feed(Message::Text(wire_utf8)),
                                )
                                .await
                                {
                                    Ok(Ok(())) => fed_any = true,
                                    _ => {
                                        closed_transport = true;
                                        break;
                                    }
                                }
                            } else {
                                let delta = if pending_batch.is_empty() {
                                    2 + wire_utf8.len()
                                } else {
                                    1 + wire_utf8.len()
                                };
                                pending_batch_bytes = pending_batch_bytes.saturating_add(delta);
                                pending_batch.push(wire_utf8);
                            }
                        } else {
                            match tokio::time::timeout(
                                send_deadline,
                                ws_tx.feed(Message::Text(wire_utf8)),
                            )
                            .await
                            {
                                Ok(Ok(())) => fed_any = true,
                                _ => {
                                    closed_transport = true;
                                    break;
                                }
                            }
                        }
                    }
                    ScheduledItem::EmergencyControl(txt) => {
                        if !pending_batch.is_empty() {
                            let payload = encode_coalesced_ws_payload(
                                &mut pending_batch,
                                pending_batch_bytes,
                            );
                            pending_batch_bytes = 0;
                            match tokio::time::timeout(
                                send_deadline,
                                ws_tx.feed(Message::Text(payload)),
                            )
                            .await
                            {
                                Ok(Ok(())) => fed_any = true,
                                _ => {
                                    closed_transport = true;
                                    break;
                                }
                            }
                            if auth_state.check_write_boundary(&state.revocations).is_err() {
                                closed_transport = true;
                                break;
                            }
                        }
                        if txt.is_empty() {
                            continue;
                        }
                        match tokio::time::timeout(
                            send_deadline,
                            ws_tx.feed(Message::Text(txt.into())),
                        )
                        .await
                        {
                            Ok(Ok(())) => fed_any = true,
                            _ => {
                                closed_transport = true;
                                break;
                            }
                        }
                    }
                    ScheduledItem::StreamGap {
                        stream_id,
                        expected_seq,
                        oldest_available,
                    } => {
                        if !pending_batch.is_empty() {
                            let payload = encode_coalesced_ws_payload(
                                &mut pending_batch,
                                pending_batch_bytes,
                            );
                            pending_batch_bytes = 0;
                            match tokio::time::timeout(
                                send_deadline,
                                ws_tx.feed(Message::Text(payload)),
                            )
                            .await
                            {
                                Ok(Ok(())) => fed_any = true,
                                _ => {
                                    closed_transport = true;
                                    break;
                                }
                            }
                            if auth_state.check_write_boundary(&state.revocations).is_err() {
                                closed_transport = true;
                                break;
                            }
                        }
                        // Emit on `_conn` (epoch=0, seq=0) so it NEVER collides with lost stream seq (Opus #12!)
                        let gap_utf8: Utf8Bytes = make_conn_envelope(
                            "error",
                            json!({
                                "code": "ZSP_E_GAP_UNRECOVERABLE",
                                "class": "gap_unrecoverable",
                                "retryable": false,
                                "message": format!("Slow subscriber lapped on stream '{stream_id}' (expected seq {expected_seq}, oldest {oldest_available})."),
                                "scope": "stream"
                            }),
                        )
                        .into();
                        match tokio::time::timeout(
                            send_deadline,
                            ws_tx.feed(Message::Text(gap_utf8)),
                        )
                        .await
                        {
                            Ok(Ok(())) => fed_any = true,
                            _ => {
                                closed_transport = true;
                                break;
                            }
                        }
                    }
                    ScheduledItem::StreamClosed(_) | ScheduledItem::StreamEpochReset { .. } => {
                        continue
                    }
                }
            }
            if !closed_transport && !pending_batch.is_empty() {
                if auth_state.check_write_boundary(&state.revocations).is_err() {
                    closed_transport = true;
                } else {
                    let payload =
                        encode_coalesced_ws_payload(&mut pending_batch, pending_batch_bytes);
                    match tokio::time::timeout(send_deadline, ws_tx.feed(Message::Text(payload)))
                        .await
                    {
                        Ok(Ok(())) => fed_any = true,
                        _ => closed_transport = true,
                    }
                }
            }
            if !closed_transport && fed_any {
                match tokio::time::timeout(send_deadline, ws_tx.flush()).await {
                    Ok(Ok(())) => {}
                    _ => closed_transport = true,
                }
            }
            drop(in_flight_frames);
            if closed_transport {
                let _ = tokio::time::timeout(
                    Duration::from_millis(100),
                    ws_tx.send(Message::Close(None)),
                )
                .await;
                break;
            }
            tokio::task::yield_now().await;
            continue;
        }

        if reader_task.is_finished() {
            let _ = ws_tx.send(Message::Close(None)).await;
            break;
        }

        tokio::select! {
            _ = conn_wake.notified() => {}
            _ = drain_rx.recv() => {
                let notice = make_conn_envelope(
                    "error",
                    json!({
                        "code": "ZSP_E_SERVER_HANDOVER",
                        "class": "retryable",
                        "retryable": true,
                        "retry_after_ms": 250,
                        "message": "Server draining for graceful handover; reconnect and resume.",
                        "scope": "connection"
                    }),
                );
                let _ = tokio::time::timeout(Duration::from_millis(250), ws_tx.send(Message::Text(notice.into()))).await;
                let _ = tokio::time::timeout(Duration::from_millis(100), ws_tx.send(Message::Close(None))).await;
                break;
            }
            _ = rev_watchdog.tick() => {}
            _ = heartbeat_tick.tick() => {
                let hb = make_conn_envelope("heartbeat", json!({ "server_time_ms": now_unix_ms() }));
                if tokio::time::timeout(send_deadline, ws_tx.send(Message::Text(hb.into()))).await.is_err() {
                    break;
                }
            }
            maybe_em = emergency_rx.recv() => {
                if let Some(em) = maybe_em {
                    scheduler.push_emergency(em);
                }
            }
            maybe_cur = sub_rx.recv() => {
                if let Some(cur) = maybe_cur {
                    if scheduler.subscription_count() < state.config.limits.max_subscriptions_per_connection {
                        state.router.register_connection_waker(&cur.stream_id, &conn_wake);
                        scheduler.add_subscription(cur);
                    } else {
                        let err = make_conn_envelope(
                            "error",
                            json!({
                                "code": "ZSP_E_SUBSCRIPTION_LIMIT",
                                "class": "rate_limited",
                                "retryable": true,
                                "retry_after_ms": 1000,
                                "message": "Connection subscription cap reached.",
                                "scope": "connection"
                            }),
                        );
                        scheduler.push_emergency(err);
                    }
                }
            }
        }
    }

    reader_task.abort();
    // ConnectionSlotGuard drops here, releasing registry entry + global/per-tenant counters atomically!
}

async fn handle_control_command(
    state: &AppState,
    claims: &SessionClaims,
    fence: &RunFence,
    event_type: &str,
    idem_key: &str,
    payload: &Value,
    pause_tx: Option<&mpsc::Sender<(String, bool)>>,
) -> String {
    // Scope enforcement on all mutating control commands (fixes Sonnet B1!)
    if !claims.has_scope("control") && !claims.has_scope("stream:write") {
        return make_conn_envelope(
            "error",
            json!({
                "code": "ZSP_E_CONTROL_FORBIDDEN",
                "class": "policy_blocked",
                "retryable": false,
                "message": "Missing required control scope.",
                "scope": "session"
            }),
        );
    }

    // Step 1: Check idempotency BEFORE executing (never pre-cache an unexecuted preview ack!)
    if !idem_key.is_empty() {
        match state.idempotency.check(
            &claims.tenant_id,
            &claims.session_id,
            idem_key,
            event_type,
            payload,
        ) {
            IdempotencyCheck::Cached(cached) => return cached,
            IdempotencyCheck::Conflict => {
                return make_conn_envelope(
                    "error",
                    json!({
                        "code": "ZSP_E_IDEMPOTENCY_CONFLICT",
                        "class": "policy_blocked",
                        "retryable": false,
                        "message": "Idempotency key reused with a different payload.",
                        "scope": "session"
                    }),
                );
            }
            IdempotencyCheck::CapacityExceeded => {
                return make_conn_envelope(
                    "error",
                    json!({
                        "code": "ZSP_E_IDEMPOTENCY_CAP",
                        "class": "rate_limited",
                        "retryable": true,
                        "retry_after_ms": 1000,
                        "message": "Session idempotency store capacity reached.",
                        "scope": "session"
                    }),
                );
            }
            IdempotencyCheck::Fresh => {}
        }
    }

    // Step 2: Execute command with strict stream ownership verification (fixes B1!)
    let response = match event_type {
        "control.cancel" => {
            let target = payload["target_stream_id"].as_str().unwrap_or("");
            if target.is_empty()
                || !state
                    .router
                    .assert_stream_owner(target, &claims.tenant_id, &claims.session_id)
            {
                make_conn_envelope(
                    "error",
                    json!({
                        "code": "ZSP_E_POLICY_BLOCKED",
                        "class": "policy_blocked",
                        "retryable": false,
                        "message": "Target stream not found or not owned by session.",
                        "scope": "stream"
                    }),
                )
            } else {
                state
                    .metrics
                    .control_cancel_total
                    .fetch_add(1, Ordering::Relaxed);
                let cascade = payload
                    .get("cancel_children")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let (affected, committed_ms) = fence.cancel_stream(target, cascade);
                for sid in affected {
                    if state
                        .router
                        .assert_stream_owner(&sid, &claims.tenant_id, &claims.session_id)
                    {
                        let _ = state.router.publish_payload(
                            &sid,
                            "run.end",
                            json!({ "reason": "cancelled" }),
                            None,
                            None,
                            None,
                        );
                        state.router.close_stream(&sid);
                    }
                }
                make_conn_envelope(
                    "control.ack",
                    json!({
                        "idempotency_key": idem_key,
                        "command_type": "control.cancel",
                        "accepted": true,
                        "fence_committed_ms": committed_ms
                    }),
                )
            }
        }
        "control.abort_all" => {
            state
                .metrics
                .control_abort_all_total
                .fetch_add(1, Ordering::Relaxed);
            let committed_ms = fence.abort_all();
            let owned = state
                .router
                .session_active_streams(&claims.tenant_id, &claims.session_id);
            for sid in owned {
                let _ = state.router.publish_payload(
                    &sid,
                    "run.end",
                    json!({ "reason": "cancelled" }),
                    None,
                    None,
                    None,
                );
                state.router.close_stream(&sid);
            }
            make_conn_envelope(
                "control.ack",
                json!({
                    "idempotency_key": idem_key,
                    "command_type": "control.abort_all",
                    "accepted": true,
                    "fence_committed_ms": committed_ms
                }),
            )
        }
        "control.pause" | "control.resume" => {
            let target = payload["target_stream_id"].as_str().unwrap_or("");
            let Some(ptx) = pause_tx else {
                return make_conn_envelope(
                    "error",
                    json!({
                        "code": "ZSP_E_CONNECTION_REQUIRED",
                        "class": "policy_blocked",
                        "retryable": false,
                        "message": "connection_id is required for control.pause/resume.",
                        "scope": "connection"
                    }),
                );
            };
            if target.is_empty()
                || !state
                    .router
                    .assert_stream_owner(target, &claims.tenant_id, &claims.session_id)
            {
                make_conn_envelope(
                    "error",
                    json!({
                        "code": "ZSP_E_POLICY_BLOCKED",
                        "class": "policy_blocked",
                        "retryable": false,
                        "message": "Target stream not found or not owned by session.",
                        "scope": "stream"
                    }),
                )
            } else {
                let cseq = payload["control_seq"]
                    .as_str()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let accepted = fence.accept_control_seq(target, cseq);
                if accepted {
                    let _ = ptx
                        .send((target.to_string(), event_type == "control.pause"))
                        .await;
                }
                make_conn_envelope(
                    "control.ack",
                    json!({
                        "idempotency_key": idem_key,
                        "command_type": event_type,
                        "accepted": accepted,
                        "fence_committed_ms": now_unix_ms()
                    }),
                )
            }
        }
        "control.steer" => {
            let target = payload["target_stream_id"].as_str().unwrap_or("");
            if !target.is_empty()
                && !state
                    .router
                    .assert_stream_owner(target, &claims.tenant_id, &claims.session_id)
            {
                make_conn_envelope(
                    "error",
                    json!({
                        "code": "ZSP_E_POLICY_BLOCKED",
                        "class": "policy_blocked",
                        "retryable": false,
                        "message": "Target stream not found or not owned by session.",
                        "scope": "stream"
                    }),
                )
            } else {
                make_conn_envelope(
                    "control.ack",
                    json!({
                        "idempotency_key": idem_key,
                        "command_type": "control.steer",
                        "accepted": true,
                        "fence_committed_ms": now_unix_ms()
                    }),
                )
            }
        }
        _ => make_conn_envelope(
            "error",
            json!({
                "code": "ZSP_E_UNSUPPORTED_CONTROL",
                "class": "policy_blocked",
                "retryable": false,
                "message": "Unsupported control event type.",
                "scope": "connection"
            }),
        ),
    };

    // Step 3: Record ACTUAL post-execution response (fixes Opus #16 / Sonnet S2!)
    if !idem_key.is_empty() {
        state.idempotency.record(
            &claims.tenant_id,
            &claims.session_id,
            idem_key,
            event_type,
            payload,
            &response,
        );
    }
    response
}

#[derive(Deserialize)]
struct SseStreamRequest {
    streams: Vec<String>,
    #[serde(default)]
    from_beginning: bool,
}

async fn sse_post_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    // Authenticate BEFORE parsing JSON body (fixes Sonnet S6!)
    let claims = match authenticate_request(&state, &headers, &query, true) {
        Ok(c) => c,
        Err((status, msg)) => return (status, msg).into_response(),
    };
    let req: SseStreamRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => return (StatusCode::BAD_REQUEST, "Invalid JSON request body.").into_response(),
    };
    build_sse_response(state, claims, req.streams, req.from_beginning)
}

async fn sse_get_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let claims = match authenticate_request(&state, &headers, &query, false) {
        Ok(c) => c,
        Err((status, msg)) => return (status, msg).into_response(),
    };
    let streams: Vec<String> = query
        .get("streams")
        .map(|s| {
            s.split(',')
                .filter(|x| !x.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    build_sse_response(state, claims, streams, true)
}

fn build_sse_response(
    state: Arc<AppState>,
    claims: SessionClaims,
    stream_ids: Vec<String>,
    from_beginning: bool,
) -> Response {
    if state.draining.load(Ordering::Acquire) {
        return (StatusCode::SERVICE_UNAVAILABLE, "Server draining").into_response();
    }
    let Some(mut slot_guard) = state.try_acquire_connection_slot(&claims.tenant_id) else {
        return (StatusCode::TOO_MANY_REQUESTS, "Max connections reached").into_response();
    };
    state
        .metrics
        .sse_connections_total
        .fetch_add(1, Ordering::Relaxed);

    let conn_id = generate_random_id("sse", 16);
    let auth_state = ConnectionAuthState::new(conn_id.clone(), 1, claims.clone());
    // Tight bounded SSE channel (32 frames) + send timeout prevents 16 MiB un-accounted queue bloat!
    let (tx, rx) = mpsc::channel::<Result<SseEvent, Infallible>>(32);
    let (emergency_tx, mut emergency_rx) = mpsc::channel::<String>(64);
    let (pause_tx, mut pause_rx) = mpsc::channel::<(String, bool)>(64);
    let (detach_tx, mut detach_rx) = mpsc::channel::<String>(64);

    {
        let mut conns = state.connections.lock().expect("connections");
        conns.insert(
            conn_id.clone(),
            ActiveConnectionHandle {
                auth_state: auth_state.clone(),
                emergency_tx,
                pause_tx,
                detach_tx,
            },
        );
    }
    slot_guard.attach_conn_id(conn_id.clone());

    let pump_state = state.clone();
    let pump_conn = conn_id.clone();
    tokio::spawn(async move {
        let _guard = slot_guard; // Guaranteed atomic cleanup on ANY exit path!
        let mut scheduler = ConnectionScheduler::new(
            pump_state.config.limits.drr_quantum_bytes,
            pump_state.config.limits.drr_max_events_per_turn,
        );
        let conn_wake = Arc::new(Notify::new());
        let mut drain_rx = pump_state.drain_tx.subscribe();
        let send_deadline =
            Duration::from_millis(pump_state.config.limits.per_frame_send_deadline_ms);

        let mut ack_payload = json!({
            "version": 1,
            "codec": "json",
            "accepted_features": ["paginated_resume", "in_band_auth_refresh"],
            "max_frame_bytes": pump_state.config.limits.max_frame_bytes,
            "heartbeat_ms": pump_state.config.limits.heartbeat_ms,
            "auth_refresh_mode": "in_band",
            "connection_id": pump_conn,
            "connection_gen": "1",
            "auth_gen": "1",
            "server_time_ms": now_unix_ms(),
            "resume_supported": !pump_state.config.privacy_disable_replay
        });
        if !pump_state.config.privacy_disable_replay {
            ack_payload["resume_token"] =
                json!(pump_state.mint_initial_resume_token(&claims, &pump_conn));
        }
        let ack = make_conn_envelope("hello.ack", ack_payload);

        let mut frame_idx = 1u64;
        if tokio::time::timeout(
            send_deadline,
            tx.send(Ok(SseEvent::default()
                .event("zsp")
                .id(format!("c_1_{frame_idx}"))
                .data(ack))),
        )
        .await
        .is_err()
        {
            return;
        }

        for sid in stream_ids
            .into_iter()
            .take(pump_state.config.limits.max_subscriptions_per_connection)
        {
            if let Some(cur) = pump_state.router.subscribe(
                &sid,
                &claims.tenant_id,
                &claims.session_id,
                &claims.scopes,
                from_beginning,
            ) {
                pump_state
                    .router
                    .register_connection_waker(&cur.stream_id, &conn_wake);
                scheduler.add_subscription(cur);
            } else {
                let denied = make_conn_envelope(
                    "error",
                    json!({
                        "code": "ZSP_E_POLICY_BLOCKED",
                        "class": "policy_blocked",
                        "retryable": false,
                        "message": "Stream access denied.",
                        "scope": "stream"
                    }),
                );
                scheduler.push_emergency(denied);
            }
        }

        let mut rev_watchdog = tokio::time::interval(Duration::from_millis(100));
        rev_watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        'pump: loop {
            if tx.is_closed() {
                break 'pump;
            }
            if let Err(auth_err) = auth_state.check_write_boundary(&pump_state.revocations) {
                let cls = if auth_err == AuthError::Revoked {
                    "auth_revoked"
                } else {
                    "auth_expired"
                };
                let term = make_conn_envelope(
                    "error",
                    json!({
                        "code": "ZSP_E_AUTH_TERMINATED",
                        "class": cls,
                        "retryable": false,
                        "message": "Authentication expired or revoked.",
                        "scope": "session",
                        "reauth_required": true
                    }),
                );
                let _ = tokio::time::timeout(
                    Duration::from_millis(250),
                    tx.send(Ok(SseEvent::default().event("zsp").data(term))),
                )
                .await;
                break 'pump;
            }
            while let Ok(em) = emergency_rx.try_recv() {
                scheduler.push_emergency(em);
            }
            while let Ok((sid, paused)) = pause_rx.try_recv() {
                scheduler.set_paused(&sid, paused);
            }
            while let Ok(sid) = detach_rx.try_recv() {
                scheduler.remove_subscription(&sid);
            }

            let items = scheduler.next_turn(&pump_state.router);
            if items.is_empty() {
                if scheduler.subscription_count() == 0 {
                    break 'pump;
                }
                tokio::select! {
                    _ = tx.closed() => break 'pump,
                    _ = conn_wake.notified() => {}
                    _ = rev_watchdog.tick() => {}
                    _ = drain_rx.recv() => {
                        let notice = make_conn_envelope(
                            "error",
                            json!({
                                "code": "ZSP_E_SERVER_HANDOVER",
                                "class": "retryable",
                                "retryable": true,
                                "retry_after_ms": 250,
                                "message": "Server draining for graceful handover; reconnect and resume.",
                                "scope": "connection"
                            }),
                        );
                        let _ = tokio::time::timeout(
                            Duration::from_millis(250),
                            tx.send(Ok(SseEvent::default().event("zsp").data(notice))),
                        ).await;
                        break 'pump;
                    }
                    maybe_em = emergency_rx.recv() => {
                        if let Some(em) = maybe_em {
                            scheduler.push_emergency(em);
                        }
                    }
                }
                continue;
            }

            for item in items {
                // Per-frame write-boundary revocation gate (ADR-0004 — fixes Sonnet S6!)
                if auth_state
                    .check_write_boundary(&pump_state.revocations)
                    .is_err()
                {
                    break 'pump;
                }
                let data = match item {
                    ScheduledItem::EmergencyControl(s) => s,
                    ScheduledItem::DataFrame(f) => {
                        std::str::from_utf8(&f.wire_json).unwrap_or("").to_string()
                    }
                    ScheduledItem::StreamClosed(_) | ScheduledItem::StreamEpochReset { .. } => {
                        continue
                    }
                    ScheduledItem::StreamGap {
                        stream_id,
                        expected_seq,
                        oldest_available,
                    } => make_conn_envelope(
                        "error",
                        json!({
                            "code": "ZSP_E_GAP_UNRECOVERABLE",
                            "class": "gap_unrecoverable",
                            "retryable": false,
                            "message": format!("Slow SSE subscriber lapped on '{stream_id}' (expected {expected_seq}, oldest {oldest_available})."),
                            "scope": "stream"
                        }),
                    ),
                };
                if data.is_empty() {
                    continue;
                }
                frame_idx += 1;
                match tokio::time::timeout(
                    send_deadline,
                    tx.send(Ok(SseEvent::default()
                        .event("zsp")
                        .id(format!("c_1_{frame_idx}"))
                        .data(data))),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    _ => break 'pump,
                }
            }
        }
    });

    let sse = Sse::new(ReceiverStream::new(rx)).keep_alive(
        KeepAlive::new().interval(Duration::from_millis(state.config.limits.heartbeat_ms)),
    );

    let mut resp = sse.into_response();
    let h = resp.headers_mut();
    h.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("private, no-store, no-transform"),
    );
    h.insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    resp
}

async fn control_post_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: String,
) -> Response {
    let claims = match authenticate_request(&state, &headers, &query, true) {
        Ok(c) => c,
        Err((status, msg)) => return (status, msg).into_response(),
    };
    let limits = ProtocolLimits {
        max_frame_bytes: state.config.limits.max_frame_bytes,
        ..ProtocolLimits::default()
    };
    let env = match decode_envelope_str(&body, limits) {
        Ok(e) => e,
        Err(_) => {
            return (StatusCode::BAD_REQUEST, "Invalid ZSP control envelope.").into_response()
        }
    };
    if !matches!(
        env.event_type.as_str(),
        "control.cancel"
            | "control.abort_all"
            | "control.pause"
            | "control.resume"
            | "control.steer"
    ) {
        return (StatusCode::BAD_REQUEST, "Expected a control.* event type.").into_response();
    }

    // Verify `(connection_id, connection_gen)` AND strict owner `(tenant_id, session_id)` (fixes B2!)
    let (pause_tx, em_tx) = {
        let conns = state.connections.lock().expect("connections");
        if let Some(cid) = env.payload.get("connection_id").and_then(|v| v.as_str()) {
            let Some(handle) = conns.get(cid) else {
                return (StatusCode::FORBIDDEN, "Connection not owned by caller.").into_response();
            };
            let owner = handle.auth_state.snapshot().claims;
            if owner.tenant_id != claims.tenant_id || owner.session_id != claims.session_id {
                return (StatusCode::FORBIDDEN, "Connection not owned by caller.").into_response();
            }
            let req_gen = env
                .payload
                .get("connection_gen")
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            if req_gen != handle.auth_state.connection_gen {
                return (StatusCode::CONFLICT, "Stale connection_gen.").into_response();
            }
            (
                Some(handle.pause_tx.clone()),
                Some(handle.emergency_tx.clone()),
            )
        } else {
            (None, None)
        }
    };

    let fence = state.fence_for_session(&claims.tenant_id, &claims.session_id);
    let ack = handle_control_command(
        &state,
        &claims,
        &fence,
        &env.event_type,
        env.idempotency_key.as_deref().unwrap_or(""),
        &env.payload,
        pause_tx.as_ref(),
    )
    .await;
    if let Some(tx) = em_tx {
        let _ = tx.try_send(ack.clone());
    }
    (
        StatusCode::OK,
        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        ack,
    )
        .into_response()
}

async fn auth_refresh_post_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: String,
) -> Response {
    let claims = match authenticate_request(&state, &headers, &query, true) {
        Ok(c) => c,
        Err((status, msg)) => return (status, msg).into_response(),
    };
    let env = match decode_envelope_str(&body, ProtocolLimits::default()) {
        Ok(e) if e.event_type == "auth.refresh" => e,
        _ => return (StatusCode::BAD_REQUEST, "Expected valid auth.refresh").into_response(),
    };
    let Some(cid) = env.payload.get("connection_id").and_then(|v| v.as_str()) else {
        return (
            StatusCode::BAD_REQUEST,
            "connection_id required for SSE auth refresh",
        )
            .into_response();
    };
    let handle_auth = {
        let conns = state.connections.lock().expect("connections");
        conns.get(cid).and_then(|h| {
            let owner = h.auth_state.snapshot().claims;
            if owner.tenant_id == claims.tenant_id && owner.session_id == claims.session_id {
                Some((h.auth_state.clone(), h.detach_tx.clone()))
            } else {
                None
            }
        })
    };
    let Some((conn_auth, detach_tx)) = handle_auth else {
        return (StatusCode::FORBIDDEN, "Connection not owned by caller.").into_response();
    };
    let expected_gen = env.payload["expected_auth_gen"]
        .as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let new_tok = env.payload["token"].as_str().unwrap_or("");
    let snap = conn_auth.snapshot();
    match conn_auth.commit_refresh(&state.auth, new_tok, expected_gen) {
        Ok(outcome) => {
            state
                .metrics
                .auth_refresh_ok
                .fetch_add(1, Ordering::Relaxed);
            for sid in state.router.streams_missing_scope(
                &snap.claims.tenant_id,
                &snap.claims.session_id,
                &outcome.new_scopes,
            ) {
                let _ = detach_tx.send(sid).await;
            }
            let ack = make_conn_envelope(
                "auth.ack",
                json!({
                    "auth_gen": outcome.new_auth_gen.to_string(),
                    "expires_at_ms": outcome.new_expires_at_ms
                }),
            );
            (
                StatusCode::OK,
                [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
                ack,
            )
                .into_response()
        }
        Err(_) => {
            state
                .metrics
                .auth_refresh_fail
                .fetch_add(1, Ordering::Relaxed);
            (StatusCode::UNAUTHORIZED, "Authentication refresh failed.").into_response()
        }
    }
}

#[derive(Deserialize)]
pub struct SyntheticStartReq {
    pub stream_prefix: String,
    pub streams: usize,
    pub events_per_stream: usize,
    #[serde(default = "default_rate")]
    pub events_per_sec_per_stream: u64,
    #[serde(default = "default_payload_bytes")]
    pub payload_bytes: usize,
    #[serde(default)]
    pub fault_mode: Option<String>,
}

fn default_rate() -> u64 {
    20
}
fn default_payload_bytes() -> usize {
    64
}

#[derive(Serialize)]
struct SyntheticStartResp {
    stream_ids: Vec<String>,
}

/// Deterministic local synthetic provider (Master Plan §0 & §4.1: zero paid inference!).
/// Strictly opt-in (`enable_synthetic_routes = true`) — NOT mounted in production by default!
async fn synthetic_start_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let claims = match authenticate_request(&state, &headers, &query, false) {
        Ok(c) => c,
        Err((status, msg)) => return (status, msg).into_response(),
    };
    if !claims.has_scope("control") && !claims.has_scope("stream:write") {
        return (StatusCode::FORBIDDEN, "Missing control/stream:write scope.").into_response();
    }
    let req: SyntheticStartReq = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => {
            return (StatusCode::BAD_REQUEST, "Invalid synthetic request JSON.").into_response()
        }
    };
    if req.streams == 0 {
        return (StatusCode::BAD_REQUEST, "streams must be >= 1").into_response();
    }

    let existing_active = state
        .router
        .session_active_stream_count(&claims.tenant_id, &claims.session_id);
    let remaining = state
        .config
        .limits
        .max_streams_per_session
        .saturating_sub(existing_active);
    let count = req.streams.min(remaining);
    if count == 0 {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "Session active stream limit reached.",
        )
            .into_response();
    }

    let mut stream_ids = Vec::with_capacity(count);
    let fence = state.fence_for_session(&claims.tenant_id, &claims.session_id);

    for i in 0..count {
        let sid = format!("{}_{i}", req.stream_prefix);
        if state
            .router
            .open_stream(StreamMeta {
                stream_id: sid.clone(),
                run_id: format!("r_{}_{i}", req.stream_prefix),
                root_run_id: Some(format!("root_{}", req.stream_prefix)),
                parent_stream_id: if i > 0 {
                    Some(format!("{}_0", req.stream_prefix))
                } else {
                    None
                },
                tenant_id: claims.tenant_id.clone(),
                session_id: claims.session_id.clone(),
                required_scope: "stream:read".into(),
                depth: if i == 0 { 0 } else { 1 },
            })
            .is_ok()
        {
            if i > 0 {
                let _ = fence.register_child(&format!("{}_0", req.stream_prefix), &sid);
            }
            stream_ids.push(sid);
        }
    }
    if stream_ids.is_empty() {
        return (StatusCode::CONFLICT, "Could not open requested streams.").into_response();
    }

    let router = state.router.clone();
    let metrics = state.metrics.clone();
    let budgets = state.config.budgets.clone();
    let ids_clone = stream_ids.clone();
    let evs = req.events_per_stream.min(100_000);
    let rate = req.events_per_sec_per_stream.clamp(1, 5_000);
    let pbytes = req.payload_bytes.clamp(8, 16_384);
    let fault_mode = req.fault_mode.clone().unwrap_or_else(|| "normal".into());

    tokio::spawn(async move {
        let base_chunk: String =
            "The quick brown fox jumps over the lazy dog across deterministic ZSP streams. "
                .chars()
                .cycle()
                .take(pbytes)
                .collect();

        if fault_mode == "stall" {
            let sid = &ids_clone[0];
            tokio::time::sleep(Duration::from_millis(80)).await;
            metrics
                .stalled_upstream_total
                .fetch_add(1, Ordering::Relaxed);
            let _ = router.publish_payload(
                sid,
                "error",
                json!({
                    "code": "ZSP_E_STALLED_UPSTREAM",
                    "class": "stalled_upstream",
                    "retryable": true,
                    "message": "Synthetic upstream stalled without emitting tokens.",
                    "scope": "stream"
                }),
                None,
                None,
                None,
            );
            router.close_stream(sid);
            return;
        }

        if fault_mode == "budget_exceed" {
            let sid = &ids_clone[0];
            let mut guard = LiveBudgetGuard::new(zse_core::config::BudgetConfig {
                max_output_bytes: 256,
                ..budgets
            });
            for _ in 0..20 {
                if guard.record_text(&base_chunk) != BudgetVerdict::Ok {
                    metrics
                        .budget_exhausted_total
                        .fetch_add(1, Ordering::Relaxed);
                    let _ = router.publish_payload(
                        sid,
                        "usage.update",
                        json!({
                            "kind": "final",
                            "input_tokens": 100,
                            "output_tokens": guard.estimated_tokens()
                        }),
                        None,
                        None,
                        None,
                    );
                    let _ = router.publish_payload(
                        sid,
                        "error",
                        json!({
                            "code": "ZSP_E_BUDGET_EXHAUSTED",
                            "class": "budget_exhausted",
                            "retryable": false,
                            "message": "Output byte budget exceeded.",
                            "scope": "stream"
                        }),
                        None,
                        None,
                        None,
                    );
                    router.close_stream(sid);
                    return;
                }
                let _ = router.publish_payload(
                    sid,
                    "text.delta",
                    json!({ "message_id": "m_1", "text": &base_chunk }),
                    Some("m_1".into()),
                    None,
                    None,
                );
            }
            return;
        }

        if fault_mode == "think_tags" {
            let sid = &ids_clone[0];
            let mut tp = StreamingThinkParser::new();
            for piece in ["<thi", "nk>analyzing", " bounds</th", "ink>final answer"] {
                for seg in tp.push(piece) {
                    match seg {
                        ThinkSegment::Reasoning(r) => {
                            let _ = router.publish_payload(
                                sid,
                                "reasoning.summary.delta",
                                json!({ "message_id": "m_1", "text": r, "source": "opt_in_tag" }),
                                Some("m_1".into()),
                                None,
                                None,
                            );
                        }
                        ThinkSegment::Text(t) => {
                            let _ = router.publish_payload(
                                sid,
                                "text.delta",
                                json!({ "message_id": "m_1", "text": t }),
                                Some("m_1".into()),
                                None,
                                None,
                            );
                        }
                    }
                }
            }
            if let Some(last) = tp.finish() {
                match last {
                    ThinkSegment::Reasoning(r) => {
                        let _ = router.publish_payload(
                            sid,
                            "reasoning.summary.delta",
                            json!({ "message_id": "m_1", "text": r, "source": "opt_in_tag" }),
                            Some("m_1".into()),
                            None,
                            None,
                        );
                    }
                    ThinkSegment::Text(t) => {
                        let _ = router.publish_payload(
                            sid,
                            "text.delta",
                            json!({ "message_id": "m_1", "text": t }),
                            Some("m_1".into()),
                            None,
                            None,
                        );
                    }
                }
            }
            let _ = router.publish_payload(
                sid,
                "run.end",
                json!({ "reason": "completed" }),
                None,
                None,
                None,
            );
            router.close_stream(sid);
            return;
        }

        if fault_mode == "pty_flood" {
            let sid = &ids_clone[0];
            let mut pty = PtyCoalescer::new(4096);
            for pct in 0..=100 {
                let _ = pty.push(&format!("Building crate {pct}%\r"));
            }
            while let Some((data, coalesced)) = pty.flush() {
                let _ = router.publish_payload(
                    sid,
                    "terminal.delta",
                    json!({ "channel": "stdout", "data": data, "coalesced": coalesced }),
                    None,
                    None,
                    None,
                );
            }
            let _ = router.publish_payload(
                sid,
                "terminal.exit",
                json!({ "exit_code": 0 }),
                None,
                None,
                None,
            );
            router.close_stream(sid);
            return;
        }

        let interval_us = (1_000_000u64 / rate).max(200);
        let mut ticker = tokio::time::interval(Duration::from_micros(interval_us));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);

        for seq_idx in 1..=evs {
            ticker.tick().await;
            for sid in &ids_clone {
                if fence.is_stream_cancelled(sid) {
                    continue;
                }
                let text = format!("[{seq_idx:04}] {base_chunk}");
                let _ = router.publish_payload(
                    sid,
                    "text.delta",
                    json!({ "message_id": "m_1", "text": text }),
                    Some("m_1".into()),
                    None,
                    None,
                );
            }
        }
        for sid in &ids_clone {
            if !fence.is_stream_cancelled(sid) {
                let _ = router.publish_payload(
                    sid,
                    "usage.update",
                    json!({
                        "kind": "final",
                        "input_tokens": 64,
                        "output_tokens": (evs as u64) * 16
                    }),
                    None,
                    None,
                    None,
                );
                let _ = router.publish_payload(
                    sid,
                    "run.end",
                    json!({ "reason": "completed" }),
                    None,
                    None,
                    None,
                );
                router.close_stream(sid);
            }
        }
    });

    Json(SyntheticStartResp { stream_ids }).into_response()
}

async fn compat_ag_ui_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err((status, msg)) = authenticate_request(&state, &headers, &query, false) {
        return (status, msg).into_response();
    }
    let mut body = String::new();
    for (ty, p) in [
        (
            "run.start",
            json!({ "stream_id": "s_compat", "run_id": "r_compat" }),
        ),
        (
            "text.delta",
            json!({ "message_id": "m_1", "text": "Hello via AG-UI bridge" }),
        ),
        (
            "run.end",
            json!({ "stream_id": "s_compat", "run_id": "r_compat", "reason": "completed" }),
        ),
    ] {
        if let Some(chunk) = to_ag_ui_sse(ty, &p) {
            body.push_str(&chunk);
        }
    }
    (
        StatusCode::OK,
        [
            (
                CONTENT_TYPE,
                HeaderValue::from_static("text/event-stream; charset=utf-8"),
            ),
            (
                CACHE_CONTROL,
                HeaderValue::from_static("private, no-store, no-transform"),
            ),
            (
                HeaderName::from_static("x-accel-buffering"),
                HeaderValue::from_static("no"),
            ),
        ],
        body,
    )
        .into_response()
}

async fn compat_vercel_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err((status, msg)) = authenticate_request(&state, &headers, &query, false) {
        return (status, msg).into_response();
    }
    let mut body = String::new();
    for (ty, p) in [
        ("run.start", json!({})),
        ("message.start", json!({ "message_id": "m_1" })),
        (
            "text.delta",
            json!({ "message_id": "m_1", "text": "Hello via Vercel UI v1 bridge" }),
        ),
        ("message.end", json!({ "message_id": "m_1" })),
        ("run.end", json!({ "reason": "completed" })),
    ] {
        if let Some(chunk) = to_vercel_ui_sse(ty, &p) {
            body.push_str(&chunk);
        }
    }
    (
        StatusCode::OK,
        [
            (
                CONTENT_TYPE,
                HeaderValue::from_static("text/event-stream; charset=utf-8"),
            ),
            (
                CACHE_CONTROL,
                HeaderValue::from_static("private, no-store, no-transform"),
            ),
            (
                HeaderName::from_static("x-accel-buffering"),
                HeaderValue::from_static("no"),
            ),
            (
                HeaderName::from_static("x-vercel-ai-ui-message-stream"),
                HeaderValue::from_static("v1"),
            ),
        ],
        body,
    )
        .into_response()
}
