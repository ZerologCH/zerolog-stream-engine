use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::Request;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::json;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use zerolog_stream_protocol::{decode_envelope_str, ProtocolLimits, SseFrameDecoder};
use zse_core::auth::{now_unix_ms, SessionClaims};
use zse_core::config::EngineConfig;
use zse_core::fence::PendingInteraction;
use zse_core::log_router::StreamMeta;
use zse_server::{build_router, AppState};

async fn spawn_server() -> (String, Arc<AppState>) {
    let cfg = EngineConfig {
        allowed_origins: vec!["https://app.example.test".into()],
        ..EngineConfig::default()
    };
    let state = AppState::new(cfg, b"integration-test-signing-secret-32".to_vec());
    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("127.0.0.1:{}", addr.port()), state)
}

#[tokio::test]
async fn http_security_headers_query_token_rejection_origin_csrf_and_readyz_drain() {
    let (host, state) = spawn_server().await;
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();

    // 1. /healthz and /readyz return 200 initially
    let resp = client
        .get(format!("http://{host}/readyz").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // 2. Query-string token MUST be rejected with 400 (Threat T-03)
    let resp = client
        .get(
            format!("http://{host}/v1/stream?token=secret123")
                .parse()
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // 3. Disallowed Origin MUST be rejected with 403 (CSWSH / CSRF T-13)
    let claims = SessionClaims {
        tenant_id: "t_1".into(),
        subject_id: "u_1".into(),
        session_id: "sess_http".into(),
        scopes: vec!["stream:read".into()],
        jti: "jti_h1".into(),
        exp_ms: now_unix_ms() + 60_000,
    };
    let tok = state.auth.mint_session_token(&claims);
    let bad_origin = Request::builder()
        .method("POST")
        .uri(format!("http://{host}/v1/control"))
        .header("Authorization", format!("Bearer {tok}"))
        .header("Origin", "https://evil.example")
        .header("X-ZSP-Client", "1")
        .body(Full::new(Bytes::from("{}")))
        .unwrap();
    assert_eq!(client.request(bad_origin).await.unwrap().status(), 403);

    // 4. Allowed Origin WITHOUT X-ZSP-Client CSRF header rejected with 403
    let missing_csrf = Request::builder()
        .method("POST")
        .uri(format!("http://{host}/v1/control"))
        .header("Authorization", format!("Bearer {tok}"))
        .header("Origin", "https://app.example.test")
        .body(Full::new(Bytes::from("{}")))
        .unwrap();
    assert_eq!(client.request(missing_csrf).await.unwrap().status(), 403);

    // 5. SSE unbuffered + private no-store headers + valid ZSP frames
    state
        .router
        .open_stream(StreamMeta {
            stream_id: "s_sse_1".into(),
            run_id: "r_sse_1".into(),
            root_run_id: None,
            parent_stream_id: None,
            tenant_id: "t_1".into(),
            session_id: "sess_http".into(),
            required_scope: "stream:read".into(),
            depth: 0,
        })
        .unwrap();
    state
        .router
        .publish_payload(
            "s_sse_1",
            "text.delta",
            json!({ "message_id": "m_1", "text": "SSE canary text" }),
            None,
            None,
            None,
        )
        .unwrap();
    state.router.close_stream("s_sse_1");

    let sse_req = Request::builder()
        .method("GET")
        .uri(format!("http://{host}/v1/stream?streams=s_sse_1"))
        .header("Authorization", format!("Bearer {tok}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let sse_resp = client.request(sse_req).await.unwrap();
    assert_eq!(sse_resp.status(), 200);
    assert_eq!(sse_resp.headers().get("x-accel-buffering").unwrap(), "no");
    assert_eq!(
        sse_resp.headers().get("cache-control").unwrap(),
        "private, no-store, no-transform"
    );
    let sse_bytes = sse_resp.into_body().collect().await.unwrap().to_bytes();
    let mut dec = SseFrameDecoder::new(ProtocolLimits::default());
    let events = dec.push(&sse_bytes).unwrap();
    assert!(events.iter().any(|e| e.envelope.event_type == "hello.ack"));
    assert!(events.iter().any(|e| e.envelope.event_type == "text.delta"));

    // 6. Prometheus /metrics must contain zero payload canary text (Threat T-11/T-21)
    let m_resp = client
        .get(format!("http://{host}/metrics").parse().unwrap())
        .await
        .unwrap();
    let m_text = String::from_utf8(
        m_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(m_text.contains("zse_active_streams"));
    assert!(!m_text.contains("SSE canary text"));
    assert!(!m_text.contains("s_sse_1"));

    // 7. AG-UI & Vercel compat bridges respond cleanly
    let ag = client
        .get(format!("http://{host}/v1/compat/ag-ui").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(ag.status(), 200);
    let vc = client
        .get(format!("http://{host}/v1/compat/vercel").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(vc.status(), 200);
    assert_eq!(
        vc.headers().get("x-vercel-ai-ui-message-stream").unwrap(),
        "v1"
    );

    // 8. Graceful drain flips /readyz to 503 immediately
    state.start_drain();
    let drain_resp = client
        .get(format!("http://{host}/readyz").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(drain_resp.status(), 503);
}

#[tokio::test]
async fn ws_auth_revocation_hitl_scope_enforcement_and_idempotency_conflict() {
    let (host, state) = spawn_server().await;
    let now = now_unix_ms();

    // Observer token WITHOUT `interaction:respond` scope (Threat T-15)
    let obs_claims = SessionClaims {
        tenant_id: "t_ws".into(),
        subject_id: "u_obs".into(),
        session_id: "sess_ws".into(),
        scopes: vec!["stream:read".into()],
        jti: "jti_obs".into(),
        exp_ms: now + 60_000,
    };
    let tok = state.auth.mint_session_token(&obs_claims);

    state
        .router
        .open_stream(StreamMeta {
            stream_id: "s_ws_1".into(),
            run_id: "r_ws_1".into(),
            root_run_id: None,
            parent_stream_id: None,
            tenant_id: "t_ws".into(),
            session_id: "sess_ws".into(),
            required_scope: "stream:read".into(),
            depth: 0,
        })
        .unwrap();
    let fence = state.fence_for_session("sess_ws");
    fence.register_hitl(PendingInteraction {
        interaction_id: "int_1".into(),
        interaction_nonce: "nonce_1".into(),
        stream_id: "s_ws_1".into(),
        tool_name: Some("shell".into()),
        args_canonical: Some("{}".into()),
        args_sha256: Some(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
        ),
        expires_at_ms: now + 60_000,
        timeout_action: "deny".into(),
    });

    let mut req = format!("ws://{host}/v1/ws").into_client_request().unwrap();
    req.headers_mut()
        .insert("Authorization", format!("Bearer {tok}").parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();

    // Handshake
    ws.send(WsMsg::Text(
        json!({
            "v": 1, "stream_id": "_conn", "run_id": "_conn", "epoch": "0", "seq": "0",
            "type": "hello",
            "payload": { "versions": [1], "codecs": ["json"], "required_features": [], "optional_features": [] }
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    let ack = decode_envelope_str(
        ws.next().await.unwrap().unwrap().to_text().unwrap(),
        ProtocolLimits::default(),
    )
    .unwrap();
    assert_eq!(ack.event_type, "hello.ack");

    // 1. Read-only observer tries to approve HITL -> rejected with policy_blocked!
    ws.send(WsMsg::Text(
        json!({
            "v": 1, "stream_id": "s_ws_1", "run_id": "r_ws_1", "epoch": "1", "seq": "0",
            "type": "interaction.response", "idempotency_key": "idem_obs_1",
            "payload": {
                "interaction_id": "int_1", "interaction_nonce": "nonce_1",
                "decision": "approve",
                "args_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            }
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    let denied = decode_envelope_str(
        ws.next().await.unwrap().unwrap().to_text().unwrap(),
        ProtocolLimits::default(),
    )
    .unwrap();
    assert_eq!(denied.event_type, "error");
    assert_eq!(denied.payload["class"], "policy_blocked");

    // 2. Idempotency conflict: reuse same key with mutated control payload -> policy_blocked
    ws.send(WsMsg::Text(
        json!({
            "v": 1, "stream_id": "_conn", "run_id": "_conn", "epoch": "0", "seq": "0",
            "type": "control.steer", "idempotency_key": "idem_dup_key",
            "payload": { "target_stream_id": "s_ws_1", "instruction": "first" }
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    let ack1 = decode_envelope_str(
        ws.next().await.unwrap().unwrap().to_text().unwrap(),
        ProtocolLimits::default(),
    )
    .unwrap();
    assert_eq!(ack1.event_type, "control.ack");

    ws.send(WsMsg::Text(
        json!({
            "v": 1, "stream_id": "_conn", "run_id": "_conn", "epoch": "0", "seq": "0",
            "type": "control.steer", "idempotency_key": "idem_dup_key",
            "payload": { "target_stream_id": "s_ws_1", "instruction": "MUTATED" }
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    let conflict = decode_envelope_str(
        ws.next().await.unwrap().unwrap().to_text().unwrap(),
        ProtocolLimits::default(),
    )
    .unwrap();
    assert_eq!(conflict.event_type, "error");
    assert_eq!(conflict.payload["code"], "ZSP_E_IDEMPOTENCY_CONFLICT");

    // 3. Force-revoke session mid-connection -> deterministic `auth_revoked` + run fence aborted!
    state.revocations.revoke_session("sess_ws");
    let revoked = decode_envelope_str(
        ws.next().await.unwrap().unwrap().to_text().unwrap(),
        ProtocolLimits::default(),
    )
    .unwrap();
    assert_eq!(revoked.event_type, "error");
    assert_eq!(revoked.payload["class"], "auth_revoked");
    assert_eq!(revoked.payload["reauth_required"], true);
    assert!(fence.is_stream_cancelled("s_ws_1"));
}
