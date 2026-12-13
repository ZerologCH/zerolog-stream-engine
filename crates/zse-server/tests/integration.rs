use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::Request;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::json;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use zerolog_stream_protocol::{
    decode_envelope_str, decode_frame_or_batch_str, ProtocolLimits, SseFrameDecoder,
};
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

    // 2. /v1/synthetic/start MUST be 404 by default (opt-in only, fixes B3!)
    let synth_req = Request::builder()
        .method("POST")
        .uri(format!("http://{host}/v1/synthetic/start"))
        .body(Full::new(Bytes::from("{}")))
        .unwrap();
    assert_eq!(client.request(synth_req).await.unwrap().status(), 404);

    // 3. Query-string token MUST be rejected with 400 (Threat T-03)
    let resp = client
        .get(
            format!("http://{host}/v1/stream?token=secret123")
                .parse()
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // 4. Disallowed Origin MUST be rejected with 403 (CSWSH / CSRF T-13)
    let claims = SessionClaims {
        tenant_id: "t_1".into(),
        subject_id: "u_1".into(),
        session_id: "sess_http".into(),
        scopes: vec!["stream:read".into(), "control".into()],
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

    // 5. Allowed Origin WITHOUT X-ZSP-Client CSRF header rejected with 403
    let missing_csrf = Request::builder()
        .method("POST")
        .uri(format!("http://{host}/v1/control"))
        .header("Authorization", format!("Bearer {tok}"))
        .header("Origin", "https://app.example.test")
        .body(Full::new(Bytes::from("{}")))
        .unwrap();
    assert_eq!(client.request(missing_csrf).await.unwrap().status(), 403);

    // 6. SSE unbuffered + private no-store headers + valid ZSP frames + clean slot release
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

    // Verify SSE disconnect releases active_clients cleanly (fixes Sonnet B6!)
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(state.metrics.active_clients.load(Ordering::Relaxed), 0);

    // 7. Prometheus /metrics must contain zero payload canary text (Threat T-11/T-21)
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

    // 8. Authenticated AG-UI & Vercel compat bridges respond cleanly (unauthenticated rejected!)
    let ag_unauth = client
        .get(format!("http://{host}/v1/compat/ag-ui").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(ag_unauth.status(), 401);

    let ag_req = Request::builder()
        .method("GET")
        .uri(format!("http://{host}/v1/compat/ag-ui"))
        .header("Authorization", format!("Bearer {tok}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(client.request(ag_req).await.unwrap().status(), 200);

    let vc_req = Request::builder()
        .method("GET")
        .uri(format!("http://{host}/v1/compat/vercel"))
        .header("Authorization", format!("Bearer {tok}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let vc = client.request(vc_req).await.unwrap();
    assert_eq!(vc.status(), 200);
    assert_eq!(
        vc.headers().get("x-vercel-ai-ui-message-stream").unwrap(),
        "v1"
    );

    // 9. Graceful drain flips /readyz to 503 immediately
    state.start_drain();
    let drain_resp = client
        .get(format!("http://{host}/readyz").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(drain_resp.status(), 503);
}

#[tokio::test]
async fn ws_auth_revocation_cross_tenant_isolation_resume_and_idempotency() {
    let (host, state) = spawn_server().await;
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let now = now_unix_ms();

    // Victim stream owned by tenant A (`t_ws`, `sess_ws`) with `control` scope (no `interaction:respond`)
    let claims_a = SessionClaims {
        tenant_id: "t_ws".into(),
        subject_id: "u_a".into(),
        session_id: "sess_ws".into(),
        scopes: vec!["stream:read".into(), "control".into()],
        jti: "jti_a".into(),
        exp_ms: now + 60_000,
    };
    let tok_a = state.auth.mint_session_token(&claims_a);

    // Attacker token from tenant B WITH `control` scope (tests B1 & B2!)
    let claims_b = SessionClaims {
        tenant_id: "t_evil".into(),
        subject_id: "u_evil".into(),
        session_id: "sess_evil".into(),
        scopes: vec!["stream:read".into(), "control".into()],
        jti: "jti_evil".into(),
        exp_ms: now + 60_000,
    };
    let tok_b = state.auth.mint_session_token(&claims_b);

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
    for i in 1..=3 {
        state
            .router
            .publish_payload(
                "s_ws_1",
                "text.delta",
                json!({ "message_id": "m_1", "text": format!("msg_{i}") }),
                None,
                None,
                None,
            )
            .unwrap();
    }

    let fence_a = state.fence_for_session("t_ws", "sess_ws");
    fence_a.register_hitl(PendingInteraction {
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
        .insert("Authorization", format!("Bearer {tok_a}").parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();

    // Handshake -> hello.ack now includes initial signed resume_token AND random conn_id!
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
    let conn_id_a = ack.payload["connection_id"].as_str().unwrap().to_string();
    assert!(conn_id_a.starts_with("conn_") && conn_id_a.len() >= 30);
    let initial_rt = ack.payload["resume_token"].as_str().unwrap().to_string();

    // B1 test: Attacker B attempts POST /v1/control control.cancel on Victim A's stream -> policy_blocked & stream stays open!
    let evil_cancel = Request::builder()
        .method("POST")
        .uri(format!("http://{host}/v1/control"))
        .header("Authorization", format!("Bearer {tok_b}"))
        .body(Full::new(Bytes::from(
            json!({
                "v": 1, "stream_id": "_conn", "run_id": "_conn", "epoch": "0", "seq": "0",
                "type": "control.cancel", "idempotency_key": "evil_cancel_1",
                "payload": { "target_stream_id": "s_ws_1", "cancel_children": true }
            })
            .to_string(),
        )))
        .unwrap();
    let evil_cancel_resp = client.request(evil_cancel).await.unwrap();
    let evil_cancel_body = String::from_utf8(
        evil_cancel_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(evil_cancel_body.contains("policy_blocked"));
    assert!(!fence_a.is_stream_cancelled("s_ws_1"));

    // B2 test: Attacker B attempts POST /v1/control control.pause targeting Victim A's connection_id -> 403 Forbidden!
    let evil_pause = Request::builder()
        .method("POST")
        .uri(format!("http://{host}/v1/control"))
        .header("Authorization", format!("Bearer {tok_b}"))
        .body(Full::new(Bytes::from(
            json!({
                "v": 1, "stream_id": "_conn", "run_id": "_conn", "epoch": "0", "seq": "0",
                "type": "control.pause", "idempotency_key": "evil_pause_1",
                "payload": {
                    "connection_id": conn_id_a, "connection_gen": "1",
                    "target_stream_id": "s_ws_1", "control_seq": "1"
                }
            })
            .to_string(),
        )))
        .unwrap();
    assert_eq!(client.request(evil_pause).await.unwrap().status(), 403);

    // S3 test: Real resume.request with initial hello.ack resume_token replays seq 2..3 + idempotent retry works!
    let resume_frame = json!({
        "v": 1, "stream_id": "_conn", "run_id": "_conn", "epoch": "0", "seq": "0",
        "type": "resume.request", "idempotency_key": "idem_resume_1",
        "payload": {
            "page_index": 0, "total_pages": 1,
            "resume_token": initial_rt,
            "cursors": [{ "stream_id": "s_ws_1", "epoch": "1", "last_seq": "1" }]
        }
    });
    ws.send(WsMsg::Text(resume_frame.to_string().into()))
        .await
        .unwrap();
    let mut saw_resume_res = false;
    let mut replayed_seqs = Vec::new();
    for _ in 0..4 {
        let msg = decode_envelope_str(
            ws.next().await.unwrap().unwrap().to_text().unwrap(),
            ProtocolLimits::default(),
        )
        .unwrap();
        if msg.event_type == "resume.result" {
            assert_eq!(msg.payload["results"][0]["status"], "replayed");
            assert!(msg.payload["next_resume_token"].as_str().is_some());
            saw_resume_res = true;
        } else if msg.event_type == "text.delta" {
            replayed_seqs.push(msg.seq.0);
        }
        if saw_resume_res && replayed_seqs.len() == 2 {
            break;
        }
    }
    assert!(saw_resume_res);
    assert_eq!(replayed_seqs, vec![2, 3]);

    // 1. User A WITHOUT `interaction:respond` scope tries to approve HITL -> policy_blocked!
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
    assert!(fence_a.is_stream_cancelled("s_ws_1"));
}

#[test]
fn slow_reader_on_evicted_closed_stream_gets_gap_unrecoverable() {
    use zse_core::accounting::MemoryAccounting;
    use zse_core::config::RuntimeLimits;
    use zse_core::log_router::{PollFrame, StreamRouter};

    let limits = RuntimeLimits {
        per_tenant_log_bytes: 64 * 1024,
        global_log_bytes: 256 * 1024,
        per_stream_log_bytes: 64 * 1024,
        ..RuntimeLimits::default()
    };
    let acc = MemoryAccounting::new();
    let router = StreamRouter::new(acc, limits, false);

    router
        .open_stream(StreamMeta {
            stream_id: "s_done".into(),
            run_id: "r_1".into(),
            root_run_id: None,
            parent_stream_id: None,
            tenant_id: "t_a".into(),
            session_id: "sess_1".into(),
            required_scope: "stream".into(),
            depth: 0,
        })
        .unwrap();
    let scopes = vec!["stream".to_string()];
    let mut slow = router
        .subscribe("s_done", "t_a", "sess_1", &scopes, true)
        .unwrap();
    let mut fast = router
        .subscribe("s_done", "t_a", "sess_1", &scopes, true)
        .unwrap();
    for i in 0..5 {
        router
            .publish_payload(
                "s_done",
                "text.delta",
                json!({"message_id": "m1", "text": format!("msg-{i}")}),
                None,
                None,
                None,
            )
            .unwrap();
    }
    router.close_stream("s_done");

    // Fast reader consumes all 5 frames before eviction
    for _ in 0..5 {
        assert!(matches!(router.poll_next(&mut fast), PollFrame::Frame(_)));
    }

    // Flood a second stream on the same tenant to force closed-stream eviction to 0 frames
    router
        .open_stream(StreamMeta {
            stream_id: "s_hot".into(),
            run_id: "r_2".into(),
            root_run_id: None,
            parent_stream_id: None,
            tenant_id: "t_a".into(),
            session_id: "sess_1".into(),
            required_scope: "stream".into(),
            depth: 0,
        })
        .unwrap();
    let pad = "x".repeat(400);
    for _ in 0..400 {
        router
            .publish_payload(
                "s_hot",
                "text.delta",
                json!({"message_id": "m2", "text": pad}),
                None,
                None,
                None,
            )
            .unwrap();
    }

    // Fast reader caught up -> sees clean Closed
    assert!(matches!(router.poll_next(&mut fast), PollFrame::Closed));
    // Slow reader missed evicted frames -> MUST get GapUnrecoverable (B1 regression)
    assert!(matches!(
        router.poll_next(&mut slow),
        PollFrame::GapUnrecoverable {
            expected_seq: 1,
            oldest_available: 6
        }
    ));
}

#[test]
fn fence_pruning_preserves_live_children_and_control_seq() {
    use zse_core::fence::RunFence;

    let fence = RunFence::new();
    assert!(fence.register_child("p_live", "c_live"));
    assert!(fence.accept_control_seq("p_live", 5));

    // Register 50 dead/closed parents + control_seqs exceeding max_entries=16
    for i in 0..50 {
        let p = format!("p_dead_{i}");
        let c = format!("c_dead_{i}");
        assert!(fence.register_child(&p, &c));
        assert!(fence.accept_control_seq(&p, 1));
        fence.mark_stream_closed(&p);
        fence.mark_stream_closed(&c);
    }

    // Prune with liveness (or bounded pruning using closed_streams): live parent & control_seq MUST survive!
    fence.prune_with_liveness(16, |sid| sid == "p_live" || sid == "c_live");

    // Stale control_seq=3 MUST still be rejected
    assert!(!fence.accept_control_seq("p_live", 3));
    assert!(fence.accept_control_seq("p_live", 6));

    // Cancel cascade MUST still hit both p_live and c_live
    let (affected, _) = fence.cancel_stream("p_live", true);
    assert!(affected.contains(&"p_live".to_string()));
    assert!(affected.contains(&"c_live".to_string()));

    // Regression: dead/closed parent with live child & grandchild MUST keep its link so cancel cascades!
    assert!(fence.register_child("p_closed", "mid_closed"));
    assert!(fence.register_child("mid_closed", "c_still_live"));
    fence.prune_with_liveness(8_192, |sid| sid == "c_still_live");
    let (cascade, _) = fence.cancel_stream("p_closed", true);
    assert!(cascade.contains(&"p_closed".to_string()));
    assert!(cascade.contains(&"mid_closed".to_string()));
    assert!(cascade.contains(&"c_still_live".to_string()));
}

#[test]
fn router_o1_session_active_stream_count_accuracy() {
    use zse_core::accounting::MemoryAccounting;
    use zse_core::config::RuntimeLimits;
    use zse_core::log_router::StreamRouter;

    let limits = RuntimeLimits::default();
    let acc = MemoryAccounting::new();
    let router = StreamRouter::new(acc, limits, false);

    let mk = |id: &str, t: &str, s: &str| StreamMeta {
        stream_id: id.into(),
        run_id: format!("r_{id}"),
        root_run_id: None,
        parent_stream_id: None,
        tenant_id: t.into(),
        session_id: s.into(),
        required_scope: "stream".into(),
        depth: 0,
    };

    assert_eq!(router.session_active_stream_count("t1", "s1"), 0);
    router.open_stream(mk("st_1", "t1", "s1")).unwrap();
    router.open_stream(mk("st_2", "t1", "s1")).unwrap();
    // Duplicate open by same owner is idempotent -> count stays 2
    router.open_stream(mk("st_2", "t1", "s1")).unwrap();
    router.open_stream(mk("st_3", "t2", "s1")).unwrap();
    assert_eq!(router.session_active_stream_count("t1", "s1"), 2);
    assert_eq!(router.session_active_stream_count("t2", "s1"), 1);

    // Close st_1 twice -> decrements only once
    router.close_stream("st_1");
    router.close_stream("st_1");
    assert_eq!(router.session_active_stream_count("t1", "s1"), 1);

    // Purge already-closed st_1 -> active count unchanged
    router.purge_stream("st_1");
    assert_eq!(router.session_active_stream_count("t1", "s1"), 1);

    // Purge still-active st_2 -> active count drops to 0
    router.purge_stream("st_2");
    assert_eq!(router.session_active_stream_count("t1", "s1"), 0);
    assert_eq!(router.session_active_stream_count("t2", "s1"), 1);

    router.close_stream("st_3");
    assert_eq!(router.session_active_stream_count("t2", "s1"), 0);
}

#[tokio::test]
async fn ws_batch_frames_negotiation_and_coalescing() {
    let (host, state) = spawn_server().await;
    let now = now_unix_ms();
    let claims = SessionClaims {
        tenant_id: "t_batch".into(),
        subject_id: "u_batch".into(),
        session_id: "sess_batch".into(),
        scopes: vec!["stream:read".into()],
        jti: "jti_batch".into(),
        exp_ms: now + 60_000,
    };
    let tok = state.auth.mint_session_token(&claims);

    state
        .router
        .open_stream(StreamMeta {
            stream_id: "s_batch_1".into(),
            run_id: "r_batch_1".into(),
            root_run_id: None,
            parent_stream_id: None,
            tenant_id: "t_batch".into(),
            session_id: "sess_batch".into(),
            required_scope: "stream:read".into(),
            depth: 0,
        })
        .unwrap();
    for i in 1..=12 {
        state
            .router
            .publish_payload(
                "s_batch_1",
                "text.delta",
                json!({ "message_id": "m_b", "text": format!("tok_{i} ") }),
                None,
                None,
                None,
            )
            .unwrap();
    }

    let mut req = format!("ws://{host}/v1/ws").into_client_request().unwrap();
    req.headers_mut()
        .insert("Authorization", format!("Bearer {tok}").parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();

    ws.send(WsMsg::Text(
        json!({
            "v": 1, "stream_id": "_conn", "run_id": "_conn", "epoch": "0", "seq": "0",
            "type": "hello",
            "payload": {
                "versions": [1],
                "codecs": ["json"],
                "required_features": [],
                "optional_features": ["batch_frames"]
            }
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
    let accepted = ack.payload["accepted_features"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect::<Vec<_>>();
    assert!(
        accepted.contains(&"batch_frames"),
        "expected batch_frames in accepted_features, got {accepted:?}"
    );
    let rt = ack.payload["resume_token"].as_str().unwrap().to_string();

    ws.send(WsMsg::Text(
        json!({
            "v": 1, "stream_id": "_conn", "run_id": "_conn", "epoch": "0", "seq": "0",
            "type": "resume.request",
            "idempotency_key": "batch_resume_1",
            "payload": {
                "resume_token": rt,
                "page_index": 0,
                "total_pages": 1,
                "cursors": [{ "stream_id": "s_batch_1", "epoch": "1", "last_seq": "0" }]
            }
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();

    let mut received_seqs = Vec::new();
    let mut saw_coalesced_array = false;
    while received_seqs.len() < 12 {
        let msg = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .expect("ws frame timeout")
            .unwrap()
            .unwrap();
        let txt = msg.to_text().unwrap();
        if txt.starts_with('[') {
            saw_coalesced_array = true;
        }
        let envs = decode_frame_or_batch_str(txt, ProtocolLimits::default()).unwrap();
        for env in envs {
            if env.event_type == "text.delta" && env.stream_id == "s_batch_1" {
                received_seqs.push(env.seq.as_u64());
            }
        }
    }
    assert!(
        saw_coalesced_array,
        "expected at least one coalesced JSON batch array frame over WS"
    );
    assert_eq!(received_seqs, (1..=12).collect::<Vec<u64>>());
}
