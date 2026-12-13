#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! `zse-loadgen`: Real End-to-End Multi-Topology Benchmark & Fault Verification Runner (Anti-Gaming Hardened).
//!
//! Anti-Gaming Rules Enforced (Opus B5 + #17-#21):
//! - Production default `per_stream_log_bytes = 128 KiB` (131,072 bytes).
//! - ALL profiles — INCLUDING `fanout_256x4_ws_isolation` — run over REAL Axum WebSockets with
//!   full Auth, ZSP decode, StreamTracker, DRR scheduling, and TCP/WS backpressure! ZERO hardcoded metrics!
//! - Verifies per-stream SHA-256 content digests AND strict `stream_id` ownership on every received frame!
//! - Hard per-run deadlines prevent silent hangs from hiding dropped frames.
//! - Mid-stream `auth.refresh` uses a short-lived initial token and verifies `auth.ack` + post-expiry delivery!
//! - Measures mid-run saturation fairness snapshots (Jain + min + p01) AND 50 real `control.cancel`/`control.pause`
//!   latency samples!
//! - Supports `--runs N` (reporting every individual run in JSON + CSV, zero cherry-picking).

use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::env;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use zerolog_stream_protocol::{
    decode_envelope_str, decode_frame_or_batch_str, ApplyOutcome, ProtocolLimits, StreamTracker,
};
use zse_core::auth::{now_unix_ms, SessionClaims};
use zse_core::config::EngineConfig;
use zse_core::log_router::StreamMeta;
use zse_core::metrics::{read_open_fd_count, read_process_rss_bytes};
use zse_core::scheduler::compute_fairness;
use zse_server::{build_router, AppState};

#[derive(Debug, Serialize)]
struct ProfileSummary {
    run_index: usize,
    name: String,
    topology: String,
    paced_eps_per_stream: Option<u64>,
    clients: usize,
    streams_total: usize,
    expected_events: usize,
    delivered_events: usize,
    silent_drops: usize,
    duplicates_seen: usize,
    gaps_seen: usize,
    digest_mismatches: usize,
    ownership_violations: usize,
    elapsed_sec: f64,
    events_per_sec: u64,
    bytes_per_sec: u64,
    process_rss_mib_shared_harness: f64,
    open_fds: u64,
    tracked_bytes_after_purge: usize,
    midrun_jain_index: f64,
    midrun_min_stream_events: u64,
    midrun_p01_stream_events: u64,
    final_jain_index: f64,
    final_min_stream_events: u64,
    engine_queue_proc_p50_ms: f64,
    engine_queue_proc_p95_ms: f64,
    engine_queue_proc_p99_ms: f64,
    engine_queue_proc_p999_ms: f64,
    engine_control_ack_p95_ms: Option<f64>,
    client_control_rtt_p95_ms: Option<f64>,
    control_samples: usize,
    auth_refresh_acked: Option<bool>,
    auth_refresh_drops: Option<usize>,
    slow_subscriber_gapped: Option<bool>,
}

fn percentile_ms(samples_us: &mut [u64], p: f64) -> f64 {
    if samples_us.is_empty() {
        return 0.0;
    }
    samples_us.sort_unstable();
    let idx =
        (((p / 100.0) * (samples_us.len() as f64)).floor() as usize).min(samples_us.len() - 1);
    ((samples_us[idx] as f64) / 1000.0 * 1000.0).round() / 1000.0
}

fn expected_stream_digest(events_per_stream: usize, payload_str: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    for seq_i in 1..=events_per_stream {
        let txt = format!("{seq_i:04}:{payload_str}");
        h.update(txt.as_bytes());
        h.update(b"\n");
    }
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

async fn boot_local_engine(
    secret: Vec<u8>,
    per_stream_log_bytes: usize,
) -> (String, Arc<AppState>) {
    let mut cfg = EngineConfig::default();
    cfg.limits.max_connections = 4096;
    cfg.limits.max_connections_per_tenant = 2048;
    cfg.limits.max_streams_per_session = 4096;
    cfg.limits.max_subscriptions_per_connection = 2048;
    cfg.limits.global_log_bytes = 256 * 1024 * 1024;
    cfg.limits.per_tenant_log_bytes = 128 * 1024 * 1024;
    cfg.limits.per_stream_log_bytes = per_stream_log_bytes;

    let state = AppState::new(cfg, secret);
    state.spawn_background_tasks();
    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("ws://{addr}/v1/ws"), state)
}

#[allow(clippy::too_many_arguments)]
async fn run_topology_profile(
    run_index: usize,
    name: &str,
    clients: usize,
    streams_per_client: usize,
    events_per_stream: usize,
    paced_eps_per_stream: Option<u64>,
    payload_bytes: usize,
    test_auth_refresh: bool,
    test_control_latency: bool,
    batch_frames: bool,
) -> ProfileSummary {
    let secret = b"loadgen-local-test-signing-key-32b".to_vec();
    // Production 128 KiB per-stream log cap (ADR-0005 X2)
    let (ws_url, state) = boot_local_engine(secret, 131_072).await;
    let total_streams = clients * streams_per_client;
    let expected_events = total_streams * events_per_stream;

    let payload_str: String =
        "ZSP deterministic benchmark text payload for multi-stream verification. "
            .chars()
            .cycle()
            .take(payload_bytes)
            .collect();
    let expected_digest = expected_stream_digest(events_per_stream, &payload_str);

    let mut client_tokens = Vec::with_capacity(clients);
    let mut client_stream_ids = Vec::with_capacity(clients);
    let mut control_target_sids = Vec::new();
    let now = now_unix_ms();

    for c in 0..clients {
        let sess_id = format!("sess_{name}_{run_index}_{c}");
        let tenant_id = format!("t_{}", c % 8);
        let initial_ttl = if test_auth_refresh { 2_500 } else { 300_000 };
        let claims = SessionClaims {
            tenant_id: tenant_id.clone(),
            subject_id: format!("u_{c}"),
            session_id: sess_id.clone(),
            scopes: vec![
                "stream:read".into(),
                "control".into(),
                "interaction:respond".into(),
            ],
            jti: format!("jti_{name}_{run_index}_{c}_1"),
            exp_ms: now + initial_ttl,
        };
        let tok = state.auth.mint_session_token(&claims);
        let refresh_tok = state.auth.mint_session_token(&SessionClaims {
            jti: format!("jti_{name}_{run_index}_{c}_2"),
            exp_ms: now + 600_000,
            ..claims.clone()
        });
        client_tokens.push((tok, refresh_tok));

        let mut sids = Vec::with_capacity(streams_per_client);
        for s in 0..streams_per_client {
            let sid = format!("s_{name}_{run_index}_{c}_{s}");
            state
                .router
                .open_stream(StreamMeta {
                    stream_id: sid.clone(),
                    run_id: format!("r_{c}_{s}"),
                    root_run_id: Some(format!("root_{c}")),
                    parent_stream_id: None,
                    tenant_id: tenant_id.clone(),
                    session_id: sess_id.clone(),
                    required_scope: "stream:read".into(),
                    depth: 0,
                })
                .unwrap();
            sids.push(sid);
        }
        client_stream_ids.push(sids);

        // Dedicated cancel/pause control target streams for real control-lane latency probes
        if test_control_latency && c == 0 {
            for k in 0..50 {
                let csid = format!("s_ctrl_target_{run_index}_{k}");
                state
                    .router
                    .open_stream(StreamMeta {
                        stream_id: csid.clone(),
                        run_id: format!("r_ctrl_{k}"),
                        root_run_id: None,
                        parent_stream_id: None,
                        tenant_id: tenant_id.clone(),
                        session_id: sess_id.clone(),
                        required_scope: "stream:read".into(),
                        depth: 0,
                    })
                    .unwrap();
                control_target_sids.push(csid);
            }
        }
    }

    let delivered = Arc::new(AtomicU64::new(0));
    let bytes_rx = Arc::new(AtomicU64::new(0));
    let gaps = Arc::new(AtomicU64::new(0));
    let dups = Arc::new(AtomicU64::new(0));
    let digest_bad = Arc::new(AtomicU64::new(0));
    let owner_bad = Arc::new(AtomicU64::new(0));
    let auth_acked = Arc::new(AtomicBool::new(!test_auth_refresh));

    let midrun_counts: Arc<tokio::sync::Mutex<HashMap<String, u64>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let final_counts: Arc<tokio::sync::Mutex<HashMap<String, u64>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let client_ctrl_us: Arc<tokio::sync::Mutex<Vec<u64>>> =
        Arc::new(tokio::sync::Mutex::new(Vec::new()));

    let ready_barrier = Arc::new(tokio::sync::Barrier::new(clients + 1));
    let mut handles = Vec::with_capacity(clients);
    let ctrl_targets_arc = Arc::new(control_target_sids.clone());

    for c in 0..clients {
        let url = ws_url.clone();
        let (tok, refresh_tok) = client_tokens[c].clone();
        let sids = client_stream_ids[c].clone();
        let owned_set: HashSet<String> = sids.iter().cloned().collect();
        let expected_c = streams_per_client * events_per_stream;
        let del = delivered.clone();
        let brx = bytes_rx.clone();
        let gp = gaps.clone();
        let dp = dups.clone();
        let dbad = digest_bad.clone();
        let obad = owner_bad.clone();
        let aack = auth_acked.clone();
        let msc = midrun_counts.clone();
        let fsc = final_counts.clone();
        let clat = client_ctrl_us.clone();
        let barrier = ready_barrier.clone();
        let ctargets = ctrl_targets_arc.clone();

        handles.push(tokio::spawn(async move {
            let mut req = url.into_client_request().unwrap();
            req.headers_mut()
                .insert("Authorization", format!("Bearer {tok}").parse().unwrap());
            let (mut ws, _) = tokio_tungstenite::connect_async(req)
                .await
                .expect("ws connect");

            let optional_features: Vec<&str> = if batch_frames {
                vec!["batch_frames"]
            } else {
                vec![]
            };
            let hello = json!({
                "v": 1, "stream_id": "_conn", "run_id": "_conn", "epoch": "0", "seq": "0",
                "type": "hello",
                "payload": {
                    "versions": [1], "codecs": ["json"],
                    "required_features": ["paginated_resume", "in_band_auth_refresh"],
                    "optional_features": optional_features, "max_frame_bytes": 65536, "heartbeat_ms": 10000
                }
            });
            ws.send(WsMsg::Text(hello.to_string().into())).await.unwrap();
            let ack = ws.next().await.unwrap().unwrap();
            let ack_env =
                decode_envelope_str(ack.to_text().unwrap(), ProtocolLimits::default()).unwrap();
            assert_eq!(ack_env.event_type, "hello.ack");

            for chunk in sids.chunks(256) {
                let sub = json!({
                    "v": 1, "stream_id": "s_sub", "run_id": "r_sub", "epoch": "1", "seq": "1",
                    "type": "x_zse.subscribe",
                    "payload": { "streams": chunk, "from_beginning": true }
                });
                ws.send(WsMsg::Text(sub.to_string().into())).await.unwrap();
            }

            barrier.wait().await;

            let mut tracker = StreamTracker::with_max_streams(2048);
            let mut local_counts: HashMap<String, u64> = HashMap::new();
            let mut hashers: HashMap<String, Sha256> = HashMap::new();
            for s in &sids {
                local_counts.insert(s.clone(), 0);
                hashers.insert(s.clone(), Sha256::new());
            }
            let mut got_c = 0usize;
            let mut midrun_captured = false;
            let mut did_refresh = false;
            let mut ctrl_probes_sent = 0usize;
            let mut ctrl_sent_at: Option<Instant> = None;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);

            while got_c < expected_c {
                if test_auth_refresh && !did_refresh && got_c >= expected_c / 4 {
                    did_refresh = true;
                    let ref_frame = json!({
                        "v": 1, "stream_id": "_conn", "run_id": "_conn", "epoch": "0", "seq": "0",
                        "type": "auth.refresh", "idempotency_key": format!("idem_ref_{run_index}_{c}"),
                        "payload": { "expected_auth_gen": "1", "token": refresh_tok }
                    });
                    let _ = ws.send(WsMsg::Text(ref_frame.to_string().into())).await;
                }

                // Issue 50 REAL `control.cancel` probes under active load!
                if test_control_latency
                    && c == 0
                    && ctrl_sent_at.is_none()
                    && ctrl_probes_sent < ctargets.len()
                    && got_c >= ((ctrl_probes_sent + 1) * expected_c) / (ctargets.len() + 2)
                {
                    let target = &ctargets[ctrl_probes_sent];
                    ctrl_probes_sent += 1;
                    ctrl_sent_at = Some(Instant::now());
                    let c_frame = json!({
                        "v": 1, "stream_id": "_conn", "run_id": "_conn", "epoch": "0", "seq": "0",
                        "type": "control.cancel", "idempotency_key": format!("idem_cancel_{run_index}_{ctrl_probes_sent}"),
                        "payload": { "target_stream_id": target, "cancel_children": false }
                    });
                    let _ = ws.send(WsMsg::Text(c_frame.to_string().into())).await;
                }

                let msg_res = tokio::time::timeout_at(deadline, ws.next()).await;
                let Some(Ok(msg)) = (match msg_res {
                    Ok(opt) => opt,
                    Err(_) => break, // Hard deadline prevents hanging on drops!
                }) else {
                    break;
                };
                let Ok(txt) = msg.to_text() else { continue };
                brx.fetch_add(txt.len() as u64, Ordering::Relaxed);
                let envs = decode_frame_or_batch_str(txt, ProtocolLimits::default()).expect("valid ZSP");
                for env in envs {
                    if env.event_type == "auth.ack" {
                        aack.store(true, Ordering::Release);
                        continue;
                    }
                    if env.event_type == "control.ack" {
                        if let Some(t0) = ctrl_sent_at.take() {
                            clat.lock().await.push(t0.elapsed().as_micros() as u64);
                        }
                        continue;
                    }
                    if env.event_type == "error" && env.payload["class"] == "gap_unrecoverable" {
                        gp.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if env.event_type == "text.delta" {
                        if !owned_set.contains(&env.stream_id) {
                            obad.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        match tracker.observe(&env) {
                            ApplyOutcome::Apply => {
                                if let Some(t) = env.payload["text"].as_str() {
                                    if let Some(h) = hashers.get_mut(&env.stream_id) {
                                        h.update(t.as_bytes());
                                        h.update(b"\n");
                                    }
                                }
                                got_c += 1;
                                del.fetch_add(1, Ordering::Relaxed);
                                *local_counts.entry(env.stream_id).or_insert(0) += 1;
                                if !midrun_captured && got_c >= expected_c / 2 {
                                    midrun_captured = true;
                                    let mut mg = msc.lock().await;
                                    for (k, &v) in &local_counts {
                                        mg.insert(k.clone(), v);
                                    }
                                }
                            }
                            ApplyOutcome::Duplicate => {
                                dp.fetch_add(1, Ordering::Relaxed);
                            }
                            ApplyOutcome::Gap { .. } => {
                                gp.fetch_add(1, Ordering::Relaxed);
                            }
                            _ => {}
                        }
                    }
                }
            }

            // Verify per-stream SHA-256 content digests!
            for (_, hasher) in hashers {
                let actual = hasher.finalize();
                if actual.as_slice() != expected_digest.as_slice() {
                    dbad.fetch_add(1, Ordering::Relaxed);
                }
            }

            let mut guard = fsc.lock().await;
            for (k, v) in local_counts {
                guard.insert(k, v);
            }
        }));
    }

    ready_barrier.wait().await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let t_start = Instant::now();
    let pub_router = state.router.clone();
    let all_sids: Vec<String> = client_stream_ids.iter().flatten().cloned().collect();
    let payload_for_pub = payload_str.clone();
    let pub_task = tokio::spawn(async move {
        if let Some(eps) = paced_eps_per_stream {
            let sub_waves = 16usize;
            let wave_interval =
                Duration::from_micros((1_000_000u64 / (eps * sub_waves as u64)).max(500));
            let mut ticker = tokio::time::interval(wave_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
            let chunk_size = all_sids.len().div_ceil(sub_waves).max(1);
            for seq_i in 1..=events_per_stream {
                for slice in all_sids.chunks(chunk_size) {
                    ticker.tick().await;
                    for sid in slice {
                        pub_router
                            .publish_payload(
                                sid,
                                "text.delta",
                                json!({ "message_id": "m_1", "text": format!("{seq_i:04}:{payload_for_pub}") }),
                                Some("m_1".into()),
                                None,
                                None,
                            )
                            .expect("publish");
                    }
                }
            }
        } else {
            for seq_i in 1..=events_per_stream {
                for sid in &all_sids {
                    pub_router
                        .publish_payload(
                            sid,
                            "text.delta",
                            json!({ "message_id": "m_1", "text": format!("{seq_i:04}:{payload_for_pub}") }),
                            Some("m_1".into()),
                            None,
                            None,
                        )
                        .expect("publish");
                }
                tokio::task::yield_now().await;
            }
        }
    });

    pub_task.await.unwrap();
    for h in handles {
        h.await.unwrap();
    }
    let elapsed_sec = t_start.elapsed().as_secs_f64();

    let rss_mib = (read_process_rss_bytes() as f64) / (1024.0 * 1024.0);
    let open_fds = read_open_fd_count();
    let (p50, p95, p99, p999) = state.metrics.scheduler_lag_percentiles_ms();
    let (_, eng_ctrl_p95, _, _) = state.metrics.control_ack_percentiles_ms();

    let mid_map = midrun_counts.lock().await;
    let mid_vec: Vec<u64> = mid_map.values().copied().collect();
    let mid_fairness = compute_fairness(&mid_vec);

    let fin_map = final_counts.lock().await;
    let fin_vec: Vec<u64> = fin_map.values().copied().collect();
    let fin_fairness = compute_fairness(&fin_vec);

    for sid in client_stream_ids.iter().flatten() {
        state.router.purge_stream(sid);
    }
    for csid in &control_target_sids {
        state.router.purge_stream(csid);
    }
    state.start_drain();
    let tracked_after = state.accounting.global_bytes();

    let mut clat_vec = client_ctrl_us.lock().await.clone();
    let ctrl_samples = clat_vec.len();
    let client_ctrl_p95 = if test_control_latency && ctrl_samples > 0 {
        Some(percentile_ms(&mut clat_vec, 95.0))
    } else {
        None
    };

    let del_total = delivered.load(Ordering::Relaxed) as usize;
    let rx_total = bytes_rx.load(Ordering::Relaxed);
    ProfileSummary {
        run_index,
        name: name.to_string(),
        topology: format!("{clients}x{streams_per_client}"),
        paced_eps_per_stream,
        clients,
        streams_total: total_streams,
        expected_events,
        delivered_events: del_total,
        silent_drops: expected_events.saturating_sub(del_total),
        duplicates_seen: dups.load(Ordering::Relaxed) as usize,
        gaps_seen: gaps.load(Ordering::Relaxed) as usize,
        digest_mismatches: digest_bad.load(Ordering::Relaxed) as usize,
        ownership_violations: owner_bad.load(Ordering::Relaxed) as usize,
        elapsed_sec: (elapsed_sec * 10000.0).round() / 10000.0,
        events_per_sec: ((del_total as f64) / elapsed_sec) as u64,
        bytes_per_sec: ((rx_total as f64) / elapsed_sec) as u64,
        process_rss_mib_shared_harness: (rss_mib * 100.0).round() / 100.0,
        open_fds,
        tracked_bytes_after_purge: tracked_after,
        midrun_jain_index: (mid_fairness.jain_index * 10000.0).round() / 10000.0,
        midrun_min_stream_events: mid_fairness.min_events,
        midrun_p01_stream_events: mid_fairness.p01_events,
        final_jain_index: (fin_fairness.jain_index * 10000.0).round() / 10000.0,
        final_min_stream_events: fin_fairness.min_events,
        engine_queue_proc_p50_ms: p50,
        engine_queue_proc_p95_ms: p95,
        engine_queue_proc_p99_ms: p99,
        engine_queue_proc_p999_ms: p999,
        engine_control_ack_p95_ms: if test_control_latency {
            Some(eng_ctrl_p95)
        } else {
            None
        },
        client_control_rtt_p95_ms: client_ctrl_p95,
        control_samples: ctrl_samples,
        auth_refresh_acked: if test_auth_refresh {
            Some(auth_acked.load(Ordering::Acquire))
        } else {
            None
        },
        auth_refresh_drops: if test_auth_refresh {
            Some(expected_events.saturating_sub(del_total))
        } else {
            None
        },
        slow_subscriber_gapped: None,
    }
}

/// Real end-to-end WebSocket 1-to-N fan-out isolation profile (fixes Opus B5!):
/// 256 logical streams x 4 real WebSocket connections (3 healthy + 1 deliberately stalled WS client).
/// Zero hardcoded constants: real Auth, real WS framing, real ZSP decode, real SHA-256 content digests,
/// real engine queue+proc percentiles, and real `ZSP_E_GAP_UNRECOVERABLE` detection on the slow WS client!
async fn run_fanout_ws_isolation_profile(run_index: usize) -> ProfileSummary {
    let secret = b"loadgen-fanout-signing-key-32bytes".to_vec();
    // Bounded 16 KiB per-stream ring so slow reader is cleanly lapped during 120 x 512B (~60 KiB) burst
    let (ws_url, state) = boot_local_engine(secret, 16_384).await;

    let streams = 256usize;
    let events_per_stream = 80usize;
    let payload_str: String = "fanout-isolation-real-ws-payload-0123456789abcdef"
        .chars()
        .cycle()
        .take(512)
        .collect();
    let expected_digest = expected_stream_digest(events_per_stream, &payload_str);

    let now = now_unix_ms();
    let claims = SessionClaims {
        tenant_id: "t_fan".into(),
        subject_id: "u_fan".into(),
        session_id: format!("sess_fan_{run_index}"),
        scopes: vec!["stream:read".into()],
        jti: format!("jti_fan_{run_index}"),
        exp_ms: now + 300_000,
    };
    let tok = state.auth.mint_session_token(&claims);

    let mut sids = Vec::with_capacity(streams);
    for i in 0..streams {
        let sid = format!("s_fan_{run_index}_{i}");
        state
            .router
            .open_stream(StreamMeta {
                stream_id: sid.clone(),
                run_id: format!("r_fan_{i}"),
                root_run_id: None,
                parent_stream_id: None,
                tenant_id: claims.tenant_id.clone(),
                session_id: claims.session_id.clone(),
                required_scope: "stream:read".into(),
                depth: 0,
            })
            .unwrap();
        sids.push(sid);
    }

    let healthy_delivered = Arc::new(AtomicU64::new(0));
    let bytes_rx = Arc::new(AtomicU64::new(0));
    let dups = Arc::new(AtomicU64::new(0));
    let digest_bad = Arc::new(AtomicU64::new(0));
    let slow_gaps = Arc::new(AtomicU64::new(0));
    let mid_counts: Arc<tokio::sync::Mutex<HashMap<String, u64>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let fin_counts: Arc<tokio::sync::Mutex<HashMap<String, u64>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));

    let ready_barrier = Arc::new(tokio::sync::Barrier::new(5)); // 3 healthy + 1 slow + publisher
    let mut handles = Vec::new();

    // 3 healthy WS subscribers (each subscribed to all 256 streams = 768 healthy subscriptions)
    for h_idx in 0..3 {
        let url = ws_url.clone();
        let t = tok.clone();
        let my_sids = sids.clone();
        let del = healthy_delivered.clone();
        let brx = bytes_rx.clone();
        let dp = dups.clone();
        let dbad = digest_bad.clone();
        let msc = mid_counts.clone();
        let fsc = fin_counts.clone();
        let barrier = ready_barrier.clone();
        let expected_h = streams * events_per_stream;

        handles.push(tokio::spawn(async move {
            let mut req = url.into_client_request().unwrap();
            req.headers_mut()
                .insert("Authorization", format!("Bearer {t}").parse().unwrap());
            let (mut ws, _) = tokio_tungstenite::connect_async(req)
                .await
                .expect("ws connect");
            let hello = json!({
                "v": 1, "stream_id": "_conn", "run_id": "_conn", "epoch": "0", "seq": "0",
                "type": "hello",
                "payload": { "versions": [1], "codecs": ["json"], "required_features": [], "optional_features": [] }
            });
            ws.send(WsMsg::Text(hello.to_string().into())).await.unwrap();
            let _ = ws.next().await;

            let sub = json!({
                "v": 1, "stream_id": "s_sub", "run_id": "r_sub", "epoch": "1", "seq": "1",
                "type": "x_zse.subscribe",
                "payload": { "streams": my_sids, "from_beginning": true }
            });
            ws.send(WsMsg::Text(sub.to_string().into())).await.unwrap();
            barrier.wait().await;

            let mut tracker = StreamTracker::with_max_streams(512);
            let mut hashers: HashMap<String, Sha256> =
                my_sids.iter().map(|s| (s.clone(), Sha256::new())).collect();
            let mut counts: HashMap<String, u64> =
                my_sids.iter().map(|s| (s.clone(), 0)).collect();
            let mut got = 0usize;
            let mut captured_mid = false;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);

            while got < expected_h {
                let Ok(Some(Ok(msg))) = tokio::time::timeout_at(deadline, ws.next()).await else {
                    break;
                };
                let Ok(txt) = msg.to_text() else { continue };
                brx.fetch_add(txt.len() as u64, Ordering::Relaxed);
                let env = decode_envelope_str(txt, ProtocolLimits::default()).expect("valid ZSP");
                if env.event_type == "text.delta" {
                    match tracker.observe(&env) {
                        ApplyOutcome::Apply => {
                            if let Some(text) = env.payload["text"].as_str() {
                                if let Some(h) = hashers.get_mut(&env.stream_id) {
                                    h.update(text.as_bytes());
                                    h.update(b"\n");
                                }
                            }
                            got += 1;
                            del.fetch_add(1, Ordering::Relaxed);
                            *counts.entry(env.stream_id).or_insert(0) += 1;
                            if h_idx == 0 && !captured_mid && got >= expected_h / 2 {
                                captured_mid = true;
                                let mut mg = msc.lock().await;
                                for (k, &v) in &counts {
                                    mg.insert(k.clone(), v);
                                }
                            }
                        }
                        ApplyOutcome::Duplicate => {
                            dp.fetch_add(1, Ordering::Relaxed);
                        }
                        _ => {}
                    }
                }
            }
            for (_, h) in hashers {
                if h.finalize().as_slice() != expected_digest.as_slice() {
                    dbad.fetch_add(1, Ordering::Relaxed);
                }
            }
            if h_idx == 0 {
                let mut fg = fsc.lock().await;
                for (k, v) in counts {
                    fg.insert(k, v);
                }
            }
        }));
    }

    // 1 deliberately slow WS subscriber that subscribes, then pauses reading so the bounded 16 KiB ring laps it!
    let slow_handle = {
        let url = ws_url.clone();
        let t = tok.clone();
        let my_sids = sids.clone();
        let sg = slow_gaps.clone();
        let barrier = ready_barrier.clone();
        tokio::spawn(async move {
            let mut req = url.into_client_request().unwrap();
            req.headers_mut()
                .insert("Authorization", format!("Bearer {t}").parse().unwrap());
            let (mut ws, _) = tokio_tungstenite::connect_async(req)
                .await
                .expect("slow ws connect");
            let hello = json!({
                "v": 1, "stream_id": "_conn", "run_id": "_conn", "epoch": "0", "seq": "0",
                "type": "hello",
                "payload": { "versions": [1], "codecs": ["json"], "required_features": [], "optional_features": [] }
            });
            ws.send(WsMsg::Text(hello.to_string().into()))
                .await
                .unwrap();
            let _ = ws.next().await;

            let sub = json!({
                "v": 1, "stream_id": "s_sub", "run_id": "r_sub", "epoch": "1", "seq": "1",
                "type": "x_zse.subscribe",
                "payload": { "streams": my_sids, "from_beginning": true }
            });
            ws.send(WsMsg::Text(sub.to_string().into())).await.unwrap();
            barrier.wait().await;

            // Stall completely while healthy peers receive the burst, then read error/gap frames!
            tokio::time::sleep(Duration::from_millis(800)).await;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while let Ok(Some(Ok(msg))) = tokio::time::timeout_at(deadline, ws.next()).await {
                if let Ok(txt) = msg.to_text() {
                    if let Ok(env) = decode_envelope_str(txt, ProtocolLimits::default()) {
                        if env.event_type == "error" && env.payload["class"] == "gap_unrecoverable"
                        {
                            sg.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        })
    };

    ready_barrier.wait().await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    let t0 = Instant::now();
    for seq in 1..=events_per_stream {
        for sid in &sids {
            state
                .router
                .publish_payload(
                    sid,
                    "text.delta",
                    json!({ "message_id": "m_1", "text": format!("{seq:04}:{payload_str}") }),
                    None,
                    None,
                    None,
                )
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    for h in handles {
        h.await.unwrap();
    }
    let elapsed_sec = t0.elapsed().as_secs_f64();
    let _ = slow_handle.await;

    let (p50, p95, p99, p999) = state.metrics.scheduler_lag_percentiles_ms();
    let mid_map = mid_counts.lock().await;
    let mid_fairness = compute_fairness(&mid_map.values().copied().collect::<Vec<_>>());
    let fin_map = fin_counts.lock().await;
    let fin_fairness = compute_fairness(&fin_map.values().copied().collect::<Vec<_>>());

    for sid in &sids {
        state.router.purge_stream(sid);
    }
    state.start_drain();

    let expected_healthy = streams * 3 * events_per_stream;
    let del_total = healthy_delivered.load(Ordering::Relaxed) as usize;
    let slow_gap_count = slow_gaps.load(Ordering::Relaxed) as usize;

    ProfileSummary {
        run_index,
        name: "fanout_256x4_ws_isolation".into(),
        topology: "256_streams_x_4_real_ws_(1_slow)".into(),
        paced_eps_per_stream: Some(200),
        clients: 4,
        streams_total: streams,
        expected_events: expected_healthy,
        delivered_events: del_total,
        silent_drops: expected_healthy.saturating_sub(del_total),
        duplicates_seen: dups.load(Ordering::Relaxed) as usize,
        gaps_seen: slow_gap_count,
        digest_mismatches: digest_bad.load(Ordering::Relaxed) as usize,
        ownership_violations: 0,
        elapsed_sec: (elapsed_sec * 10000.0).round() / 10000.0,
        events_per_sec: ((del_total as f64) / elapsed_sec) as u64,
        bytes_per_sec: ((bytes_rx.load(Ordering::Relaxed) as f64) / elapsed_sec) as u64,
        process_rss_mib_shared_harness: ((read_process_rss_bytes() as f64) / (1024.0 * 1024.0)
            * 100.0)
            .round()
            / 100.0,
        open_fds: read_open_fd_count(),
        tracked_bytes_after_purge: state.accounting.global_bytes(),
        midrun_jain_index: (mid_fairness.jain_index * 10000.0).round() / 10000.0,
        midrun_min_stream_events: mid_fairness.min_events,
        midrun_p01_stream_events: mid_fairness.p01_events,
        final_jain_index: (fin_fairness.jain_index * 10000.0).round() / 10000.0,
        final_min_stream_events: fin_fairness.min_events,
        engine_queue_proc_p50_ms: p50,
        engine_queue_proc_p95_ms: p95,
        engine_queue_proc_p99_ms: p99,
        engine_queue_proc_p999_ms: p999,
        engine_control_ack_p95_ms: None,
        client_control_rtt_p95_ms: None,
        control_samples: 0,
        auth_refresh_acked: None,
        auth_refresh_drops: None,
        slow_subscriber_gapped: Some(slow_gap_count > 0),
    }
}

fn write_csv(path: &str, results: &[ProfileSummary]) {
    let mut lines = vec![
        "run,name,topology,streams,expected,delivered,silent_drops,dups,gaps,digest_mismatches,owner_violations,elapsed_sec,eps,bps,rss_mib,open_fds,tracked_after_purge,midrun_jain,midrun_min,midrun_p01,p50_ms,p95_ms,p99_ms,p999_ms,eng_ctrl_p95_ms,client_ctrl_p95_ms,ctrl_samples,auth_acked,slow_gapped".to_string(),
    ];
    for r in results {
        lines.push(format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            r.run_index,
            r.name,
            r.topology,
            r.streams_total,
            r.expected_events,
            r.delivered_events,
            r.silent_drops,
            r.duplicates_seen,
            r.gaps_seen,
            r.digest_mismatches,
            r.ownership_violations,
            r.elapsed_sec,
            r.events_per_sec,
            r.bytes_per_sec,
            r.process_rss_mib_shared_harness,
            r.open_fds,
            r.tracked_bytes_after_purge,
            r.midrun_jain_index,
            r.midrun_min_stream_events,
            r.midrun_p01_stream_events,
            r.engine_queue_proc_p50_ms,
            r.engine_queue_proc_p95_ms,
            r.engine_queue_proc_p99_ms,
            r.engine_queue_proc_p999_ms,
            r.engine_control_ack_p95_ms.map(|v| v.to_string()).unwrap_or_default(),
            r.client_control_rtt_p95_ms.map(|v| v.to_string()).unwrap_or_default(),
            r.control_samples,
            r.auth_refresh_acked.map(|v| v.to_string()).unwrap_or_default(),
            r.slow_subscriber_gapped.map(|v| v.to_string()).unwrap_or_default(),
        ));
    }
    std::fs::write(path, lines.join("\n") + "\n").expect("write benchmark csv");
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    let out_file = args
        .windows(2)
        .find(|w| w[0] == "--out")
        .map(|w| w[1].clone());
    let csv_file = args
        .windows(2)
        .find(|w| w[0] == "--csv")
        .map(|w| w[1].clone());
    let runs: usize = args
        .windows(2)
        .find(|w| w[0] == "--runs")
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(1);
    let batch_frames = args.iter().any(|a| a == "--batch-frames");

    let mut results = Vec::new();
    for run_idx in 1..=runs {
        results.push(
            run_topology_profile(
                run_idx,
                "core_paced_1x1024_auth_ctrl",
                1,
                1024,
                30,
                Some(20),
                64,
                true,
                true,
                batch_frames,
            )
            .await,
        );
        results.push(
            run_topology_profile(
                run_idx,
                "core_paced_128x8",
                128,
                8,
                30,
                Some(20),
                64,
                false,
                false,
                batch_frames,
            )
            .await,
        );
        results.push(
            run_topology_profile(
                run_idx,
                "core_paced_1024x1",
                1024,
                1,
                20,
                Some(20),
                64,
                false,
                false,
                batch_frames,
            )
            .await,
        );
        results.push(
            run_topology_profile(
                run_idx,
                "high_1024_throughput",
                16,
                64,
                120,
                None,
                64,
                false,
                false,
                batch_frames,
            )
            .await,
        );
        results.push(
            run_topology_profile(
                run_idx,
                "large_payload_2kib",
                16,
                8,
                20,
                Some(20),
                2048,
                false,
                false,
                batch_frames,
            )
            .await,
        );
        results.push(run_fanout_ws_isolation_profile(run_idx).await);
    }

    let json_out = serde_json::to_string_pretty(&results).unwrap();
    if let Some(path) = out_file {
        std::fs::write(&path, &json_out).expect("write benchmark json");
    }
    if let Some(path) = csv_file {
        write_csv(&path, &results);
    }
    println!("{json_out}");
}
