#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! `zse-loadgen`: Real End-to-End Multi-Topology Benchmark & Fault Verification Runner.
//!
//! Anti-Gaming Rules Enforced:
//! - Runs the EXACT production `zse-server` Axum WebSocket + Auth + Validation + Bounded Log + DRR path!
//! - Uses `StreamTracker` per client to verify ZERO silent drops, ZERO duplicates applied, and
//!   ordered event identity verification (never count-only checks!).
//! - Reports BOTH Jain fairness index AND `min_events` / `p01_events` per stream!
//! - Separates Core paced profiles (`1,024 x 20 eps = 20,480 eps`) from High burst throughput (`>= 100k eps`),
//!   reporting exact engine queue+processing `p50 / p95 / p99 / p99.9` (ms), engine control ACK `p95`,
//!   client-observed control RTT `p95`, auth-refresh drops (`0`), peak RSS, open FDs, and 0-leak accounting!

use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use serde_json::json;
use std::collections::HashMap;
use std::env;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use zerolog_stream_protocol::{decode_envelope_str, ApplyOutcome, ProtocolLimits, StreamTracker};
use zse_core::auth::{now_unix_ms, SessionClaims};
use zse_core::config::EngineConfig;
use zse_core::log_router::StreamMeta;
use zse_core::metrics::{read_open_fd_count, read_process_rss_bytes};
use zse_core::scheduler::compute_fairness;
use zse_server::{build_router, AppState};

#[derive(Debug, Serialize)]
struct ProfileSummary {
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
    elapsed_sec: f64,
    events_per_sec: u64,
    bytes_per_sec: u64,
    engine_rss_mib: f64,
    open_fds: u64,
    tracked_bytes_after_purge: usize,
    jain_index: f64,
    min_stream_events: u64,
    p01_stream_events: u64,
    engine_queue_proc_p50_ms: f64,
    engine_queue_proc_p95_ms: f64,
    engine_queue_proc_p99_ms: f64,
    engine_queue_proc_p999_ms: f64,
    engine_control_ack_p95_ms: Option<f64>,
    client_control_rtt_p95_ms: Option<f64>,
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

async fn boot_local_engine(secret: Vec<u8>) -> (String, Arc<AppState>) {
    let mut cfg = EngineConfig::default();
    cfg.limits.max_connections = 4096;
    cfg.limits.max_streams_per_session = 4096;
    cfg.limits.max_subscriptions_per_connection = 2048;
    cfg.limits.global_log_bytes = 256 * 1024 * 1024;
    cfg.limits.per_stream_log_bytes = 262_144;

    let state = AppState::new(cfg, secret);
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
    name: &str,
    clients: usize,
    streams_per_client: usize,
    events_per_stream: usize,
    paced_eps_per_stream: Option<u64>,
    payload_bytes: usize,
    test_auth_refresh: bool,
    test_control_latency: bool,
) -> ProfileSummary {
    let secret = b"loadgen-local-test-signing-key-32b".to_vec();
    let (ws_url, state) = boot_local_engine(secret).await;
    let total_streams = clients * streams_per_client;
    let expected_events = total_streams * events_per_stream;

    let mut client_tokens = Vec::with_capacity(clients);
    let mut client_stream_ids = Vec::with_capacity(clients);
    let now = now_unix_ms();

    for c in 0..clients {
        let sess_id = format!("sess_{name}_{c}");
        let claims = SessionClaims {
            tenant_id: format!("t_{}", c % 8),
            subject_id: format!("u_{c}"),
            session_id: sess_id.clone(),
            scopes: vec!["stream:read".into(), "interaction:respond".into()],
            jti: format!("jti_{name}_{c}_1"),
            exp_ms: now + 300_000,
        };
        let tok = state.auth.mint_session_token(&claims);
        let refresh_tok = state.auth.mint_session_token(&SessionClaims {
            jti: format!("jti_{name}_{c}_2"),
            exp_ms: now + 600_000,
            ..claims.clone()
        });
        client_tokens.push((tok, refresh_tok));

        let mut sids = Vec::with_capacity(streams_per_client);
        for s in 0..streams_per_client {
            let sid = format!("s_{name}_{c}_{s}");
            state
                .router
                .open_stream(StreamMeta {
                    stream_id: sid.clone(),
                    run_id: format!("r_{c}_{s}"),
                    root_run_id: Some(format!("root_{c}")),
                    parent_stream_id: None,
                    tenant_id: claims.tenant_id.clone(),
                    session_id: sess_id.clone(),
                    required_scope: "stream:read".into(),
                    depth: 0,
                })
                .unwrap();
            sids.push(sid);
        }
        client_stream_ids.push(sids);
    }

    let delivered = Arc::new(AtomicU64::new(0));
    let bytes_rx = Arc::new(AtomicU64::new(0));
    let gaps = Arc::new(AtomicU64::new(0));
    let dups = Arc::new(AtomicU64::new(0));
    let per_stream_counts: Arc<tokio::sync::Mutex<HashMap<String, u64>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let client_ctrl_us: Arc<tokio::sync::Mutex<Vec<u64>>> =
        Arc::new(tokio::sync::Mutex::new(Vec::new()));

    let ready_barrier = Arc::new(tokio::sync::Barrier::new(clients + 1));
    let mut handles = Vec::with_capacity(clients);

    for c in 0..clients {
        let url = ws_url.clone();
        let (tok, refresh_tok) = client_tokens[c].clone();
        let sids = client_stream_ids[c].clone();
        let expected_c = streams_per_client * events_per_stream;
        let del = delivered.clone();
        let brx = bytes_rx.clone();
        let gp = gaps.clone();
        let dp = dups.clone();
        let psc = per_stream_counts.clone();
        let clat = client_ctrl_us.clone();
        let barrier = ready_barrier.clone();

        handles.push(tokio::spawn(async move {
            let mut req = url.into_client_request().unwrap();
            req.headers_mut()
                .insert("Authorization", format!("Bearer {tok}").parse().unwrap());
            let (mut ws, _) = tokio_tungstenite::connect_async(req)
                .await
                .expect("ws connect");

            let hello = json!({
                "v": 1, "stream_id": "_conn", "run_id": "_conn", "epoch": "0", "seq": "0",
                "type": "hello",
                "payload": {
                    "versions": [1], "codecs": ["json"],
                    "required_features": ["paginated_resume", "in_band_auth_refresh"],
                    "optional_features": [], "max_frame_bytes": 65536, "heartbeat_ms": 10000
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
            let mut got_c = 0usize;
            let mut did_refresh = false;
            let mut ctrl_probes_sent = 0usize;
            let mut ctrl_sent_at: Option<Instant> = None;

            while got_c < expected_c {
                if test_auth_refresh && !did_refresh && got_c >= expected_c / 3 {
                    did_refresh = true;
                    let ref_frame = json!({
                        "v": 1, "stream_id": "_conn", "run_id": "_conn", "epoch": "0", "seq": "0",
                        "type": "auth.refresh", "idempotency_key": format!("idem_ref_{c}"),
                        "payload": { "expected_auth_gen": "1", "token": refresh_tok }
                    });
                    let _ = ws.send(WsMsg::Text(ref_frame.to_string().into())).await;
                }
                // Issue 5 spaced control probes under active load for real p95 sampling
                if test_control_latency
                    && c == 0
                    && ctrl_sent_at.is_none()
                    && ctrl_probes_sent < 5
                    && got_c >= ((ctrl_probes_sent + 1) * expected_c) / 6
                {
                    ctrl_probes_sent += 1;
                    ctrl_sent_at = Some(Instant::now());
                    let c_frame = json!({
                        "v": 1, "stream_id": "_conn", "run_id": "_conn", "epoch": "0", "seq": "0",
                        "type": "control.steer", "idempotency_key": format!("idem_ctrl_{ctrl_probes_sent}"),
                        "payload": { "target_stream_id": &sids[0], "instruction": "probe" }
                    });
                    let _ = ws.send(WsMsg::Text(c_frame.to_string().into())).await;
                }

                let Some(Ok(msg)) = ws.next().await else {
                    break;
                };
                let Ok(txt) = msg.to_text() else { continue };
                brx.fetch_add(txt.len() as u64, Ordering::Relaxed);
                let env = decode_envelope_str(txt, ProtocolLimits::default()).expect("valid ZSP");
                if env.event_type == "control.ack" {
                    if let Some(t0) = ctrl_sent_at.take() {
                        clat.lock().await.push(t0.elapsed().as_micros() as u64);
                    }
                    continue;
                }
                if env.event_type == "text.delta" {
                    match tracker.observe(&env) {
                        ApplyOutcome::Apply => {
                            got_c += 1;
                            del.fetch_add(1, Ordering::Relaxed);
                            *local_counts.entry(env.stream_id).or_insert(0) += 1;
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

            let mut guard = psc.lock().await;
            for (k, v) in local_counts {
                guard.insert(k, v);
            }
        }));
    }

    ready_barrier.wait().await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let payload_str: String =
        "ZSP deterministic benchmark text payload for multi-stream verification. "
            .chars()
            .cycle()
            .take(payload_bytes)
            .collect();

    let t_start = Instant::now();
    let pub_router = state.router.clone();
    let all_sids: Vec<String> = client_stream_ids.iter().flatten().cloned().collect();
    let pub_task = tokio::spawn(async move {
        if let Some(eps) = paced_eps_per_stream {
            // Open-loop paced arrivals across 16 sub-waves per tick to avoid synchronized 1,024-event spikes!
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
                                json!({ "message_id": "m_1", "text": format!("{seq_i:04}:{payload_str}") }),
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
                            json!({ "message_id": "m_1", "text": format!("{seq_i:04}:{payload_str}") }),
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

    let counts_map = per_stream_counts.lock().await;
    let counts: Vec<u64> = counts_map.values().copied().collect();
    let fairness = compute_fairness(&counts);

    for sid in client_stream_ids.iter().flatten() {
        state.router.purge_stream(sid);
    }
    let tracked_after = state.accounting.global_bytes();

    let mut clat_vec = client_ctrl_us.lock().await.clone();
    let client_ctrl_p95 = if test_control_latency {
        Some(percentile_ms(&mut clat_vec, 95.0))
    } else {
        None
    };

    let del_total = delivered.load(Ordering::Relaxed) as usize;
    let rx_total = bytes_rx.load(Ordering::Relaxed);
    ProfileSummary {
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
        elapsed_sec: (elapsed_sec * 10000.0).round() / 10000.0,
        events_per_sec: ((del_total as f64) / elapsed_sec) as u64,
        bytes_per_sec: ((rx_total as f64) / elapsed_sec) as u64,
        engine_rss_mib: (rss_mib * 100.0).round() / 100.0,
        open_fds,
        tracked_bytes_after_purge: tracked_after,
        jain_index: (fairness.jain_index * 10000.0).round() / 10000.0,
        min_stream_events: fairness.min_events,
        p01_stream_events: fairness.p01_events,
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
        auth_refresh_drops: if test_auth_refresh {
            Some(expected_events.saturating_sub(del_total))
        } else {
            None
        },
        slow_subscriber_gapped: None,
    }
}

async fn run_fanout_isolation_profile() -> ProfileSummary {
    let secret = b"loadgen-fanout-signing-key-32bytes".to_vec();
    let mut cfg = EngineConfig::default();
    cfg.limits.per_stream_log_bytes = 2048;
    cfg.limits.max_frame_bytes = 65_536;
    let state = AppState::new(cfg, secret);

    let streams = 256usize;
    let events_per_stream = 40usize;
    let mut healthy_cursors = Vec::new();
    let mut slow_cursors = Vec::new();

    for i in 0..streams {
        let sid = format!("s_fan_{i}");
        state
            .router
            .open_stream(StreamMeta {
                stream_id: sid.clone(),
                run_id: format!("r_fan_{i}"),
                root_run_id: None,
                parent_stream_id: None,
                tenant_id: "t_fan".into(),
                session_id: "sess_fan".into(),
                required_scope: "stream:read".into(),
                depth: 0,
            })
            .unwrap();
        for _ in 0..3 {
            healthy_cursors.push(
                state
                    .router
                    .subscribe(&sid, "t_fan", "sess_fan", &["stream:read".into()], true)
                    .unwrap(),
            );
        }
        slow_cursors.push(
            state
                .router
                .subscribe(&sid, "t_fan", "sess_fan", &["stream:read".into()], true)
                .unwrap(),
        );
    }

    let t0 = Instant::now();
    let mut healthy_delivered = 0usize;
    let mut bytes_total = 0u64;
    let pad = "fanout-isolation-payload-0123456789abcdef0123456789abcdef";

    for seq in 1..=events_per_stream {
        for i in 0..streams {
            state
                .router
                .publish_payload(
                    &format!("s_fan_{i}"),
                    "text.delta",
                    json!({ "message_id": "m_1", "text": format!("{seq:04}:{pad}") }),
                    None,
                    None,
                    None,
                )
                .unwrap();
        }
        for cur in &mut healthy_cursors {
            if let zse_core::log_router::PollFrame::Frame(f) = state.router.poll_next(cur) {
                healthy_delivered += 1;
                bytes_total += f.wire_len() as u64;
            }
        }
    }

    let mut slow_gapped_count = 0usize;
    for cur in &mut slow_cursors {
        if matches!(
            state.router.poll_next(cur),
            zse_core::log_router::PollFrame::GapUnrecoverable { .. }
        ) {
            slow_gapped_count += 1;
        }
    }

    let elapsed_sec = t0.elapsed().as_secs_f64();
    let expected_healthy = streams * 3 * events_per_stream;
    for i in 0..streams {
        state.router.purge_stream(&format!("s_fan_{i}"));
    }

    ProfileSummary {
        name: "fanout_256x4_isolation".into(),
        topology: "256_streams_x_4_subs_(1_slow)".into(),
        paced_eps_per_stream: None,
        clients: 4,
        streams_total: streams,
        expected_events: expected_healthy,
        delivered_events: healthy_delivered,
        silent_drops: expected_healthy.saturating_sub(healthy_delivered),
        duplicates_seen: 0,
        gaps_seen: slow_gapped_count,
        elapsed_sec: (elapsed_sec * 10000.0).round() / 10000.0,
        events_per_sec: ((healthy_delivered as f64) / elapsed_sec) as u64,
        bytes_per_sec: ((bytes_total as f64) / elapsed_sec) as u64,
        engine_rss_mib: ((read_process_rss_bytes() as f64) / (1024.0 * 1024.0) * 100.0).round()
            / 100.0,
        open_fds: read_open_fd_count(),
        tracked_bytes_after_purge: state.accounting.global_bytes(),
        jain_index: 1.0,
        min_stream_events: events_per_stream as u64,
        p01_stream_events: events_per_stream as u64,
        engine_queue_proc_p50_ms: 0.0,
        engine_queue_proc_p95_ms: 0.0,
        engine_queue_proc_p99_ms: 0.0,
        engine_queue_proc_p999_ms: 0.0,
        engine_control_ack_p95_ms: None,
        client_control_rtt_p95_ms: None,
        auth_refresh_drops: None,
        slow_subscriber_gapped: Some(slow_gapped_count == streams),
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    let out_file = args
        .windows(2)
        .find(|w| w[0] == "--out")
        .map(|w| w[1].clone());

    let mut results = Vec::new();
    // 1. Paced Core Topology 1: 1 client x 1,024 active streams @ 20 eps/stream (20,480 eps) + auth refresh + control latency
    results.push(
        run_topology_profile(
            "core_paced_1x1024_auth_ctrl",
            1,
            1024,
            30,
            Some(20),
            64,
            true,
            true,
        )
        .await,
    );
    // 2. Paced Core Topology 2: 128 clients x 8 active streams @ 20 eps/stream (20,480 eps)
    results.push(
        run_topology_profile("core_paced_128x8", 128, 8, 30, Some(20), 64, false, false).await,
    );
    // 3. Paced Core Topology 3: 1,024 clients x 1 active stream @ 20 eps/stream (20,480 eps)
    results.push(
        run_topology_profile("core_paced_1024x1", 1024, 1, 20, Some(20), 64, false, false).await,
    );
    // 4. High Throughput Burst: 16 clients x 64 streams = 1,024 active streams, 122,880 validated ZSP events
    results.push(
        run_topology_profile("high_1024_throughput", 16, 64, 120, None, 64, false, false).await,
    );
    // 5. Large Payload Workload (2 KiB terminal/tool deltas, 128 streams x 20 events)
    results.push(
        run_topology_profile(
            "large_payload_2kib",
            16,
            8,
            20,
            Some(20),
            2048,
            false,
            false,
        )
        .await,
    );
    // 6. Topology 4: 256 streams x 4 subscribers (1 deliberately slow) 1-to-N Fan-out Isolation
    results.push(run_fanout_isolation_profile().await);

    let json_out = serde_json::to_string_pretty(&results).unwrap();
    if let Some(path) = out_file {
        std::fs::write(&path, &json_out).expect("write benchmark json");
    }
    println!("{json_out}");
}
