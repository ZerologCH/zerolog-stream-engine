//! Zero-Retention Prometheus Metrics Registry (Master Plan §4.3 & Threat T-21).
//! Strictly closed-enum low-cardinality labels ONLY — zero user/tenant/stream IDs or payloads.

use crate::accounting::MemoryAccounting;
use crate::log_router::StreamRouter;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const LATENCY_SAMPLE_CAP: usize = 65_536;

#[derive(Debug, Default)]
pub struct EngineMetrics {
    pub active_clients: AtomicU64,
    pub ws_connections_total: AtomicU64,
    pub sse_connections_total: AtomicU64,
    pub auth_refresh_ok: AtomicU64,
    pub auth_refresh_fail: AtomicU64,
    pub auth_revocations_enforced: AtomicU64,
    pub control_cancel_total: AtomicU64,
    pub control_abort_all_total: AtomicU64,
    pub budget_exhausted_total: AtomicU64,
    pub stalled_upstream_total: AtomicU64,
    pub ssrf_blocked_total: AtomicU64,
    pub origin_blocked_total: AtomicU64,
    pub scheduler_lag_us_sum: AtomicU64,
    pub scheduler_lag_samples: AtomicU64,
    pub control_ack_us_sum: AtomicU64,
    pub control_ack_samples: AtomicU64,
    lag_ring: Mutex<Vec<u64>>,
    ctrl_ring: Mutex<Vec<u64>>,
}

impl EngineMetrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn observe_scheduler_lag_us(&self, us: u64) {
        self.scheduler_lag_us_sum.fetch_add(us, Ordering::Relaxed);
        let n = self.scheduler_lag_samples.fetch_add(1, Ordering::Relaxed);
        if n < LATENCY_SAMPLE_CAP as u64 {
            if let Ok(mut ring) = self.lag_ring.try_lock() {
                if ring.len() < LATENCY_SAMPLE_CAP {
                    ring.push(us);
                }
            }
        }
    }

    pub fn observe_control_ack_us(&self, us: u64) {
        self.control_ack_us_sum.fetch_add(us, Ordering::Relaxed);
        self.control_ack_samples.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut ring) = self.ctrl_ring.lock() {
            if ring.len() < 4096 {
                ring.push(us);
            }
        }
    }

    pub fn scheduler_lag_percentiles_ms(&self) -> (f64, f64, f64, f64) {
        let mut v = self.lag_ring.lock().expect("lag_ring").clone();
        percentiles_ms(&mut v)
    }

    pub fn control_ack_percentiles_ms(&self) -> (f64, f64, f64, f64) {
        let mut v = self.ctrl_ring.lock().expect("ctrl_ring").clone();
        percentiles_ms(&mut v)
    }

    pub fn render_prometheus(
        &self,
        router: &StreamRouter,
        accounting: &MemoryAccounting,
    ) -> String {
        let rss_bytes = read_process_rss_bytes();
        let open_fds = read_open_fd_count();
        let mut out = String::with_capacity(2048);
        use std::fmt::Write;
        let _ = writeln!(
            out,
            "# HELP zse_active_streams Currently open logical streams"
        );
        let _ = writeln!(out, "# TYPE zse_active_streams gauge");
        let _ = writeln!(
            out,
            "zse_active_streams {}",
            router.active_streams_count.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "# HELP zse_active_clients Currently connected clients");
        let _ = writeln!(out, "# TYPE zse_active_clients gauge");
        let _ = writeln!(
            out,
            "zse_active_clients {}",
            self.active_clients.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP zse_tracked_log_bytes Tracked immutable frame bytes across all owners"
        );
        let _ = writeln!(out, "# TYPE zse_tracked_log_bytes gauge");
        let _ = writeln!(out, "zse_tracked_log_bytes {}", accounting.global_bytes());
        let _ = writeln!(
            out,
            "zse_tracked_log_peak_bytes {}",
            accounting.peak_global_bytes()
        );
        let _ = writeln!(out, "# TYPE zse_events_published_total counter");
        let _ = writeln!(
            out,
            "zse_events_published_total {}",
            router.total_published.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "# TYPE zse_frames_evicted_total counter");
        let _ = writeln!(
            out,
            "zse_frames_evicted_total {}",
            router.total_evicted.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "# TYPE zse_gaps_total counter");
        let _ = writeln!(
            out,
            "zse_gaps_total {}",
            router.total_gaps.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "# TYPE zse_connections_total counter");
        let _ = writeln!(
            out,
            "zse_connections_total{{transport=\"ws\"}} {}",
            self.ws_connections_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "zse_connections_total{{transport=\"sse\"}} {}",
            self.sse_connections_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "# TYPE zse_auth_events_total counter");
        let _ = writeln!(
            out,
            "zse_auth_events_total{{outcome=\"refresh_ok\"}} {}",
            self.auth_refresh_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "zse_auth_events_total{{outcome=\"refresh_fail\"}} {}",
            self.auth_refresh_fail.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "zse_auth_events_total{{outcome=\"revoked\"}} {}",
            self.auth_revocations_enforced.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "# TYPE zse_control_events_total counter");
        let _ = writeln!(
            out,
            "zse_control_events_total{{kind=\"cancel\"}} {}",
            self.control_cancel_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "zse_control_events_total{{kind=\"abort_all\"}} {}",
            self.control_abort_all_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "# TYPE zse_guardrail_triggers_total counter");
        let _ = writeln!(
            out,
            "zse_guardrail_triggers_total{{kind=\"budget_exhausted\"}} {}",
            self.budget_exhausted_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "zse_guardrail_triggers_total{{kind=\"stalled_upstream\"}} {}",
            self.stalled_upstream_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "zse_guardrail_triggers_total{{kind=\"ssrf_blocked\"}} {}",
            self.ssrf_blocked_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "zse_guardrail_triggers_total{{kind=\"origin_blocked\"}} {}",
            self.origin_blocked_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "# TYPE zse_process_rss_bytes gauge");
        let _ = writeln!(out, "zse_process_rss_bytes {rss_bytes}");
        let _ = writeln!(out, "# TYPE zse_process_open_fds gauge");
        let _ = writeln!(out, "zse_process_open_fds {open_fds}");
        out
    }
}

pub fn read_process_rss_bytes() -> u64 {
    if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
        if let Some(rss_pages) = statm.split_whitespace().nth(1) {
            if let Ok(pages) = rss_pages.parse::<u64>() {
                return pages.saturating_mul(4096);
            }
        }
    }
    0
}

pub fn read_open_fd_count() -> u64 {
    std::fs::read_dir("/proc/self/fd")
        .map(|it| it.count() as u64)
        .unwrap_or(0)
}

fn percentiles_ms(samples_us: &mut [u64]) -> (f64, f64, f64, f64) {
    if samples_us.is_empty() {
        return (0.0, 0.0, 0.0, 0.0);
    }
    samples_us.sort_unstable();
    let pick = |p: f64| {
        let idx =
            (((p / 100.0) * (samples_us.len() as f64)).floor() as usize).min(samples_us.len() - 1);
        ((samples_us[idx] as f64) / 1000.0 * 1000.0).round() / 1000.0
    };
    (pick(50.0), pick(95.0), pick(99.0), pick(99.9))
}
