//! Unified per-stream bounded log + per-subscriber read cursors (ADR-0005).
//!
//! Architecture properties:
//! - Sharded across 64 independent lock shards (zero global mutex on hot path).
//! - ZERO lock guards held across `.await` (`#![deny(clippy::await_holding_lock)]`).
//! - O(streams) payload memory: replay and live fan-out share ONE immutable `Arc<TrackedFrame>` ring.
//! - Atomic subscribe/resume cut: zero race between replay eviction and live attachment.
//! - Execution decoupling: slow subscribers are lapped and detached cleanly with `gap_unrecoverable`
//!   without ever stalling healthy peer subscribers or upstream providers.

use crate::accounting::{MemoryAccounting, TrackedFrame};
use crate::config::RuntimeLimits;
use bytes::Bytes;
use std::collections::{HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use zerolog_stream_protocol::{encode_envelope, DecimalU64, Envelope, ProtocolLimits};

const SHARD_COUNT: usize = 64;

#[derive(Debug, Clone)]
pub struct StreamMeta {
    pub stream_id: String,
    pub run_id: String,
    pub root_run_id: Option<String>,
    pub parent_stream_id: Option<String>,
    pub tenant_id: String,
    pub session_id: String,
    pub required_scope: String,
    pub depth: usize,
}

#[derive(Debug)]
struct StreamEntry {
    meta: StreamMeta,
    epoch: u64,
    next_seq: u64,
    closed: bool,
    closed_at: Option<Instant>,
    ring: VecDeque<Arc<TrackedFrame>>,
    ring_bytes: usize,
    snapshot: Option<(u64, Arc<TrackedFrame>)>,
    notify: Arc<Notify>,
    subscriber_wakers: Vec<Weak<Notify>>,
}

impl StreamEntry {
    fn wake_subscribers(&mut self) -> Vec<Arc<Notify>> {
        let mut live = Vec::with_capacity(self.subscriber_wakers.len());
        self.subscriber_wakers.retain(|w| {
            if let Some(n) = w.upgrade() {
                live.push(n);
                true
            } else {
                false
            }
        });
        live
    }

    fn oldest_seq(&self) -> Option<u64> {
        self.ring.front().map(|f| f.seq)
    }

    fn latest_seq(&self) -> u64 {
        self.next_seq.saturating_sub(1)
    }

    fn evict_expired_and_oversized(&mut self, max_bytes: usize, ttl: Duration) -> usize {
        let mut evicted = 0usize;
        let now = Instant::now();
        while let Some(front) = self.ring.front() {
            let expired = !ttl.is_zero() && now.duration_since(front.enqueued_at) > ttl;
            let over_cap = self.ring_bytes > max_bytes && self.ring.len() > 1;
            if expired || over_cap {
                if let Some(popped) = self.ring.pop_front() {
                    self.ring_bytes = self.ring_bytes.saturating_sub(popped.wire_len());
                    evicted += 1;
                }
            } else {
                break;
            }
        }
        evicted
    }

    fn force_evict_oldest(&mut self) -> Option<usize> {
        self.ring.pop_front().map(|f| {
            let len = f.wire_len();
            self.ring_bytes = self.ring_bytes.saturating_sub(len);
            len
        })
    }
}

#[derive(Debug)]
pub struct SubscriberCursor {
    pub stream_id: String,
    pub tenant_id: String,
    pub epoch: u64,
    pub next_seq: u64,
    pub notify: Arc<Notify>,
    pub detached: AtomicBool,
}

#[derive(Debug, Clone)]
pub enum PollFrame {
    Frame(Arc<TrackedFrame>),
    Empty,
    Closed,
    GapUnrecoverable {
        expected_seq: u64,
        oldest_available: u64,
    },
    EpochReset {
        new_epoch: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeDecision {
    Replayed {
        epoch: u64,
        from_seq: u64,
        to_seq: u64,
    },
    Snapshot {
        epoch: u64,
        snapshot_seq: u64,
    },
    GapUnrecoverable,
    PolicyBlocked,
}

pub struct StreamRouter {
    shards: Vec<Mutex<HashMap<String, StreamEntry>>>,
    /// O(1) index of active (non-closed) streams per `(tenant_id, session_id)`.
    /// Lock order: ALWAYS acquire a shard lock BEFORE `session_active_counts` (never reverse).
    session_active_counts: Mutex<HashMap<(String, String), usize>>,
    accounting: Arc<MemoryAccounting>,
    limits: RuntimeLimits,
    privacy_disable_replay: bool,
    start_instant: Instant,
    last_purge_ms: AtomicU64,
    evict_backoff_until_ms: AtomicU64,
    pub total_published: AtomicU64,
    pub total_evicted: AtomicU64,
    pub total_gaps: AtomicU64,
    pub active_streams_count: AtomicU64,
    pub closed_streams_count: AtomicU64,
}

impl StreamRouter {
    pub fn new(
        accounting: Arc<MemoryAccounting>,
        limits: RuntimeLimits,
        privacy_disable_replay: bool,
    ) -> Arc<Self> {
        let mut shards = Vec::with_capacity(SHARD_COUNT);
        for _ in 0..SHARD_COUNT {
            shards.push(Mutex::new(HashMap::new()));
        }
        Arc::new(Self {
            shards,
            session_active_counts: Mutex::new(HashMap::new()),
            accounting,
            limits,
            privacy_disable_replay,
            start_instant: Instant::now(),
            last_purge_ms: AtomicU64::new(0),
            evict_backoff_until_ms: AtomicU64::new(0),
            total_published: AtomicU64::new(0),
            total_evicted: AtomicU64::new(0),
            total_gaps: AtomicU64::new(0),
            active_streams_count: AtomicU64::new(0),
            closed_streams_count: AtomicU64::new(0),
        })
    }

    fn elapsed_ms(&self) -> u64 {
        self.start_instant.elapsed().as_millis() as u64
    }

    fn shard_idx(&self, stream_id: &str) -> usize {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        stream_id.hash(&mut h);
        (h.finish() as usize) % SHARD_COUNT
    }

    pub fn accounting(&self) -> &Arc<MemoryAccounting> {
        &self.accounting
    }

    pub fn open_stream(&self, meta: StreamMeta) -> Result<u64, &'static str> {
        if meta.depth > self.limits.max_subagent_depth {
            return Err("subagent_depth_exceeded");
        }
        let idx = self.shard_idx(&meta.stream_id);
        let mut shard = self.shards[idx].lock().expect("shard mutex");
        if let Some(existing) = shard.get(&meta.stream_id) {
            // Strict cross-tenant/session isolation: NEVER allow another owner to hijack an existing stream!
            if existing.meta.tenant_id != meta.tenant_id
                || existing.meta.session_id != meta.session_id
            {
                return Err("stream_owner_mismatch");
            }
            return Ok(existing.epoch);
        }
        let session_key = (meta.tenant_id.clone(), meta.session_id.clone());
        let entry = StreamEntry {
            meta: meta.clone(),
            epoch: 1,
            next_seq: 1,
            closed: false,
            closed_at: None,
            ring: VecDeque::new(),
            ring_bytes: 0,
            snapshot: None,
            notify: Arc::new(Notify::new()),
            subscriber_wakers: Vec::new(),
        };
        shard.insert(meta.stream_id, entry);
        {
            let mut counts = self
                .session_active_counts
                .lock()
                .expect("session_active_counts mutex");
            *counts.entry(session_key).or_insert(0) += 1;
        }
        self.active_streams_count.fetch_add(1, Ordering::Relaxed);
        Ok(1)
    }

    /// Verify that `stream_id` exists and belongs to `(tenant_id, session_id)` (B1/B3 ownership guard).
    pub fn assert_stream_owner(&self, stream_id: &str, tenant_id: &str, session_id: &str) -> bool {
        let idx = self.shard_idx(stream_id);
        let shard = self.shards[idx].lock().expect("shard mutex");
        shard
            .get(stream_id)
            .is_some_and(|e| e.meta.tenant_id == tenant_id && e.meta.session_id == session_id)
    }

    /// O(1) single-shard check whether `stream_id` currently exists and is open (not closed).
    pub fn is_stream_open(&self, stream_id: &str) -> bool {
        let idx = self.shard_idx(stream_id);
        let shard = self.shards[idx].lock().expect("shard mutex");
        shard.get(stream_id).is_some_and(|e| !e.closed)
    }

    /// O(1) count of active (non-closed) streams owned by a session (cumulative session quota & GC).
    pub fn session_active_stream_count(&self, tenant_id: &str, session_id: &str) -> usize {
        let counts = self
            .session_active_counts
            .lock()
            .expect("session_active_counts mutex");
        counts
            .get(&(tenant_id.to_string(), session_id.to_string()))
            .copied()
            .unwrap_or(0)
    }

    fn decrement_session_active_count(&self, tenant_id: &str, session_id: &str) {
        let mut counts = self
            .session_active_counts
            .lock()
            .expect("session_active_counts mutex");
        let key = (tenant_id.to_string(), session_id.to_string());
        if let Some(c) = counts.get_mut(&key) {
            if *c <= 1 {
                counts.remove(&key);
            } else {
                *c -= 1;
            }
        }
        if counts.capacity() > 256 && counts.len().saturating_mul(4) < counts.capacity() {
            let target = counts.len().max(64);
            counts.shrink_to(target);
        }
    }

    /// Return all active stream IDs owned by `(tenant_id, session_id)` (for atomic `abort_all`).
    pub fn session_active_streams(&self, tenant_id: &str, session_id: &str) -> Vec<String> {
        let mut out = Vec::new();
        for shard_lock in &self.shards {
            let shard = shard_lock.lock().expect("shard mutex");
            for entry in shard.values() {
                if !entry.closed
                    && entry.meta.tenant_id == tenant_id
                    && entry.meta.session_id == session_id
                {
                    out.push(entry.meta.stream_id.clone());
                }
            }
        }
        out
    }

    /// Publish a normalized ZSP payload to a logical stream.
    /// Assigns monotonic `(epoch, seq)` atomically, validates & encodes wire JSON,
    /// enforces per-stream, per-tenant, and global caps without blocking producers.
    pub fn publish_payload(
        &self,
        stream_id: &str,
        event_type: &str,
        payload: serde_json::Value,
        message_id: Option<String>,
        tool_call_id: Option<String>,
        traceparent: Option<String>,
    ) -> Result<Arc<TrackedFrame>, String> {
        let idx = self.shard_idx(stream_id);
        let (frame, tenant_id_for_cap, notify, wakers) = {
            let mut shard = self.shards[idx].lock().expect("shard mutex");
            let entry = shard
                .get_mut(stream_id)
                .ok_or_else(|| format!("stream not found: {stream_id}"))?;
            if entry.closed {
                return Err("stream already closed".into());
            }

            let epoch = entry.epoch;
            let seq = entry.next_seq;
            let env = Envelope {
                v: 1,
                stream_id: entry.meta.stream_id.clone(),
                run_id: entry.meta.run_id.clone(),
                epoch: DecimalU64(epoch),
                seq: DecimalU64(seq),
                event_type: event_type.to_string(),
                payload,
                root_run_id: entry.meta.root_run_id.clone(),
                parent_stream_id: entry.meta.parent_stream_id.clone(),
                agent_id: None,
                message_id,
                tool_call_id,
                ts_ms: None,
                traceparent,
                idempotency_key: None,
            };

            let proto_limits = ProtocolLimits {
                max_frame_bytes: self.limits.max_frame_bytes,
                ..ProtocolLimits::default()
            };
            let encoded = encode_envelope(&env, proto_limits).map_err(|e| e.to_string())?;
            let wire = Bytes::from(encoded);

            entry.next_seq = seq
                .checked_add(1)
                .ok_or_else(|| "seq exhausted".to_string())?;
            let tracked = self.accounting.track_frame(
                &entry.meta.tenant_id,
                entry.meta.stream_id.clone(),
                epoch,
                seq,
                event_type.to_string(),
                wire,
            );

            // Push into unified stream log
            entry.ring_bytes += tracked.wire_len();
            entry.ring.push_back(Arc::clone(&tracked));

            // Strict zero-retention privacy mode: NEVER cache replay snapshots and drop prior frames!
            if !self.privacy_disable_replay && event_type == "state.snapshot" {
                entry.snapshot = Some((seq, Arc::clone(&tracked)));
            }

            let evicted = if self.privacy_disable_replay {
                let mut ev = 0usize;
                while entry.ring.len() > 1 {
                    if entry.force_evict_oldest().is_some() {
                        ev += 1;
                    }
                }
                ev
            } else {
                let ttl = Duration::from_secs(self.limits.replay_ttl_secs);
                entry.evict_expired_and_oversized(self.limits.per_stream_log_bytes, ttl)
            };
            if evicted > 0 {
                self.total_evicted
                    .fetch_add(evicted as u64, Ordering::Relaxed);
            }

            let wakers = entry.wake_subscribers();
            (
                tracked,
                entry.meta.tenant_id.clone(),
                Arc::clone(&entry.notify),
                wakers,
            )
        };

        // Enforce per-tenant AND global memory caps outside shard lock (never wait under lock!)
        self.enforce_memory_caps_if_needed(&tenant_id_for_cap);

        self.total_published.fetch_add(1, Ordering::Relaxed);
        notify.notify_waiters();
        for w in wakers {
            w.notify_one();
        }
        Ok(frame)
    }

    /// Deterministic per-tenant & global cap eviction:
    /// 1. Always reclaims expired/closed streams FIRST so dead streams NEVER evict live active streams.
    /// 2. Enforces `per_tenant_log_bytes` strictly against the offending tenant only.
    /// 3. Enforces `global_log_bytes` against the heaviest tenant first (noisy-neighbor isolation).
    /// 4. Performs at most one bounded pass per threshold so pinned/1-frame rings never stall O(N).
    fn enforce_memory_caps_if_needed(&self, active_tenant_id: &str) {
        let over_tenant =
            self.accounting.tenant_bytes(active_tenant_id) >= self.limits.per_tenant_log_bytes;
        let over_global = self.accounting.global_bytes() >= self.limits.global_log_bytes;
        if !over_tenant && !over_global {
            return;
        }

        let now_ms = self.elapsed_ms();
        // Fast path: reclaim closed streams older than replay_ttl_secs, rate-limited to avoid O(N) scan per publish.
        let ttl = Duration::from_secs(self.limits.replay_ttl_secs);
        if !ttl.is_zero() && self.closed_streams_count.load(Ordering::Relaxed) > 0 {
            let last_purge = self.last_purge_ms.load(Ordering::Relaxed);
            if now_ms.saturating_sub(last_purge) >= 250
                && self
                    .last_purge_ms
                    .compare_exchange(last_purge, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                let _ = self.purge_closed_streams(ttl);
            }
        }

        // Back off briefly if a recent full eviction sweep freed 0 frames (e.g. pinned/1-frame rings at cap).
        if now_ms < self.evict_backoff_until_ms.load(Ordering::Relaxed) {
            return;
        }

        let mut freed_total = 0usize;
        if self.accounting.tenant_bytes(active_tenant_id) >= self.limits.per_tenant_log_bytes {
            let target_down = (self.limits.per_tenant_log_bytes * 7) / 8;
            freed_total += self.evict_tenant_until(active_tenant_id, target_down, true);
        }

        if self.accounting.global_bytes() >= self.limits.global_log_bytes {
            let target_global = (self.limits.global_log_bytes * 7) / 8;
            if let Some((heaviest, _)) = self.accounting.heaviest_tenant() {
                freed_total += self.evict_tenant_until(&heaviest, target_global, false);
            }
            if self.accounting.global_bytes() >= self.limits.global_log_bytes {
                // Single bounded fallback pass (closed streams first when any exist, then open streams)
                let has_closed = self.closed_streams_count.load(Ordering::Relaxed) > 0;
                for closed_only in [true, false] {
                    if closed_only && !has_closed {
                        continue;
                    }
                    for shard_lock in &self.shards {
                        let mut shard = shard_lock.lock().expect("shard mutex");
                        for entry in shard.values_mut() {
                            if closed_only && !entry.closed {
                                continue;
                            }
                            let min_keep = if entry.closed { 0 } else { 1 };
                            while entry.ring.len() > min_keep
                                && self.accounting.global_bytes() >= self.limits.global_log_bytes
                            {
                                if entry.force_evict_oldest().is_some() {
                                    self.total_evicted.fetch_add(1, Ordering::Relaxed);
                                    freed_total += 1;
                                } else {
                                    break;
                                }
                            }
                        }
                        if self.accounting.global_bytes() < target_global {
                            return;
                        }
                    }
                }
            }
        }

        if freed_total == 0 {
            self.evict_backoff_until_ms
                .store(now_ms.saturating_add(50), Ordering::Relaxed);
        }
    }

    fn evict_tenant_until(
        &self,
        tenant_id: &str,
        target_bytes: usize,
        check_tenant_counter: bool,
    ) -> usize {
        let mut freed = 0usize;
        let has_closed = self.closed_streams_count.load(Ordering::Relaxed) > 0;
        // Two-stage pass: drain closed streams first (down to 0 frames), only touching open streams if still over budget.
        for closed_only in [true, false] {
            if closed_only && !has_closed {
                continue;
            }
            for shard_lock in &self.shards {
                let mut shard = shard_lock.lock().expect("shard mutex");
                for entry in shard.values_mut() {
                    if entry.meta.tenant_id != tenant_id {
                        continue;
                    }
                    if closed_only && !entry.closed {
                        continue;
                    }
                    let min_keep = if entry.closed { 0 } else { 1 };
                    while entry.ring.len() > min_keep {
                        let current = if check_tenant_counter {
                            self.accounting.tenant_bytes(tenant_id)
                        } else {
                            self.accounting.global_bytes()
                        };
                        if current <= target_bytes {
                            break;
                        }
                        if entry.force_evict_oldest().is_some() {
                            self.total_evicted.fetch_add(1, Ordering::Relaxed);
                            freed += 1;
                        } else {
                            break;
                        }
                    }
                }
                let current = if check_tenant_counter {
                    self.accounting.tenant_bytes(tenant_id)
                } else {
                    self.accounting.global_bytes()
                };
                if current <= target_bytes {
                    return freed;
                }
            }
        }
        freed
    }

    /// Register a connection-level `Notify` waker on a subscribed stream for event-driven wakeup.
    pub fn register_connection_waker(&self, stream_id: &str, waker: &Arc<Notify>) {
        let idx = self.shard_idx(stream_id);
        let mut shard = self.shards[idx].lock().expect("shard mutex");
        if let Some(entry) = shard.get_mut(stream_id) {
            let ptr = Arc::as_ptr(waker);
            let already = entry.subscriber_wakers.iter().any(|w| {
                w.upgrade()
                    .is_some_and(|existing| Arc::as_ptr(&existing) == ptr)
            });
            if !already {
                entry.subscriber_wakers.push(Arc::downgrade(waker));
            }
        }
    }

    /// Atomic live subscribe (checks tenant, session, and scope AuthZ; returns uniform None on denial
    /// to prevent existence oracle T-18).
    pub fn subscribe(
        &self,
        stream_id: &str,
        tenant_id: &str,
        session_id: &str,
        scopes: &[String],
        from_beginning: bool,
    ) -> Option<SubscriberCursor> {
        let idx = self.shard_idx(stream_id);
        let shard = self.shards[idx].lock().expect("shard mutex");
        let entry = shard.get(stream_id)?;
        if entry.meta.tenant_id != tenant_id
            || entry.meta.session_id != session_id
            || (!entry.meta.required_scope.is_empty()
                && !scopes
                    .iter()
                    .any(|s| s == &entry.meta.required_scope || s == "*"))
        {
            return None;
        }
        // In zero-retention privacy mode, NEVER replay historical frames on subscribe!
        let next_seq = if from_beginning && !self.privacy_disable_replay {
            entry.oldest_seq().unwrap_or(entry.next_seq)
        } else {
            entry.next_seq
        };
        Some(SubscriberCursor {
            stream_id: stream_id.to_string(),
            tenant_id: tenant_id.to_string(),
            epoch: entry.epoch,
            next_seq,
            notify: Arc::clone(&entry.notify),
            detached: AtomicBool::new(false),
        })
    }

    /// Atomic replay/snapshot cut for `resume.request` (ADR-0001/0002/0005).
    pub fn resume_stream(
        &self,
        stream_id: &str,
        tenant_id: &str,
        session_id: &str,
        scopes: &[String],
        requested_epoch: u64,
        last_applied_seq: u64,
    ) -> (ResumeDecision, Option<SubscriberCursor>) {
        let idx = self.shard_idx(stream_id);
        let shard = self.shards[idx].lock().expect("shard mutex");
        let Some(entry) = shard.get(stream_id) else {
            // Uniform policy_blocked prevents stream existence oracle (T-18)
            return (ResumeDecision::PolicyBlocked, None);
        };
        if entry.meta.tenant_id != tenant_id
            || entry.meta.session_id != session_id
            || (!entry.meta.required_scope.is_empty()
                && !scopes
                    .iter()
                    .any(|s| s == &entry.meta.required_scope || s == "*"))
        {
            return (ResumeDecision::PolicyBlocked, None);
        }

        if self.privacy_disable_replay {
            // Strict zero-retention mode: no replay and no cached snapshot fallback!
            self.total_gaps.fetch_add(1, Ordering::Relaxed);
            return (ResumeDecision::GapUnrecoverable, None);
        }

        let needed_seq = last_applied_seq.saturating_add(1);
        let latest = entry.latest_seq();

        if requested_epoch == entry.epoch {
            // Cursor ahead of server tail (e.g., server restart or invalid cursor) -> Gap, NEVER caught-up!
            if last_applied_seq > latest {
                if let Some((snap_seq, _)) = &entry.snapshot {
                    let cur = SubscriberCursor {
                        stream_id: stream_id.to_string(),
                        tenant_id: tenant_id.to_string(),
                        epoch: entry.epoch,
                        next_seq: *snap_seq,
                        notify: Arc::clone(&entry.notify),
                        detached: AtomicBool::new(false),
                    };
                    return (
                        ResumeDecision::Snapshot {
                            epoch: entry.epoch,
                            snapshot_seq: *snap_seq,
                        },
                        Some(cur),
                    );
                }
                self.total_gaps.fetch_add(1, Ordering::Relaxed);
                return (ResumeDecision::GapUnrecoverable, None);
            }

            if last_applied_seq == latest {
                // Exactly caught up to live tail!
                let cur = SubscriberCursor {
                    stream_id: stream_id.to_string(),
                    tenant_id: tenant_id.to_string(),
                    epoch: entry.epoch,
                    next_seq: entry.next_seq,
                    notify: Arc::clone(&entry.notify),
                    detached: AtomicBool::new(false),
                };
                return (
                    ResumeDecision::Replayed {
                        epoch: entry.epoch,
                        from_seq: latest,
                        to_seq: latest,
                    },
                    Some(cur),
                );
            }
            if let Some(oldest) = entry.oldest_seq() {
                if needed_seq >= oldest {
                    let cur = SubscriberCursor {
                        stream_id: stream_id.to_string(),
                        tenant_id: tenant_id.to_string(),
                        epoch: entry.epoch,
                        next_seq: needed_seq,
                        notify: Arc::clone(&entry.notify),
                        detached: AtomicBool::new(false),
                    };
                    return (
                        ResumeDecision::Replayed {
                            epoch: entry.epoch,
                            from_seq: needed_seq,
                            to_seq: latest,
                        },
                        Some(cur),
                    );
                }
            }
        }

        // Fall back to authoritative `state.snapshot` if present
        if let Some((snap_seq, _)) = &entry.snapshot {
            let cur = SubscriberCursor {
                stream_id: stream_id.to_string(),
                tenant_id: tenant_id.to_string(),
                epoch: entry.epoch,
                next_seq: *snap_seq,
                notify: Arc::clone(&entry.notify),
                detached: AtomicBool::new(false),
            };
            return (
                ResumeDecision::Snapshot {
                    epoch: entry.epoch,
                    snapshot_seq: *snap_seq,
                },
                Some(cur),
            );
        }

        self.total_gaps.fetch_add(1, Ordering::Relaxed);
        (ResumeDecision::GapUnrecoverable, None)
    }

    /// Non-blocking poll for the next frame at `cursor.next_seq`.
    /// Detects slow consumers lapped by the bounded ring without blocking healthy peers!
    pub fn poll_next(&self, cursor: &mut SubscriberCursor) -> PollFrame {
        if cursor.detached.load(Ordering::Relaxed) {
            return PollFrame::Closed;
        }
        let idx = self.shard_idx(&cursor.stream_id);
        let shard = self.shards[idx].lock().expect("shard mutex");
        let Some(entry) = shard.get(&cursor.stream_id) else {
            return PollFrame::Closed;
        };

        if entry.epoch != cursor.epoch {
            return PollFrame::EpochReset {
                new_epoch: entry.epoch,
            };
        }

        if cursor.next_seq >= entry.next_seq {
            return if entry.closed {
                PollFrame::Closed
            } else {
                PollFrame::Empty
            };
        }

        if let Some(oldest) = entry.oldest_seq() {
            if cursor.next_seq < oldest {
                // Check if cursor specifically points to the cached snapshot seq
                if let Some((snap_seq, snap_frame)) = &entry.snapshot {
                    if *snap_seq == cursor.next_seq {
                        cursor.next_seq = snap_seq.saturating_add(1);
                        return PollFrame::Frame(Arc::clone(snap_frame));
                    }
                }
                cursor.detached.store(true, Ordering::Relaxed);
                self.total_gaps.fetch_add(1, Ordering::Relaxed);
                return PollFrame::GapUnrecoverable {
                    expected_seq: cursor.next_seq,
                    oldest_available: oldest,
                };
            }
            let offset = (cursor.next_seq - oldest) as usize;
            if let Some(frame) = entry.ring.get(offset) {
                cursor.next_seq = cursor.next_seq.saturating_add(1);
                return PollFrame::Frame(Arc::clone(frame));
            }
        } else {
            // Ring was drained to 0 frames (e.g. closed-stream cap eviction), yet cursor.next_seq < entry.next_seq:
            // frames were lost before this slow reader consumed them -> MUST report GapUnrecoverable, NEVER Closed!
            if let Some((snap_seq, snap_frame)) = &entry.snapshot {
                if *snap_seq == cursor.next_seq {
                    cursor.next_seq = snap_seq.saturating_add(1);
                    return PollFrame::Frame(Arc::clone(snap_frame));
                }
            }
            cursor.detached.store(true, Ordering::Relaxed);
            self.total_gaps.fetch_add(1, Ordering::Relaxed);
            return PollFrame::GapUnrecoverable {
                expected_seq: cursor.next_seq,
                oldest_available: entry.next_seq,
            };
        }

        if entry.closed {
            PollFrame::Closed
        } else {
            PollFrame::Empty
        }
    }

    pub fn close_stream(&self, stream_id: &str) {
        let idx = self.shard_idx(stream_id);
        let (notify, wakers) = {
            let mut shard = self.shards[idx].lock().expect("shard mutex");
            if let Some(entry) = shard.get_mut(stream_id) {
                if !entry.closed {
                    entry.closed = true;
                    entry.closed_at = Some(Instant::now());
                    self.decrement_session_active_count(
                        &entry.meta.tenant_id,
                        &entry.meta.session_id,
                    );
                    self.active_streams_count.fetch_sub(1, Ordering::Relaxed);
                    self.closed_streams_count.fetch_add(1, Ordering::Relaxed);
                    self.evict_backoff_until_ms.store(0, Ordering::Relaxed);
                }
                let wakers = entry.wake_subscribers();
                (Some(Arc::clone(&entry.notify)), wakers)
            } else {
                (None, Vec::new())
            }
        };
        if let Some(n) = notify {
            n.notify_waiters();
        }
        for w in wakers {
            w.notify_one();
        }
    }

    /// Release stream ring memory completely on teardown / privacy wipe (Threat T-11).
    pub fn purge_stream(&self, stream_id: &str) {
        let idx = self.shard_idx(stream_id);
        let (notify, wakers) = {
            let mut shard = self.shards[idx].lock().expect("shard mutex");
            if let Some(mut e) = shard.remove(stream_id) {
                if !e.closed {
                    self.decrement_session_active_count(&e.meta.tenant_id, &e.meta.session_id);
                    self.active_streams_count.fetch_sub(1, Ordering::Relaxed);
                } else {
                    self.closed_streams_count.fetch_sub(1, Ordering::Relaxed);
                }
                let wakers = e.wake_subscribers();
                (Some(e.notify), wakers)
            } else {
                (None, Vec::new())
            }
        };
        if let Some(n) = notify {
            n.notify_waiters();
        }
        for w in wakers {
            w.notify_one();
        }
    }

    /// Periodic garbage collection for closed streams older than `max_age` (prevents closed-stream RSS retention).
    pub fn purge_closed_streams(&self, max_age: Duration) -> usize {
        if self.closed_streams_count.load(Ordering::Relaxed) == 0 {
            return 0;
        }
        let now = Instant::now();
        let mut purged = 0usize;
        let mut wake_all = Vec::new();
        for shard_lock in &self.shards {
            let mut shard = shard_lock.lock().expect("shard mutex");
            let to_remove: Vec<String> = shard
                .iter()
                .filter(|(_, e)| {
                    e.closed
                        && e.closed_at
                            .is_some_and(|t| now.duration_since(t) >= max_age)
                })
                .map(|(k, _)| k.clone())
                .collect();
            for sid in to_remove {
                if let Some(mut e) = shard.remove(&sid) {
                    self.closed_streams_count.fetch_sub(1, Ordering::Relaxed);
                    wake_all.extend(e.wake_subscribers());
                    purged += 1;
                }
            }
            if shard.capacity() > 256 && shard.len().saturating_mul(4) < shard.capacity() {
                let target_cap = shard.len().max(64);
                shard.shrink_to(target_cap);
            }
        }
        for w in wake_all {
            w.notify_one();
        }
        purged
    }

    /// Return stream IDs owned by a given `(tenant_id, session_id)` whose required scope
    /// is no longer present in `new_scopes` (ADR-0004 scope-shrink revocation on auth.refresh).
    pub fn streams_missing_scope(
        &self,
        tenant_id: &str,
        session_id: &str,
        new_scopes: &[String],
    ) -> Vec<String> {
        let mut revoked = Vec::new();
        for shard_lock in &self.shards {
            let shard = shard_lock.lock().expect("shard mutex");
            for entry in shard.values() {
                if entry.meta.tenant_id == tenant_id
                    && entry.meta.session_id == session_id
                    && !entry.meta.required_scope.is_empty()
                    && !new_scopes
                        .iter()
                        .any(|s| s == &entry.meta.required_scope || s == "*")
                {
                    revoked.push(entry.meta.stream_id.clone());
                }
            }
        }
        revoked
    }
}
