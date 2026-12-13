//! Atomic `RunFence` (serializing child registration, cancel/abort_all, HITL approval & timeout),
//! monotonic `control_seq` pause/resume state, and time-based `(tenant, session)` idempotency store
//! with RFC 8785 canonical payload digest conflict detection (ADR-0003 & Threat T-06, T-15, T-29).

use crate::auth::now_unix_ms;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;
use zerolog_stream_protocol::canonical_json_string;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyCheck {
    Fresh,
    Cached(String),
    Conflict,
    CapacityExceeded,
}

#[derive(Debug, Clone)]
struct IdemRecord {
    event_type: String,
    payload_sha256: String,
    cached_ack_json: String,
    expires_at_ms: u64,
}

/// Time-based non-evicting idempotency store scoped to `(tenant_id, session_id)` (ADR-0003 / T-29).
pub struct IdempotencyStore {
    max_keys_per_session: usize,
    ttl_ms: u64,
    sessions: Mutex<HashMap<(String, String), HashMap<String, IdemRecord>>>,
}

impl IdempotencyStore {
    pub fn new(max_keys_per_session: usize, ttl_secs: u64) -> Arc<Self> {
        Arc::new(Self {
            max_keys_per_session,
            ttl_ms: ttl_secs * 1000,
            sessions: Mutex::new(HashMap::new()),
        })
    }

    pub fn canonical_payload_hash(payload: &serde_json::Value) -> String {
        let canon = canonical_json_string(payload);
        let digest = Sha256::digest(canon.as_bytes());
        let mut s = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    /// Check idempotency key WITHOUT prematurely caching an unexecuted response.
    /// Returns `Fresh`, `Cached(ack_json)`, `Conflict`, or `CapacityExceeded`.
    pub fn check(
        &self,
        tenant_id: &str,
        session_id: &str,
        key: &str,
        event_type: &str,
        payload: &serde_json::Value,
    ) -> IdempotencyCheck {
        let now = now_unix_ms();
        let hash = Self::canonical_payload_hash(payload);
        let mut guard = self.sessions.lock().expect("idem mutex");
        let Some(map) = guard.get_mut(&(tenant_id.to_string(), session_id.to_string())) else {
            return IdempotencyCheck::Fresh;
        };
        if let Some(existing) = map.get(key) {
            if existing.expires_at_ms > now {
                if existing.event_type == event_type && existing.payload_sha256 == hash {
                    return IdempotencyCheck::Cached(existing.cached_ack_json.clone());
                }
                return IdempotencyCheck::Conflict;
            }
            map.remove(key);
        }
        if map.len() >= self.max_keys_per_session {
            map.retain(|_, rec| rec.expires_at_ms > now);
            if map.len() >= self.max_keys_per_session {
                return IdempotencyCheck::CapacityExceeded;
            }
        }
        IdempotencyCheck::Fresh
    }

    /// Commit the REAL post-execution response under `(tenant_id, session_id, key)`.
    pub fn record(
        &self,
        tenant_id: &str,
        session_id: &str,
        key: &str,
        event_type: &str,
        payload: &serde_json::Value,
        ack_json: &str,
    ) {
        let now = now_unix_ms();
        let hash = Self::canonical_payload_hash(payload);
        let mut guard = self.sessions.lock().expect("idem mutex");
        let map = guard
            .entry((tenant_id.to_string(), session_id.to_string()))
            .or_default();
        if map.len() >= self.max_keys_per_session {
            map.retain(|_, rec| rec.expires_at_ms > now);
        }
        if map.len() < self.max_keys_per_session {
            map.insert(
                key.to_string(),
                IdemRecord {
                    event_type: event_type.to_string(),
                    payload_sha256: hash,
                    cached_ack_json: ack_json.to_string(),
                    expires_at_ms: now.saturating_add(self.ttl_ms),
                },
            );
        }
    }

    /// Periodic GC pruning expired idempotency records and empty session buckets.
    pub fn purge_expired(&self) {
        let now = now_unix_ms();
        let mut guard = self.sessions.lock().expect("idem mutex");
        guard.retain(|_, map| {
            map.retain(|_, rec| rec.expires_at_ms > now);
            !map.is_empty()
        });
    }

    /// Legacy convenience wrapper kept for tests (checks & records atomically when result is deterministic).
    pub fn check_or_record(
        &self,
        tenant_id: &str,
        session_id: &str,
        key: &str,
        event_type: &str,
        payload: &serde_json::Value,
        ack_json: &str,
    ) -> IdempotencyCheck {
        let res = self.check(tenant_id, session_id, key, event_type, payload);
        if res == IdempotencyCheck::Fresh {
            self.record(tenant_id, session_id, key, event_type, payload, ack_json);
        }
        res
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingInteraction {
    pub interaction_id: String,
    pub interaction_nonce: String,
    pub stream_id: String,
    pub tool_name: Option<String>,
    pub args_canonical: Option<String>,
    pub args_sha256: Option<String>,
    pub expires_at_ms: u64,
    pub timeout_action: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HitlResolution {
    Resolved {
        interaction_id: String,
        outcome: String,
        source: String,
    },
    AlreadyResolved,
    ArgsMismatch,
    NonceMismatch,
    NotFound,
    RunCancelled,
}

#[derive(Debug)]
struct RunFenceInner {
    cancel_gen: u64,
    cancelled_all: bool,
    monotonic_tick: u64,
    cancelled_streams: HashMap<String, u64>,
    closed_streams: HashSet<String>,
    children_by_parent: HashMap<String, (Vec<String>, u64)>,
    last_control_seq: HashMap<String, (u64, u64)>,
    pending_hitl: HashMap<String, PendingInteraction>,
    resolved_hitl: HashMap<String, u64>,
}

/// Atomic per-session/root-run fence preventing `abort_all` child-spawn races and HITL TOCTOU.
pub struct RunFence {
    inner: Mutex<RunFenceInner>,
    cancel_tx: watch::Sender<u64>,
    last_activity_ms: AtomicU64,
}

impl RunFence {
    pub fn new() -> Arc<Self> {
        let (cancel_tx, _) = watch::channel(0u64);
        Arc::new(Self {
            inner: Mutex::new(RunFenceInner {
                cancel_gen: 0,
                cancelled_all: false,
                monotonic_tick: 0,
                cancelled_streams: HashMap::new(),
                closed_streams: HashSet::new(),
                children_by_parent: HashMap::new(),
                last_control_seq: HashMap::new(),
                pending_hitl: HashMap::new(),
                resolved_hitl: HashMap::new(),
            }),
            cancel_tx,
            last_activity_ms: AtomicU64::new(now_unix_ms()),
        })
    }

    fn touch_activity(&self) {
        self.last_activity_ms
            .store(now_unix_ms(), Ordering::Relaxed);
    }

    pub fn idle_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.last_activity_ms.load(Ordering::Relaxed))
    }

    pub fn has_pending_hitl(&self) -> bool {
        !self.inner.lock().expect("fence").pending_hitl.is_empty()
    }

    /// Record that a stream has completed/closed so pruning can safely reclaim its historical entries first.
    pub fn mark_stream_closed(&self, stream_id: &str) {
        self.touch_activity();
        let mut g = self.inner.lock().expect("fence");
        g.closed_streams.insert(stream_id.to_string());
    }

    pub fn subscribe_cancel(&self) -> watch::Receiver<u64> {
        self.cancel_tx.subscribe()
    }

    pub fn current_cancel_gen(&self) -> u64 {
        self.inner.lock().expect("fence").cancel_gen
    }

    /// Atomically register a child stream under `parent_stream_id`, checking `cancel_gen`
    /// so a child spawned concurrently during `cancel`/`abort_all` is rejected immediately!
    pub fn register_child(&self, parent_stream_id: &str, child_stream_id: &str) -> bool {
        self.touch_activity();
        let mut g = self.inner.lock().expect("fence");
        if g.cancelled_all || g.cancelled_streams.contains_key(parent_stream_id) {
            return false;
        }
        g.monotonic_tick += 1;
        let tick = g.monotonic_tick;
        let entry = g
            .children_by_parent
            .entry(parent_stream_id.to_string())
            .or_insert_with(|| (Vec::new(), tick));
        entry.0.push(child_stream_id.to_string());
        entry.1 = tick;
        true
    }

    pub fn is_stream_cancelled(&self, stream_id: &str) -> bool {
        let g = self.inner.lock().expect("fence");
        g.cancelled_all || g.cancelled_streams.contains_key(stream_id)
    }

    /// Cancel a stream (and optionally cascade recursively across all registered children).
    /// Returns the full set of stream IDs newly cancelled plus `fence_committed_ms`.
    pub fn cancel_stream(
        &self,
        target_stream_id: &str,
        cancel_children: bool,
    ) -> (Vec<String>, u64) {
        self.touch_activity();
        let mut g = self.inner.lock().expect("fence");
        let mut stack = vec![target_stream_id.to_string()];
        let mut affected = Vec::new();
        while let Some(sid) = stack.pop() {
            if !g.cancelled_streams.contains_key(&sid) {
                g.monotonic_tick += 1;
                let tick = g.monotonic_tick;
                g.cancelled_streams.insert(sid.clone(), tick);
                affected.push(sid.clone());
                if cancel_children {
                    if let Some((children, _)) = g.children_by_parent.get(&sid) {
                        for c in children {
                            stack.push(c.clone());
                        }
                    }
                }
            }
        }
        // Cancel any pending HITL belonging to affected streams
        let affected_set: HashSet<&str> = affected.iter().map(String::as_str).collect();
        let hitl_ids: Vec<String> = g
            .pending_hitl
            .values()
            .filter(|h| affected_set.contains(h.stream_id.as_str()))
            .map(|h| h.interaction_id.clone())
            .collect();
        for hid in hitl_ids {
            g.pending_hitl.remove(&hid);
            g.monotonic_tick += 1;
            let tick = g.monotonic_tick;
            g.resolved_hitl.insert(hid, tick);
        }

        g.cancel_gen += 1;
        let gen_val = g.cancel_gen;
        let committed_ms = now_unix_ms();
        drop(g);
        let _ = self.cancel_tx.send(gen_val);
        (affected, committed_ms)
    }

    /// Atomic kill switch cancelling ALL active and future child registrations in this run fence.
    pub fn abort_all(&self) -> u64 {
        self.touch_activity();
        let mut g = self.inner.lock().expect("fence");
        g.cancelled_all = true;
        g.cancel_gen += 1;
        for hid in g.pending_hitl.keys().cloned().collect::<Vec<_>>() {
            g.monotonic_tick += 1;
            let tick = g.monotonic_tick;
            g.resolved_hitl.insert(hid, tick);
        }
        g.pending_hitl.clear();
        let gen_val = g.cancel_gen;
        let committed_ms = now_unix_ms();
        drop(g);
        let _ = self.cancel_tx.send(gen_val);
        committed_ms
    }

    /// Monotonic `control_seq` gate for `control.pause` / `control.resume` (ADR-0003).
    pub fn accept_control_seq(&self, target_stream_id: &str, control_seq: u64) -> bool {
        self.touch_activity();
        let mut g = self.inner.lock().expect("fence");
        let last = g
            .last_control_seq
            .get(target_stream_id)
            .map(|(seq, _)| *seq)
            .unwrap_or(0);
        if control_seq <= last {
            return false;
        }
        g.monotonic_tick += 1;
        let tick = g.monotonic_tick;
        g.last_control_seq
            .insert(target_stream_id.to_string(), (control_seq, tick));
        true
    }

    pub fn register_hitl(&self, req: PendingInteraction) -> bool {
        self.touch_activity();
        let mut g = self.inner.lock().expect("fence");
        if g.cancelled_all || g.cancelled_streams.contains_key(&req.stream_id) {
            return false;
        }
        g.pending_hitl.insert(req.interaction_id.clone(), req);
        true
    }

    pub fn is_waiting_for_input(&self, stream_id: &str) -> bool {
        let g = self.inner.lock().expect("fence");
        g.pending_hitl.values().any(|h| h.stream_id == stream_id)
    }

    /// Look up the owning stream_id of a pending interaction (prevents cross-stream HITL injection!).
    pub fn pending_hitl_stream(&self, interaction_id: &str) -> Option<String> {
        let g = self.inner.lock().expect("fence");
        g.pending_hitl
            .get(interaction_id)
            .map(|p| p.stream_id.clone())
    }

    /// Reset `cancelled_all` latch when starting a brand-new root run on a healthy session.
    pub fn clear_abort_all(&self) {
        self.touch_activity();
        let mut g = self.inner.lock().expect("fence");
        g.cancelled_all = false;
    }

    /// Bound historical sets WITHOUT wiping live parent->child links or active `last_control_seq`!
    pub fn prune_bounded(&self, max_entries: usize) {
        self.prune_with_liveness(max_entries, |_| true);
    }

    /// Liveness-aware bounded pruning:
    /// 1. Always removes closed/cancelled/non-live entries first so active cancel cascades & replay guards stay intact.
    /// 2. Only trims oldest entries when still over `max_entries` (never `.clear()`s the entire map!).
    pub fn prune_with_liveness<F>(&self, max_entries: usize, is_live: F)
    where
        F: Fn(&str) -> bool,
    {
        let mut g = self.inner.lock().expect("fence");
        let RunFenceInner {
            cancelled_streams,
            closed_streams,
            children_by_parent,
            last_control_seq,
            resolved_hitl,
            ..
        } = &mut *g;

        // 1. Reclaim dead children_by_parent subtrees ONLY when no live descendants remain!
        // Keeping closed/non-live ancestors that still have live children/grandchildren ensures
        // `cancel_stream(parent, true)` continues to cascade cleanly to all live descendants.
        let mut has_live: HashSet<String> = HashSet::new();
        for (parent, (children, _)) in children_by_parent.iter() {
            if !cancelled_streams.contains_key(parent)
                && !closed_streams.contains(parent)
                && is_live(parent)
            {
                has_live.insert(parent.clone());
            }
            for c in children {
                if !cancelled_streams.contains_key(c) && !closed_streams.contains(c) && is_live(c) {
                    has_live.insert(c.clone());
                }
            }
        }
        // Propagate liveness upward through ancestor links until fixed point (bounded by map size / 64).
        let max_hops = children_by_parent.len().min(64);
        for _ in 0..max_hops {
            let mut changed = false;
            for (parent, (children, _)) in children_by_parent.iter() {
                if !has_live.contains(parent) && children.iter().any(|c| has_live.contains(c)) {
                    has_live.insert(parent.clone());
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        children_by_parent.retain(|_, (children, _)| {
            children.retain(|c| has_live.contains(c));
            !children.is_empty()
        });
        // If STILL over cap (e.g., heavy flood of unclosed parents), evict any remaining non-live
        // entries first (if present) and then the oldest entries by tick down to max_entries.
        let mut total_children: usize = children_by_parent.values().map(|(v, _)| v.len()).sum();
        if children_by_parent.len() > max_entries || total_children > max_entries {
            let mut by_priority: Vec<(bool, u64, String, usize)> = children_by_parent
                .iter()
                .map(|(k, (v, tick))| (has_live.contains(k), *tick, k.clone(), v.len()))
                .collect();
            by_priority.sort_unstable_by_key(|(is_live_chain, tick, _, _)| (*is_live_chain, *tick));
            for (_, _, k, len) in by_priority {
                if children_by_parent.len() <= max_entries && total_children <= max_entries {
                    break;
                }
                if children_by_parent.remove(&k).is_some() {
                    total_children = total_children.saturating_sub(len);
                }
            }
            if children_by_parent.capacity() > max_entries.saturating_mul(2).max(256) {
                let target = children_by_parent.len().max(64);
                children_by_parent.shrink_to(target);
            }
        }

        // 2. Reclaim dead/closed/cancelled last_control_seq entries first; never wipe live streams!
        last_control_seq.retain(|sid, _| {
            !cancelled_streams.contains_key(sid) && !closed_streams.contains(sid) && is_live(sid)
        });
        if last_control_seq.len() > max_entries {
            let mut by_age: Vec<(u64, String)> = last_control_seq
                .iter()
                .map(|(k, (_, tick))| (*tick, k.clone()))
                .collect();
            by_age.sort_unstable_by_key(|(tick, _)| *tick);
            let remove_n = last_control_seq.len().saturating_sub(max_entries);
            for (_, k) in by_age.into_iter().take(remove_n) {
                last_control_seq.remove(&k);
            }
            if last_control_seq.capacity() > max_entries.saturating_mul(2).max(256) {
                let target = last_control_seq.len().max(64);
                last_control_seq.shrink_to(target);
            }
        }

        // 3. Trim historical cancelled_streams & resolved_hitl by age down to max_entries (never wipe all).
        if cancelled_streams.len() > max_entries {
            let mut by_age: Vec<(u64, String)> = cancelled_streams
                .iter()
                .map(|(k, tick)| (*tick, k.clone()))
                .collect();
            by_age.sort_unstable_by_key(|(tick, _)| *tick);
            let remove_n = cancelled_streams.len().saturating_sub(max_entries);
            for (_, k) in by_age.into_iter().take(remove_n) {
                cancelled_streams.remove(&k);
            }
        }
        if resolved_hitl.len() > max_entries {
            let mut by_age: Vec<(u64, String)> = resolved_hitl
                .iter()
                .map(|(k, tick)| (*tick, k.clone()))
                .collect();
            by_age.sort_unstable_by_key(|(tick, _)| *tick);
            let remove_n = resolved_hitl.len().saturating_sub(max_entries);
            for (_, k) in by_age.into_iter().take(remove_n) {
                resolved_hitl.remove(&k);
            }
        }
        if closed_streams.len() > max_entries {
            closed_streams.clear();
            closed_streams.shrink_to(64);
        }
    }

    /// Single serialized winner for HITL response vs timeout vs cancel (ADR-0003 / T-15).
    pub fn resolve_hitl(
        &self,
        interaction_id: &str,
        nonce: &str,
        args_sha256: Option<&str>,
        decision: &str,
    ) -> HitlResolution {
        self.touch_activity();
        let mut g = self.inner.lock().expect("fence");
        if g.resolved_hitl.contains_key(interaction_id) {
            return HitlResolution::AlreadyResolved;
        }
        let Some(pending) = g.pending_hitl.get(interaction_id).cloned() else {
            return HitlResolution::NotFound;
        };
        if g.cancelled_all || g.cancelled_streams.contains_key(&pending.stream_id) {
            g.pending_hitl.remove(interaction_id);
            g.monotonic_tick += 1;
            let tick = g.monotonic_tick;
            g.resolved_hitl.insert(interaction_id.to_string(), tick);
            return HitlResolution::RunCancelled;
        }
        if now_unix_ms() >= pending.expires_at_ms {
            g.pending_hitl.remove(interaction_id);
            g.monotonic_tick += 1;
            let tick = g.monotonic_tick;
            g.resolved_hitl.insert(interaction_id.to_string(), tick);
            return HitlResolution::Resolved {
                interaction_id: interaction_id.to_string(),
                outcome: "expired".into(),
                source: "timeout".into(),
            };
        }
        if pending.interaction_nonce != nonce {
            return HitlResolution::NonceMismatch;
        }
        if let Some(expected_hash) = &pending.args_sha256 {
            if args_sha256 != Some(expected_hash.as_str()) {
                return HitlResolution::ArgsMismatch;
            }
        }
        g.pending_hitl.remove(interaction_id);
        g.monotonic_tick += 1;
        let tick = g.monotonic_tick;
        g.resolved_hitl.insert(interaction_id.to_string(), tick);
        let outcome = match decision {
            "approve" => "approved",
            "deny" => "denied",
            "answer" => "answered",
            _ => "cancelled",
        };
        HitlResolution::Resolved {
            interaction_id: interaction_id.to_string(),
            outcome: outcome.into(),
            source: "user".into(),
        }
    }
}
