//! Atomic `RunFence` (serializing child registration, cancel/abort_all, HITL approval & timeout),
//! monotonic `control_seq` pause/resume state, and time-based `(tenant, session)` idempotency store
//! with RFC 8785 canonical payload digest conflict detection (ADR-0003 & Threat T-06, T-15, T-29).

use crate::auth::now_unix_ms;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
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
    cancelled_streams: HashSet<String>,
    children_by_parent: HashMap<String, Vec<String>>,
    last_control_seq: HashMap<String, u64>,
    pending_hitl: HashMap<String, PendingInteraction>,
    resolved_hitl: HashSet<String>,
}

/// Atomic per-session/root-run fence preventing `abort_all` child-spawn races and HITL TOCTOU.
pub struct RunFence {
    inner: Mutex<RunFenceInner>,
    cancel_tx: watch::Sender<u64>,
}

impl RunFence {
    pub fn new() -> Arc<Self> {
        let (cancel_tx, _) = watch::channel(0u64);
        Arc::new(Self {
            inner: Mutex::new(RunFenceInner {
                cancel_gen: 0,
                cancelled_all: false,
                cancelled_streams: HashSet::new(),
                children_by_parent: HashMap::new(),
                last_control_seq: HashMap::new(),
                pending_hitl: HashMap::new(),
                resolved_hitl: HashSet::new(),
            }),
            cancel_tx,
        })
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
        let mut g = self.inner.lock().expect("fence");
        if g.cancelled_all || g.cancelled_streams.contains(parent_stream_id) {
            return false;
        }
        g.children_by_parent
            .entry(parent_stream_id.to_string())
            .or_default()
            .push(child_stream_id.to_string());
        true
    }

    pub fn is_stream_cancelled(&self, stream_id: &str) -> bool {
        let g = self.inner.lock().expect("fence");
        g.cancelled_all || g.cancelled_streams.contains(stream_id)
    }

    /// Cancel a stream (and optionally cascade recursively across all registered children).
    /// Returns the full set of stream IDs newly cancelled plus `fence_committed_ms`.
    pub fn cancel_stream(
        &self,
        target_stream_id: &str,
        cancel_children: bool,
    ) -> (Vec<String>, u64) {
        let mut g = self.inner.lock().expect("fence");
        let mut stack = vec![target_stream_id.to_string()];
        let mut affected = Vec::new();
        while let Some(sid) = stack.pop() {
            if g.cancelled_streams.insert(sid.clone()) {
                affected.push(sid.clone());
                if cancel_children {
                    if let Some(children) = g.children_by_parent.get(&sid) {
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
            g.resolved_hitl.insert(hid);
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
        let mut g = self.inner.lock().expect("fence");
        g.cancelled_all = true;
        g.cancel_gen += 1;
        for hid in g.pending_hitl.keys().cloned().collect::<Vec<_>>() {
            g.resolved_hitl.insert(hid);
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
        let mut g = self.inner.lock().expect("fence");
        let last = g
            .last_control_seq
            .get(target_stream_id)
            .copied()
            .unwrap_or(0);
        if control_seq <= last {
            return false;
        }
        g.last_control_seq
            .insert(target_stream_id.to_string(), control_seq);
        true
    }

    pub fn register_hitl(&self, req: PendingInteraction) -> bool {
        let mut g = self.inner.lock().expect("fence");
        if g.cancelled_all || g.cancelled_streams.contains(&req.stream_id) {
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
        let mut g = self.inner.lock().expect("fence");
        g.cancelled_all = false;
    }

    /// Bound internal historical sets to prevent unbounded growth in long-lived sessions.
    pub fn prune_bounded(&self, max_entries: usize) {
        let mut g = self.inner.lock().expect("fence");
        if g.cancelled_streams.len() > max_entries {
            g.cancelled_streams.clear();
            g.cancelled_streams.shrink_to_fit();
        }
        if g.resolved_hitl.len() > max_entries {
            g.resolved_hitl.clear();
            g.resolved_hitl.shrink_to_fit();
        }
        if g.last_control_seq.len() > max_entries {
            g.last_control_seq.clear();
            g.last_control_seq.shrink_to_fit();
        }
        let total_children: usize = g.children_by_parent.values().map(Vec::len).sum();
        if g.children_by_parent.len() > max_entries || total_children > max_entries {
            g.children_by_parent.clear();
            g.children_by_parent.shrink_to_fit();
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
        let mut g = self.inner.lock().expect("fence");
        if g.resolved_hitl.contains(interaction_id) {
            return HitlResolution::AlreadyResolved;
        }
        let Some(pending) = g.pending_hitl.get(interaction_id).cloned() else {
            return HitlResolution::NotFound;
        };
        if g.cancelled_all || g.cancelled_streams.contains(&pending.stream_id) {
            g.pending_hitl.remove(interaction_id);
            g.resolved_hitl.insert(interaction_id.to_string());
            return HitlResolution::RunCancelled;
        }
        if now_unix_ms() >= pending.expires_at_ms {
            g.pending_hitl.remove(interaction_id);
            g.resolved_hitl.insert(interaction_id.to_string());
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
        g.resolved_hitl.insert(interaction_id.to_string());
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
