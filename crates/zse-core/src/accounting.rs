//! Last-owner atomic memory accounting (`TrackedFrame`) across unified stream logs and
//! in-flight transport writes (ADR-0005). Decrements global & per-tenant counters ONLY
//! when the final `Arc<TrackedFrame>` drops — zero double-counting, zero premature release.

use bytes::Bytes;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Debug, Default)]
pub struct MemoryAccounting {
    global_bytes: AtomicUsize,
    peak_global_bytes: AtomicUsize,
    tenants: Mutex<HashMap<String, Arc<AtomicUsize>>>,
}

impl MemoryAccounting {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn global_bytes(&self) -> usize {
        self.global_bytes.load(Ordering::Relaxed)
    }

    pub fn peak_global_bytes(&self) -> usize {
        self.peak_global_bytes.load(Ordering::Relaxed)
    }

    pub fn tenant_counter(&self, tenant_id: &str) -> Arc<AtomicUsize> {
        let mut map = self.tenants.lock().expect("accounting mutex");
        if let Some(c) = map.get(tenant_id) {
            return Arc::clone(c);
        }
        let c = Arc::new(AtomicUsize::new(0));
        map.insert(tenant_id.to_string(), Arc::clone(&c));
        c
    }

    pub fn tenant_bytes(&self, tenant_id: &str) -> usize {
        let map = self.tenants.lock().expect("accounting mutex");
        map.get(tenant_id)
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Return the tenant currently holding the most tracked bytes (for deterministic eviction).
    pub fn heaviest_tenant(&self) -> Option<(String, usize)> {
        let map = self.tenants.lock().expect("accounting mutex");
        map.iter()
            .map(|(k, v)| (k.clone(), v.load(Ordering::Relaxed)))
            .max_by_key(|(_, bytes)| *bytes)
    }

    pub fn track_frame(
        self: &Arc<Self>,
        tenant_id: &str,
        stream_id: String,
        epoch: u64,
        seq: u64,
        event_type: String,
        wire_json: Bytes,
    ) -> Arc<TrackedFrame> {
        let bytes = wire_json.len();
        let tenant_counter = self.tenant_counter(tenant_id);
        let new_global = self.global_bytes.fetch_add(bytes, Ordering::Relaxed) + bytes;
        self.peak_global_bytes
            .fetch_max(new_global, Ordering::Relaxed);
        tenant_counter.fetch_add(bytes, Ordering::Relaxed);

        Arc::new(TrackedFrame {
            stream_id,
            epoch,
            seq,
            event_type,
            wire_json,
            enqueued_at: Instant::now(),
            accounted_bytes: bytes,
            accounting: Arc::clone(self),
            tenant_counter,
        })
    }
}

#[derive(Debug)]
pub struct TrackedFrame {
    pub stream_id: String,
    pub epoch: u64,
    pub seq: u64,
    pub event_type: String,
    pub wire_json: Bytes,
    pub enqueued_at: Instant,
    accounted_bytes: usize,
    accounting: Arc<MemoryAccounting>,
    tenant_counter: Arc<AtomicUsize>,
}

impl TrackedFrame {
    pub fn wire_len(&self) -> usize {
        self.accounted_bytes
    }
}

impl Drop for TrackedFrame {
    fn drop(&mut self) {
        self.accounting
            .global_bytes
            .fetch_sub(self.accounted_bytes, Ordering::Relaxed);
        self.tenant_counter
            .fetch_sub(self.accounted_bytes, Ordering::Relaxed);
    }
}
