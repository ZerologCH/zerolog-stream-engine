//! Per-connection Deficit Round Robin (DRR) fair scheduler with emergency kill-switch lane
//! and Jain fairness + minimum/p01 starvation verification (ADR-0003 & ADR-0005).

use crate::accounting::TrackedFrame;
use crate::log_router::{PollFrame, StreamRouter, SubscriberCursor};
use std::collections::VecDeque;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub enum ScheduledItem {
    EmergencyControl(String),
    DataFrame(Arc<TrackedFrame>),
    StreamGap {
        stream_id: String,
        expected_seq: u64,
        oldest_available: u64,
    },
    StreamClosed(String),
    StreamEpochReset {
        stream_id: String,
        new_epoch: u64,
    },
}

struct StreamSlot {
    cursor: SubscriberCursor,
    deficit: usize,
    paused: bool,
    delivered_events: u64,
}

/// Multi-stream per-connection DRR scheduler:
/// - Emergency control queue (`cancel`, `abort_all`, `auth.*`) always drains first (bounded cap).
/// - Stream DRR resets deficit to 0 whenever a stream empties (prevents burst hoarding after idle).
/// - Strict `max_events_per_turn` (64) and `quantum_bytes` (16 KiB) per turn.
pub struct ConnectionScheduler {
    quantum_bytes: usize,
    max_events_per_turn: usize,
    max_emergency_per_turn: usize,
    emergency_queue: VecDeque<String>,
    slots: Vec<StreamSlot>,
    rr_cursor: usize,
}

impl ConnectionScheduler {
    pub fn new(quantum_bytes: usize, max_events_per_turn: usize) -> Self {
        Self {
            quantum_bytes: quantum_bytes.max(1024),
            max_events_per_turn: max_events_per_turn.max(1),
            max_emergency_per_turn: 16,
            emergency_queue: VecDeque::new(),
            slots: Vec::new(),
            rr_cursor: 0,
        }
    }

    pub fn push_emergency(&mut self, frame_json: String) {
        if self.emergency_queue.len() < 128 {
            self.emergency_queue.push_back(frame_json);
        }
    }

    pub fn add_subscription(&mut self, cursor: SubscriberCursor) {
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.cursor.stream_id == cursor.stream_id)
        {
            slot.cursor = cursor;
            slot.deficit = 0;
            return;
        }
        self.slots.push(StreamSlot {
            cursor,
            deficit: 0,
            paused: false,
            delivered_events: 0,
        });
    }

    pub fn set_paused(&mut self, stream_id: &str, paused: bool) {
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.cursor.stream_id == stream_id)
        {
            slot.paused = paused;
            if paused {
                slot.deficit = 0;
            }
        }
    }

    pub fn remove_subscription(&mut self, stream_id: &str) {
        self.slots.retain(|s| s.cursor.stream_id != stream_id);
        if self.rr_cursor >= self.slots.len() {
            self.rr_cursor = 0;
        }
    }

    pub fn subscription_count(&self) -> usize {
        self.slots.len()
    }

    pub fn per_stream_deliveries(&self) -> Vec<(String, u64)> {
        self.slots
            .iter()
            .map(|s| (s.cursor.stream_id.clone(), s.delivered_events))
            .collect()
    }

    /// Execute one bounded DRR scheduling turn across all subscribed streams.
    pub fn next_turn(&mut self, router: &StreamRouter) -> Vec<ScheduledItem> {
        let mut out = Vec::with_capacity(self.max_events_per_turn);

        // 1. Emergency control lane first (bounded slice)
        let mut em_count = 0usize;
        while em_count < self.max_emergency_per_turn && out.len() < self.max_events_per_turn {
            if let Some(ctrl) = self.emergency_queue.pop_front() {
                out.push(ScheduledItem::EmergencyControl(ctrl));
                em_count += 1;
            } else {
                break;
            }
        }

        if self.slots.is_empty() || out.len() >= self.max_events_per_turn {
            return out;
        }

        let n = self.slots.len();
        let mut visited = 0usize;
        let mut remove_ids = Vec::new();
        let per_stream_turn_cap = (self.max_events_per_turn / n.max(1)).max(1);

        while visited < n && out.len() < self.max_events_per_turn {
            let idx = (self.rr_cursor + visited) % n;
            visited += 1;
            let slot = &mut self.slots[idx];
            if slot.paused {
                continue;
            }
            slot.deficit = slot.deficit.saturating_add(self.quantum_bytes);
            let mut emitted_for_slot = 0usize;
            loop {
                if out.len() >= self.max_events_per_turn || emitted_for_slot >= per_stream_turn_cap
                {
                    break;
                }
                match router.poll_next(&mut slot.cursor) {
                    PollFrame::Frame(frame) => {
                        let cost = frame.wire_len();
                        slot.delivered_events += 1;
                        emitted_for_slot += 1;
                        out.push(ScheduledItem::DataFrame(frame));
                        if cost >= slot.deficit {
                            slot.deficit = 0;
                            break;
                        }
                        slot.deficit -= cost;
                    }
                    PollFrame::Empty => {
                        // Reset deficit when queue drains empty (Council ADR-0005 fix)
                        slot.deficit = 0;
                        break;
                    }
                    PollFrame::Closed => {
                        slot.deficit = 0;
                        let sid = slot.cursor.stream_id.clone();
                        remove_ids.push(sid.clone());
                        out.push(ScheduledItem::StreamClosed(sid));
                        break;
                    }
                    PollFrame::GapUnrecoverable {
                        expected_seq,
                        oldest_available,
                    } => {
                        slot.deficit = 0;
                        let sid = slot.cursor.stream_id.clone();
                        remove_ids.push(sid.clone());
                        out.push(ScheduledItem::StreamGap {
                            stream_id: sid,
                            expected_seq,
                            oldest_available,
                        });
                        break;
                    }
                    PollFrame::EpochReset { new_epoch } => {
                        slot.cursor.epoch = new_epoch;
                        slot.cursor.next_seq = 1;
                        slot.deficit = 0;
                        out.push(ScheduledItem::StreamEpochReset {
                            stream_id: slot.cursor.stream_id.clone(),
                            new_epoch,
                        });
                        break;
                    }
                }
            }
        }

        self.rr_cursor = (self.rr_cursor + visited.max(1)) % n.max(1);
        for sid in remove_ids {
            self.remove_subscription(&sid);
        }
        out
    }
}

/// Compute Jain's fairness index `((sum x_i)^2) / (n * sum(x_i^2))` PLUS `min` and `p01`
/// so starved streams can NEVER hide behind an aggregate score (Anti-Gaming Gate!).
#[derive(Debug, Clone, Copy)]
pub struct FairnessReport {
    pub jain_index: f64,
    pub stream_count: usize,
    pub min_events: u64,
    pub p01_events: u64,
    pub p50_events: u64,
    pub max_events: u64,
}

pub fn compute_fairness(counts: &[u64]) -> FairnessReport {
    if counts.is_empty() {
        return FairnessReport {
            jain_index: 1.0,
            stream_count: 0,
            min_events: 0,
            p01_events: 0,
            p50_events: 0,
            max_events: 0,
        };
    }
    let mut sorted = counts.to_vec();
    sorted.sort_unstable();
    let n = sorted.len() as f64;
    let sum: f64 = sorted.iter().map(|&x| x as f64).sum();
    let sum_sq: f64 = sorted.iter().map(|&x| (x as f64) * (x as f64)).sum();
    let jain_index = if sum_sq == 0.0 {
        1.0
    } else {
        (sum * sum) / (n * sum_sq)
    };
    let p01_idx = ((sorted.len() as f64) * 0.01).floor() as usize;
    let p50_idx = sorted.len() / 2;
    FairnessReport {
        jain_index,
        stream_count: sorted.len(),
        min_events: sorted[0],
        p01_events: sorted[p01_idx.min(sorted.len() - 1)],
        p50_events: sorted[p50_idx],
        max_events: sorted[sorted.len() - 1],
    }
}
