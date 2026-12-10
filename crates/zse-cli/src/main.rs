#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! `zse-trace` CLI: Record & Deterministically Replay ZSP Traces (with automatic `auth.*` redaction — T-30).
//!
//! Subcommands:
//!   `zse-trace generate --streams N --events-per-stream M --out trace.jsonl`
//!   `zse-trace sanitize --in raw.jsonl --out redacted.jsonl`
//!   `zse-trace verify   --in trace.jsonl`

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::process;
use zerolog_stream_protocol::{
    decode_envelope_str, ApplyOutcome, DecimalU64, Envelope, ProtocolLimits, StreamTracker,
};

#[derive(Debug, Serialize, Deserialize)]
struct TraceRecord {
    offset_ms: u64,
    envelope: Value,
}

/// Redact any `auth.*` payloads and strip tokens/resume_tokens before writing traces (Threat T-30).
pub fn redact_envelope_value(mut env: Value) -> Value {
    let ev_type = env
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if ev_type.starts_with("auth.") {
        if let Some(obj) = env.as_object_mut() {
            obj.insert(
                "payload".into(),
                json!({ "redacted": true, "reason": "auth_payload_zero_retention" }),
            );
        }
    } else if ev_type == "resume.request" {
        if let Some(p) = env.get_mut("payload").and_then(|v| v.as_object_mut()) {
            p.insert("resume_token".into(), json!("[REDACTED]"));
        }
    }
    env
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage:\n  zse-trace generate <out.jsonl> <streams> <events_per_stream>\n  zse-trace sanitize <in.jsonl> <out.jsonl>\n  zse-trace verify <in.jsonl>");
        process::exit(2);
    }
    match args[1].as_str() {
        "generate" => {
            let out_path = args.get(2).expect("out path");
            let streams: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(16);
            let evs: usize = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(20);
            let mut w = BufWriter::new(File::create(out_path).expect("create trace"));
            let mut offset_ms = 0u64;
            for seq in 1..=evs {
                offset_ms += if seq % 5 == 0 { 95 } else { 12 };
                for s in 0..streams {
                    let env = Envelope {
                        v: 1,
                        stream_id: format!("s_{s}"),
                        run_id: format!("r_{s}"),
                        epoch: DecimalU64::ONE,
                        seq: DecimalU64(seq as u64),
                        event_type: "text.delta".into(),
                        payload: json!({
                            "message_id": "m_1",
                            "text": format!("Deterministic trace token #{seq} for stream {s}. ")
                        }),
                        root_run_id: Some("r_root".into()),
                        parent_stream_id: if s > 0 { Some("s_0".into()) } else { None },
                        agent_id: None,
                        message_id: Some("m_1".into()),
                        tool_call_id: None,
                        ts_ms: None,
                        traceparent: None,
                        idempotency_key: None,
                    };
                    let rec = TraceRecord {
                        offset_ms,
                        envelope: serde_json::to_value(env).unwrap(),
                    };
                    writeln!(w, "{}", serde_json::to_string(&rec).unwrap()).unwrap();
                }
            }
            w.flush().unwrap();
            println!(
                "Generated deterministic ZSP trace: streams={streams}, events_per_stream={evs}, total={}",
                streams * evs
            );
        }
        "sanitize" => {
            let in_path = args.get(2).expect("in path");
            let out_path = args.get(3).expect("out path");
            let r = BufReader::new(File::open(in_path).expect("open in"));
            let mut w = BufWriter::new(File::create(out_path).expect("create out"));
            let mut count = 0usize;
            for line in r.lines() {
                let line = line.unwrap();
                if line.trim().is_empty() {
                    continue;
                }
                let mut rec: TraceRecord = serde_json::from_str(&line).expect("parse record");
                rec.envelope = redact_envelope_value(rec.envelope);
                writeln!(w, "{}", serde_json::to_string(&rec).unwrap()).unwrap();
                count += 1;
            }
            w.flush().unwrap();
            println!("Sanitized {count} trace records (auth.* & resume tokens redacted).");
        }
        "verify" => {
            let in_path = args.get(2).expect("in path");
            let r = BufReader::new(File::open(in_path).expect("open in"));
            let limits = ProtocolLimits::default();
            let mut tracker = StreamTracker::with_max_streams(2048);
            let mut total = 0usize;
            let mut gaps = 0usize;
            for line in r.lines() {
                let line = line.unwrap();
                if line.trim().is_empty() {
                    continue;
                }
                let rec: TraceRecord = serde_json::from_str(&line).expect("parse record");
                let raw = serde_json::to_string(&rec.envelope).unwrap();
                let env = decode_envelope_str(&raw, limits).expect("valid ZSP frame in trace");
                if let ApplyOutcome::Gap { .. } = tracker.observe(&env) {
                    gaps += 1;
                }
                total += 1;
            }
            assert_eq!(gaps, 0, "Trace contained sequence gaps!");
            println!(
                "Verified ZSP trace PASS: records={total}, tracked_streams={}, gaps=0",
                tracker.tracked_count()
            );
        }
        other => {
            eprintln!("Unknown subcommand: {other}");
            process::exit(2);
        }
    }
}
