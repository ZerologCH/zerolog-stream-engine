#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! `zse-trace` CLI: Record & Deterministically Replay ZSP Traces (with recursive secret redaction — T-30).
//!
//! Usage (supports both positional and named flags):
//!   `zse-trace generate <out.jsonl> <streams> <events_per_stream>`
//!   `zse-trace sanitize <in.jsonl> <out.jsonl>`
//!   `zse-trace verify   <in.jsonl>`

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::process;
use zerolog_stream_protocol::{
    decode_envelope_str, ApplyOutcome, DecimalU64, Envelope, ProtocolLimits, StreamTracker,
};

const REDACTED_TOKEN_PLACEHOLDER: &str = "redacted_token_placeholder_00000";

#[derive(Debug, Serialize, Deserialize)]
struct TraceRecord {
    offset_ms: u64,
    #[serde(default)]
    redacted_auth: bool,
    envelope: Value,
}

fn is_sensitive_key(key: &str) -> bool {
    let lc = key.to_ascii_lowercase();
    matches!(
        lc.as_str(),
        "token"
            | "resume_token"
            | "next_resume_token"
            | "access_token"
            | "refresh_token"
            | "proof"
            | "authorization"
            | "api_key"
            | "secret"
            | "password"
            | "cookie"
    )
}

fn scrub_value_recursive(val: &mut Value) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_key(k) && v.is_string() {
                    *v = Value::String(REDACTED_TOKEN_PLACEHOLDER.to_string());
                } else {
                    scrub_value_recursive(v);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                scrub_value_recursive(item);
            }
        }
        _ => {}
    }
}

/// Recursively redact ALL `auth.*` credentials, `resume_token`, `next_resume_token`,
/// and any nested secret keys while keeping redacted envelopes schema-valid so
/// `zse-trace sanitize` followed by `zse-trace verify` succeeds 100% (Threat T-30 / Sonnet S12).
pub fn redact_envelope_value(mut env: Value) -> (Value, bool) {
    let ev_type = env
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut redacted_auth = false;
    if ev_type == "auth.refresh" {
        redacted_auth = true;
        if let Some(p) = env.get_mut("payload").and_then(|v| v.as_object_mut()) {
            p.insert("token".into(), json!(REDACTED_TOKEN_PLACEHOLDER));
            if p.contains_key("proof") {
                p.insert("proof".into(), json!(REDACTED_TOKEN_PLACEHOLDER));
            }
        }
    } else if ev_type.starts_with("auth.") {
        redacted_auth = true;
        if let Some(p) = env.get_mut("payload") {
            scrub_value_recursive(p);
        }
    } else if let Some(p) = env.get_mut("payload") {
        scrub_value_recursive(p);
    }
    (env, redacted_auth)
}

fn flag_or_pos(args: &[String], flag: &str, pos_idx: usize) -> Option<String> {
    for i in 2..args.len() {
        if args[i] == flag {
            return args.get(i + 1).cloned();
        }
    }
    args.get(pos_idx).cloned()
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "Usage:\n  zse-trace generate <out.jsonl> <streams> <events_per_stream>\n  zse-trace sanitize <in.jsonl> <out.jsonl>\n  zse-trace verify <in.jsonl>"
        );
        process::exit(2);
    }
    match args[1].as_str() {
        "generate" => {
            let out_path = flag_or_pos(&args, "--out", 2).expect("out path");
            let streams: usize = flag_or_pos(&args, "--streams", 3)
                .and_then(|s| s.parse().ok())
                .unwrap_or(16);
            let evs: usize = flag_or_pos(&args, "--events-per-stream", 4)
                .and_then(|s| s.parse().ok())
                .unwrap_or(20);
            let mut w = BufWriter::new(File::create(&out_path).expect("create trace"));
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
                        redacted_auth: false,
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
            let in_path = flag_or_pos(&args, "--in", 2).expect("in path");
            let out_path = flag_or_pos(&args, "--out", 3).expect("out path");
            let r = BufReader::new(File::open(&in_path).expect("open in"));
            let mut w = BufWriter::new(File::create(&out_path).expect("create out"));
            let mut count = 0usize;
            for line in r.lines() {
                let line = line.unwrap();
                if line.trim().is_empty() {
                    continue;
                }
                let mut rec: TraceRecord = serde_json::from_str(&line).expect("parse record");
                let (env, was_auth) = redact_envelope_value(rec.envelope);
                rec.envelope = env;
                rec.redacted_auth = rec.redacted_auth || was_auth;
                writeln!(w, "{}", serde_json::to_string(&rec).unwrap()).unwrap();
                count += 1;
            }
            w.flush().unwrap();
            println!("Sanitized {count} trace records (auth.* & secret tokens redacted).");
        }
        "verify" => {
            let in_path = flag_or_pos(&args, "--in", 2).expect("in path");
            let r = BufReader::new(File::open(&in_path).expect("open in"));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_redacts_tokens_and_remains_zsp_valid() {
        let resume_req = json!({
            "v": 1,
            "stream_id": "_conn",
            "run_id": "_conn",
            "epoch": "0",
            "seq": "0",
            "type": "resume.request",
            "idempotency_key": "idem_1",
            "payload": {
                "page_index": 0,
                "total_pages": 1,
                "resume_token": "rt_real_live_secret_token_value_12345",
                "cursors": [{ "stream_id": "s_1", "epoch": "1", "last_seq": "5" }]
            }
        });
        let (redacted_req, _) = redact_envelope_value(resume_req);
        assert_eq!(
            redacted_req["payload"]["resume_token"],
            REDACTED_TOKEN_PLACEHOLDER
        );
        decode_envelope_str(&redacted_req.to_string(), ProtocolLimits::default())
            .expect("redacted resume.request must remain ZSP-valid");

        let resume_res = json!({
            "v": 1,
            "stream_id": "_conn",
            "run_id": "_conn",
            "epoch": "0",
            "seq": "0",
            "type": "resume.result",
            "payload": {
                "page_index": 0,
                "next_resume_token": "rt_another_live_secret_token_99999",
                "results": []
            }
        });
        let (redacted_res, _) = redact_envelope_value(resume_res);
        assert_eq!(
            redacted_res["payload"]["next_resume_token"],
            REDACTED_TOKEN_PLACEHOLDER
        );
        decode_envelope_str(&redacted_res.to_string(), ProtocolLimits::default())
            .expect("redacted resume.result must remain ZSP-valid");

        let auth_ref = json!({
            "v": 1,
            "stream_id": "_conn",
            "run_id": "_conn",
            "epoch": "0",
            "seq": "0",
            "type": "auth.refresh",
            "idempotency_key": "idem_auth_1",
            "payload": {
                "expected_auth_gen": "1",
                "token": "live_jwt_token_should_never_leak"
            }
        });
        let (redacted_auth, was_auth) = redact_envelope_value(auth_ref);
        assert!(was_auth);
        assert_eq!(
            redacted_auth["payload"]["token"],
            REDACTED_TOKEN_PLACEHOLDER
        );
        decode_envelope_str(&redacted_auth.to_string(), ProtocolLimits::default())
            .expect("redacted auth.refresh must remain ZSP-valid");
    }
}
