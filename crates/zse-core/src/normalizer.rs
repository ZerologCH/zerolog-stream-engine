//! Provider ingress normalizers, opt-in fail-closed streaming `<think>` parser,
//! pre-sequence PTY `\r` coalescer, live budget/repetition guardrails, and AG-UI/Vercel bridges.

use crate::config::BudgetConfig;
use serde_json::{json, Value};
use std::time::Instant;

#[derive(Debug, Clone, PartialEq)]
pub struct NormalizedEvent {
    pub event_type: String,
    pub payload: Value,
    pub message_id: Option<String>,
    pub tool_call_id: Option<String>,
}

/// Opt-in streaming `<think>...</think>` tag parser for open-weight models (Master Plan §4.1 & Threat T-25).
///
/// Handles arbitrary 1-byte chunk splits across `<think>` and `</think>`.
/// **Fail-closed (T-25):** On EOF with an unclosed `<think>` block, buffered reasoning stays
/// quarantined in `reasoning.summary.delta` and is NEVER leaked into `text.delta`.
#[derive(Debug, Default)]
pub struct StreamingThinkParser {
    in_think: bool,
    pending: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThinkSegment {
    Text(String),
    Reasoning(String),
}

impl StreamingThinkParser {
    const OPEN: &'static str = "<think>";
    const CLOSE: &'static str = "</think>";

    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, chunk: &str) -> Vec<ThinkSegment> {
        self.pending.push_str(chunk);
        let mut out = Vec::new();
        loop {
            let tag = if self.in_think {
                Self::CLOSE
            } else {
                Self::OPEN
            };
            if let Some(pos) = self.pending.find(tag) {
                if pos > 0 {
                    let before = self.pending[..pos].to_string();
                    out.push(if self.in_think {
                        ThinkSegment::Reasoning(before)
                    } else {
                        ThinkSegment::Text(before)
                    });
                }
                self.pending.drain(..pos + tag.len());
                self.in_think = !self.in_think;
                continue;
            }
            // Hold back only a trailing prefix that could start the target tag
            let keep = Self::matching_suffix_prefix(&self.pending, tag);
            let flush_len = self.pending.len().saturating_sub(keep);
            if flush_len > 0 {
                // Ensure UTF-8 char boundary
                let mut boundary = flush_len;
                while boundary > 0 && !self.pending.is_char_boundary(boundary) {
                    boundary -= 1;
                }
                if boundary > 0 {
                    let ready = self.pending[..boundary].to_string();
                    self.pending.drain(..boundary);
                    out.push(if self.in_think {
                        ThinkSegment::Reasoning(ready)
                    } else {
                        ThinkSegment::Text(ready)
                    });
                }
            }
            break;
        }
        out
    }

    /// Flush remaining buffered text on stream EOF.
    /// If still inside an unclosed `<think>`, emits ONLY as `Reasoning` (fail-closed T-25!).
    pub fn finish(&mut self) -> Option<ThinkSegment> {
        if self.pending.is_empty() {
            return None;
        }
        let rem = std::mem::take(&mut self.pending);
        Some(if self.in_think {
            ThinkSegment::Reasoning(rem)
        } else {
            ThinkSegment::Text(rem)
        })
    }

    fn matching_suffix_prefix(haystack: &str, needle: &str) -> usize {
        let max_len = haystack.len().min(needle.len() - 1);
        for len in (1..=max_len).rev() {
            let start = haystack.len() - len;
            if haystack.is_char_boundary(start) && haystack[start..] == needle[..len] {
                return len;
            }
        }
        0
    }
}

/// Pre-sequence PTY/terminal coalescer collapsing `\r` progress overwrites within a
/// bounded byte window BEFORE `seq` assignment (ADR-0001/0005).
#[derive(Debug)]
pub struct PtyCoalescer {
    max_window_bytes: usize,
    buf: String,
    coalesced: bool,
}

impl PtyCoalescer {
    pub fn new(max_window_bytes: usize) -> Self {
        Self {
            max_window_bytes: max_window_bytes.clamp(512, 16_384),
            buf: String::new(),
            coalesced: false,
        }
    }

    /// Push raw stdout/stderr bytes; returns a flushed `(data, coalesced)` chunk if the window fills.
    pub fn push(&mut self, chunk: &str) -> Option<(String, bool)> {
        if chunk.contains('\r') && !chunk.contains('\n') {
            // Progress bar overwrite on current line: collapse previous pending CR segment
            if let Some(last_nl) = self.buf.rfind('\n') {
                self.buf.truncate(last_nl + 1);
                self.coalesced = true;
            } else if !self.buf.is_empty() {
                self.buf.clear();
                self.coalesced = true;
            }
            let latest = chunk
                .split('\r')
                .rev()
                .find(|s| !s.is_empty())
                .unwrap_or("");
            self.buf.push_str(latest);
        } else {
            self.buf.push_str(chunk);
        }
        if self.buf.len() >= self.max_window_bytes {
            return self.flush();
        }
        None
    }

    pub fn flush(&mut self) -> Option<(String, bool)> {
        if self.buf.is_empty() {
            return None;
        }
        let data = std::mem::take(&mut self.buf);
        let c = self.coalesced;
        self.coalesced = false;
        Some((data, c))
    }
}

/// Live budget & runaway repetition loop guardrail (Master Plan §4.1 & Threat T-08).
#[derive(Debug)]
pub struct LiveBudgetGuard {
    cfg: BudgetConfig,
    started_at: Instant,
    output_bytes: usize,
    estimated_tokens: u64,
    recent_tail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudgetVerdict {
    Ok,
    OutputBytesExceeded,
    EstimatedTokensExceeded,
    WallDurationExceeded,
    RepetitionLoopDetected,
}

impl LiveBudgetGuard {
    pub fn new(cfg: BudgetConfig) -> Self {
        Self {
            cfg,
            started_at: Instant::now(),
            output_bytes: 0,
            estimated_tokens: 0,
            recent_tail: String::new(),
        }
    }

    pub fn estimated_tokens(&self) -> u64 {
        self.estimated_tokens
    }

    pub fn record_text(&mut self, text: &str) -> BudgetVerdict {
        if self.started_at.elapsed().as_secs() >= self.cfg.max_wall_duration_secs {
            return BudgetVerdict::WallDurationExceeded;
        }
        self.output_bytes += text.len();
        if self.output_bytes > self.cfg.max_output_bytes {
            return BudgetVerdict::OutputBytesExceeded;
        }
        // Conservative ~3.5 chars/token estimate
        self.estimated_tokens += (text.len() as u64).div_ceil(4);
        if self.estimated_tokens > self.cfg.max_estimated_tokens {
            return BudgetVerdict::EstimatedTokensExceeded;
        }

        // Repetition loop detection over bounded sliding tail
        let w = self.cfg.repetition_window_chars;
        let reps = self.cfg.repetition_max_repeats;
        if w >= 8 && reps >= 3 {
            self.recent_tail.push_str(text);
            let max_keep = w * (reps + 1);
            if self.recent_tail.len() > max_keep * 2 {
                let mut cut = self.recent_tail.len() - max_keep;
                while cut < self.recent_tail.len() && !self.recent_tail.is_char_boundary(cut) {
                    cut += 1;
                }
                self.recent_tail.drain(..cut);
            }
            if self.recent_tail.len() >= w * reps {
                let tail_start = self.recent_tail.len() - w;
                if self.recent_tail.is_char_boundary(tail_start) {
                    let pattern = &self.recent_tail[tail_start..];
                    if !pattern.trim().is_empty() {
                        let needle = pattern.repeat(reps);
                        if self.recent_tail.ends_with(&needle) {
                            return BudgetVerdict::RepetitionLoopDetected;
                        }
                    }
                }
            }
        }
        BudgetVerdict::Ok
    }
}

/// Sanitize upstream provider error responses so raw upstream bodies (which may echo prompts
/// or key prefixes) are NEVER forwarded verbatim (Threat Model T-27).
pub fn sanitize_provider_error(status: u16, code_hint: Option<&str>) -> NormalizedEvent {
    let (code, class, retryable, msg) = match (status, code_hint) {
        (429, _) => (
            "ZSP_E_PROVIDER_RATE_LIMITED",
            "rate_limited",
            true,
            "Upstream provider rate limit exceeded.",
        ),
        (_, Some("capacity_exhausted")) => (
            "ZSP_E_PROVIDER_CAPACITY",
            "provider_error",
            true,
            "Upstream provider capacity temporarily exhausted.",
        ),
        (_, Some("no_output")) => (
            "ZSP_E_PROVIDER_NO_OUTPUT",
            "provider_error",
            false,
            "Upstream provider terminated without generating output.",
        ),
        (500..=599, _) => (
            "ZSP_E_PROVIDER_5XX",
            "provider_error",
            true,
            "Upstream provider returned a server error.",
        ),
        _ => (
            "ZSP_E_PROVIDER_ERROR",
            "provider_error",
            false,
            "Upstream provider rejected or terminated the request.",
        ),
    };
    NormalizedEvent {
        event_type: "error".into(),
        payload: json!({
            "code": code,
            "class": class,
            "retryable": retryable,
            "message": msg,
            "scope": "stream"
        }),
        message_id: None,
        tool_call_id: None,
    }
}

/// Normalize one JSON SSE data line from OpenAI Chat Completions (including OpenRouter / Featherless quirks).
pub fn normalize_openai_chat_chunk(
    raw_data: &str,
    message_id: &str,
    think_parser: Option<&mut StreamingThinkParser>,
) -> Vec<NormalizedEvent> {
    let trimmed = raw_data.trim();
    if trimmed.is_empty() || trimmed == "[DONE]" {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return vec![NormalizedEvent {
            event_type: "error".into(),
            payload: json!({
                "code": "ZSP_E_PROVIDER_MALFORMED_JSON",
                "class": "provider_error",
                "retryable": false,
                "message": "Upstream provider emitted malformed JSON.",
                "scope": "stream"
            }),
            message_id: None,
            tool_call_id: None,
        }];
    };

    // Featherless / OpenAI-compat HTTP 200 inline error quirk!
    if val.get("error").is_some() || val.get("object").and_then(|v| v.as_str()) == Some("error") {
        let code_hint = val
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_str());
        return vec![sanitize_provider_error(503, code_hint)];
    }

    let mut events = Vec::new();
    if let Some(choices) = val.get("choices").and_then(|c| c.as_array()) {
        for choice in choices {
            if let Some(delta) = choice.get("delta") {
                if let Some(reasoning) = delta
                    .get("reasoning_content")
                    .or_else(|| delta.get("reasoning"))
                    .and_then(|v| v.as_str())
                {
                    if !reasoning.is_empty() {
                        events.push(NormalizedEvent {
                            event_type: "reasoning.summary.delta".into(),
                            payload: json!({
                                "message_id": message_id,
                                "text": reasoning,
                                "source": "provider_native"
                            }),
                            message_id: Some(message_id.to_string()),
                            tool_call_id: None,
                        });
                    }
                }
                if let Some(content) = delta.get("content").and_then(|v| v.as_str()) {
                    if !content.is_empty() {
                        if let Some(tp) = think_parser {
                            for seg in tp.push(content) {
                                match seg {
                                    ThinkSegment::Text(t) => events.push(NormalizedEvent {
                                        event_type: "text.delta".into(),
                                        payload: json!({ "message_id": message_id, "text": t }),
                                        message_id: Some(message_id.to_string()),
                                        tool_call_id: None,
                                    }),
                                    ThinkSegment::Reasoning(r) => events.push(NormalizedEvent {
                                        event_type: "reasoning.summary.delta".into(),
                                        payload: json!({
                                            "message_id": message_id,
                                            "text": r,
                                            "source": "opt_in_tag"
                                        }),
                                        message_id: Some(message_id.to_string()),
                                        tool_call_id: None,
                                    }),
                                }
                            }
                        } else {
                            events.push(NormalizedEvent {
                                event_type: "text.delta".into(),
                                payload: json!({ "message_id": message_id, "text": content }),
                                message_id: Some(message_id.to_string()),
                                tool_call_id: None,
                            });
                        }
                        break;
                    }
                }
                if let Some(tcs) = delta.get("tool_calls").and_then(|v| v.as_array()) {
                    for tc in tcs {
                        let tc_id = tc
                            .get("id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("tc_0")
                            .to_string();
                        if let Some(func) = tc.get("function") {
                            if let Some(name) = func.get("name").and_then(|v| v.as_str()) {
                                events.push(NormalizedEvent {
                                    event_type: "tool.start".into(),
                                    payload: json!({
                                        "tool_call_id": tc_id,
                                        "name": name,
                                        "message_id": message_id
                                    }),
                                    message_id: Some(message_id.to_string()),
                                    tool_call_id: Some(tc_id.clone()),
                                });
                            }
                            if let Some(args) = func.get("arguments").and_then(|v| v.as_str()) {
                                if !args.is_empty() {
                                    events.push(NormalizedEvent {
                                        event_type: "tool.args.delta".into(),
                                        payload: json!({
                                            "tool_call_id": tc_id,
                                            "delta": args
                                        }),
                                        message_id: Some(message_id.to_string()),
                                        tool_call_id: Some(tc_id),
                                    });
                                }
                            }
                        }
                    }
                }
            }
            if let Some(fr) = choice.get("finish_reason").and_then(|v| v.as_str()) {
                let mapped = match fr {
                    "stop" => "stop",
                    "length" => "length",
                    "tool_calls" => "tool_calls",
                    "content_filter" => "content_filter",
                    _ => "stop",
                };
                events.push(NormalizedEvent {
                    event_type: "message.end".into(),
                    payload: json!({ "message_id": message_id, "finish_reason": mapped }),
                    message_id: Some(message_id.to_string()),
                    tool_call_id: None,
                });
            }
        }
    }

    if let Some(usage) = val.get("usage").and_then(|v| v.as_object()) {
        let inp = usage
            .get("prompt_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let out = usage
            .get("completion_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cached = usage
            .get("prompt_tokens_details")
            .and_then(|d| d.get("cached_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let reasoning = usage
            .get("completion_tokens_details")
            .and_then(|d| d.get("reasoning_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        events.push(NormalizedEvent {
            event_type: "usage.update".into(),
            payload: json!({
                "kind": "final",
                "input_tokens": inp,
                "output_tokens": out,
                "cached_input_tokens": cached,
                "cache_creation_tokens": 0,
                "reasoning_tokens": reasoning
            }),
            message_id: None,
            tool_call_id: None,
        });
    }

    events
}

/// Normalize one JSON SSE event from OpenAI Responses API (`response.output_text.delta`, etc.).
pub fn normalize_openai_responses_event(raw_data: &str, message_id: &str) -> Vec<NormalizedEvent> {
    let Ok(val) = serde_json::from_str::<Value>(raw_data.trim()) else {
        return Vec::new();
    };
    let Some(ty) = val.get("type").and_then(|v| v.as_str()) else {
        return Vec::new();
    };
    match ty {
        "response.output_text.delta" => {
            let delta = val.get("delta").and_then(|v| v.as_str()).unwrap_or("");
            if delta.is_empty() {
                return Vec::new();
            }
            vec![NormalizedEvent {
                event_type: "text.delta".into(),
                payload: json!({ "message_id": message_id, "text": delta }),
                message_id: Some(message_id.to_string()),
                tool_call_id: None,
            }]
        }
        "response.function_call_arguments.delta" => {
            let tc_id = val
                .get("item_id")
                .and_then(|v| v.as_str())
                .unwrap_or("tc_0");
            let delta = val.get("delta").and_then(|v| v.as_str()).unwrap_or("");
            vec![NormalizedEvent {
                event_type: "tool.args.delta".into(),
                payload: json!({ "tool_call_id": tc_id, "delta": delta }),
                message_id: Some(message_id.to_string()),
                tool_call_id: Some(tc_id.to_string()),
            }]
        }
        "response.completed" => {
            let mut out = vec![NormalizedEvent {
                event_type: "message.end".into(),
                payload: json!({ "message_id": message_id, "finish_reason": "stop" }),
                message_id: Some(message_id.to_string()),
                tool_call_id: None,
            }];
            if let Some(u) = val.get("response").and_then(|r| r.get("usage")) {
                out.push(NormalizedEvent {
                    event_type: "usage.update".into(),
                    payload: json!({
                        "kind": "final",
                        "input_tokens": u.get("input_tokens").and_then(|v| v.as_u64()).unwrap_or(0),
                        "output_tokens": u.get("output_tokens").and_then(|v| v.as_u64()).unwrap_or(0),
                        "cached_input_tokens": u.get("input_tokens_details").and_then(|d| d.get("cached_tokens")).and_then(|v| v.as_u64()).unwrap_or(0),
                        "cache_creation_tokens": 0,
                        "reasoning_tokens": u.get("output_tokens_details").and_then(|d| d.get("reasoning_tokens")).and_then(|v| v.as_u64()).unwrap_or(0),
                    }),
                    message_id: None,
                    tool_call_id: None,
                });
            }
            out
        }
        "response.failed" => vec![sanitize_provider_error(500, None)],
        _ => Vec::new(),
    }
}

/// Normalize one JSON SSE event from Anthropic Messages API (`content_block_delta`, etc.).
pub fn normalize_anthropic_event(raw_data: &str, message_id: &str) -> Vec<NormalizedEvent> {
    let Ok(val) = serde_json::from_str::<Value>(raw_data.trim()) else {
        return Vec::new();
    };
    let Some(ty) = val.get("type").and_then(|v| v.as_str()) else {
        return Vec::new();
    };
    match ty {
        "message_start" => {
            if let Some(u) = val.get("message").and_then(|m| m.get("usage")) {
                return vec![NormalizedEvent {
                    event_type: "usage.update".into(),
                    payload: json!({
                        "kind": "estimated",
                        "input_tokens": u.get("input_tokens").and_then(|v| v.as_u64()).unwrap_or(0),
                        "output_tokens": u.get("output_tokens").and_then(|v| v.as_u64()).unwrap_or(0),
                        "cached_input_tokens": u.get("cache_read_input_tokens").and_then(|v| v.as_u64()).unwrap_or(0),
                        "cache_creation_tokens": u.get("cache_creation_input_tokens").and_then(|v| v.as_u64()).unwrap_or(0),
                        "reasoning_tokens": 0
                    }),
                    message_id: None,
                    tool_call_id: None,
                }];
            }
            Vec::new()
        }
        "content_block_start" => {
            if let Some(cb) = val.get("content_block") {
                if cb.get("type").and_then(|v| v.as_str()) == Some("tool_use") {
                    let tc_id = cb.get("id").and_then(|v| v.as_str()).unwrap_or("tc_0");
                    let name = cb.get("name").and_then(|v| v.as_str()).unwrap_or("tool");
                    return vec![NormalizedEvent {
                        event_type: "tool.start".into(),
                        payload: json!({
                            "tool_call_id": tc_id,
                            "name": name,
                            "message_id": message_id
                        }),
                        message_id: Some(message_id.to_string()),
                        tool_call_id: Some(tc_id.to_string()),
                    }];
                }
            }
            Vec::new()
        }
        "content_block_delta" => {
            let Some(delta) = val.get("delta") else {
                return Vec::new();
            };
            match delta.get("type").and_then(|v| v.as_str()) {
                Some("text_delta") => {
                    let text = delta.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    if text.is_empty() {
                        return Vec::new();
                    }
                    vec![NormalizedEvent {
                        event_type: "text.delta".into(),
                        payload: json!({ "message_id": message_id, "text": text }),
                        message_id: Some(message_id.to_string()),
                        tool_call_id: None,
                    }]
                }
                Some("thinking_delta") => {
                    let text = delta.get("thinking").and_then(|v| v.as_str()).unwrap_or("");
                    if text.is_empty() {
                        return Vec::new();
                    }
                    vec![NormalizedEvent {
                        event_type: "reasoning.summary.delta".into(),
                        payload: json!({
                            "message_id": message_id,
                            "text": text,
                            "source": "provider_native"
                        }),
                        message_id: Some(message_id.to_string()),
                        tool_call_id: None,
                    }]
                }
                Some("input_json_delta") => {
                    let pj = delta
                        .get("partial_json")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let idx = val.get("index").and_then(|v| v.as_u64()).unwrap_or(0);
                    let tc_id = format!("tc_{idx}");
                    vec![NormalizedEvent {
                        event_type: "tool.args.delta".into(),
                        payload: json!({ "tool_call_id": tc_id, "delta": pj }),
                        message_id: Some(message_id.to_string()),
                        tool_call_id: Some(tc_id),
                    }]
                }
                _ => Vec::new(),
            }
        }
        "message_delta" => {
            let mut out = Vec::new();
            if let Some(u) = val.get("usage") {
                out.push(NormalizedEvent {
                    event_type: "usage.update".into(),
                    payload: json!({
                        "kind": "final",
                        "input_tokens": u.get("input_tokens").and_then(|v| v.as_u64()).unwrap_or(0),
                        "output_tokens": u.get("output_tokens").and_then(|v| v.as_u64()).unwrap_or(0),
                        "cached_input_tokens": u.get("cache_read_input_tokens").and_then(|v| v.as_u64()).unwrap_or(0),
                        "cache_creation_tokens": u.get("cache_creation_input_tokens").and_then(|v| v.as_u64()).unwrap_or(0),
                        "reasoning_tokens": 0
                    }),
                    message_id: None,
                    tool_call_id: None,
                });
            }
            out
        }
        "message_stop" => vec![NormalizedEvent {
            event_type: "message.end".into(),
            payload: json!({ "message_id": message_id, "finish_reason": "stop" }),
            message_id: Some(message_id.to_string()),
            tool_call_id: None,
        }],
        "error" => vec![sanitize_provider_error(500, None)],
        _ => Vec::new(),
    }
}

/// Normalize one JSON SSE chunk from Google Gemini `streamGenerateContent?alt=sse`.
pub fn normalize_gemini_chunk(raw_data: &str, message_id: &str) -> Vec<NormalizedEvent> {
    let Ok(val) = serde_json::from_str::<Value>(raw_data.trim()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(cands) = val.get("candidates").and_then(|c| c.as_array()) {
        for cand in cands {
            if let Some(parts) = cand
                .get("content")
                .and_then(|c| c.get("parts"))
                .and_then(|p| p.as_array())
            {
                for part in parts {
                    let is_thought = part
                        .get("thought")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if let Some(text) = part.get("text").and_then(|v| v.as_str()) {
                        if !text.is_empty() {
                            if is_thought {
                                out.push(NormalizedEvent {
                                    event_type: "reasoning.summary.delta".into(),
                                    payload: json!({
                                        "message_id": message_id,
                                        "text": text,
                                        "source": "provider_native"
                                    }),
                                    message_id: Some(message_id.to_string()),
                                    tool_call_id: None,
                                });
                            } else {
                                out.push(NormalizedEvent {
                                    event_type: "text.delta".into(),
                                    payload: json!({ "message_id": message_id, "text": text }),
                                    message_id: Some(message_id.to_string()),
                                    tool_call_id: None,
                                });
                            }
                        }
                    }
                }
            }
            if let Some(fr) = cand.get("finishReason").and_then(|v| v.as_str()) {
                let mapped = match fr {
                    "STOP" => "stop",
                    "MAX_TOKENS" => "length",
                    "SAFETY" => "content_filter",
                    _ => "stop",
                };
                out.push(NormalizedEvent {
                    event_type: "message.end".into(),
                    payload: json!({ "message_id": message_id, "finish_reason": mapped }),
                    message_id: Some(message_id.to_string()),
                    tool_call_id: None,
                });
            }
        }
    }
    if let Some(u) = val.get("usageMetadata") {
        out.push(NormalizedEvent {
            event_type: "usage.update".into(),
            payload: json!({
                "kind": "final",
                "input_tokens": u.get("promptTokenCount").and_then(|v| v.as_u64()).unwrap_or(0),
                "output_tokens": u.get("candidatesTokenCount").and_then(|v| v.as_u64()).unwrap_or(0),
                "cached_input_tokens": u.get("cachedContentTokenCount").and_then(|v| v.as_u64()).unwrap_or(0),
                "cache_creation_tokens": 0,
                "reasoning_tokens": u.get("thoughtsTokenCount").and_then(|v| v.as_u64()).unwrap_or(0),
            }),
            message_id: None,
            tool_call_id: None,
        });
    }
    out
}

/// Bridge a ZSP event to an AG-UI 1.0 SSE frame (per `spec/INTEROP-MAPPING.md`).
pub fn to_ag_ui_sse(event_type: &str, payload: &Value) -> Option<String> {
    let ag = match event_type {
        "run.start" => json!({ "type": "RUN_STARTED" }),
        "run.end" => json!({ "type": "RUN_FINISHED" }),
        "text.delta" => json!({
            "type": "TEXT_MESSAGE_CHUNK",
            "messageId": payload.get("message_id").and_then(|v| v.as_str()).unwrap_or("m_1"),
            "delta": payload.get("text").and_then(|v| v.as_str()).unwrap_or("")
        }),
        "reasoning.summary.delta" => json!({
            "type": "REASONING_CHUNK",
            "delta": payload.get("text").and_then(|v| v.as_str()).unwrap_or("")
        }),
        "tool.start" => json!({
            "type": "TOOL_CALL_START",
            "toolCallId": payload.get("tool_call_id").and_then(|v| v.as_str()).unwrap_or("tc_0"),
            "toolCallName": payload.get("name").and_then(|v| v.as_str()).unwrap_or("tool")
        }),
        "tool.args.delta" => json!({
            "type": "TOOL_CALL_ARGS",
            "toolCallId": payload.get("tool_call_id").and_then(|v| v.as_str()).unwrap_or("tc_0"),
            "delta": payload.get("delta").and_then(|v| v.as_str()).unwrap_or("")
        }),
        "error" | "run.error" => json!({
            "type": "RUN_ERROR",
            "code": payload.get("code").and_then(|v| v.as_str()).unwrap_or("ZSP_E_ERR"),
            "message": payload.get("message").and_then(|v| v.as_str()).unwrap_or("Stream error")
        }),
        _ => json!({
            "type": "CUSTOM",
            "name": format!("zsp.{event_type}"),
            "value": payload
        }),
    };
    Some(format!("data: {}\n\n", serde_json::to_string(&ag).ok()?))
}

/// Bridge a ZSP event to a Vercel AI SDK UI Stream v1 SSE frame (`x-vercel-ai-ui-message-stream: v1`).
pub fn to_vercel_ui_sse(event_type: &str, payload: &Value) -> Option<String> {
    let v = match event_type {
        "message.start" => json!({
            "type": "text-start",
            "id": payload.get("message_id").and_then(|v| v.as_str()).unwrap_or("m_1")
        }),
        "text.delta" => json!({
            "type": "text-delta",
            "id": payload.get("message_id").and_then(|v| v.as_str()).unwrap_or("m_1"),
            "delta": payload.get("text").and_then(|v| v.as_str()).unwrap_or("")
        }),
        "message.end" => json!({
            "type": "text-end",
            "id": payload.get("message_id").and_then(|v| v.as_str()).unwrap_or("m_1")
        }),
        "reasoning.summary.delta" => json!({
            "type": "reasoning-delta",
            "id": payload.get("message_id").and_then(|v| v.as_str()).unwrap_or("m_1"),
            "delta": payload.get("text").and_then(|v| v.as_str()).unwrap_or("")
        }),
        "error" | "run.error" => json!({
            "type": "error",
            "errorText": payload.get("message").and_then(|v| v.as_str()).unwrap_or("Stream error")
        }),
        _ => json!({
            "type": "data-zsp",
            "data": { "zsp_type": event_type, "payload": payload }
        }),
    };
    Some(format!("data: {}\n\n", serde_json::to_string(&v).ok()?))
}
