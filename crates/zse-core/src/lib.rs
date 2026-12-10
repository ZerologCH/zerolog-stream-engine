#![forbid(unsafe_code)]
#![deny(clippy::all, clippy::await_holding_lock)]

//! ZeroLog Stream Engine (ZSE) — Core Library.

pub mod accounting;
pub mod auth;
pub mod config;
pub mod fence;
pub mod log_router;
pub mod metrics;
pub mod normalizer;
pub mod scheduler;
pub mod ssrf;

#[cfg(test)]
mod tests {
    use crate::accounting::MemoryAccounting;
    use crate::auth::{
        now_unix_ms, AuthError, AuthService, ConnectionAuthState, ResumeTokenClaims,
        RevocationStore, SessionClaims,
    };
    use crate::config::{BudgetConfig, RuntimeLimits};
    use crate::fence::{
        HitlResolution, IdempotencyCheck, IdempotencyStore, PendingInteraction, RunFence,
    };
    use crate::log_router::{PollFrame, ResumeDecision, StreamMeta, StreamRouter};
    use crate::normalizer::{
        normalize_anthropic_event, normalize_anthropic_event_stateful, normalize_gemini_chunk,
        normalize_openai_chat_chunk, normalize_openai_chat_chunk_stateful,
        normalize_openai_responses_event, BudgetVerdict, LiveBudgetGuard, ProviderStreamState,
        PtyCoalescer, StreamingThinkParser, ThinkSegment,
    };
    use crate::scheduler::{compute_fairness, ConnectionScheduler, ScheduledItem};
    use crate::ssrf::{is_ip_forbidden, validate_and_pin_upstream, SsrfError};
    use serde_json::json;
    use std::net::IpAddr;

    #[test]
    fn fanout_slow_subscriber_isolated_and_zero_memory_leak_on_drop() {
        let accounting = MemoryAccounting::new();
        let limits = RuntimeLimits {
            per_stream_log_bytes: 2048,
            global_log_bytes: 16 * 1024 * 1024,
            ..RuntimeLimits::default()
        };
        let router = StreamRouter::new(accounting.clone(), limits, false);
        router
            .open_stream(StreamMeta {
                stream_id: "s_fan".into(),
                run_id: "r_1".into(),
                root_run_id: None,
                parent_stream_id: None,
                tenant_id: "t_a".into(),
                session_id: "sess_1".into(),
                required_scope: "stream:read".into(),
                depth: 0,
            })
            .unwrap();

        let mut fast = router
            .subscribe("s_fan", "t_a", "sess_1", &["stream:read".into()], true)
            .unwrap();
        let mut slow = router
            .subscribe("s_fan", "t_a", "sess_1", &["stream:read".into()], true)
            .unwrap();

        // Cross-tenant subscribe denied uniformly (None)
        assert!(router
            .subscribe("s_fan", "t_evil", "sess_1", &["stream:read".into()], true)
            .is_none());

        let mut fast_got = 0u64;
        for i in 1..=60 {
            router
                .publish_payload(
                    "s_fan",
                    "text.delta",
                    json!({ "message_id": "m_1", "text": format!("chunk_{i:04}_payload_padding_0123456789") }),
                    Some("m_1".into()),
                    None,
                    None,
                )
                .unwrap();
            // Fast subscriber drains continuously -> 0 drops!
            if let PollFrame::Frame(f) = router.poll_next(&mut fast) {
                assert_eq!(f.seq, i);
                fast_got += 1;
            }
        }
        assert_eq!(fast_got, 60);

        // Slow subscriber never read -> lapped -> deterministic GapUnrecoverable without stalling fast!
        assert!(matches!(
            router.poll_next(&mut slow),
            PollFrame::GapUnrecoverable { .. }
        ));

        // Teardown memory accounting leak detector: must drop to exactly 0!
        router.purge_stream("s_fan");
        assert_eq!(accounting.global_bytes(), 0);
        assert_eq!(accounting.tenant_bytes("t_a"), 0);
    }

    #[test]
    fn drr_fairness_meets_jain_ge_095_with_no_starved_streams() {
        let accounting = MemoryAccounting::new();
        let router = StreamRouter::new(accounting, RuntimeLimits::default(), false);
        let mut sched = ConnectionScheduler::new(1024, 64);

        for s in 0..64 {
            let sid = format!("s_{s}");
            router
                .open_stream(StreamMeta {
                    stream_id: sid.clone(),
                    run_id: "r_1".into(),
                    root_run_id: None,
                    parent_stream_id: None,
                    tenant_id: "t_1".into(),
                    session_id: "sess_1".into(),
                    required_scope: "stream:read".into(),
                    depth: 0,
                })
                .unwrap();
            let cur = router
                .subscribe(&sid, "t_1", "sess_1", &["stream:read".into()], true)
                .unwrap();
            sched.add_subscription(cur);
            for _ in 0..20 {
                router
                    .publish_payload(
                        &sid,
                        "text.delta",
                        json!({ "message_id": "m_1", "text": "equal sized delta payload 123456" }),
                        None,
                        None,
                        None,
                    )
                    .unwrap();
            }
        }

        // Run partial saturated turns (half total backlog) and check fairness + zero starvation
        for _ in 0..10 {
            let items = sched.next_turn(&router);
            assert_eq!(items.len(), 64);
        }
        let counts: Vec<u64> = sched
            .per_stream_deliveries()
            .into_iter()
            .map(|(_, c)| c)
            .collect();
        let report = compute_fairness(&counts);
        assert!(report.jain_index >= 0.99, "jain={}", report.jain_index);
        assert!(report.min_events >= 8, "starved min={}", report.min_events);

        // Verify emergency control always cuts ahead of data
        sched.push_emergency("{\"emergency\":true}".into());
        let turn = sched.next_turn(&router);
        assert!(matches!(turn[0], ScheduledItem::EmergencyControl(_)));
    }

    #[test]
    fn auth_refresh_revocation_wins_and_scope_shrink_detected() {
        let revocations = RevocationStore::new(30);
        let auth = AuthService::new(
            b"test-signing-key-for-unit-tests-32b".to_vec(),
            revocations.clone(),
        );
        let now = now_unix_ms();

        let claims1 = SessionClaims {
            tenant_id: "t_1".into(),
            subject_id: "u_1".into(),
            session_id: "sess_1".into(),
            scopes: vec!["stream:read".into(), "project:p1".into()],
            jti: "jti_1".into(),
            exp_ms: now + 60_000,
        };
        let conn = ConnectionAuthState::new("c_1".into(), 1, claims1.clone());

        // Refresh with shrunk scopes (project:p1 removed) succeeds and reports updated scopes
        let claims2 = SessionClaims {
            scopes: vec!["stream:read".into()],
            jti: "jti_2".into(),
            exp_ms: now + 120_000,
            ..claims1.clone()
        };
        let tok2 = auth.mint_session_token(&claims2);
        let outcome = conn.commit_refresh(&auth, &tok2, 1).unwrap();
        assert_eq!(outcome.new_auth_gen, 2);
        assert_eq!(outcome.new_scopes, vec!["stream:read".to_string()]);

        // Concurrent logout revokes session -> subsequent refresh MUST fail with Revoked!
        revocations.revoke_session("sess_1");
        let claims3 = SessionClaims {
            jti: "jti_3".into(),
            exp_ms: now + 180_000,
            ..claims2.clone()
        };
        let tok3 = auth.mint_session_token(&claims3);
        assert_eq!(
            conn.commit_refresh(&auth, &tok3, 2).unwrap_err(),
            AuthError::Revoked
        );
        assert_eq!(
            conn.check_write_boundary(&revocations).unwrap_err(),
            AuthError::Revoked
        );

        // Resume token replay rejected & cross-tenant rejected
        let rev2 = RevocationStore::new(30);
        let auth2 = AuthService::new(
            b"test-signing-key-for-unit-tests-32b".to_vec(),
            rev2.clone(),
        );
        let rt = auth2.mint_resume_token(&ResumeTokenClaims {
            tenant_id: "t_1".into(),
            session_id: "sess_1".into(),
            subject_id: "u_1".into(),
            run_scope_hash: "abc".into(),
            jti: "rt_jti_1".into(),
            exp_ms: now + 30_000,
        });
        assert!(auth2.verify_and_consume_resume_token(&rt, &claims1).is_ok());
        assert_eq!(
            auth2
                .verify_and_consume_resume_token(&rt, &claims1)
                .unwrap_err(),
            AuthError::ResumeTokenReplayed
        );

        // Stale revocation feed fails closed (T-19)
        rev2.set_last_feed_heartbeat_ms(now.saturating_sub(60_000));
        assert_eq!(
            rev2.check_feed_fresh().unwrap_err(),
            AuthError::RevocationFeedStale
        );
    }

    #[test]
    fn run_fence_child_race_hitl_toctou_and_idempotency_conflict() {
        let fence = RunFence::new();
        assert!(fence.register_child("s_root", "s_c1"));
        assert!(fence.register_hitl(PendingInteraction {
            interaction_id: "int_1".into(),
            interaction_nonce: "n_1".into(),
            stream_id: "s_c1".into(),
            tool_name: Some("write_file".into()),
            args_canonical: Some("{\"path\":\"a.txt\"}".into()),
            args_sha256: Some("aaaa".into()),
            expires_at_ms: now_unix_ms() + 60_000,
            timeout_action: "deny".into(),
        }));
        assert!(fence.is_waiting_for_input("s_c1"));

        // Args hash mismatch rejected (TOCTOU defense T-15)
        assert_eq!(
            fence.resolve_hitl("int_1", "n_1", Some("evil"), "approve"),
            HitlResolution::ArgsMismatch
        );
        // Correct hash resolves once; second attempt returns AlreadyResolved
        assert!(matches!(
            fence.resolve_hitl("int_1", "n_1", Some("aaaa"), "approve"),
            HitlResolution::Resolved { outcome, .. } if outcome == "approved"
        ));
        assert_eq!(
            fence.resolve_hitl("int_1", "n_1", Some("aaaa"), "approve"),
            HitlResolution::AlreadyResolved
        );

        // Monotonic control_seq prevents out-of-order stuck pause
        assert!(fence.accept_control_seq("s_root", 2));
        assert!(!fence.accept_control_seq("s_root", 1));

        // Abort-all prevents late concurrent child spawn
        let _ = fence.abort_all();
        assert!(!fence.register_child("s_root", "s_late_escape"));

        // Idempotency body-swap conflict (T-29)
        let idem = IdempotencyStore::new(10, 600);
        assert_eq!(
            idem.check_or_record(
                "t1",
                "s1",
                "k1",
                "control.cancel",
                &json!({"a": 1, "b": 2}),
                "{\"ok\":true}"
            ),
            IdempotencyCheck::Fresh
        );
        // Different key ordering in JSON produces identical canonical hash -> Cached!
        assert_eq!(
            idem.check_or_record(
                "t1",
                "s1",
                "k1",
                "control.cancel",
                &json!({"b": 2, "a": 1}),
                "{\"ok\":true}"
            ),
            IdempotencyCheck::Cached("{\"ok\":true}".into())
        );
        // Mutated body under same key -> Conflict!
        assert_eq!(
            idem.check_or_record(
                "t1",
                "s1",
                "k1",
                "control.cancel",
                &json!({"a": 999}),
                "{\"ok\":true}"
            ),
            IdempotencyCheck::Conflict
        );
    }

    #[tokio::test]
    async fn ssrf_blocks_private_metadata_mapped_ipv6_nat64_and_obfuscated_hosts() {
        for forbidden in [
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "0.0.0.1",
            "100.64.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::127.0.0.1",
        ] {
            let ip: IpAddr = forbidden.parse().unwrap();
            assert!(is_ip_forbidden(ip), "expected forbidden IP: {forbidden}");
        }
        assert!(!is_ip_forbidden("1.1.1.1".parse().unwrap()));

        let allowed = vec!["api.openai.com".into()];
        assert_eq!(
            validate_and_pin_upstream("http://169.254.169.254/latest/meta-data", &allowed, false)
                .await
                .unwrap_err(),
            SsrfError::ForbiddenIp("169.254.169.254".parse().unwrap())
        );
        assert_eq!(
            validate_and_pin_upstream("http://2130706433/", &allowed, false)
                .await
                .unwrap_err(),
            SsrfError::ObfuscatedIpLiteral
        );
        assert_eq!(
            validate_and_pin_upstream("http://0177.0.0.1/", &allowed, false)
                .await
                .unwrap_err(),
            SsrfError::ObfuscatedIpLiteral
        );
        assert_eq!(
            validate_and_pin_upstream("https://user:pass@api.openai.com/v1", &allowed, false)
                .await
                .unwrap_err(),
            SsrfError::CredentialsInUrl
        );
        assert_eq!(
            validate_and_pin_upstream("file:///etc/passwd", &allowed, false)
                .await
                .unwrap_err(),
            SsrfError::DisallowedScheme
        );
    }

    #[test]
    fn normalizers_think_parser_pty_coalescer_and_budget_guard() {
        // 1-byte split <think>...</think> + unclosed fail-closed quarantine
        let mut tp = StreamingThinkParser::new();
        let mut texts = String::new();
        let mut reasons = String::new();
        for ch in "Hello <think>secret plan</think> world <think>unclosed".chars() {
            for seg in tp.push(&ch.to_string()) {
                match seg {
                    ThinkSegment::Text(t) => texts.push_str(&t),
                    ThinkSegment::Reasoning(r) => reasons.push_str(&r),
                }
            }
        }
        if let Some(last) = tp.finish() {
            match last {
                ThinkSegment::Text(t) => texts.push_str(&t),
                ThinkSegment::Reasoning(r) => reasons.push_str(&r),
            }
        }
        assert_eq!(texts, "Hello  world ");
        assert_eq!(reasons, "secret planunclosed");

        // OpenAI Featherless HTTP 200 inline error sanitization (T-27)
        let fl_err = normalize_openai_chat_chunk(
            r#"{"object":"error","error":{"code":"capacity_exhausted","message":"secret prompt echo sk-123"}}"#,
            "m_1",
            None,
        );
        assert_eq!(fl_err.len(), 1);
        assert_eq!(fl_err[0].event_type, "error");
        assert!(!fl_err[0].payload.to_string().contains("sk-123"));

        // OpenAI Responses, Anthropic, and Gemini normalization
        let r_ev = normalize_openai_responses_event(
            r#"{"type":"response.output_text.delta","delta":"RespText"}"#,
            "m_1",
        );
        assert_eq!(r_ev[0].payload["text"], "RespText");

        let a_ev = normalize_anthropic_event(
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Step 1"}}"#,
            "m_1",
        );
        assert_eq!(a_ev[0].event_type, "reasoning.summary.delta");

        let g_ev = normalize_gemini_chunk(
            r#"{"candidates":[{"content":{"parts":[{"thought":true,"text":"Plan"},{"text":"Answer"}]}}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":5,"thoughtsTokenCount":3}}"#,
            "m_1",
        );
        assert_eq!(g_ev.len(), 3);
        assert_eq!(g_ev[0].event_type, "reasoning.summary.delta");
        assert_eq!(g_ev[1].event_type, "text.delta");
        assert_eq!(g_ev[2].payload["reasoning_tokens"], 3);

        // PTY \r progress coalescer
        let mut pty = PtyCoalescer::new(4096);
        assert!(pty.push("Progress 10%\r").is_none());
        assert!(pty.push("Progress 50%\r").is_none());
        assert!(pty.push("Progress 100%\r").is_none());
        let (out, coalesced) = pty.flush().unwrap();
        assert!(coalesced);
        assert_eq!(out, "Progress 100%");

        // Live budget guard repetition loop detection
        let mut guard = LiveBudgetGuard::new(BudgetConfig {
            repetition_window_chars: 12,
            repetition_max_repeats: 4,
            ..BudgetConfig::default()
        });
        assert_eq!(guard.record_text("normal start "), BudgetVerdict::Ok);
        let mut verdict = BudgetVerdict::Ok;
        for _ in 0..5 {
            verdict = guard.record_text("loop_repeat!");
            if verdict != BudgetVerdict::Ok {
                break;
            }
        }
        assert_eq!(verdict, BudgetVerdict::RepetitionLoopDetected);
    }

    #[test]
    fn resume_replayed_snapshot_and_gap_unrecoverable() {
        let accounting = MemoryAccounting::new();
        let router = StreamRouter::new(
            accounting,
            RuntimeLimits {
                per_stream_log_bytes: 1024,
                ..RuntimeLimits::default()
            },
            false,
        );
        router
            .open_stream(StreamMeta {
                stream_id: "s_res".into(),
                run_id: "r_1".into(),
                root_run_id: None,
                parent_stream_id: None,
                tenant_id: "t_1".into(),
                session_id: "sess_1".into(),
                required_scope: "stream:read".into(),
                depth: 0,
            })
            .unwrap();
        for i in 1..=5 {
            router
                .publish_payload(
                    "s_res",
                    "text.delta",
                    json!({"message_id":"m_1","text":format!("t{i}")}),
                    None,
                    None,
                    None,
                )
                .unwrap();
        }
        let (dec, cur) =
            router.resume_stream("s_res", "t_1", "sess_1", &["stream:read".into()], 1, 2);
        assert_eq!(
            dec,
            ResumeDecision::Replayed {
                epoch: 1,
                from_seq: 3,
                to_seq: 5
            }
        );
        let mut c = cur.unwrap();
        assert_eq!(
            match router.poll_next(&mut c) {
                PollFrame::Frame(f) => f.seq,
                _ => 0,
            },
            3
        );

        // Unauthorized stream returns uniform PolicyBlocked (no existence oracle T-18)
        let (denied, _) = router.resume_stream(
            "s_nonexistent",
            "t_1",
            "sess_1",
            &["stream:read".into()],
            1,
            0,
        );
        assert_eq!(denied, ResumeDecision::PolicyBlocked);

        // Resume past tail (last_applied_seq > latest) MUST return GapUnrecoverable, NOT caught up!
        let (past_tail, cur_none) =
            router.resume_stream("s_res", "t_1", "sess_1", &["stream:read".into()], 1, 99);
        assert_eq!(past_tail, ResumeDecision::GapUnrecoverable);
        assert!(cur_none.is_none());
    }

    #[tokio::test]
    async fn review_hardening_ownership_privacy_normalizer_and_hex_safety() {
        // 1. hex_decode never panics on non-ASCII UTF-8 input
        let rev = RevocationStore::new(30);
        let auth = AuthService::new(b"test-signing-key-for-unit-tests-32b".to_vec(), rev);
        assert_eq!(
            auth.verify_session_token("a€.00").unwrap_err(),
            AuthError::MalformedToken
        );

        // 2. open_stream denies cross-tenant/session hijack on existing stream_id
        let acc = MemoryAccounting::new();
        let router = StreamRouter::new(acc.clone(), RuntimeLimits::default(), true);
        router
            .open_stream(StreamMeta {
                stream_id: "s_priv".into(),
                run_id: "r_1".into(),
                root_run_id: None,
                parent_stream_id: None,
                tenant_id: "t_victim".into(),
                session_id: "sess_v".into(),
                required_scope: "stream:read".into(),
                depth: 0,
            })
            .unwrap();
        assert_eq!(
            router
                .open_stream(StreamMeta {
                    stream_id: "s_priv".into(),
                    run_id: "r_evil".into(),
                    root_run_id: None,
                    parent_stream_id: None,
                    tenant_id: "t_evil".into(),
                    session_id: "sess_e".into(),
                    required_scope: "stream:read".into(),
                    depth: 0,
                })
                .unwrap_err(),
            "stream_owner_mismatch"
        );

        // 3. privacy_disable_replay=true: zero replay on subscribe AND zero snapshot resume
        router
            .publish_payload(
                "s_priv",
                "state.snapshot",
                json!({"snapshot_seq":"1","state":{"secret":"x"}}),
                None,
                None,
                None,
            )
            .unwrap();
        let mut live_cur = router
            .subscribe(
                "s_priv",
                "t_victim",
                "sess_v",
                &["stream:read".into()],
                true,
            )
            .unwrap();
        // Must NOT replay the already-published snapshot!
        assert!(matches!(router.poll_next(&mut live_cur), PollFrame::Empty));
        let (priv_res, _) = router.resume_stream(
            "s_priv",
            "t_victim",
            "sess_v",
            &["stream:read".into()],
            1,
            0,
        );
        assert_eq!(priv_res, ResumeDecision::GapUnrecoverable);

        // 4. Nested <think> stays quarantined fail-closed (T-25)
        let mut tp = StreamingThinkParser::new();
        let mut txt = String::new();
        let mut rsn = String::new();
        for seg in tp.push("<think>a<think>b</think>c</think>d") {
            match seg {
                ThinkSegment::Text(t) => txt.push_str(&t),
                ThinkSegment::Reasoning(r) => rsn.push_str(&r),
            }
        }
        assert_eq!(txt, "d");
        assert_eq!(rsn, "abc");

        // 5. OpenAI stateful: content + finish_reason in same chunk & tool_calls index correlation
        let mut oai_state = ProviderStreamState::new(true);
        let evs = normalize_openai_chat_chunk_stateful(
            r#"{"choices":[{"delta":{"content":"Hi"},"finish_reason":"stop"}]}"#,
            "m_1",
            &mut oai_state,
        );
        assert!(evs.iter().any(|e| e.event_type == "text.delta"));
        assert!(evs.iter().any(|e| e.event_type == "message.end"));

        let mut tc_state = ProviderStreamState::new(false);
        let _ = normalize_openai_chat_chunk_stateful(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_abc","function":{"name":"read","arguments":"{\"p\":"}}]}}]}"#,
            "m_1",
            &mut tc_state,
        );
        let tc2 = normalize_openai_chat_chunk_stateful(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"a\"}"}}]}}]}"#,
            "m_1",
            &mut tc_state,
        );
        assert_eq!(tc2[0].payload["tool_call_id"], "call_abc");

        // 6. Anthropic stateful: tool_use index -> toolu_id + stop_reason + preserved input_tokens
        let mut ant = ProviderStreamState::new(false);
        let _ = normalize_anthropic_event_stateful(
            r#"{"type":"message_start","message":{"usage":{"input_tokens":42,"output_tokens":1}}}"#,
            "m_1",
            &mut ant,
        );
        let _ = normalize_anthropic_event_stateful(
            r#"{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_99","name":"bash"}}"#,
            "m_1",
            &mut ant,
        );
        let d = normalize_anthropic_event_stateful(
            r#"{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{}"}}"#,
            "m_1",
            &mut ant,
        );
        assert_eq!(d[0].payload["tool_call_id"], "toolu_99");
        let md = normalize_anthropic_event_stateful(
            r#"{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":15}}"#,
            "m_1",
            &mut ant,
        );
        assert_eq!(md[0].payload["input_tokens"], 42);
        let ms = normalize_anthropic_event_stateful(r#"{"type":"message_stop"}"#, "m_1", &mut ant);
        assert_eq!(ms[0].payload["finish_reason"], "tool_calls");

        // 7. PtyCoalescer split CR across chunks & non-divisor 10-char repetition loop
        let mut pty = PtyCoalescer::new(4096);
        assert!(pty.push("99%\r").is_none());
        assert!(pty.push("100%\n").is_none());
        let (out, coalesced) = pty.flush().unwrap();
        assert!(coalesced);
        assert_eq!(out, "100%\n");

        let mut guard = LiveBudgetGuard::new(BudgetConfig {
            repetition_window_chars: 64,
            repetition_max_repeats: 5,
            ..BudgetConfig::default()
        });
        let mut verdict = BudgetVerdict::Ok;
        for _ in 0..6 {
            verdict = guard.record_text("ten_chars!");
            if verdict != BudgetVerdict::Ok {
                break;
            }
        }
        assert_eq!(verdict, BudgetVerdict::RepetitionLoopDetected);

        // 8. SSRF: allow_loopback_for_local_test MUST still block cloud metadata 169.254.169.254,
        // and legitimate domain `0xide.com` is NOT flagged as obfuscated IP!
        assert_eq!(
            validate_and_pin_upstream(
                "http://169.254.169.254/latest/meta-data",
                &["169.254.169.254".into()],
                true
            )
            .await
            .unwrap_err(),
            SsrfError::ForbiddenIp("169.254.169.254".parse().unwrap())
        );
        // `0xide.com` should reach HostNotAllowed (not ObfuscatedIpLiteral!) when not allowlisted
        assert_eq!(
            validate_and_pin_upstream("https://0xide.com/v1", &["api.openai.com".into()], false)
                .await
                .unwrap_err(),
            SsrfError::HostNotAllowed("0xide.com".into())
        );
    }
}
