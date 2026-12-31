//! Integration and property tests for custom user-defined DFA rules,
//! compile-time anti-DoS limits, digit-prefix card parity, and linear scaling.
//! All synthetic tokens are assembled in RAM at runtime.

mod common;

use common::{
    b64url_encode, synth_aws_key_id, synth_crc32_token, synth_jwt, synth_luhn_card,
    synth_luhn_card_seeded, synth_pypi_macaroon, synth_slack_token, synth_stripe_key,
};
use dfa_secret_scrub::{
    BoundaryMode, CompileError, CompileLimits, CustomRuleSpec, Engine, EngineBuilder,
    RedactionPolicy, RuleKind, MAX_FINDING_BYTES, STREAM_HOLDBACK_BYTES,
};
use proptest::prelude::*;

fn synth_custom_tok(prefix: &str, len: usize, seed: usize) -> String {
    const ALPH: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::from(prefix);
    for i in 0..len {
        out.push(ALPH[(seed.wrapping_mul(17) + i * 13 + 5) % ALPH.len()] as char);
    }
    out
}

fn run_chunked_policy(
    engine: &Engine,
    input: &[u8],
    splits: &[usize],
    policy: &RedactionPolicy,
) -> (Vec<dfa_secret_scrub::Finding>, Vec<u8>) {
    let mut scrubber = engine.stream_scrubber_with_policy(Vec::<u8>::new(), policy.clone());
    let mut pos = 0usize;
    let mut idx = 0usize;
    while pos < input.len() {
        let sz = splits[idx % splits.len()];
        idx += 1;
        let end = (pos + sz).min(input.len());
        scrubber.write_chunk(&input[pos..end]).expect("write");
        assert!(scrubber.buffered_len() <= STREAM_HOLDBACK_BYTES);
        assert!(scrubber.buffer_capacity() <= STREAM_HOLDBACK_BYTES);
        pos = end;
    }
    let (out, findings) = scrubber.finish().expect("finish");
    (findings, out)
}

#[test]
fn custom_rules_compile_detect_and_support_policies_and_json_loading() {
    let json_cfg = br#"{
        "rules": [
            {
                "name": "AcmeServiceToken",
                "prefixes": ["acme_tok_"],
                "pattern": "acme_tok_[A-Za-z0-9]{24,48}",
                "max_len": 64,
                "boundary": "identifier"
            },
            {
                "name": "CorpV2Key",
                "prefixes": ["corp_v2_"],
                "pattern": "corp_v2_[A-Za-z0-9_-]{16,40}",
                "max_len": 64,
                "boundary": "base64url"
            }
        ]
    }"#;

    let engine = Engine::builder()
        .add_custom_rules_json(json_cfg)
        .expect("json rules")
        .build()
        .expect("engine build");

    assert!(engine.dfa_memory_bytes() > 0);

    let acme = synth_custom_tok("acme_tok_", 28, 3);
    let corp = synth_custom_tok("corp_v2_", 20, 7);
    let gh = synth_crc32_token(*b"ghp_", 19);
    let input = format!("a={acme} b={corp} c={gh} bad=x{acme}");

    let findings = engine.scan_slice(input.as_bytes());
    assert_eq!(findings.len(), 3);
    assert_eq!(findings[0].rule, RuleKind::Custom(0));
    assert_eq!(findings[0].rule.id(), 16);
    assert_eq!(engine.rule_name(findings[0].rule), "AcmeServiceToken");
    assert!(!findings[0].checksum_verified);

    assert_eq!(findings[1].rule, RuleKind::Custom(1));
    assert_eq!(findings[1].rule.id(), 17);
    assert_eq!(engine.rule_name(findings[1].rule), "CorpV2Key");

    assert_eq!(findings[2].rule, RuleKind::GithubCrc32Token);
    assert_eq!(engine.rule_name(findings[2].rule), "GithubCrc32Token");

    // RuleTaggedMask uses the custom rule name rather than a generic label.
    let rule_policy = RedactionPolicy::rule_tagged();
    let tagged = engine.scrub_slice_with_policy(input.as_bytes(), &rule_policy);
    assert_eq!(
        String::from_utf8(tagged.clone()).expect("utf8"),
        format!("a=[REDACTED:AcmeServiceToken] b=[REDACTED:CorpV2Key] c=[REDACTED:GithubCrc32Token] bad=x{acme}")
    );

    // Keyed HMAC-SHA256 works identically in slice and 1-byte stream modes.
    let key: Vec<u8> = (0u8..32)
        .map(|i| i.wrapping_mul(19).wrapping_add(5))
        .collect();
    let hmac_policy = RedactionPolicy::hmac_sha256(key).expect("key");
    let expected_hmac = engine.scrub_slice_with_policy(input.as_bytes(), &hmac_policy);
    let (stream_findings, stream_hmac) =
        run_chunked_policy(&engine, input.as_bytes(), &[1], &hmac_policy);
    assert_eq!(stream_findings, findings);
    assert_eq!(stream_hmac, expected_hmac);

    // EngineBuilder::empty() disables all built-ins.
    let custom_only = EngineBuilder::empty()
        .add_custom_rule(CustomRuleSpec {
            name: "OnlyAcme".to_string(),
            prefixes: vec![b"acme_tok_".to_vec()],
            pattern: r"acme_tok_[A-Za-z0-9]{24,32}".to_string(),
            max_len: 48,
            boundary: BoundaryMode::Identifier,
        })
        .expect("add")
        .build()
        .expect("build");
    let only_findings = custom_only.scan_slice(input.as_bytes());
    assert_eq!(only_findings.len(), 1);
    assert_eq!(custom_only.rule_name(only_findings[0].rule), "OnlyAcme");

    // Completely empty engine scans cleanly without panicking.
    let empty = EngineBuilder::empty().build().expect("empty build");
    assert!(empty.scan_slice(input.as_bytes()).is_empty());
    assert_eq!(
        empty.scrub_slice(input.as_bytes(), b"[X]"),
        input.as_bytes()
    );
}

#[test]
fn digit_prefix_invariant_rejects_card_colliders_and_allows_versioned_prefixes() {
    // Reject 3-digit all-digit prefix, 4-digit prefix, and embedded 4-digit run.
    for (name, prefix, pattern) in [
        ("AllDigit3", b"453".as_slice(), r"453[A-Za-z]{8}"),
        ("AllDigit4", b"4539".as_slice(), r"4539[A-Za-z]{8}"),
        (
            "Embedded4",
            b"acme-4567-".as_slice(),
            r"acme-4567-[A-Za-z0-9]{16}",
        ),
    ] {
        let err = Engine::builder()
            .add_custom_rule(CustomRuleSpec {
                name: name.to_string(),
                prefixes: vec![prefix.to_vec()],
                pattern: pattern.to_string(),
                max_len: 40,
                boundary: BoundaryMode::Identifier,
            })
            .and_then(EngineBuilder::build)
            .unwrap_err();
        assert!(
            matches!(err, CompileError::DigitPrefixCollision { .. }),
            "expected DigitPrefixCollision for {name}, got {err:?}"
        );
    }

    // Accept realistic versioned prefixes with 1..=3 digits.
    let engine = Engine::builder()
        .add_custom_rule(CustomRuleSpec {
            name: "CorpV2".to_string(),
            prefixes: vec![b"corp_v2_".to_vec()],
            pattern: r"corp_v2_[A-Za-z0-9]{16,32}".to_string(),
            max_len: 48,
            boundary: BoundaryMode::Identifier,
        })
        .expect("corp")
        .add_custom_rule(CustomRuleSpec {
            name: "AcmeV123".to_string(),
            prefixes: vec![b"acme_v123_".to_vec()],
            pattern: r"acme_v123_[A-Za-z0-9]{16,32}".to_string(),
            max_len: 48,
            boundary: BoundaryMode::Identifier,
        })
        .expect("acme123")
        .build()
        .expect("versioned build");

    let card = synth_luhn_card("453914", 16, Some('-'));
    let t1 = synth_custom_tok("corp_v2_", 20, 1);
    let t2 = synth_custom_tok("acme_v123_", 20, 2);
    let payload = format!("{t1} {card} {t2} {card}");
    let expected = engine.scan_slice(payload.as_bytes());
    assert_eq!(expected.len(), 4);
    assert_eq!(expected[0].rule, RuleKind::Custom(0));
    assert_eq!(expected[1].rule, RuleKind::PaymentCardLuhn);
    assert_eq!(expected[2].rule, RuleKind::Custom(1));
    assert_eq!(expected[3].rule, RuleKind::PaymentCardLuhn);
}

#[test]
fn anti_dos_limits_reject_state_explosion_lookaround_prefix_match_and_amplification() {
    // 1. Exponential NFA->DFA blowup pattern fails closed cleanly with DfaSizeLimitExceeded.
    let err = EngineBuilder::empty()
        .add_custom_rule(CustomRuleSpec {
            name: "Explosive".to_string(),
            prefixes: vec![b"acme_".to_vec()],
            pattern: r"acme_[ab]{1,200}a[ab]{25}".to_string(),
            max_len: 300,
            boundary: BoundaryMode::Identifier,
        })
        .and_then(EngineBuilder::build)
        .unwrap_err();
    assert!(
        matches!(err, CompileError::DfaSizeLimitExceeded { .. }),
        "expected DfaSizeLimitExceeded, got {err:?}"
    );

    // 2. Total DFA budget exceeded across rules.
    let tight_limits = CompileLimits {
        max_total_dfa_bytes: 16,
        ..CompileLimits::default()
    };
    let err = EngineBuilder::empty()
        .with_limits(tight_limits)
        .add_custom_rule(CustomRuleSpec {
            name: "TinyBudget".to_string(),
            prefixes: vec![b"acme_".to_vec()],
            pattern: r"acme_[A-Za-z0-9]{16}".to_string(),
            max_len: 32,
            boundary: BoundaryMode::Identifier,
        })
        .and_then(EngineBuilder::build)
        .unwrap_err();
    assert!(
        matches!(err, CompileError::TotalDfaBudgetExceeded { .. }),
        "expected TotalDfaBudgetExceeded, got {err:?}"
    );

    // 3. Look-around assertions (^, $, \b) rejected.
    for pat in [r"^acme_[a-z]{8}", r"acme_[a-z]{8}$", r"\bacme_[a-z]{8}"] {
        let err = EngineBuilder::empty()
            .add_custom_rule(CustomRuleSpec {
                name: "Lookaround".to_string(),
                prefixes: vec![b"acme_".to_vec()],
                pattern: pat.to_string(),
                max_len: 32,
                boundary: BoundaryMode::Identifier,
            })
            .and_then(EngineBuilder::build)
            .unwrap_err();
        assert!(
            matches!(err, CompileError::UnsupportedLookAround { .. }),
            "expected UnsupportedLookAround for {pat}, got {err:?}"
        );
    }

    // 4. Match strictly inside the prefix rejected (MatchWithinPrefix).
    let err = EngineBuilder::empty()
        .add_custom_rule(CustomRuleSpec {
            name: "InnerMatch".to_string(),
            prefixes: vec![b"acme_".to_vec()],
            pattern: r"ac|acme_[a-z]{8}".to_string(),
            max_len: 32,
            boundary: BoundaryMode::Identifier,
        })
        .and_then(EngineBuilder::build)
        .unwrap_err();
    assert!(
        matches!(err, CompileError::MatchWithinPrefix { .. }),
        "expected MatchWithinPrefix, got {err:?}"
    );

    // 5. Prefix not matched by pattern rejected.
    let err = EngineBuilder::empty()
        .add_custom_rule(CustomRuleSpec {
            name: "Mismatch".to_string(),
            prefixes: vec![b"acme_".to_vec()],
            pattern: r"other_[a-z]{8}".to_string(),
            max_len: 32,
            boundary: BoundaryMode::Identifier,
        })
        .and_then(EngineBuilder::build)
        .unwrap_err();
    assert!(
        matches!(err, CompileError::PrefixNotMatchedByPattern { .. }),
        "expected PrefixNotMatchedByPattern, got {err:?}"
    );

    // 6. Amplification cap rejects BoundaryMode::None, self-boundary prefix (-.-),
    //    AND DFA-body boundary-consuming rules (abc[a-z.]{1,1021}) with max_len > 64.
    for (name, prefix, pattern, boundary, max_len) in [
        (
            "NoneTooLong",
            "aaa",
            r"aaa[a-z]{1,200}",
            BoundaryMode::None,
            256,
        ),
        (
            "SelfBoundaryPrefix",
            "-.-",
            r"-\.-[a-z]{1,200}",
            BoundaryMode::Identifier,
            256,
        ),
        (
            "BodyConsumesDot",
            "abc",
            r"abc[a-z.]{1,1021}",
            BoundaryMode::Identifier,
            MAX_FINDING_BYTES,
        ),
    ] {
        let err = EngineBuilder::empty()
            .add_custom_rule(CustomRuleSpec {
                name: name.to_string(),
                prefixes: vec![prefix.as_bytes().to_vec()],
                pattern: pattern.to_string(),
                max_len,
                boundary,
            })
            .and_then(EngineBuilder::build)
            .unwrap_err();
        assert!(
            matches!(err, CompileError::UnboundedRuleTooLong { .. }),
            "expected UnboundedRuleTooLong for {name}, got {err:?}"
        );
    }

    // 7. Overlapping trigger with built-in prefix rejected.
    let err = Engine::builder()
        .add_custom_rule(CustomRuleSpec {
            name: "OverlapBuiltin".to_string(),
            prefixes: vec![b"ghp_custom".to_vec()],
            pattern: r"ghp_custom[a-z]{8}".to_string(),
            max_len: 32,
            boundary: BoundaryMode::Identifier,
        })
        .and_then(EngineBuilder::build)
        .unwrap_err();
    assert!(
        matches!(err, CompileError::OverlappingTrigger { .. }),
        "expected OverlappingTrigger, got {err:?}"
    );

    // 8. Accelerated DFA state inside prefix compiles and matches accurately.
    let accel = EngineBuilder::empty()
        .add_custom_rule(CustomRuleSpec {
            name: "AccelRule".to_string(),
            prefixes: vec![b"zzz".to_vec()],
            pattern: r"zzz[^!]{4,32}!".to_string(),
            max_len: 40,
            boundary: BoundaryMode::None,
        })
        .expect("accel")
        .build()
        .expect("accel build");
    let f = accel.scan_slice(b"zzzabcdef!");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].byte_range, 0..10);
}

#[test]
fn prefilter_and_context_automata_count_toward_total_dfa_budget() {
    use dfa_secret_scrub::ContextConfig;

    // 1. Contextual key Aho-Corasick DFA memory is counted in dfa_memory_bytes().
    let default_bytes = Engine::default_ruleset().dfa_memory_bytes();
    let strict_bytes = Engine::strict_ruleset().dfa_memory_bytes();
    assert!(
        strict_bytes > default_bytes,
        "strict ruleset ({strict_bytes}) must include contextual AC DFA over default ({default_bytes})"
    );

    // 2. Adding distinct prefixes increases dfa_memory_bytes() via primary AC DFA memory.
    let tail_alphabet: Vec<u8> = (b'b'..=b'v').chain(b'B'..=b'W').collect();
    let make_prefix = |rule_idx: usize, slot: usize, len: usize| -> Vec<u8> {
        let r0 = b'a' + (rule_idx / 16) as u8;
        let r1 = b'a' + (rule_idx % 16) as u8;
        let s0 = b'a' + slot as u8;
        let mut p = Vec::with_capacity(len);
        p.extend_from_slice(&[b'q', r0, r1, b'_', s0, b'_']);
        for k in 0..(len - 6) {
            let idx = (rule_idx * 17 + slot * 31 + k * 7 + k * k) % tail_alphabet.len();
            p.push(tail_alphabet[idx]);
        }
        p
    };

    let one_pfx = EngineBuilder::empty()
        .add_custom_rule(CustomRuleSpec {
            name: "OnePfx".to_string(),
            prefixes: vec![make_prefix(0, 0, 24)],
            pattern: "qaa_[a-p]_[b-vB-W]{18}[0-9]{4}".to_string(),
            max_len: 32,
            boundary: BoundaryMode::Identifier,
        })
        .expect("one")
        .build()
        .expect("build one");

    let sixteen_pfx = EngineBuilder::empty()
        .add_custom_rule(CustomRuleSpec {
            name: "SixteenPfx".to_string(),
            prefixes: (0..16).map(|s| make_prefix(0, s, 24)).collect(),
            pattern: "qaa_[a-p]_[b-vB-W]{18}[0-9]{4}".to_string(),
            max_len: 32,
            boundary: BoundaryMode::Identifier,
        })
        .expect("sixteen")
        .build()
        .expect("build sixteen");
    assert!(
        sixteen_pfx.dfa_memory_bytes() > one_pfx.dfa_memory_bytes(),
        "16-prefix engine ({}) must report larger DFA memory than 1-prefix engine ({})",
        sixteen_pfx.dfa_memory_bytes(),
        one_pfx.dfa_memory_bytes()
    );

    // 3. Maximal config (64 custom rules x 16 distinct 32-byte prefixes + 64 contextual keys)
    //    must fail closed with TotalDfaBudgetExceeded under default 4 MiB CompileLimits
    //    because Aho-Corasick prefilter DFA memory is accounted for.
    let mut ctx_keys = Vec::with_capacity(64);
    for i in 0..64 {
        let k0 = (b'a' + (i / 8) as u8) as char;
        let k1 = (b'a' + (i % 8) as u8) as char;
        ctx_keys.push(format!("zzk_{k0}{k1}").into_bytes());
    }
    let ctx_cfg = ContextConfig {
        keys: ctx_keys,
        ..ContextConfig::default()
    };

    let mut builder = Engine::builder().with_context_config(ctx_cfg);
    for r in 0..64 {
        let r0 = (b'a' + (r / 16) as u8) as char;
        let r1 = (b'a' + (r % 16) as u8) as char;
        builder = builder
            .add_custom_rule(CustomRuleSpec {
                name: format!("MaxRule{r:02}"),
                prefixes: (0..16).map(|s| make_prefix(r, s, 32)).collect(),
                pattern: format!("q{r0}{r1}_[a-p]_[b-vB-W]{{26}}[0-9]{{4}}"),
                max_len: 40,
                boundary: BoundaryMode::Identifier,
            })
            .expect("valid custom spec");
    }
    let err = builder.build().unwrap_err();
    assert!(
        matches!(
            err,
            CompileError::TotalDfaBudgetExceeded { total, max }
                if total > max && max == CompileLimits::default().max_total_dfa_bytes
        ),
        "expected TotalDfaBudgetExceeded under default 4 MiB limit, got {err:?}"
    );
}

#[test]
fn custom_rule_flood_across_all_boundary_modes_stays_strictly_linear() {
    struct FloodCase {
        name: &'static str,
        prefix: &'static str,
        pattern: &'static str,
        boundary: BoundaryMode,
        max_len: usize,
        unit: &'static [u8],
    }

    let cases = [
        FloodCase {
            name: "none_aaa",
            prefix: "aaa",
            pattern: r"aaa[a-z]{1,60}!",
            boundary: BoundaryMode::None,
            max_len: 64,
            unit: b"a",
        },
        FloodCase {
            name: "ident_dot",
            prefix: "abc",
            pattern: r"abc[a-z.]{1,60}!",
            boundary: BoundaryMode::Identifier,
            max_len: 64,
            unit: b"abc.",
        },
        FloodCase {
            name: "ident_self",
            prefix: "-.-",
            pattern: r"-\.-[a-z-]{1,60}!",
            boundary: BoundaryMode::Identifier,
            max_len: 64,
            unit: b"-.-",
        },
        FloodCase {
            name: "b64_dot",
            prefix: "xyz",
            pattern: r"xyz[a-z.]{1,60}!",
            boundary: BoundaryMode::Base64Url,
            max_len: 64,
            unit: b"xyz.",
        },
        FloodCase {
            name: "wsp_sep",
            prefix: "tok",
            pattern: r"tok[a-z_]{1,60}!",
            boundary: BoundaryMode::WhitespaceOrPunct,
            max_len: 64,
            unit: b"tok_",
        },
        FloodCase {
            name: "safe_nonoverlap",
            prefix: "acme_tok_",
            pattern: r"acme_tok_[A-Za-z0-9]{1,500}!",
            boundary: BoundaryMode::Identifier,
            max_len: 512,
            unit: b"acme_tok_abcdefghij ",
        },
    ];

    for FloodCase {
        name,
        prefix,
        pattern,
        boundary,
        max_len,
        unit,
    } in cases
    {
        let engine = EngineBuilder::empty()
            .add_custom_rule(CustomRuleSpec {
                name: format!("Flood_{name}"),
                prefixes: vec![prefix.as_bytes().to_vec()],
                pattern: pattern.to_string(),
                max_len,
                boundary,
            })
            .expect("rule")
            .build()
            .expect("build");

        let make_buf = |target: usize| -> Vec<u8> {
            let mut v = Vec::with_capacity(target);
            while v.len() < target {
                let rem = target - v.len();
                v.extend_from_slice(&unit[..rem.min(unit.len())]);
            }
            v
        };

        let b64 = make_buf(64 * 1024);
        let b128 = make_buf(128 * 1024);
        let (f64, m64) = engine.scan_slice_with_metrics(&b64);
        let (f128, m128) = engine.scan_slice_with_metrics(&b128);
        assert!(
            f64.is_empty() && f128.is_empty(),
            "{name}: expected 0 matches"
        );

        let ratio = m128.dfa_transitions as f64 / m64.dfa_transitions.max(1) as f64;
        assert!(
            ratio <= 2.05,
            "{name}: non-linear transitions ratio {ratio:.4} > 2.05"
        );
        let per_byte = m128.dfa_transitions as f64 / b128.len() as f64;
        assert!(
            per_byte <= 66.0,
            "{name}: transitions/byte {per_byte:.3} > 66.0"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn digit_bearing_custom_prefixes_and_cards_have_exact_stream_parity(
        seed_a in any::<u32>(),
        seed_b in any::<u32>(),
        card_sep in prop::sample::select(vec![None, Some('-'), Some(' ')]),
        splits in prop::collection::vec(prop_oneof![1usize..=8, 9usize..=256, 257usize..=4096], 1..20),
    ) {
        let engine = Engine::builder()
            .add_custom_rule(CustomRuleSpec {
                name: "CorpV2".to_string(),
                prefixes: vec![b"corp_v2_".to_vec()],
                pattern: r"corp_v2_[A-Za-z0-9]{16,32}".to_string(),
                max_len: 48,
                boundary: BoundaryMode::Identifier,
            })
            .expect("corp")
            .add_custom_rule(CustomRuleSpec {
                name: "AcmeV123".to_string(),
                prefixes: vec![b"acme_v123_".to_vec()],
                pattern: r"acme_v123_[A-Za-z0-9]{16,32}".to_string(),
                max_len: 48,
                boundary: BoundaryMode::Identifier,
            })
            .expect("acme123")
            .build()
            .expect("build");

        let card1 = synth_luhn_card_seeded("453914", 16, card_sep, seed_a);
        let card2 = synth_luhn_card_seeded("511234", 16, card_sep, seed_b);
        let c1 = synth_custom_tok("corp_v2_", 20, seed_a as usize);
        let c2 = synth_custom_tok("acme_v123_", 20, seed_b as usize);
        let payload = format!("{c1} {card1} corp_v2_short {card2} {c2} acme_v123_x {card1}");
        let bytes = payload.as_bytes();
        let policy = RedactionPolicy::rule_tagged();

        let expected_findings = engine.scan_slice(bytes);
        let expected_scrubbed = engine.scrub_slice_with_policy(bytes, &policy);

        // Randomized splits.
        let (f_rand, out_rand) = run_chunked_policy(&engine, bytes, &splits, &policy);
        prop_assert_eq!(f_rand, expected_findings.clone());
        prop_assert_eq!(out_rand, expected_scrubbed.clone());

        // Strict 1-byte split with zero prefix bleed.
        let mut scrubber = engine.stream_scrubber_with_policy(Vec::<u8>::new(), policy);
        let mut prev_flushed = 0usize;
        for byte in bytes.chunks(1) {
            scrubber.write_chunk(byte).expect("write");
            prop_assert!(scrubber.buffered_len() <= STREAM_HOLDBACK_BYTES);
            let flushed = scrubber.writer_ref();
            prop_assert!(flushed.len() <= expected_scrubbed.len());
            prop_assert_eq!(&flushed[prev_flushed..], &expected_scrubbed[prev_flushed..flushed.len()]);
            prev_flushed = flushed.len();
        }
        let (out_1b, f_1b) = scrubber.finish().expect("finish");
        prop_assert_eq!(f_1b, expected_findings);
        prop_assert_eq!(out_1b, expected_scrubbed);
    }

    #[test]
    fn mixed_builtins_and_custom_rules_match_slice_across_full_splits_and_aborted_jwt(
        seed in any::<u32>(),
        splits in prop::collection::vec(prop_oneof![0usize..=1, 1usize..=64, 65usize..=2048, 2049usize..=65_536], 1..20)
            .prop_map(|mut v| { if v.iter().all(|&s| s == 0) { v[0] = 1; } v }),
    ) {
        let engine = Engine::builder()
            .add_custom_rule(CustomRuleSpec {
                name: "AcmeTok".to_string(),
                prefixes: vec![b"acme_tok_".to_vec()],
                pattern: r"acme_tok_[A-Za-z0-9]{20,40}".to_string(),
                max_len: 64,
                boundary: BoundaryMode::Identifier,
            })
            .expect("r0")
            .add_custom_rule(CustomRuleSpec {
                name: "VaultKey".to_string(),
                prefixes: vec![b"vlt_sec_".to_vec()],
                pattern: r"vlt_sec_[A-Za-z0-9_-]{16,32}".to_string(),
                max_len: 48,
                boundary: BoundaryMode::Base64Url,
            })
            .expect("r1")
            .add_custom_rule(CustomRuleSpec {
                name: "CanaryTag".to_string(),
                prefixes: vec![b"cnry_".to_vec()],
                pattern: r"cnry_[0-9a-f]{16}".to_string(),
                max_len: 24,
                boundary: BoundaryMode::WhitespaceOrPunct,
            })
            .expect("r2")
            .build()
            .expect("build");

        let gh = synth_crc32_token(*b"ghp_", seed);
        let npm = synth_crc32_token(*b"npm_", seed.wrapping_add(1));
        let aws = synth_aws_key_id(*b"AKIA", seed);
        let stripe = synth_stripe_key(b's', 28);
        let slack = synth_slack_token(b'b', 20);
        let pypi = synth_pypi_macaroon(0x02, b"pypi.org", b"custom-test-01");
        let jwt = synth_jwt(r#"{"alg":"HS256"}"#, r#"{"sub":"u1"}"#, 24);
        let card = synth_luhn_card_seeded("453914", 16, Some('-'), seed);
        let custom1 = synth_custom_tok("acme_tok_", 24, seed as usize);
        let custom2 = synth_custom_tok("vlt_sec_", 20, seed.wrapping_add(5) as usize);
        let custom3 = format!("cnry_{:016x}", u64::from(seed).wrapping_mul(0x9E37_79B9));
        let jwt_hdr = b64url_encode(br#"{"alg":"HS256"}"#);
        let aborted_with_custom = format!("{jwt_hdr}.{custom1}!");

        let corpus = format!(
            "g={gh} n={npm} a={aws} s={stripe} k={slack} p={pypi} j={jwt} c={card} \
             u1={custom1} u2={custom2} u3={custom3} emb={aborted_with_custom}"
        );
        let bytes = corpus.as_bytes();
        let policy = RedactionPolicy::rule_tagged();

        let expected_findings = engine.scan_slice(bytes);
        let expected_scrubbed = engine.scrub_slice_with_policy(bytes, &policy);
        let (f_rand, out_rand) = run_chunked_policy(&engine, bytes, &splits, &policy);
        prop_assert_eq!(f_rand, expected_findings.clone());
        prop_assert_eq!(out_rand, expected_scrubbed.clone());

        // 1-byte zero prefix bleed.
        let mut scrubber = engine.stream_scrubber_with_policy(Vec::<u8>::new(), policy);
        let mut prev_flushed = 0usize;
        for byte in bytes.chunks(1) {
            scrubber.write_chunk(byte).expect("write");
            prop_assert!(scrubber.buffered_len() <= STREAM_HOLDBACK_BYTES);
            let flushed = scrubber.writer_ref();
            prop_assert!(flushed.len() <= expected_scrubbed.len());
            prop_assert_eq!(&flushed[prev_flushed..], &expected_scrubbed[prev_flushed..flushed.len()]);
            prev_flushed = flushed.len();
        }
        let (out_1b, f_1b) = scrubber.finish().expect("finish");
        prop_assert_eq!(f_1b, expected_findings);
        prop_assert_eq!(out_1b, expected_scrubbed);
    }
}
