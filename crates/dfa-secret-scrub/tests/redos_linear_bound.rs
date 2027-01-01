//! Linear-time `O(n)` adversarial ReDoS bound proof test:
//! 1. Deterministic `StreamMetrics` counter assertions (debug + release):
//!    doubling input size across 64 KiB -> 128 KiB -> 256 KiB satisfies
//!    `dfa_transitions(2N) / dfa_transitions(N) <= 2.05`,
//!    `prefilter_hits(2N) / prefilter_hits(N) <= 2.05`, and
//!    `dfa_transitions / input.len() <= 24.0` across all default-ruleset and
//!    strict-ruleset contextual adversarial corpora.
//! 2. Opt-in release-only 128 KiB latency ceiling gated behind
//!    `DFA_SCRUB_BUDGET_US=<microseconds>` (fail-closed if set to an invalid or
//!    zero value; skipped when unset to prevent shared-host timing flakes).

mod common;

use std::hint::black_box;
#[cfg(not(debug_assertions))]
use std::time::{Duration, Instant};

use common::{b64url_encode, flip_tail_char, synth_luhn_card};
use dfa_secret_scrub::Engine;

const MAX_DFA_TRANSITIONS_PER_BYTE: f64 = 24.0;
const MAX_COUNTER_DOUBLING_RATIO: f64 = 2.05;

fn repeat_to(unit: &[u8], target: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(target);
    while out.len() < target {
        let rem = target - out.len();
        out.extend_from_slice(&unit[..rem.min(unit.len())]);
    }
    out
}

#[cfg(not(debug_assertions))]
fn best_of_interleaved(
    engine: &Engine,
    input: &[u8],
    rounds: usize,
    reps_per_round: usize,
    expect_empty: bool,
) -> Duration {
    for _ in 0..3 {
        let n = engine.scan_slice(black_box(input)).len();
        black_box(n);
    }
    let mut best = Duration::MAX;
    for _ in 0..rounds {
        let mut samples = Vec::with_capacity(reps_per_round);
        for _ in 0..reps_per_round {
            let start = Instant::now();
            let findings = engine.scan_slice(black_box(input));
            let elapsed = start.elapsed();
            if expect_empty {
                assert!(
                    findings.is_empty(),
                    "adversarial near-miss should produce 0 findings"
                );
            } else {
                assert!(
                    !findings.is_empty(),
                    "contextual adversarial probe corpus should fail closed with findings"
                );
            }
            black_box(findings);
            samples.push(elapsed);
        }
        samples.sort_unstable();
        let p10 = samples[samples.len() / 10];
        if p10 < best {
            best = p10;
        }
    }
    best
}

fn contextual_adversarial_corpora(size: usize) -> Vec<(&'static str, Vec<u8>)> {
    let pw = ["pass", "word"].concat();
    let ak = ["api", "_key"].concat();
    let seg = "x".repeat(40);
    let class_a_unit = format!(
        "err=\"trunc; {pw}=\" a={seg} b={seg} c={seg} d={seg} e={seg} f=\"v1\"\n{ak}=\" syntheticA tag=\"v1\"\n"
    );
    let class_b_unit = format!(
        "err=\"trunc; {pw}=\",[[[123456,true,false,null,123456,true,false,null,123456,true,false,null]]]\n{ak}=\",123456789012,true]\n"
    );
    vec![
        (
            "contextual_class_a_probe_storm",
            repeat_to(class_a_unit.as_bytes(), size),
        ),
        (
            "contextual_class_b_probe_storm",
            repeat_to(class_b_unit.as_bytes(), size),
        ),
    ]
}

fn adversarial_corpora(size: usize) -> Vec<(&'static str, Vec<u8>)> {
    let hdr = b64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let jwt_unit = format!("\"{hdr}.payloadSegmentWithoutThird\" ");

    let gh = String::from_utf8(vec![b'g', b'h', b'p', b'_']).expect("ascii");
    let st =
        String::from_utf8(vec![b's', b'k', b'_', b'l', b'i', b'v', b'e', b'_']).expect("ascii");
    let sl = String::from_utf8(vec![b'x', b'o', b'x', b'b', b'-']).expect("ascii");
    let py =
        String::from_utf8(vec![b'p', b'y', b'p', b'i', b'-', b'A', b'g', b'E']).expect("ascii");
    let prefix_unit = format!("\"{gh}near\" \"{st}short\" \"{sl}1234-5678-short\" \"{py}broken\" ");

    let bad_card = format!(
        "\"{}\" ",
        flip_tail_char(&synth_luhn_card("453914", 16, Some('-')))
    );

    vec![
        ("jwt_nearmiss_quotes", repeat_to(jwt_unit.as_bytes(), size)),
        (
            "prefix_quote_storm",
            repeat_to(prefix_unit.as_bytes(), size),
        ),
        ("card_luhn_nearmiss", repeat_to(bad_card.as_bytes(), size)),
        ("digit_flood_twos", vec![b'2'; size]),
    ]
}

#[test]
fn adversarial_128kib_completes_within_linear_budget_and_scales_linearly() {
    let engine = Engine::default_ruleset();
    let strict_engine = Engine::strict_ruleset();
    const K64: usize = 64 * 1024;
    const K128: usize = 128 * 1024;
    const K256: usize = 256 * 1024;

    // 1. Deterministic O(n) work-counter proof (debug + release, 100% host-load invariant).
    let check_linear_counters = |eng: &Engine, name: &str, unit_256k: &[u8], expect_empty: bool| {
        let (f64, m64) = eng.scan_slice_with_metrics(&unit_256k[..K64]);
        let (f128, m128) = eng.scan_slice_with_metrics(&unit_256k[..K128]);
        let (f256, m256) = eng.scan_slice_with_metrics(&unit_256k[..K256]);

        if expect_empty {
            assert!(f64.is_empty() && f128.is_empty() && f256.is_empty());
        } else {
            assert!(!f64.is_empty() && !f128.is_empty() && !f256.is_empty());
            assert!(
                m64.prefilter_hits > 0,
                "{name}: expected non-zero prefilter hits"
            );
        }
        assert_eq!(m64.bytes_scanned, K64 as u64);
        assert_eq!(m128.bytes_scanned, K128 as u64);
        assert_eq!(m256.bytes_scanned, K256 as u64);

        for (size_label, len, m) in [
            ("64k", K64, m64),
            ("128k", K128, m128),
            ("256k", K256, m256),
        ] {
            let trans_per_byte = m.dfa_transitions as f64 / len as f64;
            assert!(
                trans_per_byte <= MAX_DFA_TRANSITIONS_PER_BYTE,
                "{name} ({size_label}): dfa_transitions/byte = {trans_per_byte:.3} > {MAX_DFA_TRANSITIONS_PER_BYTE}"
            );
        }

        for (label, prev, next) in [("128k/64k", m64, m128), ("256k/128k", m128, m256)] {
            let trans_ratio = next.dfa_transitions as f64 / prev.dfa_transitions.max(1) as f64;
            assert!(
                trans_ratio <= MAX_COUNTER_DOUBLING_RATIO,
                "non-linear DFA transition scaling for {name} ({label}): {trans_ratio:.4} > {MAX_COUNTER_DOUBLING_RATIO} \
                 (prev={}, next={})",
                prev.dfa_transitions,
                next.dfa_transitions
            );

            let hit_ratio = next.prefilter_hits as f64 / prev.prefilter_hits.max(1) as f64;
            assert!(
                hit_ratio <= MAX_COUNTER_DOUBLING_RATIO,
                "non-linear prefilter hit scaling for {name} ({label}): {hit_ratio:.4} > {MAX_COUNTER_DOUBLING_RATIO} \
                 (prev={}, next={})",
                prev.prefilter_hits,
                next.prefilter_hits
            );
        }
        black_box((name, m64, m128, m256));
    };

    for (name, unit_256k) in adversarial_corpora(K256) {
        check_linear_counters(&engine, name, &unit_256k, true);
    }
    for (name, unit_256k) in contextual_adversarial_corpora(K256) {
        check_linear_counters(&strict_engine, name, &unit_256k, false);
    }

    // 2. Opt-in release-only 128 KiB DoS latency ceiling behind `DFA_SCRUB_BUDGET_US`.
    #[cfg(not(debug_assertions))]
    {
        let budget_us: Option<u64> = match std::env::var("DFA_SCRUB_BUDGET_US") {
            Err(std::env::VarError::NotPresent) => None,
            Err(err) => panic!("DFA_SCRUB_BUDGET_US must be valid UTF-8: {err}"),
            Ok(raw) => {
                let parsed: u64 = raw.parse().unwrap_or_else(|err| {
                    panic!("invalid DFA_SCRUB_BUDGET_US={raw:?}: {err}");
                });
                assert!(
                    parsed > 0,
                    "DFA_SCRUB_BUDGET_US must be > 0 microseconds, got 0"
                );
                Some(parsed)
            }
        };

        if let Some(budget_us) = budget_us {
            for (name, corpus_256k) in adversarial_corpora(K256) {
                let t_128k = best_of_interleaved(&engine, &corpus_256k[..K128], 3, 21, true);
                assert!(
                    t_128k < Duration::from_micros(budget_us),
                    "128 KiB {name} took {:?}, expected < {budget_us} us",
                    t_128k
                );
                let t_256k = best_of_interleaved(&engine, &corpus_256k[..K256], 3, 15, true);
                let advisory_ratio = t_256k.as_secs_f64() / t_128k.as_secs_f64().max(1e-9);
                black_box((name, t_128k, t_256k, advisory_ratio));
            }
            for (name, corpus_256k) in contextual_adversarial_corpora(K256) {
                let t_128k =
                    best_of_interleaved(&strict_engine, &corpus_256k[..K128], 3, 21, false);
                assert!(
                    t_128k < Duration::from_micros(budget_us),
                    "128 KiB {name} took {:?}, expected < {budget_us} us",
                    t_128k
                );
                let t_256k =
                    best_of_interleaved(&strict_engine, &corpus_256k[..K256], 3, 15, false);
                let advisory_ratio = t_256k.as_secs_f64() / t_128k.as_secs_f64().max(1e-9);
                black_box((name, t_128k, t_256k, advisory_ratio));
            }
        }
    }
}
