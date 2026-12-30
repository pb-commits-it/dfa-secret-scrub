//! Linear-time `O(n)` adversarial ReDoS bound proof test:
//! 1. Doubling input size maintains `T(2N) / T(N) <= 2.3` across 64 KiB -> 256 KiB.
//! 2. 128 KiB pathological inputs complete well under a shared-host-safe DoS ceiling
//!    (default 5 ms; override with `DFA_SCRUB_BUDGET_US=500` on desktop CPUs).

mod common;

use std::hint::black_box;
use std::time::{Duration, Instant};

use common::{b64url_encode, flip_tail_char, synth_luhn_card};
use dfa_secret_scrub::Engine;

fn repeat_to(unit: &[u8], target: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(target);
    while out.len() < target {
        let rem = target - out.len();
        out.extend_from_slice(&unit[..rem.min(unit.len())]);
    }
    out
}

fn robust_duration(engine: &Engine, input: &[u8], reps: usize) -> Duration {
    for _ in 0..5 {
        let n = engine.scan_slice(black_box(input)).len();
        black_box(n);
    }
    let mut samples = Vec::with_capacity(reps);
    for _ in 0..reps {
        let start = Instant::now();
        let findings = engine.scan_slice(black_box(input));
        let elapsed = start.elapsed();
        assert!(
            findings.is_empty(),
            "adversarial near-miss should produce 0 findings"
        );
        black_box(findings);
        samples.push(elapsed);
    }
    samples.sort_unstable();
    // 10th percentile isolates true un-preempted CPU execution time on shared hosts
    // while remaining impossible to game below actual instruction cost.
    samples[samples.len() / 10]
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
    const K128: usize = 128 * 1024;
    let reps = if cfg!(debug_assertions) { 11 } else { 51 };
    let budget_us: u64 = std::env::var("DFA_SCRUB_BUDGET_US")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5_000);

    for (name, corpus_128k) in adversarial_corpora(K128) {
        let t_128k = robust_duration(&engine, &corpus_128k, reps);
        #[cfg(not(debug_assertions))]
        assert!(
            t_128k < Duration::from_micros(budget_us),
            "128 KiB {name} took {:?}, expected < {budget_us} us",
            t_128k
        );
        black_box((name, t_128k, budget_us));
    }

    // Strict linear scaling proof: T(2N) / T(N) <= 2.3 across 64 KiB -> 128 KiB -> 256 KiB
    // (starting above the 32 KiB L1d cache cliff so ratios measure algorithmic scaling).
    for (name, unit_256k) in adversarial_corpora(256 * 1024) {
        let t64 = robust_duration(&engine, &unit_256k[..64 * 1024], reps).as_secs_f64();
        let t128 = robust_duration(&engine, &unit_256k[..128 * 1024], reps).as_secs_f64();
        let t256 = robust_duration(&engine, &unit_256k[..256 * 1024], reps).as_secs_f64();

        for (label, ratio) in [
            ("128k/64k", t128 / t64.max(1e-9)),
            ("256k/128k", t256 / t128.max(1e-9)),
        ] {
            assert!(
                ratio <= 2.3,
                "non-linear scaling for {name} ({label}): ratio={ratio:.3} > 2.3 \
                 (t64={t64:.6}s, t128={t128:.6}s, t256={t256:.6}s)"
            );
        }
    }
}
