//! Deterministic boundary tests and randomized `proptest` suites verifying
//! bit-for-bit slice/stream equivalence across `0..=65,536`-byte chunk splits
//! (including multi-KiB seam-straddling corpora), strict `1`-byte zero prefix
//! bleed across all 8 `RuleKind` variants, and bounded `O(1)` holdback memory.

mod common;

use std::io::{self, Write};
use std::sync::OnceLock;
use std::time::Instant;

use common::{
    b64url_encode, flip_tail_char, synth_aws_key_id, synth_crc32_token, synth_jwt, synth_luhn_card,
    synth_luhn_card_seeded, synth_pypi_macaroon, synth_slack_token, synth_stripe_key,
};
use dfa_secret_scrub::{
    Engine, Finding, RedactionPolicy, MAX_FINDING_BYTES, STREAM_HOLDBACK_BYTES,
};
use proptest::prelude::*;

fn shared_engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(Engine::default_ruleset)
}

fn run_chunked(
    engine: &Engine,
    input: &[u8],
    chunk_sizes: &[usize],
    mask: &[u8],
) -> (Vec<Finding>, Vec<u8>, Vec<Finding>) {
    assert!(
        chunk_sizes.iter().any(|&sz| sz > 0),
        "chunk schedule must contain at least one non-zero chunk size"
    );
    let mut scanner = engine.stream_scanner();
    let mut scrubber = engine.stream_scrubber(Vec::<u8>::new(), mask);
    let mut scan_findings = Vec::new();
    let mut pos = 0usize;
    let mut idx = 0usize;

    while pos < input.len() {
        let sz = chunk_sizes[idx % chunk_sizes.len()];
        idx += 1;
        let end = (pos + sz).min(input.len());
        let chunk = &input[pos..end];
        scan_findings.extend(scanner.push_chunk(chunk));
        let n = scrubber.write_chunk(chunk).expect("vec write");
        assert_eq!(n, chunk.len());
        assert!(scanner.buffered_len() <= STREAM_HOLDBACK_BYTES);
        assert!(scanner.buffer_capacity() <= STREAM_HOLDBACK_BYTES);
        assert!(scrubber.buffered_len() <= STREAM_HOLDBACK_BYTES);
        assert!(scrubber.buffer_capacity() <= STREAM_HOLDBACK_BYTES);
        pos = end;
    }

    scan_findings.extend(scanner.finish());
    let (out, scrub_findings) = scrubber.finish().expect("vec finish");
    (scan_findings, out, scrub_findings)
}

fn build_corpus() -> (Vec<u8>, Vec<String>) {
    let gh = synth_crc32_token(*b"ghp_", 101);
    let gh_bad = flip_tail_char(&gh);
    let npm = synth_crc32_token(*b"npm_", 202);
    let aws = synth_aws_key_id(*b"AKIA", 303);
    let stripe = synth_stripe_key(b's', 28);
    let slack = synth_slack_token(b'b', 24);
    let pypi = synth_pypi_macaroon(0x02, b"pypi.org", b"stream-id-01");
    let jwt = synth_jwt(r#"{"alg":"HS256","typ":"JWT"}"#, r#"{"sub":"s1"}"#, 32);
    let big_payload = format!(r#"{{"pad":"{}"}}"#, "z".repeat(900));
    let over_jwt = synth_jwt(r#"{"alg":"HS256"}"#, &big_payload, 32);
    assert!(over_jwt.len() > MAX_FINDING_BYTES);
    let visa = synth_luhn_card("453914", 16, Some('-'));
    let visa_overlong_inner = synth_luhn_card("453999", 16, Some('-'));
    let amex = synth_luhn_card("374245", 15, Some(' '));
    let jwt_hdr = b64url_encode(br#"{"alg":"HS256"}"#);

    let embedded_gh = format!("{jwt_hdr}.{gh}!");
    let embedded_aws = format!("{jwt_hdr}.{aws}!");
    let long_decoy = format!("{jwt_hdr}.{}.{npm}!", "A".repeat(700));
    let overlong_card = format!("1234-{visa_overlong_inner}-9999");

    let text = format!(
        "hdr={embedded_gh} bad={gh_bad} aws={embedded_aws} str={stripe} \
         slk={slack} py={pypi} jwt={jwt}. over={over_jwt} card={visa} \
         amex={amex} skip={overlong_card} deep={long_decoy} tail={gh}"
    );
    let secrets = vec![gh, npm, aws, stripe, slack, pypi, jwt, visa, amex];
    (text.into_bytes(), secrets)
}

#[test]
fn fixed_chunk_sizes_and_aborted_jwt_embedded_tokens_match_slice() {
    let engine = shared_engine();
    let (corpus, secrets) = build_corpus();
    let mask = b"[REDACTED]";
    let expected_findings = engine.scan_slice(&corpus);
    let expected_scrubbed = engine.scrub_slice(&corpus, mask);
    assert_eq!(expected_findings.len(), 10);

    for size in [1usize, 2, 3, 7, 13, 511, 512, 1023, 1024, 1025, 2048, 65536] {
        let (sf, out, scf) = run_chunked(engine, &corpus, &[size], mask);
        assert_eq!(
            sf, expected_findings,
            "scanner mismatch at chunk size {size}"
        );
        assert_eq!(
            scf, expected_findings,
            "scrubber findings mismatch at size {size}"
        );
        assert!(
            out == expected_scrubbed,
            "scrubber bytes mismatch at size {size}"
        );
        for secret in &secrets {
            assert!(
                !out.windows(secret.len()).any(|w| w == secret.as_bytes()),
                "secret leaked at chunk size {size}"
            );
        }
    }

    // Empty 0-byte chunks interspersed with 1-byte chunks.
    let (sf, out, scf) = run_chunked(engine, &corpus, &[0, 1, 0, 2, 0], mask);
    assert_eq!(sf, expected_findings);
    assert_eq!(scf, expected_findings);
    assert!(out == expected_scrubbed);
}

#[test]
fn zero_prefix_bleed_across_one_byte_splits() {
    let engine = shared_engine();
    let gh = synth_crc32_token(*b"ghp_", 777);
    let jwt_hdr = b64url_encode(br#"{"alg":"HS256"}"#);
    let input = format!("prefix:{jwt_hdr}.{gh}!:suffix");
    let raw = input.as_bytes();
    let mask = b"[MASK]";

    let mut scrubber = engine.stream_scrubber(Vec::<u8>::new(), mask);
    for (i, byte) in raw.chunks(1).enumerate() {
        scrubber.write_chunk(byte).expect("write");
        assert!(scrubber.buffered_len() <= STREAM_HOLDBACK_BYTES);
        let flushed = scrubber.writer_ref();
        assert!(
            !flushed.windows(4).any(|w| w == &gh.as_bytes()[..4]),
            "secret prefix leaked at byte index {i}"
        );
    }
    let (out, findings) = scrubber.finish().expect("finish");
    assert_eq!(findings, engine.scan_slice(raw));
    assert!(out == engine.scrub_slice(raw, mask));
}

#[test]
fn large_chunk_keeps_holdback_capacity_bounded() {
    let engine = shared_engine();
    let gh = synth_crc32_token(*b"ghp_", 888);
    let mut big = vec![b' '; 70_000];
    big.extend_from_slice(gh.as_bytes());
    big.push(b' ');
    big.extend_from_slice(&vec![b'x'; 70_000]);

    let (sf, out, scf) = run_chunked(engine, &big, &[65_536, 17, 65_536], b"[X]");
    assert_eq!(sf.len(), 1);
    assert_eq!(sf, engine.scan_slice(&big));
    assert_eq!(scf, sf);
    assert!(out == engine.scrub_slice(&big, b"[X]"));

    // Seam-straddling token: first 10 bytes in chunk 1, remainder + 64 KiB in chunk 2.
    let mut scrubber = engine.stream_scrubber(Vec::<u8>::new(), b"[X]");
    scrubber.write_chunk(&big[..70_010]).expect("c1");
    assert!(scrubber.drain_findings().is_empty());
    scrubber.write_chunk(&big[70_010..]).expect("c2");
    let mid_findings = scrubber.drain_findings();
    assert_eq!(mid_findings.len(), 1);
    let (out2, tail_findings) = scrubber.finish().expect("finish");
    assert!(tail_findings.is_empty());
    assert_eq!(mid_findings, sf);
    assert!(out2 == out);
}

fn github_token_strategy() -> impl Strategy<Value = String> {
    (
        prop::sample::select(vec![b'p', b'o', b'u', b's', b'r']),
        any::<u32>(),
    )
        .prop_map(|(kind, seed)| synth_crc32_token([b'g', b'h', kind, b'_'], seed))
}

fn npm_token_strategy() -> impl Strategy<Value = String> {
    any::<u32>().prop_map(|seed| synth_crc32_token(*b"npm_", seed))
}

fn aws_token_strategy() -> impl Strategy<Value = String> {
    (
        prop::sample::select(vec![
            *b"AKIA", *b"ASIA", *b"AIDA", *b"AROA", *b"AIPA", *b"ANPA", *b"ANVA", *b"AGPA",
        ]),
        any::<u32>(),
    )
        .prop_map(|(prefix, seed)| synth_aws_key_id(prefix, seed))
}

fn stripe_token_strategy() -> impl Strategy<Value = String> {
    (prop::sample::select(vec![b's', b'r']), 24usize..=128)
        .prop_map(|(first, len)| synth_stripe_key(first, len))
}

fn slack_token_strategy() -> impl Strategy<Value = String> {
    (
        prop::sample::select(vec![b'b', b'p', b'a', b'r', b's']),
        16usize..=64,
    )
        .prop_map(|(kind, tail_len)| synth_slack_token(kind, tail_len))
}

fn pypi_token_strategy() -> impl Strategy<Value = String> {
    any::<u32>().prop_map(|seed| {
        let id = format!("id-{seed:08x}");
        synth_pypi_macaroon(0x02, b"pypi.org", id.as_bytes())
    })
}

fn jwt_token_strategy() -> impl Strategy<Value = String> {
    (
        prop::sample::select(vec!["HS256", "ES256", "RS256"]),
        any::<u32>(),
        16usize..=64,
    )
        .prop_map(|(alg, seed, sig_bytes)| {
            let hdr = format!(r#"{{"alg":"{alg}","typ":"JWT"}}"#);
            let pay = format!(r#"{{"sub":"u-{seed:08x}"}}"#);
            synth_jwt(&hdr, &pay, sig_bytes)
        })
}

fn card_token_strategy() -> impl Strategy<Value = String> {
    (
        prop::sample::select(vec![
            ("453914", 16usize),
            ("222300", 16usize),
            ("511234", 16usize),
            ("374245", 15usize),
            ("601122", 16usize),
        ]),
        prop::sample::select(vec![None, Some('-'), Some(' ')]),
        any::<u32>(),
    )
        .prop_map(|((iin, digits), sep, seed)| synth_luhn_card_seeded(iin, digits, sep, seed))
}

fn aborted_jwt_embedded_strategy() -> impl Strategy<Value = String> {
    let embedded = prop_oneof![
        github_token_strategy(),
        npm_token_strategy(),
        aws_token_strategy(),
        stripe_token_strategy(),
        slack_token_strategy(),
        pypi_token_strategy(),
        card_token_strategy(),
    ];
    (
        prop::sample::select(vec![r#"{"alg":"HS256"}"#, r#"{"alg":"ES256","typ":"JWT"}"#]),
        embedded,
    )
        .prop_map(|(hdr, tok)| format!("{}.{tok}!", b64url_encode(hdr.as_bytes())))
}

fn segment_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        2 => github_token_strategy(),
        1 => github_token_strategy().prop_map(|t| flip_tail_char(&t)),
        2 => npm_token_strategy(),
        1 => npm_token_strategy().prop_map(|t| flip_tail_char(&t)),
        2 => aws_token_strategy(),
        2 => stripe_token_strategy(),
        2 => slack_token_strategy(),
        2 => pypi_token_strategy(),
        1 => any::<u32>().prop_map(|seed| {
            let id = format!("bad-{seed:08x}");
            synth_pypi_macaroon(0x03, b"pypi.org", id.as_bytes())
        }),
        2 => jwt_token_strategy(),
        1 => any::<u32>().prop_map(|seed| {
            let pad = format!(r#"{{"pad":"{}","s":{seed}}}"#, "z".repeat(860));
            synth_jwt(r#"{"alg":"HS256"}"#, &pad, 32)
        }),
        2 => card_token_strategy(),
        1 => card_token_strategy().prop_map(|c| flip_tail_char(&c)),
        2 => aborted_jwt_embedded_strategy(),
        1 => Just("sk_live".to_string()),
        1 => Just("pypi-Ag".to_string()),
        1 => Just("eyJ".to_string()),
        1 => Just("2026-12-23T12:34:56Z".to_string()),
        1 => Just("2".repeat(24)),
        1 => Just("2349 ".repeat(4)),
        3 => "[a-z0-9 :\",.{}\\-!]{1,32}",
    ]
}

fn delimiter_strategy() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        4 => Just(" "),
        2 => Just("\n"),
        2 => Just(","),
        2 => Just("\""),
        1 => Just(""),
    ]
}

fn join_segments(parts: &[String], delims: &[&str]) -> String {
    let mut out = String::new();
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            let sep = delims
                .get((idx - 1) % delims.len().max(1))
                .copied()
                .unwrap_or(" ");
            out.push_str(sep);
        }
        out.push_str(part);
    }
    out
}

fn chunk_size_strategy() -> impl Strategy<Value = usize> {
    prop_oneof![
        2 => 0usize..=1,
        6 => 1usize..=128,
        3 => 129usize..=2_050,
        2 => 2_051usize..=65_536,
    ]
}

fn chunk_schedule_strategy() -> impl Strategy<Value = Vec<usize>> {
    prop::collection::vec(chunk_size_strategy(), 1..32).prop_map(|mut splits| {
        if splits.iter().all(|&sz| sz == 0) {
            splits[0] = 1;
        }
        splits
    })
}

fn all_eight_rules_strategy() -> impl Strategy<Value = Vec<String>> {
    (
        github_token_strategy(),
        npm_token_strategy(),
        aws_token_strategy(),
        stripe_token_strategy(),
        slack_token_strategy(),
        pypi_token_strategy(),
        jwt_token_strategy(),
        card_token_strategy(),
        aborted_jwt_embedded_strategy(),
    )
        .prop_map(|(gh, npm, aws, stripe, slack, pypi, jwt, card, embedded)| {
            vec![gh, npm, aws, stripe, slack, pypi, jwt, card, embedded]
        })
}

#[derive(Debug)]
struct FailOnNthWrite {
    writes: usize,
    fail_at: usize,
    buf: Vec<u8>,
}

impl Write for FailOnNthWrite {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.writes += 1;
        if self.writes == self.fail_at {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "injected write error",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn write_failure_poisons_scrubber_and_never_leaks_held_secret() {
    let engine = shared_engine();
    let gh = synth_crc32_token(*b"ghp_", 555);
    let payload = format!("safe-prefix:{gh}:safe-suffix");

    let writer = FailOnNthWrite {
        writes: 0,
        fail_at: 2,
        buf: Vec::new(),
    };
    let mut scrubber = engine.stream_scrubber(writer, b"[MASK]");
    let err = scrubber.write_chunk(payload.as_bytes()).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(scrubber.buffered_len(), 0);
    assert!(scrubber.drain_findings().is_empty());
    assert!(
        !scrubber
            .writer_ref()
            .buf
            .windows(4)
            .any(|w| w == &gh.as_bytes()[..4]),
        "secret prefix leaked on failed write"
    );

    assert_eq!(
        scrubber.write_chunk(b"retry").unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(
        scrubber.finish().unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[test]
fn digit_heavy_one_mib_inputs_and_long_tokens_stay_linear() {
    let engine = shared_engine();
    let all_twos = vec![b'2'; 1_048_576];
    let t0 = Instant::now();
    assert!(engine.scan_slice(&all_twos).is_empty());
    let dt_twos = t0.elapsed();

    let mut spaced = Vec::with_capacity(1_048_576);
    while spaced.len() + 5 <= 1_048_576 {
        spaced.extend_from_slice(b"2349 ");
    }
    let t1 = Instant::now();
    assert!(engine.scan_slice(&spaced).is_empty());
    let dt_spaced = t1.elapsed();

    let budget_ms: u128 = if cfg!(debug_assertions) { 3_000 } else { 250 };
    assert!(
        dt_twos.as_millis() < budget_ms && dt_spaced.as_millis() < budget_ms,
        "digit flood exceeded linear budget ({budget_ms} ms): twos={dt_twos:?}, spaced={dt_spaced:?}"
    );

    let long_stripe = synth_stripe_key(b's', 192);
    let (sf, out, scf) = run_chunked(engine, long_stripe.as_bytes(), &[1], b"[M]");
    assert_eq!(sf.len(), 1);
    assert_eq!(scf, sf);
    assert_eq!(out, b"[M]");

    let (sf2, out2, scf2) = run_chunked(engine, &spaced[..65_536], &[1024, 17, 4096], b"[X]");
    assert!(sf2.is_empty() && scf2.is_empty());
    assert_eq!(out2.len(), 65_536);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn random_corpus_and_full_range_chunk_schedule_matches_slice_exactly(
        parts in prop::collection::vec(segment_strategy(), 1..20),
        delims in prop::collection::vec(delimiter_strategy(), 1..20),
        splits in chunk_schedule_strategy(),
    ) {
        let engine = shared_engine();
        let full = join_segments(&parts, &delims);
        let bytes = full.as_bytes();
        let mask = b"[REDACTED]";
        let expected_findings = engine.scan_slice(bytes);
        let expected_scrubbed = engine.scrub_slice(bytes, mask);
        let (sf, out, scf) = run_chunked(engine, bytes, &splits, mask);
        prop_assert_eq!(sf, expected_findings.clone());
        prop_assert_eq!(scf, expected_findings);
        prop_assert!(out == expected_scrubbed);
    }

    #[test]
    fn zero_prefix_bleed_on_one_byte_writes_across_all_rules(
        core_rules in all_eight_rules_strategy(),
        extra_parts in prop::collection::vec(segment_strategy(), 1..8),
        delims in prop::collection::vec(delimiter_strategy(), 1..20),
    ) {
        let engine = shared_engine();
        let mut combined = Vec::with_capacity(core_rules.len() + extra_parts.len());
        combined.extend(core_rules);
        combined.extend(extra_parts);
        let full = join_segments(&combined, &delims);
        let bytes = full.as_bytes();
        let mask = b"[REDACTED]";
        let expected_findings = engine.scan_slice(bytes);
        let expected_scrubbed = engine.scrub_slice(bytes, mask);

        let mut scrubber = engine.stream_scrubber(Vec::<u8>::new(), mask);
        let mut prev_flushed = 0usize;
        for (i, byte) in bytes.chunks(1).enumerate() {
            scrubber.write_chunk(byte).expect("vec write");
            prop_assert!(scrubber.buffered_len() <= STREAM_HOLDBACK_BYTES);
            prop_assert!(scrubber.buffer_capacity() <= STREAM_HOLDBACK_BYTES);
            let flushed = scrubber.writer_ref();
            prop_assert!(flushed.len() <= expected_scrubbed.len());
            prop_assert_eq!(
                &flushed[prev_flushed..],
                &expected_scrubbed[prev_flushed..flushed.len()],
                "premature prefix bleed at input byte {}",
                i
            );
            prev_flushed = flushed.len();
        }
        let (out, findings) = scrubber.finish().expect("vec finish");
        prop_assert_eq!(findings, expected_findings);
        prop_assert!(out == expected_scrubbed);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn multi_kib_seam_straddling_splits_match_slice_exactly(
        filler_a in 2_048usize..=36_000,
        filler_b in 2_048usize..=36_000,
        seam_offset in 0usize..=48,
        core_rules in all_eight_rules_strategy(),
        tail_splits in chunk_schedule_strategy(),
    ) {
        let engine = shared_engine();
        let mut corpus = Vec::with_capacity(filler_a + filler_b + 4_096);
        corpus.resize(filler_a, b' ');
        for tok in &core_rules[..4] {
            corpus.extend_from_slice(tok.as_bytes());
            corpus.push(b' ');
        }
        corpus.extend(std::iter::repeat_n(b'x', filler_b));
        corpus.push(b' ');
        for tok in &core_rules[4..] {
            corpus.extend_from_slice(tok.as_bytes());
            corpus.push(b'\n');
        }

        // Prepend a multi-KiB seam-straddling split targeting inside the first token cluster,
        // followed by a randomized 0..=65,536-byte schedule.
        let mut splits = Vec::with_capacity(tail_splits.len() + 2);
        splits.push((filler_a + seam_offset).min(65_536));
        splits.push(0);
        splits.extend(tail_splits);

        let mask = b"[REDACTED]";
        let expected_findings = engine.scan_slice(&corpus);
        let expected_scrubbed = engine.scrub_slice(&corpus, mask);
        let (sf, out, scf) = run_chunked(engine, &corpus, &splits, mask);
        prop_assert_eq!(sf, expected_findings.clone());
        prop_assert_eq!(scf, expected_findings);
        prop_assert!(out == expected_scrubbed);
    }

    #[test]
    fn redaction_policies_match_slice_across_full_splits_and_zero_prefix_bleed(
        core_rules in all_eight_rules_strategy(),
        extra_parts in prop::collection::vec(segment_strategy(), 1..6),
        delims in prop::collection::vec(delimiter_strategy(), 1..20),
        splits in chunk_schedule_strategy(),
        key_seed in any::<u8>(),
    ) {
        let engine = shared_engine();
        let mut combined = Vec::with_capacity(core_rules.len() + extra_parts.len());
        combined.extend(core_rules);
        combined.extend(extra_parts);
        let full = join_segments(&combined, &delims);
        let bytes = full.as_bytes();

        let key: Vec<u8> = (0u8..32)
            .map(|i| key_seed.wrapping_add(i.wrapping_mul(29)).wrapping_add(3))
            .collect();
        let policies = [
            RedactionPolicy::rule_tagged(),
            RedactionPolicy::hmac_sha256(key).expect("valid 32-byte key"),
        ];

        for policy in &policies {
            let expected_findings = engine.scan_slice(bytes);
            let expected_scrubbed = engine.scrub_slice_with_policy(bytes, policy);

            // Randomized 0..=65,536-byte split equivalence.
            let mut scrubber = engine.stream_scrubber_with_policy(Vec::<u8>::new(), policy.clone());
            let mut pos = 0usize;
            let mut idx = 0usize;
            while pos < bytes.len() {
                let sz = splits[idx % splits.len()];
                idx += 1;
                let end = (pos + sz).min(bytes.len());
                scrubber.write_chunk(&bytes[pos..end]).expect("vec write");
                prop_assert!(scrubber.buffered_len() <= STREAM_HOLDBACK_BYTES);
                prop_assert!(scrubber.buffer_capacity() <= STREAM_HOLDBACK_BYTES);
                pos = end;
            }
            let (out, findings) = scrubber.finish().expect("vec finish");
            prop_assert_eq!(findings, expected_findings.clone());
            prop_assert!(out == expected_scrubbed);

            // Strict 1-byte zero prefix bleed check.
            let mut byte_scrubber =
                engine.stream_scrubber_with_policy(Vec::<u8>::new(), policy.clone());
            let mut prev_flushed = 0usize;
            for (i, byte) in bytes.chunks(1).enumerate() {
                byte_scrubber.write_chunk(byte).expect("vec write");
                prop_assert!(byte_scrubber.buffered_len() <= STREAM_HOLDBACK_BYTES);
                let flushed = byte_scrubber.writer_ref();
                prop_assert!(flushed.len() <= expected_scrubbed.len());
                prop_assert_eq!(
                    &flushed[prev_flushed..],
                    &expected_scrubbed[prev_flushed..flushed.len()],
                    "premature prefix bleed under policy at input byte {}",
                    i
                );
                prev_flushed = flushed.len();
            }
            let (byte_out, byte_findings) = byte_scrubber.finish().expect("vec finish");
            prop_assert_eq!(byte_findings, expected_findings);
            prop_assert!(byte_out == expected_scrubbed);
        }
    }
}
