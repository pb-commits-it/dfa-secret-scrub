//! Integration tests for keyed HMAC-SHA256 correlation placeholders,
//! rule-tagged masks, static masks, and deterministic `StreamMetrics`.
//! All test credentials and HMAC keys are synthesized in RAM at runtime.

mod common;

use common::{synth_aws_key_id, synth_crc32_token, synth_jwt, synth_luhn_card};
use dfa_secret_scrub::{
    Engine, RedactionError, RedactionMode, RedactionPolicy, RuleKind, ZeroizingKey,
    STREAM_HOLDBACK_BYTES,
};

fn synth_key(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            seed.wrapping_add((i as u8).wrapping_mul(37))
                .wrapping_add(11)
        })
        .collect()
}

#[test]
fn policy_constructors_enforce_bounds_and_safe_prefixes() {
    // Reject short and oversized HMAC keys.
    assert!(matches!(
        RedactionPolicy::hmac_sha256(vec![]),
        Err(RedactionError::InvalidKeyLength { len: 0, .. })
    ));
    assert!(matches!(
        RedactionPolicy::hmac_sha256(synth_key(1, 15)),
        Err(RedactionError::InvalidKeyLength { len: 15, .. })
    ));
    assert!(matches!(
        RedactionPolicy::hmac_sha256(synth_key(2, 1025)),
        Err(RedactionError::InvalidKeyLength { len: 1025, .. })
    ));

    // Boundary key lengths 16 and 1024 succeed.
    assert!(RedactionPolicy::hmac_sha256(synth_key(3, 16)).is_ok());
    assert!(RedactionPolicy::hmac_sha256(synth_key(4, 1024)).is_ok());

    // Reject hex_chars outside 16..=64 (enforces >= 64-bit correlation tags).
    for bad_hex in [0usize, 8, 12, 15, 65, 128] {
        assert!(matches!(
            RedactionPolicy::hmac_sha256_with_options(synth_key(5, 32), b"REDACTED:hmac:", bad_hex),
            Err(RedactionError::InvalidHexLength { hex_chars, .. }) if hex_chars == bad_hex
        ));
    }
    assert!(RedactionPolicy::hmac_sha256_with_options(synth_key(5, 32), b"tag:", 16).is_ok());
    assert!(RedactionPolicy::hmac_sha256_with_options(synth_key(5, 32), b"tag:", 64).is_ok());

    // Reject unsafe placeholder prefix bytes (quotes, backslashes, brackets, control, non-ASCII).
    for bad_prefix in [
        b"bad\"quote".as_slice(),
        b"bad\\slash",
        b"bad[bracket",
        b"bad]bracket",
        b"bad\nline",
        b"bad\0nul",
        &[0x80, b'a'],
    ] {
        assert_eq!(
            RedactionPolicy::hmac_sha256_with_options(synth_key(6, 32), bad_prefix, 16)
                .unwrap_err(),
            RedactionError::UnsafePlaceholderBytes
        );
    }

    // Reject oversized static masks (> 1024 bytes).
    assert!(matches!(
        RedactionPolicy::static_mask(vec![b'x'; 1025]),
        Err(RedactionError::MaskTooLong { len: 1025, .. })
    ));
    assert!(RedactionPolicy::static_mask(vec![b'x'; 1024]).is_ok());

    // ZeroizingKey Debug output never leaks key material.
    let key_material = b"material-never-printed-in-debug!".to_vec();
    let zk = ZeroizingKey::new(key_material).expect("32-byte key");
    let dbg = format!("{zk:?}");
    assert_eq!(dbg, "ZeroizingKey([REDACTED])");
    assert!(!dbg.contains("material"));
}

#[test]
fn hmac_sha256_policy_correlates_deterministically_and_preserves_json() {
    let engine = Engine::default_ruleset();
    let gh1 = synth_crc32_token(*b"ghp_", 101);
    let gh2 = synth_crc32_token(*b"ghp_", 202);
    let card = synth_luhn_card("453914", 16, Some('-'));

    let key_a = synth_key(0x11, 32);
    let key_b = synth_key(0x22, 32);
    let policy_a = RedactionPolicy::hmac_sha256(key_a).expect("key_a");
    let policy_a_clone = policy_a.clone();
    let policy_b = RedactionPolicy::hmac_sha256(key_b).expect("key_b");

    assert!(matches!(
        policy_a.mode(),
        RedactionMode::HmacSha256Placeholder { hex_chars: 16, .. }
    ));

    let log = format!(r#"{{"first":"{gh1}","repeat":"{gh1}","other":"{gh2}","card":"{card}"}}"#);
    let scrubbed_a = engine.scrub_slice_with_policy(log.as_bytes(), &policy_a);
    let scrubbed_b = engine.scrub_slice_with_policy(log.as_bytes(), &policy_b);

    let text_a = String::from_utf8(scrubbed_a.clone()).expect("utf8");
    let text_b = String::from_utf8(scrubbed_b).expect("utf8");

    // Extract tags for first, repeat, other, card.
    let extract = |json: &str, field: &str| -> String {
        let needle = format!(r#""{field}":""#);
        let start = json.find(&needle).expect("field") + needle.len();
        let end = start + json[start..].find('"').expect("closing quote");
        json[start..end].to_string()
    };

    let tag_first = extract(&text_a, "first");
    let tag_repeat = extract(&text_a, "repeat");
    let tag_other = extract(&text_a, "other");
    let tag_first_b = extract(&text_b, "first");

    assert!(tag_first.starts_with("[REDACTED:hmac:"));
    assert!(tag_first.ends_with(']'));
    assert_eq!(tag_first.len(), "[REDACTED:hmac:".len() + 16 + 1);
    assert_eq!(tag_first, tag_repeat, "identical secrets must correlate");
    assert_ne!(tag_first, tag_other, "distinct secrets must not collide");
    assert_ne!(
        tag_first, tag_first_b,
        "distinct HMAC keys must yield distinct tags"
    );

    // Ensure no raw secret bytes remain.
    for raw in [&gh1, &gh2, &card] {
        assert!(!text_a.contains(raw));
        assert!(!text_b.contains(raw));
    }

    // Stream parity across 1-byte chunks using owned_stream_scrubber after dropping Engine clone.
    let mut scrubber = {
        let transient_engine = engine.clone();
        transient_engine.owned_stream_scrubber(Vec::<u8>::new(), policy_a_clone)
    };
    for byte in log.as_bytes().chunks(1) {
        scrubber.write_chunk(byte).expect("write");
    }
    let (stream_out, stream_findings) = scrubber.finish().expect("finish");
    assert_eq!(stream_out, scrubbed_a);
    assert_eq!(stream_findings.len(), 4);
}

#[test]
fn rule_tagged_and_static_policies_and_stream_metrics() {
    let engine = Engine::default_ruleset();
    let aws = synth_aws_key_id(*b"AKIA", 9);
    let jwt = synth_jwt(r#"{"alg":"HS256","typ":"JWT"}"#, r#"{"sub":"m1"}"#, 24);
    let payload = format!("a={aws} b={jwt} c=plain");
    let raw = payload.as_bytes();

    // RuleTaggedMask output.
    let rule_policy = RedactionPolicy::rule_tagged();
    let tagged = engine.scrub_slice_with_policy(raw, &rule_policy);
    assert_eq!(
        String::from_utf8(tagged.clone()).expect("utf8"),
        "a=[REDACTED:AwsAccessKeyId] b=[REDACTED:JwtThreeSegment] c=plain"
    );

    // StaticMask output.
    let static_policy = RedactionPolicy::static_mask(b"***").expect("mask");
    let masked = engine.scrub_slice_with_policy(raw, &static_policy);
    assert_eq!(
        String::from_utf8(masked).expect("utf8"),
        "a=*** b=*** c=plain"
    );

    // Slice metrics vs streaming scanner & scrubber metrics.
    let (slice_findings, slice_metrics) = engine.scan_slice_with_metrics(raw);
    assert_eq!(slice_findings.len(), 2);
    assert_eq!(slice_findings[0].rule, RuleKind::AwsAccessKeyId);
    assert_eq!(slice_findings[1].rule, RuleKind::JwtThreeSegment);
    let expected_redacted = (aws.len() + jwt.len()) as u64;
    assert_eq!(slice_metrics.bytes_scanned, raw.len() as u64);
    assert_eq!(slice_metrics.findings_count, 2);
    assert_eq!(slice_metrics.bytes_redacted, expected_redacted);
    assert!(slice_metrics.prefilter_hits >= 2);
    assert!(slice_metrics.dfa_transitions > 0);
    assert_eq!(slice_metrics.peak_holdback_bytes, 0);

    let mut scanner = engine.stream_scanner();
    let mut scrubber = engine.stream_scrubber_with_policy(Vec::<u8>::new(), rule_policy);
    let mut scan_findings = Vec::new();
    for chunk in raw.chunks(5) {
        scan_findings.extend(scanner.push_chunk(chunk));
        scrubber.write_chunk(chunk).expect("write");
    }
    let scan_mid = scanner.metrics();
    let scrub_mid = scrubber.metrics();
    assert!(scan_mid.peak_holdback_bytes <= STREAM_HOLDBACK_BYTES);
    assert!(scrub_mid.peak_holdback_bytes <= STREAM_HOLDBACK_BYTES);
    assert!(scan_mid.peak_holdback_bytes > 0);

    let scan_tail = scanner.finish();
    scan_findings.extend(scan_tail);
    let (scrub_out, scrub_findings) = scrubber.finish().expect("finish");

    assert_eq!(scan_findings, slice_findings);
    assert_eq!(scrub_findings, slice_findings);
    assert_eq!(scrub_out, tagged);
}
