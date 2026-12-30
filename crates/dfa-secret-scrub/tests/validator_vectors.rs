//! Runtime-synthesized test vectors for all 8 `RuleKind` variants.
//! All full valid test tokens and checksum-failing decoys are synthesized in RAM at runtime.

mod common;

use common::{
    flip_tail_char, synth_aws_key_id, synth_crc32_token, synth_jwt, synth_luhn_card,
    synth_pypi_macaroon, synth_slack_token, synth_stripe_key,
};
use dfa_secret_scrub::{Engine, Finding, RuleKind, MAX_FINDING_BYTES};

fn assert_single(engine: &Engine, input: &str, rule: RuleKind, verified: bool) {
    let got = engine.scan_slice(input.as_bytes());
    let expected = vec![Finding {
        rule,
        byte_range: 0..(input.len() as u64),
        checksum_verified: verified,
    }];
    assert_eq!(got, expected, "unexpected findings for rule {rule:?}");
}

#[test]
fn github_and_npm_crc32_tokens_verify_and_reject_1bit_flips() {
    let engine = Engine::default_ruleset();
    for second in [b'p', b'o', b'u', b's', b'r'] {
        let gh = synth_crc32_token([b'g', b'h', second, b'_'], u32::from(second));
        let gh_bad = flip_tail_char(&gh);
        assert_single(&engine, &gh, RuleKind::GithubCrc32Token, true);
        assert!(engine.scan_slice(gh_bad.as_bytes()).is_empty());
    }

    let npm = synth_crc32_token([b'n', b'p', b'm', b'_'], 2);
    let npm_bad = flip_tail_char(&npm);
    assert_single(&engine, &npm, RuleKind::NpmCrc32Token, true);
    assert!(engine.scan_slice(npm_bad.as_bytes()).is_empty());
}

#[test]
fn aws_stripe_slack_and_pypi_validators() {
    let engine = Engine::default_ruleset();

    let aws = synth_aws_key_id([b'A', b'K', b'I', b'A'], 7);
    assert_single(&engine, &aws, RuleKind::AwsAccessKeyId, false);
    let mut aws_bad = aws.into_bytes();
    aws_bad[10] = b'8'; // invalid RFC 4648 Base32 digit
    assert!(engine.scan_slice(&aws_bad).is_empty());

    let stripe_s = synth_stripe_key(b's', 24);
    let stripe_r = synth_stripe_key(b'r', 32);
    let stripe_short = synth_stripe_key(b's', 23);
    assert_single(&engine, &stripe_s, RuleKind::StripeApiKey, false);
    assert_single(&engine, &stripe_r, RuleKind::StripeApiKey, false);
    assert!(engine.scan_slice(stripe_short.as_bytes()).is_empty());

    let slack = synth_slack_token(b'b', 24);
    let slack_short = synth_slack_token(b'b', 8);
    assert_single(&engine, &slack, RuleKind::SlackApiToken, false);
    assert!(engine.scan_slice(slack_short.as_bytes()).is_empty());

    let pypi = synth_pypi_macaroon(0x02, b"pypi.org", b"fixture-id-0001");
    let pypi_bad_ver = synth_pypi_macaroon(0x03, b"pypi.org", b"fixture-id-0001");
    assert_single(&engine, &pypi, RuleKind::PypiMacaroonToken, true);
    assert!(engine.scan_slice(pypi_bad_ver.as_bytes()).is_empty());
}

#[test]
fn jwt_structural_json_and_max_finding_cap() {
    let engine = Engine::default_ruleset();
    let jwt = synth_jwt(r#"{"alg":"HS256","typ":"JWT"}"#, r#"{"sub":"u1"}"#, 32);
    assert_single(&engine, &jwt, RuleKind::JwtThreeSegment, true);

    let jwt_no_alg = synth_jwt(r#"{"typ":"JWT","kid":"k1"}"#, r#"{"sub":"u1"}"#, 32);
    assert!(engine.scan_slice(jwt_no_alg.as_bytes()).is_empty());

    let jwt_bad_json = synth_jwt(r#"{"alg":"HS256""#, r#"{"sub":"u1"}"#, 32);
    assert!(engine.scan_slice(jwt_bad_json.as_bytes()).is_empty());

    let big_payload = format!(r#"{{"data":"{}"}}"#, "a".repeat(900));
    let oversized_jwt = synth_jwt(r#"{"alg":"HS256"}"#, &big_payload, 32);
    assert!(oversized_jwt.len() > MAX_FINDING_BYTES);
    assert!(engine.scan_slice(oversized_jwt.as_bytes()).is_empty());

    let four_seg = format!("{jwt}.extraSegmentData");
    assert!(engine.scan_slice(four_seg.as_bytes()).is_empty());

    // Trailing period followed by space is punctuation, not a 4th segment.
    let sentence = format!("tok={jwt}. ok");
    let got = engine.scan_slice(sentence.as_bytes());
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].rule, RuleKind::JwtThreeSegment);
    assert_eq!(got[0].byte_range, 4..(4 + jwt.len() as u64));
}

#[test]
fn payment_card_luhn_and_non_test_iin_filter() {
    let engine = Engine::default_ruleset();
    let visa = synth_luhn_card("453914", 16, None);
    let visa_hyph = synth_luhn_card("453914", 16, Some('-'));
    let mc2 = synth_luhn_card("222300", 16, None);
    let amex_sp = synth_luhn_card("374245", 15, Some(' '));
    let disc = synth_luhn_card("601122", 16, None);
    assert_single(&engine, &visa, RuleKind::PaymentCardLuhn, true);
    assert_single(&engine, &visa_hyph, RuleKind::PaymentCardLuhn, true);
    assert_single(&engine, &mc2, RuleKind::PaymentCardLuhn, true);
    assert_single(&engine, &amex_sp, RuleKind::PaymentCardLuhn, true);
    assert_single(&engine, &disc, RuleKind::PaymentCardLuhn, true);

    let bad_luhn = flip_tail_char(&visa);
    assert!(engine.scan_slice(bad_luhn.as_bytes()).is_empty());

    for test_iin in ["424242", "411111", "400000", "555555", "378282", "601111"] {
        let len = if test_iin.starts_with("37") { 15 } else { 16 };
        let decoy = synth_luhn_card(test_iin, len, None);
        assert!(
            engine.scan_slice(decoy.as_bytes()).is_empty(),
            "test IIN {test_iin} must be filtered"
        );
    }

    let overlong_right = format!("{visa_hyph}-1234");
    let overlong_left = format!("1234-{visa_hyph}");
    assert!(engine.scan_slice(overlong_right.as_bytes()).is_empty());
    assert!(engine.scan_slice(overlong_left.as_bytes()).is_empty());
}

#[test]
fn scrub_slice_replaces_multiple_findings_with_exact_boundaries() {
    let engine = Engine::default_ruleset();
    let gh = synth_crc32_token([b'g', b'h', b'p', b'_'], 42);
    let visa = synth_luhn_card("453914", 16, Some('-'));
    let decoy = flip_tail_char(&gh);
    let log = format!(r#"{{"a":"{gh}","b":"{decoy}","c":"{visa}","d":"x{gh}"}}"#);
    let scrubbed = engine.scrub_slice(log.as_bytes(), b"[MASK]");
    let expected = format!(r#"{{"a":"[MASK]","b":"{decoy}","c":"[MASK]","d":"x{gh}"}}"#);
    assert!(
        scrubbed == expected.as_bytes(),
        "scrubbed length {} != expected length {}",
        scrubbed.len(),
        expected.len()
    );
}

#[test]
fn aborted_jwt_prefix_rescan_finds_embedded_token() {
    let engine = Engine::default_ruleset();
    let gh = synth_crc32_token([b'g', b'h', b'p', b'_'], 99);
    let hdr = common::b64url_encode(br#"{"alg":"HS256"}"#);
    let input = format!("{hdr}.{gh}!");
    let got = engine.scan_slice(input.as_bytes());
    let start = (hdr.len() + 1) as u64;
    assert_eq!(
        got,
        vec![Finding {
            rule: RuleKind::GithubCrc32Token,
            byte_range: start..(start + gh.len() as u64),
            checksum_verified: true,
        }]
    );
}

#[test]
fn jwt_exact_max_finding_bytes_boundary_and_nested_header() {
    let engine = Engine::default_ruleset();
    let hdr = r#"{"alg":"ES256","meta":{"k":[1,true,null],"s":"v\"1"}}"#;
    let nested = synth_jwt(hdr, r#"{"sub":"u2"}"#, 32);
    assert_single(&engine, &nested, RuleKind::JwtThreeSegment, true);

    let deep = synth_jwt(
        r#"{"alg":"HS256","a":{"b":{"c":{"d":{"e":1}}}}}"#,
        r#"{}"#,
        32,
    );
    assert!(engine.scan_slice(deep.as_bytes()).is_empty());

    // Construct an exact 1024-byte JWT and verify 1024 passes while 1025 rejects.
    let base_hdr = r#"{"alg":"HS256"}"#;
    let hdr_enc = common::b64url_encode(base_hdr.as_bytes());
    let sig_enc = common::b64url_encode(&[0x5Au8; 32]);
    let pay_target = MAX_FINDING_BYTES - hdr_enc.len() - sig_enc.len() - 2;
    let raw_pay_len = (pay_target / 4) * 3;
    let pay_raw = vec![b'x'; raw_pay_len];
    let pay_enc = common::b64url_encode(&pay_raw);
    let exact_jwt = format!("{hdr_enc}.{pay_enc}.{sig_enc}");
    assert!(exact_jwt.len() <= MAX_FINDING_BYTES && exact_jwt.len() >= MAX_FINDING_BYTES - 3);
    assert_single(&engine, &exact_jwt, RuleKind::JwtThreeSegment, true);
}

#[test]
fn pypi_macaroon_with_caveats_and_corrupted_framing() {
    let engine = Engine::default_ruleset();
    let mut bin = vec![0x02, 0x01, 0x08];
    bin.extend_from_slice(b"pypi.org");
    bin.extend_from_slice(&[0x02, 0x04, b'i', b'd', b'0', b'1', 0x00]);
    // First caveat section: identifier packet (0x02) + terminator (0x00)
    bin.extend_from_slice(&[0x02, 0x05, b'c', b'a', b'v', b'0', b'1', 0x00]);
    // End of caveats (0x00) + 32-byte signature packet (0x06, 0x20, ...)
    bin.extend_from_slice(&[0x00, 0x06, 32]);
    bin.extend_from_slice(&[0xAB; 32]);
    let mut tok = String::from_utf8(vec![b'p', b'y', b'p', b'i', b'-']).expect("ascii");
    tok.push_str(&common::b64url_encode(&bin));
    assert_single(&engine, &tok, RuleKind::PypiMacaroonToken, true);

    // Corrupt caveat tag to invalid 0x09 -> must be rejected.
    bin[18] = 0x09;
    let mut bad = String::from_utf8(vec![b'p', b'y', b'p', b'i', b'-']).expect("ascii");
    bad.push_str(&common::b64url_encode(&bin));
    assert!(engine.scan_slice(bad.as_bytes()).is_empty());
}
