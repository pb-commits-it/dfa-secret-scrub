//! Comprehensive integration and property tests for fail-closed contextual
//! redaction across JSON, KV/logfmt, HTTP Authorization headers, URL queries,
//! and multi-line / single-line PEM blocks.
//! All secret values and PEM armor headers are synthesized in RAM at runtime.

mod common;

use common::{
    synth_crc32_token, synth_json_field, synth_kv_pair, synth_opaque_secret, synth_pem_block,
};
use dfa_secret_scrub::{
    BoundaryMode, CompileError, ContextConfig, CustomRuleSpec, Engine, RedactionPolicy, RuleKind,
    MAX_PEM_SUPPRESSION_BYTES, STREAM_HOLDBACK_BYTES,
};
use proptest::prelude::*;

fn run_stream_with_policy(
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

fn assert_one_byte_parity_and_zero_bleed(engine: &Engine, input: &[u8], policy: &RedactionPolicy) {
    let expected_findings = engine.scan_slice(input);
    let expected_scrubbed = engine.scrub_slice_with_policy(input, policy);

    let mut scanner = engine.stream_scanner();
    let mut scrubber = engine.stream_scrubber_with_policy(Vec::<u8>::new(), policy.clone());
    let mut scan_findings = Vec::new();
    let mut prev_flushed = 0usize;

    for (i, byte) in input.chunks(1).enumerate() {
        scan_findings.extend(scanner.push_chunk(byte));
        scrubber.write_chunk(byte).expect("write");
        assert!(scanner.buffered_len() <= STREAM_HOLDBACK_BYTES);
        assert!(scrubber.buffered_len() <= STREAM_HOLDBACK_BYTES);
        let flushed = scrubber.writer_ref();
        assert!(
            flushed.len() <= expected_scrubbed.len(),
            "flushed len {} > expected {} at byte {i}",
            flushed.len(),
            expected_scrubbed.len()
        );
        assert_eq!(
            &flushed[prev_flushed..],
            &expected_scrubbed[prev_flushed..flushed.len()],
            "premature prefix bleed at byte {i}"
        );
        prev_flushed = flushed.len();
    }
    scan_findings.extend(scanner.finish());
    let (stream_out, stream_findings) = scrubber.finish().expect("finish");
    assert_eq!(scan_findings, expected_findings);
    assert_eq!(stream_findings, expected_findings);
    assert_eq!(stream_out, expected_scrubbed);
}

fn synth_hmac_policy(seed: u8) -> RedactionPolicy {
    let key: Vec<u8> = (0u8..32)
        .map(|i| seed.wrapping_add(i.wrapping_mul(31)).wrapping_add(9))
        .collect();
    RedactionPolicy::hmac_sha256(key).expect("32-byte key")
}

/// Minimal strict RFC 8259 JSON syntax validator (zero external dependencies)
/// used to prove scrubbed JSON outputs remain structurally valid JSON.
fn is_valid_json(bytes: &[u8]) -> bool {
    struct P<'a> {
        b: &'a [u8],
        i: usize,
    }
    impl P<'_> {
        fn ws(&mut self) {
            while let Some(&c) = self.b.get(self.i) {
                if matches!(c, b' ' | b'\t' | b'\r' | b'\n') {
                    self.i += 1;
                } else {
                    break;
                }
            }
        }
        fn str_val(&mut self) -> bool {
            if self.b.get(self.i) != Some(&b'"') {
                return false;
            }
            self.i += 1;
            while let Some(&c) = self.b.get(self.i) {
                self.i += 1;
                match c {
                    b'"' => return true,
                    b'\\' => {
                        let Some(&e) = self.b.get(self.i) else {
                            return false;
                        };
                        self.i += 1;
                        if e == b'u' {
                            for _ in 0..4 {
                                let Some(&h) = self.b.get(self.i) else {
                                    return false;
                                };
                                if !h.is_ascii_hexdigit() {
                                    return false;
                                }
                                self.i += 1;
                            }
                        } else if !matches!(
                            e,
                            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't'
                        ) {
                            return false;
                        }
                    }
                    0x00..=0x1F => return false,
                    _ => {}
                }
            }
            false
        }
        fn val(&mut self, depth: u8) -> bool {
            if depth > 16 {
                return false;
            }
            self.ws();
            match self.b.get(self.i) {
                Some(b'"') => self.str_val(),
                Some(b'{') => {
                    self.i += 1;
                    self.ws();
                    if self.b.get(self.i) == Some(&b'}') {
                        self.i += 1;
                        return true;
                    }
                    loop {
                        self.ws();
                        if !self.str_val() {
                            return false;
                        }
                        self.ws();
                        if self.b.get(self.i) != Some(&b':') {
                            return false;
                        }
                        self.i += 1;
                        if !self.val(depth + 1) {
                            return false;
                        }
                        self.ws();
                        match self.b.get(self.i) {
                            Some(b',') => self.i += 1,
                            Some(b'}') => {
                                self.i += 1;
                                return true;
                            }
                            _ => return false,
                        }
                    }
                }
                Some(b'[') => {
                    self.i += 1;
                    self.ws();
                    if self.b.get(self.i) == Some(&b']') {
                        self.i += 1;
                        return true;
                    }
                    loop {
                        if !self.val(depth + 1) {
                            return false;
                        }
                        self.ws();
                        match self.b.get(self.i) {
                            Some(b',') => self.i += 1,
                            Some(b']') => {
                                self.i += 1;
                                return true;
                            }
                            _ => return false,
                        }
                    }
                }
                Some(b't') if self.b.get(self.i..self.i + 4) == Some(b"true") => {
                    self.i += 4;
                    true
                }
                Some(b'f') if self.b.get(self.i..self.i + 5) == Some(b"false") => {
                    self.i += 5;
                    true
                }
                Some(b'n') if self.b.get(self.i..self.i + 4) == Some(b"null") => {
                    self.i += 4;
                    true
                }
                Some(b'-' | b'0'..=b'9') => {
                    if self.b.get(self.i) == Some(&b'-') {
                        self.i += 1;
                    }
                    if !self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
                        return false;
                    }
                    while self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
                        self.i += 1;
                    }
                    if self.b.get(self.i) == Some(&b'.') {
                        self.i += 1;
                        if !self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
                            return false;
                        }
                        while self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
                            self.i += 1;
                        }
                    }
                    true
                }
                _ => false,
            }
        }
    }
    let mut p = P { b: bytes, i: 0 };
    if !p.val(0) {
        return false;
    }
    p.ws();
    p.i == bytes.len()
}

#[test]
fn unified_trigger_validation_rejects_overlapping_and_digit_colliding_keys() {
    // 1. Overlapping contextual key (`pass` vs default `password`).
    let mut cfg = ContextConfig::default();
    cfg.keys.push(b"pass".to_vec());
    let err = Engine::builder()
        .with_context_config(cfg)
        .build()
        .unwrap_err();
    assert!(
        matches!(err, CompileError::OverlappingTrigger { .. }),
        "expected OverlappingTrigger for pass+password, got {err:?}"
    );

    // 2. Contextual key overlapping built-in prefix (`npm_token` vs `npm_`).
    let mut cfg = ContextConfig::default();
    cfg.keys.push(b"npm_token".to_vec());
    let err = Engine::builder()
        .with_context_config(cfg)
        .build()
        .unwrap_err();
    assert!(
        matches!(err, CompileError::OverlappingTrigger { .. }),
        "expected OverlappingTrigger for npm_token+npm_, got {err:?}"
    );

    // 3. Case-folded overlap (`akia_secret` vs built-in `AKIA`).
    let mut cfg = ContextConfig::default();
    cfg.keys.push(b"akia_secret".to_vec());
    let err = Engine::builder()
        .with_context_config(cfg)
        .build()
        .unwrap_err();
    assert!(
        matches!(err, CompileError::OverlappingTrigger { .. }),
        "expected OverlappingTrigger for akia_secret+AKIA, got {err:?}"
    );

    // 4. Digit invariant collisions (`key_4567`, `453`).
    for bad_key in [b"key_4567".as_slice(), b"453"] {
        let mut cfg = ContextConfig::default();
        cfg.keys.push(bad_key.to_vec());
        let err = Engine::builder()
            .with_context_config(cfg)
            .build()
            .unwrap_err();
        assert!(
            matches!(err, CompileError::DigitPrefixCollision { .. }),
            "expected DigitPrefixCollision for {:?}, got {err:?}",
            String::from_utf8_lossy(bad_key)
        );
    }

    // 5. Suffix-sharing keys (`token` alongside `access_token`) are ACCEPTED cleanly.
    let mut cfg = ContextConfig::default();
    cfg.keys.push(b"token".to_vec());
    let engine = Engine::builder()
        .with_context_config(cfg)
        .build()
        .expect("token + access_token must compile");

    // Verify exact-span specificity promotion, sub-span subsumption, and failed key + built-in token.
    let gh = synth_crc32_token(*b"ghp_", 404);
    let json = format!(
        "{{{},{},{}}}",
        synth_json_field("token", &gh),
        synth_json_field("access_token", &format!("{gh} extra_suffix")),
        synth_json_field("password", "null")
    ) + &format!(" trailing={gh}");

    let detailed = engine.scan_slice_detailed(json.as_bytes());
    assert_eq!(detailed.len(), 3);
    assert_eq!(detailed[0].finding.rule, RuleKind::GithubCrc32Token);
    assert!(detailed[0].finding.checksum_verified);
    assert_eq!(detailed[0].context_key.as_deref(), Some("token"));

    assert_eq!(detailed[1].finding.rule, RuleKind::ContextualField);
    assert!(!detailed[1].finding.checksum_verified);
    assert_eq!(detailed[1].context_key.as_deref(), Some("access_token"));

    assert_eq!(detailed[2].finding.rule, RuleKind::GithubCrc32Token);
    assert!(detailed[2].context_key.is_none());

    let policy = RedactionPolicy::rule_tagged();
    assert_one_byte_parity_and_zero_bleed(&engine, json.as_bytes(), &policy);
}

#[test]
fn rsa_2048_pem_json_escaped_raw_multiline_and_every_trailer_split_offset() {
    let engine = Engine::strict_ruleset();
    let policy_mask = RedactionPolicy::static_mask(b"[REDACTED]").expect("mask");
    let policy_hmac = synth_hmac_policy(0x42);

    let pk = ["PRIVATE", "KEY"].join(" ");
    let rsa_label = format!("RSA {pk}");
    let ec_label = format!("EC {pk}");

    // 1. RSA-2048-sized 28-line PEM (>= 1,704 B) in JSON-escaped format.
    let pem_json_escaped = synth_pem_block(&rsa_label, 26, 64, "\\n");
    assert!(pem_json_escaped.len() >= 1704);
    let json_payload = format!("{{{}}}", synth_json_field("private_key", &pem_json_escaped));
    let scrubbed_json = engine.scrub_slice_with_policy(json_payload.as_bytes(), &policy_mask);
    assert!(
        is_valid_json(&scrubbed_json),
        "scrubbed JSON-escaped PEM must remain valid JSON: {}",
        String::from_utf8_lossy(&scrubbed_json)
    );
    assert!(
        !scrubbed_json
            .windows(16)
            .any(|w| w == &pem_json_escaped.as_bytes()[36..52]),
        "key body leaked in JSON-escaped PEM"
    );
    assert_one_byte_parity_and_zero_bleed(&engine, json_payload.as_bytes(), &policy_mask);
    assert_one_byte_parity_and_zero_bleed(&engine, json_payload.as_bytes(), &policy_hmac);

    // 2. RSA-2048-sized 28-line raw multi-line PEM in KV format.
    let pem_raw = synth_pem_block(&rsa_label, 26, 64, "\n");
    assert!(pem_raw.len() >= 1704);
    let raw_kv = format!(
        "lead=ok {}\ntrail=ok\n",
        synth_kv_pair("private_key", "=", &pem_raw)
    );
    let findings = engine.scan_slice(raw_kv.as_bytes());
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, RuleKind::ContextualField);
    assert_eq!(
        (findings[0].byte_range.end - findings[0].byte_range.start) as usize,
        pem_raw.len()
    );
    let scrubbed_raw = engine.scrub_slice_with_policy(raw_kv.as_bytes(), &policy_mask);
    assert_eq!(
        String::from_utf8(scrubbed_raw.clone()).expect("utf8"),
        "lead=ok private_key=[REDACTED]\ntrail=ok\n"
    );
    assert_one_byte_parity_and_zero_bleed(&engine, raw_kv.as_bytes(), &policy_mask);
    assert_one_byte_parity_and_zero_bleed(&engine, raw_kv.as_bytes(), &policy_hmac);

    // 3. Split the 28-line PEM's END trailer at EVERY SINGLE byte offset (2-chunk splits).
    let trailer = format!("{}END {rsa_label}{}", "-".repeat(5), "-".repeat(5));
    let trailer_start = raw_kv.find(&trailer).expect("trailer offset");
    for split_at in trailer_start..=(trailer_start + trailer.len()) {
        let mut scrubber =
            engine.stream_scrubber_with_policy(Vec::<u8>::new(), policy_hmac.clone());
        scrubber
            .write_chunk(&raw_kv.as_bytes()[..split_at])
            .expect("c1");
        assert!(scrubber.buffered_len() <= STREAM_HOLDBACK_BYTES);
        scrubber
            .write_chunk(&raw_kv.as_bytes()[split_at..])
            .expect("c2");
        let (out, f) = scrubber.finish().expect("finish");
        assert_eq!(f, findings, "trailer split mismatch at offset {split_at}");
        assert_eq!(
            out,
            engine.scrub_slice_with_policy(raw_kv.as_bytes(), &policy_hmac),
            "trailer split bytes mismatch at offset {split_at}"
        );
    }

    // 4. JSON-string PEM written with unescaped raw newlines must be fully redacted!
    let json_raw_nl = format!("{{\"private_key\":\"{pem_raw}\",\"ok\":true}}");
    let scrubbed_raw_nl = engine.scrub_slice_with_policy(json_raw_nl.as_bytes(), &policy_mask);
    assert_eq!(
        String::from_utf8(scrubbed_raw_nl).expect("utf8"),
        r#"{"private_key":"[REDACTED]","ok":true}"#
    );
    assert_one_byte_parity_and_zero_bleed(&engine, json_raw_nl.as_bytes(), &policy_mask);

    // 4b. Flattened single-line PEM with spaces & overlapping dashes before END trailer (KMP fallback).
    let dashes = "-".repeat(5);
    let flat_body: String = (0u8..16)
        .map(|n| char::from_digit(u32::from(n), 16).expect("hex"))
        .collect();
    let flat_pem = format!(
        "{dashes}BEGIN {ec_label}{dashes} MIIB{flat_body} --- {dashes}{dashes}END {ec_label}{dashes}"
    );
    let flat_log = format!(
        "a=1 {} next=ok\n",
        synth_kv_pair("private_key", "=", &flat_pem)
    );
    let out_flat = engine.scrub_slice_with_policy(flat_log.as_bytes(), &policy_mask);
    assert_eq!(
        String::from_utf8(out_flat).expect("utf8"),
        "a=1 private_key=[REDACTED] next=ok\n"
    );
    assert_one_byte_parity_and_zero_bleed(&engine, flat_log.as_bytes(), &policy_mask);

    // 4c. Streaming DetailedFinding collection via with_detailed_findings + drain_detailed_findings.
    let mut det_scrubber = engine
        .stream_scrubber_with_policy(Vec::<u8>::new(), policy_mask.clone())
        .with_detailed_findings(true);
    let mut det_all = Vec::new();
    for chunk in raw_kv.as_bytes().chunks(37) {
        det_scrubber.write_chunk(chunk).expect("write");
        det_all.extend(det_scrubber.drain_detailed_findings());
    }
    let _ = det_scrubber.finish().expect("finish");
    assert_eq!(det_all.len(), 1);
    assert_eq!(det_all[0].rule_name, "ContextualField");
    assert_eq!(det_all[0].context_key.as_deref(), Some("private_key"));

    // 5. Escapes \" and \\ straddling the 1,024-byte handoff boundary.
    for pad_len in [1022usize, 1023, 1024, 1025] {
        let pad = "a".repeat(pad_len);
        let case_esc_quote = format!("{{\"password\":\"{pad}\\\"tail\",\"ok\":1}}");
        let case_esc_bs = format!("{{\"password\":\"{pad}\\\\\",\"ok\":1}}");
        for case in [case_esc_quote, case_esc_bs] {
            let out = engine.scrub_slice_with_policy(case.as_bytes(), &policy_mask);
            assert!(
                is_valid_json(&out),
                "handoff escape case failed JSON validation (pad={pad_len}): {}",
                String::from_utf8_lossy(&out)
            );
            assert_eq!(
                String::from_utf8(out).expect("utf8"),
                r#"{"password":"[REDACTED]","ok":1}"#
            );
            assert_one_byte_parity_and_zero_bleed(&engine, case.as_bytes(), &policy_hmac);
        }
    }
}

#[test]
fn authorization_headers_all_schemes_separators_and_spacing_redact_full_line() {
    let engine = Engine::strict_ruleset();
    let policy = RedactionPolicy::static_mask(b"[REDACTED]").expect("mask");
    let cred = synth_opaque_secret(28, 77);
    let cred2 = synth_opaque_secret(24, 88);

    let cases = [
        (
            format!("Authorization: Basic {cred}\r\nHost: example.com\r\n"),
            "Authorization: [REDACTED]\r\nHost: example.com\r\n",
        ),
        (
            format!("Authorization:Basic {cred}\nHost: example.com\n"),
            "Authorization:[REDACTED]\nHost: example.com\n",
        ),
        (
            format!("authorization=Basic {cred} {cred2}\nnext=1\n"),
            "authorization=[REDACTED]\nnext=1\n",
        ),
        (
            format!("Authorization: Digest username=\"u\", response=\"{cred}\"\r\nX: 1\r\n"),
            "Authorization: [REDACTED]\r\nX: 1\r\n",
        ),
        (
            format!("Authorization: Token {cred}\n"),
            "Authorization: [REDACTED]\n",
        ),
        (
            format!("Authorization: AWS4-HMAC-SHA256 Credential={cred}, Signature={cred2}\n"),
            "Authorization: [REDACTED]\n",
        ),
        (
            format!("Authorization: Bearer {cred}\r\n"),
            "Authorization: [REDACTED]\r\n",
        ),
        (
            format!("Proxy-Authorization: Basic {cred}\r\n"),
            "Proxy-Authorization: [REDACTED]\r\n",
        ),
        (
            format!("Proxy-Authorization:Basic {cred}\n"),
            "Proxy-Authorization:[REDACTED]\n",
        ),
        (
            format!("proxy-authorization=Bearer {cred}\n"),
            "proxy-authorization=[REDACTED]\n",
        ),
    ];

    for (input, expected) in &cases {
        let scrubbed = engine.scrub_slice_with_policy(input.as_bytes(), &policy);
        assert_eq!(
            String::from_utf8(scrubbed.clone()).expect("utf8"),
            *expected
        );
        assert!(!scrubbed.windows(8).any(|w| w == &cred.as_bytes()[..8]));
        assert_one_byte_parity_and_zero_bleed(&engine, input.as_bytes(), &policy);
    }

    // JSON Authorization header preserves JSON quotes cleanly.
    let json_auth = format!(
        "{{{}}}",
        synth_json_field("Authorization", &format!("Basic {cred}"))
    );
    let scrubbed_json = engine.scrub_slice_with_policy(json_auth.as_bytes(), &policy);
    assert!(is_valid_json(&scrubbed_json));
    assert_eq!(
        String::from_utf8(scrubbed_json).expect("utf8"),
        r#"{"Authorization": "[REDACTED]"}"#
    );
    assert_one_byte_parity_and_zero_bleed(&engine, json_auth.as_bytes(), &policy);
}

#[test]
fn short_passwords_placeholders_unquoted_punctuation_non_ascii_and_kv_in_json() {
    let engine = Engine::strict_ruleset();
    let policy = RedactionPolicy::static_mask(b"[REDACTED]").expect("mask");

    // 1. Short 1..7 char values and "changeme" are redacted.
    let short_input = format!(
        "{} {{{}}} {} {{{}}} {}",
        synth_kv_pair("password", "=", "a"),
        synth_json_field("password", "1234"),
        synth_kv_pair("db_password", "=", "pw7"),
        synth_json_field("secret", "k9!"),
        synth_kv_pair("password", "=", "changeme"),
    );
    let scrubbed_short = engine.scrub_slice_with_policy(short_input.as_bytes(), &policy);
    assert_eq!(
        String::from_utf8(scrubbed_short).expect("utf8"),
        r#"password=[REDACTED] {"password": "[REDACTED]"} db_password=[REDACTED] {"secret": "[REDACTED]"} password=[REDACTED]"#
    );
    assert_one_byte_parity_and_zero_bleed(&engine, short_input.as_bytes(), &policy);

    // 2. Explicit non-secret placeholders pass through unchanged.
    let placeholders = r#"{"password": "", "secret": "null", "api_key": "placeholder", "passwd": "[REDACTED]", "signing_key": "****"}"#;
    assert!(engine.scan_slice(placeholders.as_bytes()).is_empty());
    assert_eq!(
        engine.scrub_slice_with_policy(placeholders.as_bytes(), &policy),
        placeholders.as_bytes()
    );

    // 3. Unquoted values containing EVERY punctuation byte in `(),;<>?[]{}\` plus non-ASCII UTF-8
    //    and an internal raw `"` inside a plain-text password must leak ZERO bytes.
    let punct_secret = format!("p(),;<>?[]{{}}\\é{}", synth_opaque_secret(6, 12));
    let raw_quote_secret = format!("ab\"cd{}", synth_opaque_secret(4, 15));
    let log_line = format!(
        "{} {} next=ok\n",
        synth_kv_pair("password", "=", &punct_secret),
        synth_kv_pair("secret", "=", &raw_quote_secret),
    );
    let scrubbed = engine.scrub_slice_with_policy(log_line.as_bytes(), &policy);
    assert_eq!(
        String::from_utf8(scrubbed).expect("utf8"),
        "password=[REDACTED] secret=[REDACTED] next=ok\n"
    );
    assert_one_byte_parity_and_zero_bleed(&engine, log_line.as_bytes(), &policy);

    // 4. KV pair embedded inside a JSON string preserves valid JSON!
    let val = synth_opaque_secret(16, 99);
    let kv_in_json = format!(
        r#"{{"msg":"{}","status":200}}"#,
        synth_kv_pair("password", "=", &val)
    );
    let scrubbed_kv_json = engine.scrub_slice_with_policy(kv_in_json.as_bytes(), &policy);
    assert!(
        is_valid_json(&scrubbed_kv_json),
        "KV inside JSON string broke JSON: {}",
        String::from_utf8_lossy(&scrubbed_kv_json)
    );
    assert_eq!(
        String::from_utf8(scrubbed_kv_json).expect("utf8"),
        r#"{"msg":"password=[REDACTED]","status":200}"#
    );
    assert_one_byte_parity_and_zero_bleed(&engine, kv_in_json.as_bytes(), &policy);

    // 5. Query boundary `?` and `&` selects URL query rule so `&next=ok` survives!
    let q_val = synth_opaque_secret(14, 55);
    let url = format!(
        "https://example.test/api?{}&state=ok#frag",
        synth_kv_pair("api_key", "=", &q_val)
    );
    let scrubbed_url = engine.scrub_slice_with_policy(url.as_bytes(), &policy);
    assert_eq!(
        String::from_utf8(scrubbed_url).expect("utf8"),
        "https://example.test/api?api_key=[REDACTED]&state=ok#frag"
    );
    assert_one_byte_parity_and_zero_bleed(&engine, url.as_bytes(), &policy);
}

#[test]
fn embedded_kv_and_headers_in_quoted_strings_redact_with_stream_parity() {
    let engine = Engine::strict_ruleset();
    let static_policy = RedactionPolicy::static_mask(b"[REDACTED]").expect("mask");
    let hmac_policy = synth_hmac_policy(44);
    let val = synth_opaque_secret(18, 701);

    let json_valid_cases = [
        (
            format!(r#"{{"msg": "{}"}}"#, synth_kv_pair("password", "=", &val)),
            r#"{"msg": "password=[REDACTED]"}"#,
        ),
        (
            format!(
                r#"{{"dsn": "{} host=db"}}"#,
                synth_kv_pair("password", "=", &val)
            ),
            r#"{"dsn": "password=[REDACTED] host=db"}"#,
        ),
        (
            format!(
                r#"{{"a": 1, "msg": "{}"}}"#,
                synth_kv_pair("api_key", "=", &val)
            ),
            r#"{"a": 1, "msg": "api_key=[REDACTED]"}"#,
        ),
        (
            format!(r#"["a", "{}"]"#, synth_kv_pair("password", "=", &val)),
            r#"["a", "password=[REDACTED]"]"#,
        ),
        (
            format!(r#"["a","{}"]"#, synth_kv_pair("password", "=", &val)),
            r#"["a","password=[REDACTED]"]"#,
        ),
        (
            format!(r#"{{{}}}"#, synth_json_field("password", &val)),
            r#"{"password": "[REDACTED]"}"#,
        ),
    ];

    for (input, expected) in &json_valid_cases {
        let bytes = input.as_bytes();
        let findings = engine.scan_slice(bytes);
        assert_eq!(findings.len(), 1, "expected 1 finding for {input}");
        let scrubbed = engine.scrub_slice_with_policy(bytes, &static_policy);
        assert!(
            is_valid_json(&scrubbed),
            "scrubbed output must remain valid JSON: {}",
            String::from_utf8_lossy(&scrubbed)
        );
        assert_eq!(String::from_utf8(scrubbed).expect("utf8"), *expected);
        assert_one_byte_parity_and_zero_bleed(&engine, bytes, &static_policy);
        assert_one_byte_parity_and_zero_bleed(&engine, bytes, &hmac_policy);
        for split in 1..bytes.len() {
            let (f, out) =
                run_stream_with_policy(&engine, bytes, &[split, bytes.len()], &hmac_policy);
            assert_eq!(f, findings, "split {split} mismatch on {input}");
            assert_eq!(
                out,
                engine.scrub_slice_with_policy(bytes, &hmac_policy),
                "split {split} output mismatch on {input}"
            );
        }
    }

    let plain_and_header_cases = [
        (
            format!(r#"{{"hdr": "Authorization: Bearer {val}"}}"#),
            r#"{"hdr": "Authorization: [REDACTED]"#,
        ),
        (
            format!(r#"detail: "{}" end"#, synth_kv_pair("password", "=", &val)),
            r#"detail: "password=[REDACTED]" end"#,
        ),
        (
            format!(r#""{}""#, synth_kv_pair("password", "=", &val)),
            r#""password=[REDACTED]""#,
        ),
    ];

    for (input, expected) in &plain_and_header_cases {
        let bytes = input.as_bytes();
        let findings = engine.scan_slice(bytes);
        assert_eq!(findings.len(), 1, "expected 1 finding for {input}");
        let scrubbed = engine.scrub_slice_with_policy(bytes, &static_policy);
        assert_eq!(String::from_utf8(scrubbed).expect("utf8"), *expected);
        assert_one_byte_parity_and_zero_bleed(&engine, bytes, &static_policy);
        assert_one_byte_parity_and_zero_bleed(&engine, bytes, &hmac_policy);
    }

    // JSON-only contextual mode (CLI --jsonl) must NOT redact embedded KV strings.
    let json_only = Engine::builder()
        .with_context_config(ContextConfig::json_only())
        .build()
        .expect("json_only");
    let embedded_kv = format!(r#"{{"msg": "{}"}}"#, synth_kv_pair("password", "=", &val));
    assert!(json_only.scan_slice(embedded_kv.as_bytes()).is_empty());
    let real_json_key = format!(r#"{{{}}}"#, synth_json_field("password", &val));
    assert_eq!(json_only.scan_slice(real_json_key.as_bytes()).len(), 1);
}

#[test]
fn kv_and_header_arbitrary_separator_whitespace_redacts_in_bounded_memory() {
    let engine = Engine::strict_ruleset();
    let static_policy = RedactionPolicy::static_mask(b"[REDACTED]").expect("mask");
    let hmac_policy = synth_hmac_policy(52);
    let val = synth_opaque_secret(16, 709);
    let gh = synth_crc32_token(*b"ghp_", 710);

    for spaces in [9usize, 12, 64, 100, 2500] {
        let pad = " ".repeat(spaces);

        let kv_unquoted = format!("password={pad}{val} ok=1\n");
        let out_u = engine.scrub_slice_with_policy(kv_unquoted.as_bytes(), &static_policy);
        assert_eq!(
            String::from_utf8(out_u).expect("utf8"),
            format!("password={pad}[REDACTED] ok=1\n")
        );

        let kv_quoted = format!("password:{pad}\"{val}\" ok=1\n");
        let out_q = engine.scrub_slice_with_policy(kv_quoted.as_bytes(), &static_policy);
        assert_eq!(
            String::from_utf8(out_q).expect("utf8"),
            format!("password:{pad}\"[REDACTED]\" ok=1\n")
        );

        let promoted = format!("api_key={pad}{gh} ok=1\n");
        let det = engine.scan_slice_detailed(promoted.as_bytes());
        assert_eq!(det.len(), 1);
        assert_eq!(det[0].finding.rule, RuleKind::GithubCrc32Token);
        assert!(det[0].finding.checksum_verified);
        assert_eq!(det[0].context_key.as_deref(), Some("api_key"));

        let placeholder = format!("password={pad}null ok=1\n");
        assert!(engine.scan_slice(placeholder.as_bytes()).is_empty());

        let empty_val = format!("password={pad}\nnext=ok\n");
        assert!(engine.scan_slice(empty_val.as_bytes()).is_empty());

        let auth_hdr = format!("Authorization:{pad}Bearer {val}\nnext=ok\n");
        let out_a = engine.scrub_slice_with_policy(auth_hdr.as_bytes(), &static_policy);
        assert_eq!(
            String::from_utf8(out_a).expect("utf8"),
            format!("Authorization:{pad}[REDACTED]\nnext=ok\n")
        );

        for sample in [&kv_unquoted, &kv_quoted, &promoted, &placeholder, &auth_hdr] {
            if spaces <= 100 {
                assert_one_byte_parity_and_zero_bleed(&engine, sample.as_bytes(), &static_policy);
                assert_one_byte_parity_and_zero_bleed(&engine, sample.as_bytes(), &hmac_policy);
            } else {
                let expected_f = engine.scan_slice(sample.as_bytes());
                let expected_o = engine.scrub_slice_with_policy(sample.as_bytes(), &hmac_policy);
                let (sf, so) = run_stream_with_policy(
                    &engine,
                    sample.as_bytes(),
                    &[1, 7, 19, 64, 513],
                    &hmac_policy,
                );
                assert_eq!(sf, expected_f);
                assert_eq!(so, expected_o);
            }
        }
    }
}

#[test]
fn pem_armor_with_long_trailing_whitespace_redacts_full_multiline_body() {
    let engine = Engine::strict_ruleset();
    let static_policy = RedactionPolicy::static_mask(b"[REDACTED]").expect("mask");
    let hmac_policy = synth_hmac_policy(63);
    let dashes = "-".repeat(5);
    let label = ["RSA", "PRIVATE", "KEY"].join(" ");
    let body1 = synth_opaque_secret(48, 721);
    let body2 = synth_opaque_secret(48, 722);

    for (spaces, eol) in [(33usize, "\n"), (64, "\r\n"), (200, "\n")] {
        let pad = " ".repeat(spaces);
        let pem = format!(
            "private_key={dashes}BEGIN {label}{dashes}{pad}{eol}{body1}{eol}{body2}{eol}{dashes}END {label}{dashes}{eol}after=ok{eol}"
        );
        let bytes = pem.as_bytes();
        let findings = engine.scan_slice(bytes);
        assert_eq!(findings.len(), 1);
        let out = engine.scrub_slice_with_policy(bytes, &static_policy);
        let out_str = String::from_utf8(out).expect("utf8");
        assert!(
            !out_str.contains(&body1) && !out_str.contains(&body2),
            "PEM body leaked with {spaces} trailing spaces"
        );
        assert_eq!(out_str, format!("private_key=[REDACTED]{eol}after=ok{eol}"));
        assert_one_byte_parity_and_zero_bleed(&engine, bytes, &static_policy);
        assert_one_byte_parity_and_zero_bleed(&engine, bytes, &hmac_policy);
    }

    // Complete armor followed by > 32 spaces and non-EOL text must still stay single-line.
    let single_line = format!(
        "private_key={dashes}BEGIN {label}{dashes}{}inline_text\nnext=safe\n",
        " ".repeat(48)
    );
    let out_single = engine.scrub_slice_with_policy(single_line.as_bytes(), &static_policy);
    assert_eq!(
        String::from_utf8(out_single).expect("utf8"),
        "private_key=[REDACTED]\nnext=safe\n"
    );
    assert_one_byte_parity_and_zero_bleed(&engine, single_line.as_bytes(), &static_policy);
}

#[test]
fn custom_prefix_starting_with_quote_preserves_slice_stream_parity_after_suppression() {
    let engine = Engine::builder()
        .with_context_config(ContextConfig::default())
        .add_custom_rule(CustomRuleSpec {
            name: "QuotedDelimToken".to_string(),
            prefixes: vec![b"\",zz".to_vec()],
            pattern: r##"",zz[a-z]{8}"##.to_string(),
            max_len: 16,
            boundary: BoundaryMode::None,
        })
        .expect("custom")
        .build()
        .expect("build");

    let static_policy = RedactionPolicy::static_mask(b"[REDACTED]").expect("mask");
    let hmac_policy = synth_hmac_policy(77);

    // 1,100-byte unquoted KV inside JSON enters ActiveContextSuppression, ends on a `"`
    // whose follower is `,`, immediately starting custom prefix `",zz`.
    let long_val: String = (0..1100).map(|i| (b'a' + (i % 26) as u8) as char).collect();
    let custom_tail: String = (0..8)
        .map(|i| (b'a' + ((i * 3 + 2) % 26) as u8) as char)
        .collect();
    let input = format!(r#"{{"msg":"password={long_val}",zz{custom_tail}}}"#);
    let bytes = input.as_bytes();

    let findings = engine.scan_slice(bytes);
    assert_eq!(findings.len(), 2, "expected contextual + custom finding");
    assert_eq!(findings[0].rule, RuleKind::ContextualField);
    assert_eq!(findings[1].rule, RuleKind::Custom(0));

    let expected_static = engine.scrub_slice_with_policy(bytes, &static_policy);
    assert_eq!(
        String::from_utf8(expected_static.clone()).expect("utf8"),
        r#"{"msg":"password=[REDACTED][REDACTED]}"#
    );

    // Exact 1-byte streaming parity and zero prefix bleed.
    assert_one_byte_parity_and_zero_bleed(&engine, bytes, &static_policy);
    assert_one_byte_parity_and_zero_bleed(&engine, bytes, &hmac_policy);

    // Explicit 2-chunk cuts immediately around the closing quote byte.
    let quote_pos = bytes
        .iter()
        .rposition(|&b| b == b'"')
        .expect("closing quote");
    let expected_hmac = engine.scrub_slice_with_policy(bytes, &hmac_policy);
    for cut in quote_pos.saturating_sub(2)..=(quote_pos + 4).min(bytes.len() - 1) {
        let (f, out) = run_stream_with_policy(&engine, bytes, &[cut, bytes.len()], &hmac_policy);
        assert_eq!(f, findings, "2-chunk cut {cut} finding mismatch");
        assert_eq!(out, expected_hmac, "2-chunk cut {cut} output mismatch");
    }

    // Also cover single-line PEM suppression ending on `"` right before `",zz...`.
    let dashes = "-".repeat(5);
    let pem_input = format!(r#"{{"ua":"private_key={dashes}BEGIN ",zz{custom_tail}}}"#);
    let pem_bytes = pem_input.as_bytes();
    let pem_findings = engine.scan_slice(pem_bytes);
    assert_eq!(pem_findings.len(), 2);
    assert_eq!(pem_findings[0].rule, RuleKind::ContextualField);
    assert_eq!(pem_findings[1].rule, RuleKind::Custom(0));
    assert_one_byte_parity_and_zero_bleed(&engine, pem_bytes, &static_policy);
    assert_one_byte_parity_and_zero_bleed(&engine, pem_bytes, &hmac_policy);
}

#[test]
fn bounded_suppression_prevents_log_blanking_and_preserves_subsequent_jsonl_records() {
    let engine = Engine::strict_ruleset();
    let policy = RedactionPolicy::static_mask(b"[REDACTED]").expect("mask");
    let dashes = "-".repeat(5);

    // Build 128 KiB of ordinary log lines.
    let ordinary_line = "{\"event\":\"ok\",\"seq\":12345,\"msg\":\"ordinary_log_line\"}\n";
    let mut tail_128k = String::with_capacity(128 * 1024 + 128);
    while tail_128k.len() < 128 * 1024 {
        tail_128k.push_str(ordinary_line);
    }

    // 1. Injected marker inside a quoted access-log field + 128 KiB of lines:
    //    incomplete armor line -> single-line -> only rest of quoted field redacted!
    let access_log =
        format!("192.0.2.1 - \"Mozilla/5.0 private_key={dashes}BEGIN \" 200\n{tail_128k}");
    let out_access = engine.scrub_slice_with_policy(access_log.as_bytes(), &policy);
    let expected_access =
        format!("192.0.2.1 - \"Mozilla/5.0 private_key=[REDACTED]\" 200\n{tail_128k}");
    assert_eq!(out_access, expected_access.as_bytes());
    assert_one_byte_parity_and_zero_bleed(&engine, access_log.as_bytes(), &policy);

    // 2. Injected marker inside a JSON string + 128 KiB of JSONL lines:
    //    only rest of JSON string redacted, record still parses as valid JSON, all later lines survive!
    let jsonl_attack =
        format!("{{\"ua\":\"Mozilla private_key={dashes}BEGIN \",\"status\":200}}\n{tail_128k}");
    let out_jsonl = engine.scrub_slice_with_policy(jsonl_attack.as_bytes(), &policy);
    let first_line_end = out_jsonl.iter().position(|&b| b == b'\n').expect("nl");
    assert!(is_valid_json(&out_jsonl[..first_line_end]));
    let expected_jsonl =
        format!("{{\"ua\":\"Mozilla private_key=[REDACTED]\",\"status\":200}}\n{tail_128k}");
    assert_eq!(out_jsonl, expected_jsonl.as_bytes());
    assert_one_byte_parity_and_zero_bleed(&engine, jsonl_attack.as_bytes(), &policy);

    // 3. Complete BEGIN armor line at end of unquoted line + 128 KiB of ordinary lines (no END trailer):
    //    suppression is strictly capped at MAX_PEM_SUPPRESSION_BYTES (64 KiB) and later lines survive!
    let pk = ["PRIVATE", "KEY"].join(" ");
    let full_armor_attack = format!("msg=hi private_key={dashes}BEGIN {pk}{dashes}\n{tail_128k}");
    let findings_cap = engine.scan_slice(full_armor_attack.as_bytes());
    assert_eq!(findings_cap.len(), 1);
    assert_eq!(
        (findings_cap[0].byte_range.end - findings_cap[0].byte_range.start) as usize,
        MAX_PEM_SUPPRESSION_BYTES
    );
    let out_cap = engine.scrub_slice_with_policy(full_armor_attack.as_bytes(), &policy);
    assert!(out_cap.ends_with(ordinary_line.as_bytes()));
    let (stream_f_cap, stream_out_cap) = run_stream_with_policy(
        &engine,
        full_armor_attack.as_bytes(),
        &[17, 1, 513],
        &policy,
    );
    assert_eq!(stream_f_cap, findings_cap);
    assert_eq!(stream_out_cap, out_cap);

    // 4. Truncated JSON record (missing closing quote) AND record truncated right after backslash `\`
    //    followed by `\n` and a valid JSON record -> second record survives intact across 1-byte splits!
    let secret_trunc = synth_opaque_secret(16, 201);
    let second_rec = r#"{"user":"alice","ok":true}"#;
    for trunc_line in [
        format!("{{\"password\":\"{secret_trunc}\n{second_rec}\n"),
        format!("{{\"password\":\"{secret_trunc}\\\n{second_rec}\n"),
    ] {
        let out_trunc = engine.scrub_slice_with_policy(trunc_line.as_bytes(), &policy);
        let expected = format!("{{\"password\":\"[REDACTED]\n{second_rec}\n");
        assert_eq!(String::from_utf8(out_trunc).expect("utf8"), expected);
        assert_one_byte_parity_and_zero_bleed(&engine, trunc_line.as_bytes(), &policy);
    }
}

#[test]
fn contextual_nearmiss_128k_counter_linearity() {
    let engine = Engine::strict_ruleset();
    let unit = b"{\"password\":\"\",\"secret\":\"null\",\"api_key\":\"placeholder\",\"authorization\":\"\"} ";
    let make = |n: usize| -> Vec<u8> {
        let reps = n / unit.len();
        let mut v = Vec::with_capacity(reps * unit.len());
        for _ in 0..reps {
            v.extend_from_slice(unit);
        }
        v
    };
    let b64 = make(64 * 1024);
    let b128 = make(128 * 1024);
    let (f64, m64) = engine.scan_slice_with_metrics(&b64);
    let (f128, m128) = engine.scan_slice_with_metrics(&b128);
    assert!(f64.is_empty() && f128.is_empty());

    let hit_ratio = m128.prefilter_hits as f64 / m64.prefilter_hits.max(1) as f64;
    assert!(
        hit_ratio <= 2.05,
        "contextual prefilter_hits ratio {hit_ratio:.4} > 2.05"
    );
    let trans_ratio = m128.dfa_transitions as f64 / m64.dfa_transitions.max(1) as f64;
    assert!(
        trans_ratio <= 2.05,
        "contextual dfa_transitions ratio {trans_ratio:.4} > 2.05"
    );
}

#[test]
fn quoted_strings_ending_with_sensitive_key_and_separator_preserve_valid_json_and_parity() {
    let strict = Engine::strict_ruleset();
    let mut cfg_with_token = ContextConfig::default();
    cfg_with_token.keys.push(b"token".to_vec());
    let engine = Engine::builder()
        .with_context_config(cfg_with_token)
        .build()
        .expect("build with token key");

    let policies = [
        RedactionPolicy::static_mask(b"[REDACTED]").expect("mask"),
        RedactionPolicy::rule_tagged(),
        synth_hmac_policy(88),
    ];
    let static_policy = &policies[0];
    let rule_tagged_policy = &policies[1];

    // 1. Compact & spaced JSON strings ending in sensitive key + separator (and bare auth schemes)
    //    must remain valid JSON with zero findings and zero over-redaction of surrounding syntax.
    let pad64 = " ".repeat(64);
    let pad96 = " ".repeat(96);
    let harmless_json_cases: Vec<String> = vec![
        r#"{"label":"Password:"}"#.to_string(),
        r#"{"label": "Password:"}"#.to_string(),
        r#"{"label":"Password:","ok":true}"#.to_string(),
        r#"{"label": "Password:", "ok": true}"#.to_string(),
        r#"{"label":"Password:" }"#.to_string(),
        r#"{"msg":"token = "}"#.to_string(),
        r#"{"msg": "token = "}"#.to_string(),
        r#"{"msg":"token= "}"#.to_string(),
        r#"{"msg": "token= ", "ok": true}"#.to_string(),
        r#"{"msg":"token="}"#.to_string(),
        r#"{"msg":"api_key: "}"#.to_string(),
        r#"{"msg": "api_key: "}"#.to_string(),
        r#"{"msg":"api_key: ","ok":true}"#.to_string(),
        r#"{"msg": "api_key: ", "ok": true}"#.to_string(),
        r#""api_key:""#.to_string(),
        r#""Password:""#.to_string(),
        r#"{"msg":"Authorization:"}"#.to_string(),
        r#"{"msg":"Authorization: "}"#.to_string(),
        r#"{"msg":"Authorization: Bearer "}"#.to_string(),
        r#"{"msg": "Authorization: Bearer "}"#.to_string(),
        r#"{"msg":"Authorization: Bearer ","ok":true}"#.to_string(),
        r#"{"msg": "Authorization: Bearer ", "ok": true}"#.to_string(),
        r#"{"msg":"Authorization: Bearer"}"#.to_string(),
        r#"{"msg":"Authorization: Basic "}"#.to_string(),
        r#"{"msg":"Authorization: Token "}"#.to_string(),
        r#"{"msg":"Authorization: Digest "}"#.to_string(),
        r#"{"msg":"authorization: bearer "}"#.to_string(),
        r#"{"msg":"Authorization=Bearer "}"#.to_string(),
        r#"{"msg":"Proxy-Authorization: Bearer "}"#.to_string(),
        r#"{"msg":"Enter password:"}"#.to_string(),
        r#"{"msg":"Please provide api_key: "}"#.to_string(),
        r#"{"msg":"Missing header Authorization: Bearer "}"#.to_string(),
        r#"["Password:", "token = ", "api_key: ", "Authorization: Bearer "]"#.to_string(),
        r#"{"Password:": "label_value", "api_key: ": "other"}"#.to_string(),
        r#"{"a":{"label":"Password:"}}"#.to_string(),
        r#"{"a":{"label":"Password:"},"b":1}"#.to_string(),
        r#"[{"label":"Password:"}]"#.to_string(),
        r#"["Password:", 123, true, null]"#.to_string(),
        r#"{"Password:": 42, "api_key: ": ""}"#.to_string(),
        r#"{"Password:": {"nested": true}, "api_key: ": ["a"]}"#.to_string(),
        "{\n  \"label\": \"Password:\",\n  \"ok\": true\n}".to_string(),
        format!(
            r#"["Password:", {}]"#,
            (0..20)
                .map(|i| format!(r#""item_{i}""#))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        r#"{"msg":"'Password:'"}"#.to_string(),
        r#"{"msg":"Password: '"}"#.to_string(),
        r#"{"msg":"'api_key: '","ok":true}"#.to_string(),
        r#"{"url":"https://example.test/api?api_key="}"#.to_string(),
        format!(r#"{{"msg":"api_key:{pad64}","ok":true}}"#),
        format!(r#"{{"msg":"api_key:{pad96}","ok":true}}"#),
        format!(r#"{{"msg":"Authorization:{pad64}","ok":true}}"#),
        format!(r#"{{"msg":"Authorization:{pad96}","ok":true}}"#),
        format!(r#"{{"msg":"Authorization:{pad96}Bearer ","ok":true}}"#),
    ];

    for case in &harmless_json_cases {
        let bytes = case.as_bytes();
        assert!(
            is_valid_json(bytes),
            "test fixture must be valid JSON: {case}"
        );

        for eng in [&strict, &engine] {
            let findings = eng.scan_slice(bytes);
            assert!(
                findings.is_empty(),
                "unexpected over-redaction findings {findings:?} for {case}"
            );
            for policy in &policies {
                let scrubbed = eng.scrub_slice_with_policy(bytes, policy);
                assert!(
                    is_valid_json(&scrubbed),
                    "scrubbed output broke JSON for {case}: {}",
                    String::from_utf8_lossy(&scrubbed)
                );
                assert_eq!(
                    scrubbed, bytes,
                    "surrounding JSON syntax was modified for {case}"
                );
                assert_one_byte_parity_and_zero_bleed(eng, bytes, policy);

                let (f_multi, out_multi) =
                    run_stream_with_policy(eng, bytes, &[2, 3, 5, 7], policy);
                assert_eq!(f_multi, findings);
                assert_eq!(out_multi, scrubbed);
            }
            // Exhaustive 2-chunk cuts on the HMAC policy for compact cases.
            if bytes.len() <= 96 {
                let hmac = &policies[2];
                for cut in 1..bytes.len() {
                    let (f, out) = run_stream_with_policy(eng, bytes, &[cut, bytes.len()], hmac);
                    assert!(f.is_empty(), "cut {cut} false finding on {case}");
                    assert_eq!(out, bytes, "cut {cut} output mismatch on {case}");
                }
            }
        }
    }

    // 2. Non-JSON quoted log strings and empty raw auth scheme headers remain intact.
    let harmless_plain_cases = [
        r#"msg="Enter password:" user="alice""#,
        r#"msg='Enter password:' user='alice'"#,
        "Authorization: Bearer \r\nHost: example.com\r\n",
        "Authorization: Basic\nHost: example.com\n",
    ];
    for case in &harmless_plain_cases {
        let bytes = case.as_bytes();
        assert!(
            engine.scan_slice(bytes).is_empty(),
            "unexpected finding for {case:?}"
        );
        for policy in &policies {
            assert_eq!(engine.scrub_slice_with_policy(bytes, policy), bytes);
            assert_one_byte_parity_and_zero_bleed(&engine, bytes, policy);
        }
    }

    // 3. Real secrets inside quoted strings (including alongside harmless labels) MUST redact cleanly
    //    with valid JSON and 100% slice == stream parity across all policies.
    let secret = synth_opaque_secret(16, 801);
    let gh = synth_crc32_token(*b"ghp_", 802);
    let pw = "password";
    let sec = "secret";
    let ak = "api_key";
    let auth = "Authorization";
    let mask = "[REDACTED]";

    let json_secret_cases: Vec<(String, String)> = vec![
        (
            format!(r#"{{"label":"Password:","{pw}":"{secret}"}}"#),
            format!(r#"{{"label":"Password:","{pw}":"{mask}"}}"#),
        ),
        (
            format!(r#"{{"label": "Password:", "{pw}": "{secret}"}}"#),
            format!(r#"{{"label": "Password:", "{pw}": "{mask}"}}"#),
        ),
        (
            format!(r#"{{"msg":"{ak}: ","{sec}":"{secret}"}}"#),
            format!(r#"{{"msg":"{ak}: ","{sec}":"{mask}"}}"#),
        ),
        (
            format!(r#"{{"msg":"{auth}: Bearer ","{auth}":"Bearer {secret}"}}"#),
            format!(r#"{{"msg":"{auth}: Bearer ","{auth}":"{mask}"}}"#),
        ),
        (
            format!(r#"{{"msg":"{pw}={secret}","ok":true}}"#),
            format!(r#"{{"msg":"{pw}={mask}","ok":true}}"#),
        ),
        (
            format!(r#"{{"msg": "{ak}: {secret}", "ok": true}}"#),
            format!(r#"{{"msg": "{ak}: {mask}", "ok": true}}"#),
        ),
        (
            format!(r#"{{"msg": "token={secret}", "ok": true}}"#),
            format!(r#"{{"msg": "token={mask}", "ok": true}}"#),
        ),
        (
            format!(r#"{{"msg": "{pw}: '{secret}'", "ok": true}}"#),
            format!(r#"{{"msg": "{pw}: '{mask}'", "ok": true}}"#),
        ),
        (
            format!(r#"{{"msg": "{pw}=\"{secret}\"", "ok": true}}"#),
            format!(r#"{{"msg": "{pw}={mask}", "ok": true}}"#),
        ),
    ];

    for (input, expected_static) in &json_secret_cases {
        let bytes = input.as_bytes();
        let findings = engine.scan_slice(bytes);
        assert_eq!(findings.len(), 1, "expected 1 finding for {input}");

        let scrubbed_static = engine.scrub_slice_with_policy(bytes, static_policy);
        assert!(
            is_valid_json(&scrubbed_static),
            "scrubbed secret JSON must remain valid: {}",
            String::from_utf8_lossy(&scrubbed_static)
        );
        assert_eq!(
            String::from_utf8(scrubbed_static).expect("utf8"),
            *expected_static
        );

        for policy in &policies {
            let scrubbed = engine.scrub_slice_with_policy(bytes, policy);
            assert!(is_valid_json(&scrubbed));
            assert!(
                !scrubbed.windows(8).any(|w| w == &secret.as_bytes()[..8]),
                "secret leaked for {input}"
            );
            assert_one_byte_parity_and_zero_bleed(&engine, bytes, policy);
            for cut in 1..bytes.len() {
                let (f, out) = run_stream_with_policy(&engine, bytes, &[cut, bytes.len()], policy);
                assert_eq!(f, findings, "cut {cut} findings mismatch on {input}");
                assert_eq!(out, scrubbed, "cut {cut} output mismatch on {input}");
            }
        }
    }

    // Promoted built-in token inside an embedded quoted KV still promotes cleanly.
    let promoted_in_json = format!(r#"{{"msg":"api_key: {gh}","ok":true}}"#);
    let promoted_out =
        engine.scrub_slice_with_policy(promoted_in_json.as_bytes(), rule_tagged_policy);
    assert!(is_valid_json(&promoted_out));
    assert_eq!(
        String::from_utf8(promoted_out).expect("utf8"),
        r#"{"msg":"api_key: [REDACTED:GithubCrc32Token]","ok":true}"#
    );
    for policy in &policies {
        assert_one_byte_parity_and_zero_bleed(&engine, promoted_in_json.as_bytes(), policy);
    }

    // Real quoted KV, nested-quote values, short auth tokens, and long-whitespace KV/auth values.
    let pad80 = " ".repeat(80);
    let non_json_secret_cases: Vec<(String, String)> = vec![
        (
            format!(r#"{pw}="{secret}" next=ok"#),
            format!(r#"{pw}="{mask}" next=ok"#),
        ),
        (
            format!(r#"{pw}: "{secret}" next=ok"#),
            format!(r#"{pw}: "{mask}" next=ok"#),
        ),
        (
            format!(r#"{pw}='{secret}' next=ok"#),
            format!(r#"{pw}='{mask}' next=ok"#),
        ),
        (
            format!(r#"{pw}:"'{secret}'" next=ok"#),
            format!(r#"{pw}:"{mask}" next=ok"#),
        ),
        (
            format!(r#"{pw}:'"{secret}"' next=ok"#),
            format!(r#"{pw}:'{mask}' next=ok"#),
        ),
        (
            format!("{auth}: Bearer {secret}\r\nHost: example.com\r\n"),
            format!("{auth}: {mask}\r\nHost: example.com\r\n"),
        ),
        (
            format!("{auth}: Bearer \"{secret}\"\r\nHost: example.com\r\n"),
            format!("{auth}: {mask}\r\nHost: example.com\r\n"),
        ),
        (
            format!("{auth}: BasicAuth{secret}\r\n"),
            format!("{auth}: {mask}\r\n"),
        ),
        (format!("{auth}: B\n"), format!("{auth}: {mask}\n")),
        (format!("{auth}: Be"), format!("{auth}: {mask}")),
        (
            format!(r#"{pw}:{pad80}"{secret}" ok=1"#),
            format!(r#"{pw}:{pad80}"{mask}" ok=1"#),
        ),
        (
            format!("{auth}:{pad80}Bearer {secret}\n"),
            format!("{auth}:{pad80}{mask}\n"),
        ),
    ];

    for (input, expected_static) in &non_json_secret_cases {
        let bytes = input.as_bytes();
        let findings = engine.scan_slice(bytes);
        assert_eq!(findings.len(), 1, "expected 1 finding for {input:?}");
        let scrubbed_static = engine.scrub_slice_with_policy(bytes, static_policy);
        assert_eq!(
            String::from_utf8(scrubbed_static).expect("utf8"),
            *expected_static
        );
        for policy in &policies {
            assert_one_byte_parity_and_zero_bleed(&engine, bytes, policy);
        }
    }

    // 4. Custom prefix starting with `"` immediately after a closing quote (both short and
    //    > MAX_SEPARATOR_WS whitespace) preserves exact slice == stream parity.
    //    Non-JSON `,zz<tail>}` fails closed as ContextualField (redacted with zero leak), while
    //    valid JSON `,"zz<tail>":1` resolves the closing quote and rescans `"` as Custom(0).
    let custom_engine = Engine::builder()
        .with_context_config(ContextConfig::default())
        .add_custom_rule(CustomRuleSpec {
            name: "QuotedAfterClose".to_string(),
            prefixes: vec![b"\",zz".to_vec()],
            pattern: r##"",zz[a-z]{8}"##.to_string(),
            max_len: 16,
            boundary: BoundaryMode::None,
        })
        .expect("custom")
        .build()
        .expect("build");
    let custom_tail: String = (0..8)
        .map(|i| (b'a' + ((i * 5 + 1) % 26) as u8) as char)
        .collect();
    for sample in [
        format!(r#"{{"msg":"{ak}: ",zz{custom_tail}}}"#),
        format!(r#"{{"msg":"{ak}:{pad80}",zz{custom_tail}}}"#),
    ] {
        let bytes = sample.as_bytes();
        let findings = custom_engine.scan_slice(bytes);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, RuleKind::ContextualField);
        for policy in &policies {
            assert_one_byte_parity_and_zero_bleed(&custom_engine, bytes, policy);
        }
    }

    let valid_json_custom_engine = Engine::builder()
        .with_context_config(ContextConfig::default())
        .add_custom_rule(CustomRuleSpec {
            name: "QuotedJsonKeyAfterClose".to_string(),
            prefixes: vec![b"\",\"zz".to_vec()],
            pattern: r##"","zz[a-z]{8}""##.to_string(),
            max_len: 20,
            boundary: BoundaryMode::None,
        })
        .expect("custom")
        .build()
        .expect("build");
    for sample in [
        format!(r#"{{"msg":"{ak}: ","zz{custom_tail}":1}}"#),
        format!(r#"{{"msg":"{ak}:{pad80}","zz{custom_tail}":1}}"#),
    ] {
        let bytes = sample.as_bytes();
        assert!(is_valid_json(bytes));
        let findings = valid_json_custom_engine.scan_slice(bytes);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, RuleKind::Custom(0));
        for policy in &policies {
            assert_one_byte_parity_and_zero_bleed(&valid_json_custom_engine, bytes, policy);
        }
    }
}

#[test]
fn quoted_values_starting_with_follower_bytes_must_redact() {
    let engine = Engine::strict_ruleset();
    let policies = [
        RedactionPolicy::static_mask(b"[REDACTED]").expect("mask"),
        RedactionPolicy::rule_tagged(),
        synth_hmac_policy(91),
    ];
    let static_policy = &policies[0];
    let secret = synth_opaque_secret(20, 901);
    let pw = "password";
    let db_pw = "db_password";
    let db_pw_upper = "DB_PASSWORD";
    let cli_sec = "client_secret";
    let xak = "x-api-key";
    let auth = "Authorization";
    let mask = "[REDACTED]";
    let pad80 = " ".repeat(80);

    // 1. All 8 follower bytes (`SP`, `HT`, `VT`, `FF`, `,`, `:`, `]`, `}`) across both quote
    //    types, `=`/`:` separators, HTTP headers, Authorization (bare and Bearer), YAML,
    //    embedded single-quoted JSON strings, and >= 64-byte separator whitespace streaming.
    let follower_bytes: [&str; 8] = [" ", "\t", "\x0b", "\x0c", ",", ":", "]", "}"];

    for first in follower_bytes {
        let cases: Vec<(String, String)> = vec![
            (
                format!(r#"{pw}="{first}{secret}" next=ok"#),
                format!(r#"{pw}="{mask}" next=ok"#),
            ),
            (
                format!(r#"{pw}: "{first}{secret}""#),
                format!(r#"{pw}: "{mask}""#),
            ),
            (
                format!(r#"{pw}='{first}{secret}' next=ok"#),
                format!(r#"{pw}='{mask}' next=ok"#),
            ),
            (
                format!(r#"{pw}='{first}{secret}'"#),
                format!(r#"{pw}='{mask}'"#),
            ),
            (
                format!("{db_pw}=\"{first}{secret}\"\n"),
                format!("{db_pw}=\"{mask}\"\n"),
            ),
            (
                format!("{db_pw_upper}=\"{first}{secret}\"\n"),
                format!("{db_pw_upper}=\"{mask}\"\n"),
            ),
            (
                format!(r#"{cli_sec}="{first}{secret}""#),
                format!(r#"{cli_sec}="{mask}""#),
            ),
            (
                format!("{xak}: \"{first}{secret}\"\r\n"),
                format!("{xak}: \"{mask}\"\r\n"),
            ),
            (
                format!("{auth}: \"{first}Bearer {secret}\"\r\n"),
                format!("{auth}: {mask}\r\n"),
            ),
            (
                format!("{auth}: Bearer \"{first}{secret}\"\r\n"),
                format!("{auth}: {mask}\r\n"),
            ),
            (
                format!(r#"{pw}:{pad80}"{first}{secret}" ok=1"#),
                format!(r#"{pw}:{pad80}"{mask}" ok=1"#),
            ),
            (
                format!("{auth}:{pad80}Bearer \"{first}{secret}\"\r\n"),
                format!("{auth}:{pad80}{mask}\r\n"),
            ),
        ];

        for (input, expected_static) in &cases {
            let bytes = input.as_bytes();
            let findings = engine.scan_slice(bytes);
            assert_eq!(findings.len(), 1, "expected 1 finding for {input:?}");
            let out_static = engine.scrub_slice_with_policy(bytes, static_policy);
            assert_eq!(
                String::from_utf8(out_static).expect("utf8"),
                *expected_static,
                "static output mismatch for {input:?}"
            );

            for policy in &policies {
                let scrubbed = engine.scrub_slice_with_policy(bytes, policy);
                assert!(
                    !scrubbed.windows(8).any(|w| w == &secret.as_bytes()[..8]),
                    "secret leaked for {input:?}"
                );
                assert_one_byte_parity_and_zero_bleed(&engine, bytes, policy);
                if bytes.len() <= 80 {
                    for cut in 1..bytes.len() {
                        let (f, out) =
                            run_stream_with_policy(&engine, bytes, &[cut, bytes.len()], policy);
                        assert_eq!(f, findings, "cut {cut} findings mismatch on {input:?}");
                        assert_eq!(out, scrubbed, "cut {cut} output mismatch on {input:?}");
                    }
                } else {
                    // Exhaustive cuts around the quote and first content byte for long-ws cases.
                    let q_pos = bytes.iter().position(|&b| b == b'"').expect("open quote");
                    for cut in q_pos.saturating_sub(2)..=(q_pos + 6).min(bytes.len() - 1) {
                        let (f, out) =
                            run_stream_with_policy(&engine, bytes, &[cut, bytes.len()], policy);
                        assert_eq!(f, findings, "long-ws cut {cut} findings mismatch");
                        assert_eq!(out, scrubbed, "long-ws cut {cut} output mismatch");
                    }
                }
            }
        }

        // Single-quoted secret starting with a follower byte embedded inside a JSON string
        // (skip raw control chars `\t`/`\x0b`/`\x0c` that are disallowed unescaped in RFC 8259).
        if first.as_bytes()[0] >= 0x20 {
            let embedded = format!(r#"{{"msg":"{pw}='{first}{secret}'"}}"#);
            let expected_embedded = format!(r#"{{"msg":"{pw}='{mask}'"}}"#);
            let bytes = embedded.as_bytes();
            let findings = engine.scan_slice(bytes);
            assert_eq!(findings.len(), 1, "expected 1 finding for {embedded:?}");
            let out_static = engine.scrub_slice_with_policy(bytes, static_policy);
            assert!(
                is_valid_json(&out_static),
                "embedded single-quoted follower secret broke JSON: {}",
                String::from_utf8_lossy(&out_static)
            );
            assert_eq!(
                String::from_utf8(out_static).expect("utf8"),
                expected_embedded
            );
            for policy in &policies {
                let scrubbed = engine.scrub_slice_with_policy(bytes, policy);
                assert!(is_valid_json(&scrubbed));
                assert!(!scrubbed.windows(8).any(|w| w == &secret.as_bytes()[..8]));
                assert_one_byte_parity_and_zero_bleed(&engine, bytes, policy);
                for cut in 1..bytes.len() {
                    let (f, out) =
                        run_stream_with_policy(&engine, bytes, &[cut, bytes.len()], policy);
                    assert_eq!(f, findings);
                    assert_eq!(out, scrubbed);
                }
            }
        }
    }

    // 2. Adversarial structural, mixed-quote, single-byte, whitespace-only, unterminated,
    //    and > MAX_QUOTE_PROBE_BYTES / > MAX_FINDING_BYTES secrets MUST all fail closed.
    let long_secret_350: String = (0..350)
        .map(|i| (b'a' + ((i * 11 + 3) % 26) as u8) as char)
        .collect();
    let long_secret_1200: String = (0..1200)
        .map(|i| (b'a' + ((i * 7 + 5) % 26) as u8) as char)
        .collect();
    let adversarial_cases: Vec<(String, String)> = vec![
        (
            format!(r#"{pw}="' {secret}'" next=ok"#),
            format!(r#"{pw}="{mask}" next=ok"#),
        ),
        (
            format!(r#"{pw}="' {secret}" next=ok"#),
            format!(r#"{pw}="{mask}" next=ok"#),
        ),
        (
            format!(r#"{pw}='",{secret}"' next=ok"#),
            format!(r#"{pw}='{mask}' next=ok"#),
        ),
        (
            format!(r#"{pw}='"}}{secret}"' next=ok"#),
            format!(r#"{pw}='{mask}' next=ok"#),
        ),
        (
            format!(r#"{pw}="}}}}{secret}" next=ok"#),
            format!(r#"{pw}="{mask}" next=ok"#),
        ),
        (
            format!(r#"{pw}="}},{secret}" next=ok"#),
            format!(r#"{pw}="{mask}" next=ok"#),
        ),
        (
            format!(r#"{pw}=" ,{secret}" next=ok"#),
            format!(r#"{pw}="{mask}" next=ok"#),
        ),
        (
            format!(r#"{pw}=" }}{secret}" next=ok"#),
            format!(r#"{pw}="{mask}" next=ok"#),
        ),
        (
            format!(r#"{pw}=",[1,2,3]" next=ok"#),
            format!(r#"{pw}="{mask}" next=ok"#),
        ),
        (
            format!(r#"{pw}=",{{\"a\":1}}" next=ok"#),
            format!(r#"{pw}="{mask}" next=ok"#),
        ),
        (
            format!(r#"{pw}=",123456" next=ok"#),
            format!(r#"{pw}="{mask}" next=ok"#),
        ),
        (
            format!(r#"{pw}=",123,456" next=ok"#),
            format!(r#"{pw}="{mask}" next=ok"#),
        ),
        (
            format!(r#"{pw}=":true" next=ok"#),
            format!(r#"{pw}="{mask}" next=ok"#),
        ),
        (
            format!(r#"{pw}="}}" next=ok"#),
            format!(r#"{pw}="{mask}" next=ok"#),
        ),
        (
            format!(r#"{pw}="," next=ok"#),
            format!(r#"{pw}="{mask}" next=ok"#),
        ),
        (
            format!(r#"{pw}="," user="alice""#),
            format!(r#"{pw}="{mask}" user="alice""#),
        ),
        (
            format!(r#"{pw}=":" user="alice""#),
            format!(r#"{pw}="{mask}" user="alice""#),
        ),
        (
            format!(r#"{pw}="]" next=ok"#),
            format!(r#"{pw}="{mask}" next=ok"#),
        ),
        (
            format!(r#"{pw}="   " next=ok"#),
            format!(r#"{pw}="{mask}" next=ok"#),
        ),
        (
            format!("{pw}=\" {secret}\nnext=ok\n"),
            format!("{pw}=\"{mask}\nnext=ok\n"),
        ),
        (
            format!(r#"{pw}=" {long_secret_350}" next=ok"#),
            format!(r#"{pw}="{mask}" next=ok"#),
        ),
        (
            format!(r#"{pw}=" {long_secret_1200}" next=ok"#),
            format!(r#"{pw}="{mask}" next=ok"#),
        ),
    ];

    for (input, expected_static) in &adversarial_cases {
        let bytes = input.as_bytes();
        let findings = engine.scan_slice(bytes);
        assert_eq!(findings.len(), 1, "expected 1 finding for {input:?}");
        let out_static = engine.scrub_slice_with_policy(bytes, static_policy);
        assert_eq!(
            String::from_utf8(out_static).expect("utf8"),
            *expected_static,
            "adversarial mismatch for {input:?}"
        );
        for policy in &policies {
            if bytes.len() <= 128 {
                assert_one_byte_parity_and_zero_bleed(&engine, bytes, policy);
            } else {
                let expected = engine.scrub_slice_with_policy(bytes, policy);
                let (sf, so) = run_stream_with_policy(&engine, bytes, &[1, 7, 19, 64, 300], policy);
                assert_eq!(sf, findings);
                assert_eq!(so, expected);
            }
        }
    }

    // 3. Full 98-first-byte x 144-form (14,112-input) sweep covering every printable ASCII
    //    byte (0x20..=0x7E) plus HT, VT, FF: zero leaks except when `first == quote`
    //    (empty quoted literal `""` / `''`), with 1-byte and quote-cut streaming parity.
    let mut first_bytes: Vec<u8> = (0x20u8..=0x7E).collect();
    first_bytes.extend_from_slice(&[b'\t', 0x0B, 0x0C]);
    assert_eq!(first_bytes.len(), 98);

    let key_prefixes = [
        ("password", ""),
        ("api_key", ""),
        ("secret", ""),
        ("x-api-key", ""),
        ("Authorization", ""),
        ("Authorization", "Bearer "),
    ];
    let seps = ["=", ":", ": ", "=\t"];
    let quotes = *b"\"'";
    let suffixes = [" next=ok", "\n", ""];

    let mut total_inputs = 0usize;
    let mut expected_self_quote_skips = 0usize;
    let mut buf = Vec::with_capacity(96);

    for &fb in &first_bytes {
        for &(key, scheme_prefix) in &key_prefixes {
            for &sep in &seps {
                for &q in &quotes {
                    for &suffix in &suffixes {
                        total_inputs += 1;
                        buf.clear();
                        buf.extend_from_slice(key.as_bytes());
                        buf.extend_from_slice(sep.as_bytes());
                        buf.extend_from_slice(scheme_prefix.as_bytes());
                        let q_pos = buf.len();
                        buf.push(q);
                        buf.push(fb);
                        buf.extend_from_slice(secret.as_bytes());
                        buf.push(q);
                        buf.extend_from_slice(suffix.as_bytes());

                        let out = engine.scrub_slice(&buf, b"[REDACTED]");
                        let leaked = out.windows(secret.len()).any(|w| w == secret.as_bytes());

                        if fb == q && !key.eq_ignore_ascii_case("authorization") {
                            // Empty quoted value `""` / `''` followed by bare text.
                            if leaked {
                                expected_self_quote_skips += 1;
                            }
                            continue;
                        }

                        assert!(
                            !leaked,
                            "secret leaked in sweep (fb=0x{fb:02x}, key={key}, scheme={scheme_prefix:?}, sep={sep:?}, q={}, suffix={suffix:?}): {:?}",
                            q as char,
                            String::from_utf8_lossy(&buf)
                        );

                        // Verify streaming parity across quote-boundary cuts for all 8 follower bytes
                        // and mixed-quote bytes, plus sampled 1-byte stream checks.
                        if is_quote_close_follower_byte(fb) || fb == b'"' || fb == b'\'' {
                            let expected_f = engine.scan_slice(&buf);
                            let (f_cut, out_cut) = run_stream_with_policy(
                                &engine,
                                &buf,
                                &[q_pos + 1, buf.len()],
                                static_policy,
                            );
                            assert_eq!(f_cut, expected_f);
                            assert_eq!(out_cut, out);

                            let (f_1b, out_1b) =
                                run_stream_with_policy(&engine, &buf, &[1], static_policy);
                            assert_eq!(f_1b, expected_f);
                            assert_eq!(out_1b, out);
                        }
                    }
                }
            }
        }
    }

    assert_eq!(total_inputs, 14_112);
    assert_eq!(expected_self_quote_skips, 96);
}

fn is_quote_close_follower_byte(b: u8) -> bool {
    matches!(
        b,
        b',' | b'}' | b']' | b':' | b' ' | b'\t' | 0x0B | 0x0C | b'\r' | b'\n'
    )
}

#[test]
fn glued_non_delimiter_and_unterminated_fragment_shapes_fail_closed() {
    let engine = Engine::strict_ruleset();
    let policies = [
        RedactionPolicy::static_mask(b"[REDACTED]").expect("mask"),
        RedactionPolicy::rule_tagged(),
        synth_hmac_policy(97),
    ];
    let static_policy = &policies[0];
    let secret = synth_opaque_secret(20, 951);
    let secret_250: String = (0..250)
        .map(|i| (b'a' + ((i * 13 + 7) % 26) as u8) as char)
        .collect();
    let secret_260: String = (0..260)
        .map(|i| (b'a' + ((i * 17 + 3) % 26) as u8) as char)
        .collect();
    let digits_12: String = (0..12)
        .map(|i| (b'0' + ((i * 7 + 1) % 10) as u8) as char)
        .collect();
    let pw = "password";
    let db_pw_upper = "DB_PASSWORD";
    let ak = "api_key";
    let sec = "secret";
    let auth = "Authorization";
    let mask = "[REDACTED]";
    let pad80 = " ".repeat(80);

    // 1. Whitespace-led values whose closing quote is glued to a non-delimiter, plus controls.
    let glued_cases: Vec<(String, String, &str)> = vec![
        (
            format!(r#"{ak}=" {secret} ".strip()"#),
            format!(r#"{ak}="{mask}".strip()"#),
            &secret,
        ),
        (
            format!(r#"db.connect(user="bob", {pw}=" {secret} ".strip())"#),
            format!(r#"db.connect(user="bob", {pw}="{mask}".strip())"#),
            &secret,
        ),
        (
            format!(r#"{pw}=' {secret} '.trim()"#),
            format!(r#"{pw}='{mask}'.trim()"#),
            &secret,
        ),
        (
            format!(r#"{sec}=" {secret} "+suffix"#),
            format!(r#"{sec}="{mask}"+suffix"#),
            &secret,
        ),
        (
            format!(r#"export {db_pw_upper}=" {secret}="&& ./run"#),
            format!(r#"export {db_pw_upper}="{mask}"&& ./run"#),
            &secret,
        ),
        (
            format!(r#"{pw}=" {secret}:"x"#),
            format!(r#"{pw}="{mask}"x"#),
            &secret,
        ),
        (
            format!(r#"{pw}:{pad80}" {secret}="x"#),
            format!(r#"{pw}:{pad80}"{mask}"x"#),
            &secret,
        ),
        (
            format!(r#"{pw}=" {secret_250}="x"#),
            format!(r#"{pw}="{mask}"x"#),
            &secret_250,
        ),
        (
            format!(r#"{pw}="{secret} ".strip()"#),
            format!(r#"{pw}="{mask}".strip()"#),
            &secret,
        ),
        (
            format!(r#"{pw}=" {secret_260}="x"#),
            format!(r#"{pw}="{mask}"x"#),
            &secret_260,
        ),
        (
            format!(r#"{pw}="   ".strip()"#),
            format!(r#"{pw}="{mask}".strip()"#),
            "   ",
        ),
        (
            format!(r#"{auth}: Bearer " {secret} ".strip()"#),
            format!(r#"{auth}: {mask}"#),
            &secret,
        ),
        (
            format!(r#"{{"msg":"{pw}=' {secret} '.trim()"}}"#),
            format!(r#"{{"msg":"{pw}='{mask}'.trim()"}}"#),
            &secret,
        ),
    ];

    // 2. Unterminated JSON-like fragments containing ordinary bytes before CR/LF/EOF, plus control.
    let unterminated_cases: Vec<(String, String, &str)> = vec![
        (
            format!(r#"{pw}=",{secret}}}"#),
            format!(r#"{pw}="{mask}"#),
            &secret,
        ),
        (
            format!("{pw}=\",{secret}]\n"),
            format!("{pw}=\"{mask}\n"),
            &secret,
        ),
        (
            format!("{pw}=\",{digits_12}\n"),
            format!("{pw}=\"{mask}\n"),
            &digits_12,
        ),
        (
            format!(r#"{pw}=":{digits_12}}}"#),
            format!(r#"{pw}="{mask}"#),
            &digits_12,
        ),
        (
            format!(r#"{pw}="}},{secret}}}"#),
            format!(r#"{pw}="{mask}"#),
            &secret,
        ),
        (
            format!(r#"{pw}=" ,{secret}}}"#),
            format!(r#"{pw}="{mask}"#),
            &secret,
        ),
        (
            format!(r#"{pw}="}} {secret}"#),
            format!(r#"{pw}="{mask}"#),
            &secret,
        ),
        (
            format!(r#"{pw}=",{digits_12}]"#),
            format!(r#"{pw}="{mask}"#),
            &digits_12,
        ),
        (
            format!("{pw}=\":{digits_12}\n"),
            format!("{pw}=\"{mask}\n"),
            &digits_12,
        ),
        (
            format!(r#"{pw}="}},{digits_12}]"#),
            format!(r#"{pw}="{mask}"#),
            &digits_12,
        ),
        (
            format!("{pw}=\",{digits_12},\n"),
            format!("{pw}=\"{mask}\n"),
            &digits_12,
        ),
        (
            format!("{pw}=\",[{digits_12}]\n"),
            format!("{pw}=\"{mask}\n"),
            &digits_12,
        ),
        (
            format!("{auth}: Bearer \",[{digits_12},\n"),
            format!("{auth}: {mask}\n"),
            &digits_12,
        ),
    ];

    for (input, expected_static, needle) in glued_cases.iter().chain(unterminated_cases.iter()) {
        let bytes = input.as_bytes();
        let findings = engine.scan_slice(bytes);
        assert_eq!(findings.len(), 1, "expected 1 finding for {input:?}");
        let out_static = engine.scrub_slice_with_policy(bytes, static_policy);
        assert_eq!(
            String::from_utf8(out_static).expect("utf8"),
            *expected_static,
            "static output mismatch for {input:?}"
        );

        let check_slice = &needle.as_bytes()[..needle.len().min(8)];
        for policy in &policies {
            let scrubbed = engine.scrub_slice_with_policy(bytes, policy);
            if check_slice.len() >= 8 {
                assert!(
                    !scrubbed
                        .windows(check_slice.len())
                        .any(|w| w == check_slice),
                    "secret leaked for {input:?}"
                );
            }
            assert_one_byte_parity_and_zero_bleed(&engine, bytes, policy);
            if bytes.len() <= 96 {
                for cut in 1..bytes.len() {
                    let (f, out) =
                        run_stream_with_policy(&engine, bytes, &[cut, bytes.len()], policy);
                    assert_eq!(f, findings, "cut {cut} findings mismatch on {input:?}");
                    assert_eq!(out, scrubbed, "cut {cut} output mismatch on {input:?}");
                }
            } else {
                // Exhaustive cuts around opening quote and tail boundary for long cases.
                let q_pos = bytes
                    .iter()
                    .position(|&b| b == b'"' || b == b'\'')
                    .expect("quote");
                for cut in (q_pos.saturating_sub(2)..=(q_pos + 6).min(bytes.len() - 1))
                    .chain(bytes.len().saturating_sub(8)..bytes.len())
                {
                    let (f, out) =
                        run_stream_with_policy(&engine, bytes, &[cut, bytes.len()], policy);
                    assert_eq!(f, findings, "long cut {cut} findings mismatch");
                    assert_eq!(out, scrubbed, "long cut {cut} output mismatch");
                }
            }
        }
    }

    // 3. Deterministic seeded fuzz over glued non-delimiters after closing quotes AND
    //    unterminated JSON-like fragments: 0 leaks and 100% slice == stream parity.
    let ws_firsts: [u8; 4] = [b' ', b'\t', 0x0B, 0x0C];
    let last_bytes: &[u8] = b" \t\x0b\x0c=:,([{aZ9";
    let glued_ops: &[u8] = b".+&|#/>!?@*~-_aZ0";
    let base62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let forms: [(&str, &str, &str); 6] = [
        ("password", "=", ""),
        ("api_key", ": ", ""),
        ("x-api-key", ": ", ""),
        ("Authorization", ": ", ""),
        ("Authorization", ": ", "Bearer "),
        ("password", &format!(":{pad80}"), ""),
    ];

    let mut rng: u64 = 0x5EED_CAFE_1234_5679;
    let mut next_u64 = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let mut buf = Vec::with_capacity(192);
    let mut tok = Vec::with_capacity(24);

    // 3a. 4,096 glued-non-delimiter trials (plain KV, headers, Auth/Bearer, >=64B ws, JSON-embedded `'...'`).
    for trial in 0..4096usize {
        tok.clear();
        for _ in 0..14 {
            tok.push(base62[(next_u64() as usize) % base62.len()]);
        }
        let fb = ws_firsts[(next_u64() as usize) % ws_firsts.len()];
        let lb = last_bytes[(next_u64() as usize) % last_bytes.len()];
        let op = glued_ops[(next_u64() as usize) % glued_ops.len()];
        let embedded_json = trial % 6 == 5 && fb == b' ' && lb >= 0x20;

        buf.clear();
        let q: u8;
        let q_pos: usize;
        if embedded_json {
            q = b'\'';
            buf.extend_from_slice(b"{\"msg\":\"");
            buf.extend_from_slice(pw.as_bytes());
            buf.push(b'=');
            q_pos = buf.len();
            buf.push(q);
            buf.push(fb);
            buf.extend_from_slice(&tok);
            buf.push(lb);
            buf.push(q);
            buf.push(op);
            buf.extend_from_slice(b"tail\"}");
        } else {
            let (key, sep, scheme) = forms[trial % forms.len()];
            q = if (next_u64() & 1) == 0 { b'"' } else { b'\'' };
            buf.extend_from_slice(key.as_bytes());
            buf.extend_from_slice(sep.as_bytes());
            buf.extend_from_slice(scheme.as_bytes());
            q_pos = buf.len();
            buf.push(q);
            buf.push(fb);
            buf.extend_from_slice(&tok);
            buf.push(lb);
            buf.push(q);
            buf.push(op);
            buf.extend_from_slice(b"tail");
            if (next_u64() & 1) == 0 {
                buf.extend_from_slice(b"\r\n");
            }
        }

        let out = engine.scrub_slice(&buf, b"[REDACTED]");
        assert!(
            !out.windows(tok.len()).any(|w| w == tok.as_slice()),
            "glued fuzz trial {trial} leaked: {:?}",
            String::from_utf8_lossy(&buf)
        );

        let expected_f = engine.scan_slice(&buf);
        let (f_cut, out_cut) =
            run_stream_with_policy(&engine, &buf, &[q_pos + 1, buf.len()], static_policy);
        assert_eq!(f_cut, expected_f);
        assert_eq!(out_cut, out);
        if trial % 32 == 0 {
            let (f_1b, out_1b) = run_stream_with_policy(&engine, &buf, &[1], static_policy);
            assert_eq!(f_1b, expected_f);
            assert_eq!(out_1b, out);
        }
    }

    // 3b. 2,048 unterminated JSON-like fragment trials.
    let frag_prefixes: [&[u8]; 8] = [b",", b":", b"},", b" ,", b" :", b",[", b":[", b"},["];
    let frag_tails: [&[u8]; 6] = [b"}", b"]\n", b"\n", b"]", b",\n", b""];
    for trial in 0..2048usize {
        tok.clear();
        let all_digits = (trial & 1) == 0;
        for _ in 0..12 {
            if all_digits {
                tok.push(b'0' + ((next_u64() as u8) % 10));
            } else {
                tok.push(base62[(next_u64() as usize) % base62.len()]);
            }
        }
        let (key, sep, scheme) = forms[trial % forms.len()];
        let q = if (next_u64() & 1) == 0 { b'"' } else { b'\'' };
        let fpre = frag_prefixes[(next_u64() as usize) % frag_prefixes.len()];
        let ftail = frag_tails[(next_u64() as usize) % frag_tails.len()];

        buf.clear();
        buf.extend_from_slice(key.as_bytes());
        buf.extend_from_slice(sep.as_bytes());
        buf.extend_from_slice(scheme.as_bytes());
        let q_pos = buf.len();
        buf.push(q);
        buf.extend_from_slice(fpre);
        buf.extend_from_slice(&tok);
        buf.extend_from_slice(ftail);

        let out = engine.scrub_slice(&buf, b"[REDACTED]");
        assert!(
            !out.windows(tok.len()).any(|w| w == tok.as_slice()),
            "unterminated fuzz trial {trial} leaked: {:?}",
            String::from_utf8_lossy(&buf)
        );
        let expected_f = engine.scan_slice(&buf);
        let (f_cut, out_cut) =
            run_stream_with_policy(&engine, &buf, &[q_pos + 1, buf.len()], static_policy);
        assert_eq!(f_cut, expected_f);
        assert_eq!(out_cut, out);
        if trial % 16 == 0 {
            let (f_1b, out_1b) = run_stream_with_policy(&engine, &buf, &[1], static_policy);
            assert_eq!(f_1b, expected_f);
            assert_eq!(out_1b, out);
        }
    }
}

#[test]
fn residual_logfmt_glued_and_unterminated_json_keyword_tails_fail_closed() {
    let engine = Engine::strict_ruleset();
    let policies = [
        RedactionPolicy::static_mask(b"[REDACTED]").expect("mask"),
        RedactionPolicy::rule_tagged(),
        synth_hmac_policy(103),
    ];
    let static_policy = &policies[0];

    let secret = format!("s{}", synth_opaque_secret(16, 1001));
    let secret_short_ident = format!("k{}", synth_opaque_secret(11, 1005));
    let digits_12: String = (0..12)
        .map(|i| (b'0' + ((i * 7 + 3) % 10) as u8) as char)
        .collect();
    let pw = ["pass", "word"].concat();
    let pw_title = ["Pass", "word"].concat();
    let ak = ["api", "_key"].concat();
    let sec = ["sec", "ret"].concat();
    let auth = "Authorization";
    let mask = "[REDACTED]";
    let pad80 = " ".repeat(80);

    // 1. All 12 non-residual Class (a) logfmt-glued shapes fail closed across all 3 policies
    //    with 1-byte zero-bleed parity and exhaustive 2-chunk cuts.
    let class_a_cases: Vec<(String, String, &str)> = vec![
        (
            format!(r#"{pw}=" {secret} tag="v1""#),
            format!(r#"{pw}="{mask}"v1""#),
            &secret,
        ),
        (
            format!(r#"{pw}=" env={secret} tag="v1" next=ok"#),
            format!(r#"{pw}="{mask}"v1" next=ok"#),
            &secret,
        ),
        (
            format!(r#"{ak}=" {secret}="v1""#),
            format!(r#"{ak}="{mask}"v1""#),
            &secret,
        ),
        (
            format!(r#"{sec}=" {secret} tag="""#),
            format!(r#"{sec}="{mask}"""#),
            &secret,
        ),
        (
            format!(r#"{pw}=" {secret} tag:"v1""#),
            format!(r#"{pw}="{mask}"v1""#),
            &secret,
        ),
        (
            format!(r#"{pw}=' {secret} tag='v1'"#),
            format!(r#"{pw}='{mask}'v1'"#),
            &secret,
        ),
        (
            format!("{auth}: Bearer \" {secret} tag=\"v1\"\n"),
            format!("{auth}: {mask}\n"),
            &secret,
        ),
        (
            format!(r#"{pw}:{pad80}" {secret} tag="v1""#),
            format!(r#"{pw}:{pad80}"{mask}"v1""#),
            &secret,
        ),
        (
            format!(r#"{{"msg":"{pw}=' {secret} tag='v1'"}}"#),
            format!(r#"{{"msg":"{pw}='{mask}'v1'"}}"#),
            &secret,
        ),
        (
            format!(r#"msg="ok" {pw}=" {secret} tag="v1""#),
            format!(r#"msg="ok" {pw}="{mask}"v1""#),
            &secret,
        ),
        (
            format!(r#"note=don't users' len=12" {pw}=' {secret} tag='v1'"#),
            format!(r#"note=don't users' len=12" {pw}='{mask}'v1'"#),
            &secret,
        ),
        (
            format!(r#"err="truncated; {pw}=" {secret} tag="v1""#),
            format!(r#"err="truncated; {pw}="{mask}"v1""#),
            &secret,
        ),
    ];
    assert_eq!(class_a_cases.len(), 12);

    // 2. All 24 non-residual Class (b) unterminated JSON-keyword & gate-first shapes fail closed.
    let class_b_cases: Vec<(String, String, &str)> = vec![
        (
            format!(r#"{pw}=",{digits_12},true]"#),
            format!(r#"{pw}="{mask}"#),
            &digits_12,
        ),
        (
            format!("{pw}=\",{digits_12},false]\n"),
            format!("{pw}=\"{mask}\n"),
            &digits_12,
        ),
        (
            format!(r#"{pw}=",{digits_12},null]"#),
            format!(r#"{pw}="{mask}"#),
            &digits_12,
        ),
        (
            format!("{pw}=\",{digits_12},true,\n"),
            format!("{pw}=\"{mask}\n"),
            &digits_12,
        ),
        (
            format!(r#"{pw}=":{digits_12},true]"#),
            format!(r#"{pw}="{mask}"#),
            &digits_12,
        ),
        (
            format!(r#"{pw}=",true,{digits_12}]"#),
            format!(r#"{pw}="{mask}"#),
            &digits_12,
        ),
        (
            format!("{pw}=\",true,{digits_12},\n"),
            format!("{pw}=\"{mask}\n"),
            &digits_12,
        ),
        (
            format!(r#"{pw}=", [{digits_12},true]"#),
            format!(r#"{pw}="{mask}"#),
            &digits_12,
        ),
        (
            format!(r#"{pw}=":true}}"#),
            format!(r#"{pw}="{mask}"#),
            "true",
        ),
        (
            format!("{pw}=\",true,\n"),
            format!("{pw}=\"{mask}\n"),
            "true",
        ),
        (
            format!("{pw}=\":true,\n"),
            format!("{pw}=\"{mask}\n"),
            "true",
        ),
        (
            format!("{pw}=\",{digits_12},true,[\n"),
            format!("{pw}=\"{mask}\n"),
            &digits_12,
        ),
        (
            format!("{auth}: Bearer \",{digits_12},true]\n"),
            format!("{auth}: {mask}\n"),
            &digits_12,
        ),
        (
            format!(r#"{pw}:{pad80}",{digits_12},true]"#),
            format!(r#"{pw}:{pad80}"{mask}"#),
            &digits_12,
        ),
        (
            format!(r#"{pw}=":[true]"#),
            format!(r#"{pw}="{mask}"#),
            "true",
        ),
        (
            format!(r#"{pw}="}},{digits_12},true]"#),
            format!(r#"{pw}="{mask}"#),
            &digits_12,
        ),
        (
            format!("{pw}=\",{digits_12},\"x\"\n"),
            format!("{pw}=\"{mask}\"x\"\n"),
            &digits_12,
        ),
        (
            format!("{{\"msg\":\"{pw}=',{digits_12},true,\n\"}}"),
            format!("{{\"msg\":\"{pw}='{mask}\n\"}}"),
            &digits_12,
        ),
        (
            format!("{{\"msg\":\"{pw}=',{digits_12},true]\n\"}}"),
            format!("{{\"msg\":\"{pw}='{mask}\n\"}}"),
            &digits_12,
        ),
        (
            format!("{auth}: Bearer \"\n"),
            format!("{auth}: {mask}\n"),
            "\"",
        ),
        (format!("{pw}=\" \n"), format!("{pw}=\"{mask}\n"), " "),
        (
            format!("err=\"truncated; {pw}=\",{digits_12},true,\n"),
            format!("err=\"truncated; {pw}=\"{mask}\n"),
            &digits_12,
        ),
        (
            format!(r#"err="truncated; {pw}=":[true]"#),
            format!(r#"err="truncated; {pw}="{mask}"#),
            "true",
        ),
        (
            format!(r#"err="truncated; {pw}=":{digits_12},true]"#),
            format!(r#"err="truncated; {pw}="{mask}"#),
            &digits_12,
        ),
    ];
    assert_eq!(class_b_cases.len(), 24);

    for (input, expected_static, needle) in class_a_cases.iter().chain(class_b_cases.iter()) {
        let bytes = input.as_bytes();
        let findings = engine.scan_slice(bytes);
        assert_eq!(findings.len(), 1, "expected 1 finding for {input:?}");
        let out_static = engine.scrub_slice_with_policy(bytes, static_policy);
        assert_eq!(
            String::from_utf8(out_static).expect("utf8"),
            *expected_static,
            "static output mismatch for {input:?}"
        );

        let check_slice = &needle.as_bytes()[..needle.len().min(8)];
        for policy in &policies {
            let scrubbed = engine.scrub_slice_with_policy(bytes, policy);
            if check_slice.len() >= 8 {
                assert!(
                    !scrubbed
                        .windows(check_slice.len())
                        .any(|w| w == check_slice),
                    "secret leaked for {input:?}"
                );
            }
            assert_one_byte_parity_and_zero_bleed(&engine, bytes, policy);
            for cut in 1..bytes.len() {
                let (f, out) = run_stream_with_policy(&engine, bytes, &[cut, bytes.len()], policy);
                assert_eq!(f, findings, "cut {cut} findings mismatch on {input:?}");
                assert_eq!(out, scrubbed, "cut {cut} output mismatch on {input:?}");
            }
        }
    }

    // 3. Harmless JSON/logfmt controls remain completely intact (0 findings on label controls,
    //    exact 1 finding on the >1024-byte suppressed JSON value followed by a harmless label).
    let harmless_zero_cases: Vec<(String, bool)> = vec![
        (format!(r#"["{pw_title}:", [123, true]]"#), true),
        (format!(r#"{{"{pw_title}:": true}}"#), true),
        (format!(r#"{{"{pw_title}:": {{"nested": 42}}}}"#), true),
        (format!(r#"{{"{pw_title}:": []}}"#), true),
        (
            format!(r#"msg="Enter {pw}:" user="alice" role="admin""#),
            false,
        ),
        (
            format!(r#"msg="Enter {pw}:" level=info user="alice""#),
            false,
        ),
    ];

    for (input, expect_json) in &harmless_zero_cases {
        let bytes = input.as_bytes();
        if *expect_json {
            assert!(is_valid_json(bytes), "fixture must be valid JSON: {input}");
        }
        let findings = engine.scan_slice(bytes);
        assert!(
            findings.is_empty(),
            "unexpected findings {findings:?} on harmless control {input:?}"
        );
        for policy in &policies {
            let scrubbed = engine.scrub_slice_with_policy(bytes, policy);
            assert_eq!(scrubbed, bytes, "harmless control modified: {input:?}");
            assert_one_byte_parity_and_zero_bleed(&engine, bytes, policy);
            for cut in 1..bytes.len() {
                let (f, out) = run_stream_with_policy(&engine, bytes, &[cut, bytes.len()], policy);
                assert!(f.is_empty(), "cut {cut} false finding on {input:?}");
                assert_eq!(out, bytes, "cut {cut} output mismatch on {input:?}");
            }
        }
    }

    // Over-redaction retained from v0.2.0 to preserve structural monotonicity (the v0.2.0
    // JSON lookahead rejects `[true, 123]` after a leading key-label element).
    let retained_over_redaction = format!(r#"["{pw_title}:", [true, 123]]"#);
    let retained_expected_static = format!(r#"["{pw_title}:"{mask}"#);
    let retained_bytes = retained_over_redaction.as_bytes();
    assert!(is_valid_json(retained_bytes));
    let retained_findings = engine.scan_slice(retained_bytes);
    assert_eq!(
        retained_findings.len(),
        1,
        "expected retained v0.2.0 over-redaction on {retained_over_redaction:?}"
    );
    assert_eq!(
        String::from_utf8(engine.scrub_slice_with_policy(retained_bytes, static_policy))
            .expect("utf8"),
        retained_expected_static
    );
    for policy in &policies {
        let expected_out = engine.scrub_slice_with_policy(retained_bytes, policy);
        assert_one_byte_parity_and_zero_bleed(&engine, retained_bytes, policy);
        let (f7, out7) = run_stream_with_policy(&engine, retained_bytes, &[7], policy);
        assert_eq!(f7, retained_findings);
        assert_eq!(out7, expected_out);
        for cut in 1..retained_bytes.len() {
            let (f, out) = run_stream_with_policy(
                &engine,
                retained_bytes,
                &[cut, retained_bytes.len()],
                policy,
            );
            assert_eq!(f, retained_findings);
            assert_eq!(out, expected_out);
        }
    }

    // >1024-byte suppressed JSON value followed by harmless `"label":"Password:"`.
    let long_val: String = (0..1100)
        .map(|i| (b'a' + ((i * 7 + 1) % 26) as u8) as char)
        .collect();
    let long_suppressed_json = format!(r#"{{"{pw}":"{long_val}","label":"{pw_title}:"}}"#);
    let long_expected_static = format!(r#"{{"{pw}":"{mask}","label":"{pw_title}:"}}"#);
    let long_bytes = long_suppressed_json.as_bytes();
    let long_findings = engine.scan_slice(long_bytes);
    assert_eq!(long_findings.len(), 1);
    let long_out_static = engine.scrub_slice_with_policy(long_bytes, static_policy);
    assert!(is_valid_json(&long_out_static));
    assert_eq!(
        String::from_utf8(long_out_static).expect("utf8"),
        long_expected_static
    );
    for policy in &policies {
        let scrubbed = engine.scrub_slice_with_policy(long_bytes, policy);
        assert!(is_valid_json(&scrubbed));
        assert_one_byte_parity_and_zero_bleed(&engine, long_bytes, policy);
        let tail_start = long_bytes.len().saturating_sub(32);
        for cut in tail_start..long_bytes.len() {
            let (f, out) =
                run_stream_with_policy(&engine, long_bytes, &[cut, long_bytes.len()], policy);
            assert_eq!(f, long_findings, "tail cut {cut} finding mismatch");
            assert_eq!(out, scrubbed, "tail cut {cut} output mismatch");
        }
    }

    // 4. Pinned documented-residual boundary cases: earlier unclosed same-type quote followed
    //    by a suffix accepted by the bounded continuation probes. Assert exact current output
    //    (tripwire so any future semantics change is deliberate) AND deterministic slice == stream
    //    parity across all 3 policies and exhaustive 2-chunk cuts.
    let pinned_residual_cases: Vec<String> = vec![
        format!(r#"err="truncated; {pw}=" {secret_short_ident}="v1""#),
        format!(r#"err="truncated; {pw}=" env={secret} tag="v1""#),
        format!(r#"err="truncated; {pw}=",{digits_12},true]"#),
        format!(r#"err="truncated; {pw}=":true}}"#),
    ];
    for input in &pinned_residual_cases {
        let bytes = input.as_bytes();
        let findings = engine.scan_slice(bytes);
        assert!(
            findings.is_empty(),
            "pinned documented-residual tripwire changed for {input:?}: {findings:?}"
        );
        for policy in &policies {
            let scrubbed = engine.scrub_slice_with_policy(bytes, policy);
            assert_eq!(
                scrubbed, bytes,
                "pinned documented-residual output changed for {input:?}"
            );
            assert_one_byte_parity_and_zero_bleed(&engine, bytes, policy);
            for cut in 1..bytes.len() {
                let (f, out) = run_stream_with_policy(&engine, bytes, &[cut, bytes.len()], policy);
                assert_eq!(f, findings, "residual cut {cut} findings mismatch");
                assert_eq!(out, scrubbed, "residual cut {cut} output mismatch");
            }
        }
    }
}

fn run_stream_cut_with_holdback_check(
    engine: &Engine,
    input: &[u8],
    cut: usize,
    policy: &RedactionPolicy,
) -> (Vec<dfa_secret_scrub::Finding>, Vec<u8>) {
    let split = cut.min(input.len());
    let mut scanner = engine.stream_scanner();
    let mut scan_findings = scanner.push_chunk(&input[..split]);
    scan_findings.extend(scanner.push_chunk(&input[split..]));
    assert!(scanner.metrics().peak_holdback_bytes <= STREAM_HOLDBACK_BYTES);
    scan_findings.extend(scanner.finish());

    let mut scrubber = engine.stream_scrubber_with_policy(Vec::<u8>::new(), policy.clone());
    scrubber.write_chunk(&input[..split]).expect("write c1");
    scrubber.write_chunk(&input[split..]).expect("write c2");
    assert!(scrubber.metrics().peak_holdback_bytes <= STREAM_HOLDBACK_BYTES);
    let (out, scrub_findings) = scrubber.finish().expect("finish");
    assert_eq!(scan_findings, scrub_findings);
    (scrub_findings, out)
}

#[test]
fn residual_logfmt_and_json_keyword_differential_fuzz_and_linearity() {
    let engine = Engine::strict_ruleset();
    let policies = [
        RedactionPolicy::static_mask(b"[REDACTED]").expect("mask"),
        RedactionPolicy::rule_tagged(),
        synth_hmac_policy(111),
    ];

    let default_keys = ContextConfig::default_sensitive_keys();
    let seps: [&[u8]; 4] = [b"=", b":", b": ", b"=\t"];
    let quotes: [u8; 2] = *b"\"'";
    let pad80 = vec![b' '; 80];
    let base62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let alpha_lower: &[u8] = b"abcdefghijklmnopqrstuvwxyz";

    let mut rng: u64 = 0xD1FF_F022_2027_0201;
    let mut next_u64 = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let mut buf = Vec::with_capacity(256);
    let mut tok = Vec::with_capacity(24);

    // Stratum 1a: 4,096 non-residual Class (a) logfmt-glued trials -> 0 leaks + exact slice == stream parity.
    for trial in 0..4096usize {
        tok.clear();
        tok.push(alpha_lower[(next_u64() as usize) % alpha_lower.len()]);
        for _ in 0..13 {
            tok.push(base62[(next_u64() as usize) % base62.len()]);
        }

        let ctx_kind = trial % 7;
        let q = if ctx_kind == 5 {
            b'\''
        } else {
            quotes[(next_u64() as usize) & 1]
        };
        let use_long_ws = (trial % 11) == 0 && ctx_kind != 5;
        let use_bearer = (trial % 9) == 0;

        buf.clear();
        match ctx_kind {
            0 => {}
            1 => {
                if q == b'"' {
                    buf.extend_from_slice(br#"msg="ok" "#);
                } else {
                    buf.extend_from_slice(b"msg='ok' ");
                }
            }
            2 => buf.extend_from_slice(br#"{"a":"b"} "#),
            3 => buf.extend_from_slice(b"note=don't users' "),
            4 => buf.extend_from_slice(br#"len=12" "#),
            5 => buf.extend_from_slice(br#"{"msg":""#),
            _ => {
                // Unbalanced earlier same-type quote crossed strictly with Layer-2A-distinguishable
                // bare non-logfmt token `<S> tag=<q>v1<q>`.
                buf.extend_from_slice(b"err=");
                buf.push(q);
                buf.extend_from_slice(b"trunc; ");
            }
        }

        if use_bearer {
            buf.extend_from_slice(b"Authorization");
        } else {
            let key = &default_keys[(next_u64() as usize) % default_keys.len()];
            buf.extend_from_slice(key);
        }

        if use_long_ws {
            buf.push(if (next_u64() & 1) == 0 { b':' } else { b'=' });
            buf.extend_from_slice(&pad80);
        } else if ctx_kind == 5 {
            buf.push(if (next_u64() & 1) == 0 { b'=' } else { b':' });
        } else {
            buf.extend_from_slice(seps[(next_u64() as usize) % seps.len()]);
        }

        if use_bearer {
            buf.extend_from_slice(b"Bearer ");
        }

        let q_pos = buf.len();
        buf.push(q);
        buf.push(b' ');

        let shape = if ctx_kind == 6 {
            0
        } else {
            (next_u64() as usize) % 5
        };
        match shape {
            0 => {
                buf.extend_from_slice(&tok);
                buf.extend_from_slice(b" tag=");
                buf.push(q);
                buf.extend_from_slice(b"v1");
                buf.push(q);
            }
            1 => {
                buf.extend_from_slice(b"env=");
                buf.extend_from_slice(&tok);
                buf.extend_from_slice(b" tag=");
                buf.push(q);
                buf.extend_from_slice(b"v1");
                buf.push(q);
                buf.extend_from_slice(b" next=ok");
            }
            2 => {
                buf.extend_from_slice(&tok);
                buf.push(b'=');
                buf.push(q);
                buf.extend_from_slice(b"v1");
                buf.push(q);
            }
            3 => {
                buf.extend_from_slice(&tok);
                buf.extend_from_slice(b" tag=");
                buf.push(q);
                buf.push(q);
            }
            _ => {
                buf.extend_from_slice(&tok);
                buf.extend_from_slice(b" tag:");
                buf.push(q);
                buf.extend_from_slice(b"v1");
                buf.push(q);
            }
        }

        if ctx_kind == 5 {
            buf.extend_from_slice(br#""}"#);
        } else if (next_u64() & 1) == 0 {
            buf.push(b'\n');
        }

        let policy = &policies[trial % policies.len()];
        let expected_f = engine.scan_slice(&buf);
        let expected_out = engine.scrub_slice_with_policy(&buf, policy);
        assert!(
            !expected_out.windows(tok.len()).any(|w| w == tok.as_slice()),
            "Stratum 1a Class (a) trial {trial} leaked (ctx={ctx_kind}, shape={shape}): {:?}",
            String::from_utf8_lossy(&buf)
        );
        let (f_cut, out_cut) = run_stream_cut_with_holdback_check(&engine, &buf, q_pos + 1, policy);
        assert_eq!(f_cut, expected_f, "Stratum 1a cut findings mismatch");
        assert_eq!(out_cut, expected_out, "Stratum 1a cut output mismatch");
        if trial % 64 == 0 {
            for p in &policies {
                assert_one_byte_parity_and_zero_bleed(&engine, &buf, p);
            }
        }
    }

    // Stratum 1b: 4,096 non-residual Class (b) unterminated JSON-keyword trials -> 0 leaks + parity.
    let keywords: [&[u8]; 3] = [b"true", b"false", b"null"];
    for trial in 0..4096usize {
        tok.clear();
        for _ in 0..12 {
            tok.push(b'0' + ((next_u64() as u8) % 10));
        }
        let kw = keywords[(next_u64() as usize) % keywords.len()];

        let ctx_kind = trial % 7;
        let q = if ctx_kind == 5 {
            b'\''
        } else {
            quotes[(next_u64() as usize) & 1]
        };
        let use_long_ws = (trial % 11) == 0 && ctx_kind != 5;
        let use_bearer = (trial % 9) == 0;

        buf.clear();
        match ctx_kind {
            0 => {}
            1 => {
                if q == b'"' {
                    buf.extend_from_slice(br#"msg="ok" "#);
                } else {
                    buf.extend_from_slice(b"msg='ok' ");
                }
            }
            2 => buf.extend_from_slice(br#"{"a":"b"} "#),
            3 => buf.extend_from_slice(b"note=don't users' "),
            4 => buf.extend_from_slice(br#"len=12" "#),
            5 => buf.extend_from_slice(br#"{"msg":""#),
            _ => {
                // Unbalanced earlier same-type quote crossed strictly with Layer-2B-distinguishable shapes.
                buf.extend_from_slice(b"err=");
                buf.push(q);
                buf.extend_from_slice(b"trunc; ");
            }
        }

        if use_bearer {
            buf.extend_from_slice(b"Authorization");
        } else {
            let key = &default_keys[(next_u64() as usize) % default_keys.len()];
            buf.extend_from_slice(key);
        }

        if use_long_ws {
            buf.push(if (next_u64() & 1) == 0 { b':' } else { b'=' });
            buf.extend_from_slice(&pad80);
        } else if ctx_kind == 5 {
            buf.push(if (next_u64() & 1) == 0 { b'=' } else { b':' });
        } else {
            buf.extend_from_slice(seps[(next_u64() as usize) % seps.len()]);
        }

        if use_bearer {
            buf.extend_from_slice(b"Bearer ");
        }

        let q_pos = buf.len();
        buf.push(q);

        // Shapes 0..=4 are Layer-2B-distinguishable even under an open same-type quote;
        // shapes 5..=8 are closed unconditionally by Layer 1 under non-residual contexts.
        let shape = if ctx_kind == 6 {
            (next_u64() as usize) % 5
        } else {
            (next_u64() as usize) % 9
        };
        match shape {
            0 => {
                buf.push(b',');
                buf.extend_from_slice(&tok);
                buf.push(b',');
                buf.extend_from_slice(kw);
                buf.extend_from_slice(b",\n");
            }
            1 => {
                buf.push(b',');
                buf.extend_from_slice(kw);
                buf.push(b',');
                buf.extend_from_slice(&tok);
                buf.extend_from_slice(b",\n");
            }
            2 => {
                buf.extend_from_slice(b":[");
                buf.extend_from_slice(&tok);
                buf.push(b',');
                buf.extend_from_slice(kw);
                buf.push(b']');
            }
            3 => {
                buf.extend_from_slice(b",[");
                buf.extend_from_slice(&tok);
                buf.push(b',');
                buf.extend_from_slice(kw);
                buf.push(b']');
            }
            4 => {
                buf.push(b':');
                buf.extend_from_slice(&tok);
                buf.push(b',');
                buf.extend_from_slice(kw);
                buf.push(b']');
            }
            5 => {
                buf.push(b',');
                buf.extend_from_slice(&tok);
                buf.push(b',');
                buf.extend_from_slice(kw);
                buf.push(b']');
            }
            6 => {
                buf.push(b',');
                buf.extend_from_slice(kw);
                buf.push(b',');
                buf.extend_from_slice(&tok);
                buf.push(b']');
            }
            7 => {
                buf.extend_from_slice(b"},");
                buf.extend_from_slice(&tok);
                buf.push(b',');
                buf.extend_from_slice(kw);
                buf.push(b']');
            }
            _ => {
                buf.push(b',');
                buf.extend_from_slice(&tok);
                buf.push(b',');
                buf.push(q);
                buf.push(b'x');
                buf.push(q);
                buf.push(b'\n');
            }
        }

        if ctx_kind == 5 {
            buf.extend_from_slice(br#""}"#);
        }

        let policy = &policies[trial % policies.len()];
        let expected_f = engine.scan_slice(&buf);
        let expected_out = engine.scrub_slice_with_policy(&buf, policy);
        assert!(
            !expected_out.windows(tok.len()).any(|w| w == tok.as_slice()),
            "Stratum 1b Class (b) trial {trial} leaked (ctx={ctx_kind}, shape={shape}): {:?}",
            String::from_utf8_lossy(&buf)
        );
        let (f_cut, out_cut) = run_stream_cut_with_holdback_check(&engine, &buf, q_pos + 1, policy);
        assert_eq!(f_cut, expected_f, "Stratum 1b cut findings mismatch");
        assert_eq!(out_cut, expected_out, "Stratum 1b cut output mismatch");
        if trial % 64 == 0 {
            for p in &policies {
                assert_one_byte_parity_and_zero_bleed(&engine, &buf, p);
            }
        }
    }

    // Stratum 2: 1,024 documented-residual parity fuzz trials (unbalanced earlier same-type quote
    // crossed with suffixes accepted by the bounded continuation probes): assert deterministic
    // scan_slice == StreamScanner and scrub_slice_with_policy == StreamScrubber parity across
    // all 3 policies, quote-boundary 2-chunk cuts, sampled 1-byte splits, and <= 2048 B holdback.
    for trial in 0..1024usize {
        tok.clear();
        tok.push(alpha_lower[(next_u64() as usize) % alpha_lower.len()]);
        for _ in 0..11 {
            tok.push(base62[(next_u64() as usize) % base62.len()]);
        }
        let mut digits = Vec::with_capacity(12);
        for _ in 0..12 {
            digits.push(b'0' + ((next_u64() as u8) % 10));
        }

        let q = quotes[(next_u64() as usize) & 1];
        let kw = keywords[(next_u64() as usize) % keywords.len()];
        let key = &default_keys[(next_u64() as usize) % default_keys.len()];

        buf.clear();
        buf.extend_from_slice(b"err=");
        buf.push(q);
        buf.extend_from_slice(b"trunc; ");
        buf.extend_from_slice(key);
        buf.extend_from_slice(seps[(next_u64() as usize) % seps.len()]);
        let q_pos = buf.len();
        buf.push(q);

        match trial % 4 {
            0 => {
                buf.push(b' ');
                buf.extend_from_slice(&tok);
                buf.push(b'=');
                buf.push(q);
                buf.extend_from_slice(b"v1");
                buf.push(q);
            }
            1 => {
                buf.extend_from_slice(b" env=");
                buf.extend_from_slice(&tok);
                buf.extend_from_slice(b" tag=");
                buf.push(q);
                buf.extend_from_slice(b"v1");
                buf.push(q);
            }
            2 => {
                buf.push(b',');
                buf.extend_from_slice(&digits);
                buf.push(b',');
                buf.extend_from_slice(kw);
                buf.push(b']');
            }
            _ => {
                buf.push(b':');
                buf.extend_from_slice(kw);
                buf.push(b'}');
            }
        }

        let expected_f = engine.scan_slice(&buf);
        for policy in &policies {
            let expected_out = engine.scrub_slice_with_policy(&buf, policy);
            let (f_cut, out_cut) =
                run_stream_cut_with_holdback_check(&engine, &buf, q_pos + 1, policy);
            assert_eq!(f_cut, expected_f, "Stratum 2 cut findings mismatch");
            assert_eq!(out_cut, expected_out, "Stratum 2 cut output mismatch");
        }
        if trial % 32 == 0 {
            for policy in &policies {
                assert_one_byte_parity_and_zero_bleed(&engine, &buf, policy);
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn mixed_contextual_builtin_custom_and_pem_streams_match_slice_across_full_splits(
        seed in any::<u32>(),
        splits in prop::collection::vec(prop_oneof![0usize..=1, 1usize..=64, 65usize..=2048, 2049usize..=65_536], 1..20)
            .prop_map(|mut v| { if v.iter().all(|&s| s == 0) { v[0] = 1; } v }),
    ) {
        let mut ctx = ContextConfig::default();
        ctx.keys.push(b"token".to_vec());
        let engine = Engine::builder()
            .with_context_config(ctx)
            .add_custom_rule(CustomRuleSpec {
                name: "AcmeTok".to_string(),
                prefixes: vec![b"acme_tok_".to_vec()],
                pattern: r"acme_tok_[A-Za-z0-9]{16,32}".to_string(),
                max_len: 48,
                boundary: BoundaryMode::Identifier,
            })
            .expect("custom")
            .build()
            .expect("build");

        let s1 = synth_opaque_secret(12, seed);
        let s2 = synth_opaque_secret(10, seed.wrapping_add(1));
        let s3 = synth_opaque_secret(18, seed.wrapping_add(2));
        let gh = synth_crc32_token(*b"ghp_", seed);
        let ec_label = ["EC", "PRIVATE", "KEY"].join(" ");
        let pem = synth_pem_block(&ec_label, 4, 48, "\n");
        let custom = format!("acme_tok_{}", synth_opaque_secret(20, seed.wrapping_add(3)));

        let corpus = format!(
            "{{{},{},{}}}\n{} {} {}?{}&ok=1\nAuthorization: Basic {}\n{}\n{}\n",
            synth_json_field("db_password", &s1),
            synth_json_field("client_secret", &s2),
            synth_json_field("token", &gh),
            synth_kv_pair("password", "=", &s1),
            synth_kv_pair("secret", "=", &s2),
            "https://example.test/p",
            synth_kv_pair("access_token", "=", &s3),
            s3,
            synth_kv_pair("private_key", "=", &pem),
            custom,
        );
        let bytes = corpus.as_bytes();
        let policy = synth_hmac_policy((seed & 0xFF) as u8);

        let expected_findings = engine.scan_slice(bytes);
        let expected_scrubbed = engine.scrub_slice_with_policy(bytes, &policy);
        let (f_rand, out_rand) = run_stream_with_policy(&engine, bytes, &splits, &policy);
        prop_assert_eq!(f_rand, expected_findings);
        prop_assert_eq!(out_rand, expected_scrubbed);

        assert_one_byte_parity_and_zero_bleed(&engine, bytes, &policy);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn residual_classes_match_slice_across_arbitrary_chunk_splits_and_all_policies(
        seed in any::<u32>(),
        splits in prop::collection::vec(
            prop_oneof![0usize..=1, 1usize..=64, 65usize..=2048, 2049usize..=65_536],
            1..20,
        )
        .prop_map(|mut v| {
            if v.iter().all(|&s| s == 0) {
                v[0] = 1;
            }
            v
        }),
    ) {
        let engine = Engine::strict_ruleset();
        let pw = ["pass", "word"].concat();
        let pw_title = ["Pass", "word"].concat();
        let ak = ["api", "_key"].concat();
        let auth = "Authorization";
        let pad80 = " ".repeat(80);

        let s_a1 = format!("a{}", synth_opaque_secret(15, seed));
        let s_a2 = format!("b{}", synth_opaque_secret(15, seed.wrapping_add(11)));
        let d_b1: String = (0..12)
            .map(|i| (b'0' + (((seed.wrapping_add(i * 7)) % 10) as u8)) as char)
            .collect();
        let d_b2: String = (0..12)
            .map(|i| (b'0' + (((seed.wrapping_add(i * 13 + 3)) % 10) as u8)) as char)
            .collect();

        let corpus = format!(
            concat!(
                "msg=\"Enter {pw}:\" level=info user=\"alice\"\n",
                "{pw}=\" {s_a1} tag=\"v1\"\n",
                "{ak}:{pad80}\" env={s_a2} tag=\"v1\" next=ok\n",
                "{{\"{pw_title}:\": {{\"nested\": 42}}}}\n",
                "{pw}=\",{d_b1},true]\n",
                "{auth}: Bearer \",{d_b2},false]\n",
                "[\"{pw_title}:\", [123, true]]\n",
            ),
            pw = pw,
            pw_title = pw_title,
            ak = ak,
            auth = auth,
            pad80 = pad80,
            s_a1 = s_a1,
            s_a2 = s_a2,
            d_b1 = d_b1,
            d_b2 = d_b2,
        );
        let bytes = corpus.as_bytes();

        let policies = [
            RedactionPolicy::static_mask(b"[REDACTED]").expect("mask"),
            RedactionPolicy::rule_tagged(),
            synth_hmac_policy((seed & 0xFF) as u8),
        ];

        let expected_findings = engine.scan_slice(bytes);
        for policy in &policies {
            let expected_scrubbed = engine.scrub_slice_with_policy(bytes, policy);

            // Assert all non-residual Class (a) and Class (b) secrets are absent from scrubbed output.
            for secret_needle in [&s_a1, &s_a2, &d_b1, &d_b2] {
                prop_assert!(
                    !expected_scrubbed
                        .windows(secret_needle.len())
                        .any(|w| w == secret_needle.as_bytes()),
                    "non-residual secret leaked: {}",
                    secret_needle
                );
            }

            // Assert harmless logfmt and JSON controls remain intact.
            let scrubbed_str = String::from_utf8(expected_scrubbed.clone()).expect("utf8");
            prop_assert!(
                scrubbed_str.contains("level=info user=\"alice\""),
                "harmless logfmt control altered"
            );
            prop_assert!(
                scrubbed_str.contains("{\"nested\": 42}"),
                "harmless nested JSON control altered"
            );
            prop_assert!(
                scrubbed_str.contains("[123, true]"),
                "harmless JSON array control altered"
            );

            let (f_rand, out_rand) = run_stream_with_policy(&engine, bytes, &splits, policy);
            prop_assert_eq!(f_rand, expected_findings.clone());
            prop_assert_eq!(out_rand, expected_scrubbed);

            assert_one_byte_parity_and_zero_bleed(&engine, bytes, policy);
        }
    }
}

#[test]
fn json_probe_monotonicity_tripwires_retain_v020_redactions() {
    let engine = Engine::strict_ruleset();
    let policies = [
        RedactionPolicy::static_mask(b"[REDACTED]").expect("mask"),
        RedactionPolicy::rule_tagged(),
        synth_hmac_policy(123),
    ];
    let static_policy = &policies[0];

    let pw = ["pass", "word"].concat();
    let ak = ["api", "_key"].concat();
    let sec = ["sec", "ret"].concat();
    let pw_title = ["Pass", "word"].concat();
    let mask = "[REDACTED]";
    let digits_12: String = (0..12)
        .map(|i| (b'0' + ((i * 7 + 5) % 10) as u8) as char)
        .collect();

    // Open-quote JSON continuation shapes that v0.2.0 redacted; structural monotonicity
    // guarantees every one remains redacted identically across slice, 1-byte, 7-byte,
    // exhaustive 2-chunk cuts, and all 3 redaction policies.
    let monotonicity_cases: Vec<(String, String)> = vec![
        (
            format!(r#"err="truncated; {pw}=",{digits_12},[]]"#),
            format!(r#"err="truncated; {pw}="{mask}"#),
        ),
        (
            format!(r#"err="truncated; {ak}=",{digits_12},{{}}]"#),
            format!(r#"err="truncated; {ak}="{mask}"#),
        ),
        (
            format!(r#"err="truncated; {sec}=",[[{digits_12},true]]]"#),
            format!(r#"err="truncated; {sec}="{mask}"#),
        ),
        (
            format!(r#"err="truncated; {pw}=",[true,{digits_12}]]"#),
            format!(r#"err="truncated; {pw}="{mask}"#),
        ),
        (
            format!(r#"err='truncated; {ak}=',[true,{digits_12}]]"#),
            format!(r#"err='truncated; {ak}='{mask}"#),
        ),
        (
            format!(r#"err="truncated; {sec}=",[null,{digits_12}]]"#),
            format!(r#"err="truncated; {sec}="{mask}"#),
        ),
        (
            format!(r#"err="truncated; {pw}=":[true],{digits_12},false]"#),
            format!(r#"err="truncated; {pw}="{mask}"#),
        ),
    ];

    for (input, expected_static) in &monotonicity_cases {
        let bytes = input.as_bytes();
        let findings = engine.scan_slice(bytes);
        assert_eq!(findings.len(), 1, "expected 1 finding for {input:?}");
        let out_static = engine.scrub_slice_with_policy(bytes, static_policy);
        assert_eq!(
            String::from_utf8(out_static).expect("utf8"),
            *expected_static,
            "static output mismatch for {input:?}"
        );

        for policy in &policies {
            let expected_out = engine.scrub_slice_with_policy(bytes, policy);
            assert!(
                !expected_out
                    .windows(digits_12.len())
                    .any(|w| w == digits_12.as_bytes()),
                "numeric payload leaked under monotonicity tripwire for {input:?}"
            );
            assert_one_byte_parity_and_zero_bleed(&engine, bytes, policy);
            let (f7, out7) = run_stream_with_policy(&engine, bytes, &[7], policy);
            assert_eq!(f7, findings, "7-byte findings mismatch for {input:?}");
            assert_eq!(out7, expected_out, "7-byte output mismatch for {input:?}");
            for cut in 1..bytes.len() {
                let (f, out) = run_stream_with_policy(&engine, bytes, &[cut, bytes.len()], policy);
                assert_eq!(f, findings, "cut {cut} findings mismatch for {input:?}");
                assert_eq!(out, expected_out, "cut {cut} output mismatch for {input:?}");
            }
        }
    }

    // Explicitly pin the v0.2.0 over-redaction retained by structural monotonicity.
    let retained = format!(r#"["{pw_title}:", [true, 123]]"#);
    let retained_bytes = retained.as_bytes();
    assert!(is_valid_json(retained_bytes));
    let retained_f = engine.scan_slice(retained_bytes);
    assert_eq!(retained_f.len(), 1);
    for policy in &policies {
        let expected_out = engine.scrub_slice_with_policy(retained_bytes, policy);
        assert_one_byte_parity_and_zero_bleed(&engine, retained_bytes, policy);
        let (f7, out7) = run_stream_with_policy(&engine, retained_bytes, &[7], policy);
        assert_eq!(f7, retained_f);
        assert_eq!(out7, expected_out);
    }
}
