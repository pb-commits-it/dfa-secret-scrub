//! Adversarial ReDoS near-miss repetition latency and scaling benchmarks.
//! Measures single-core O(n) latency across 128 KiB pathological corpora and a
//! 32 KiB -> 512 KiB linear scaling ladder.

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use dfa_secret_scrub::{BoundaryMode, CustomRuleSpec, Engine};

const B64U: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64U[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64U[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64U[((triple >> 6) & 0x3F) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64U[(triple & 0x3F) as usize] as char);
        }
    }
    out
}

fn repeat_to(unit: &[u8], target: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(target);
    while out.len() < target {
        let rem = target - out.len();
        out.extend_from_slice(&unit[..rem.min(unit.len())]);
    }
    out
}

fn build_jwt_nearmiss(size: usize) -> Vec<u8> {
    let hdr = b64url(br#"{"alg":"HS256","typ":"JWT"}"#);
    let unit = format!("\"{hdr}.payloadSegmentWithoutThird\" ");
    repeat_to(unit.as_bytes(), size)
}

fn build_prefix_quote_storm(size: usize) -> Vec<u8> {
    let gh = String::from_utf8(vec![b'g', b'h', b'p', b'_']).expect("ascii");
    let st =
        String::from_utf8(vec![b's', b'k', b'_', b'l', b'i', b'v', b'e', b'_']).expect("ascii");
    let sl = String::from_utf8(vec![b'x', b'o', b'x', b'b', b'-']).expect("ascii");
    let py =
        String::from_utf8(vec![b'p', b'y', b'p', b'i', b'-', b'A', b'g', b'E']).expect("ascii");
    let unit = format!("\"{gh}near\" \"{st}short\" \"{sl}1234-5678-short\" \"{py}broken\" ");
    repeat_to(unit.as_bytes(), size)
}

fn build_card_nearmiss(size: usize) -> Vec<u8> {
    // Synthesize a 16-digit card-shaped decoy at runtime with a deliberately invalid Luhn check digit.
    let mut digits = [4u8, 5, 3, 9, 1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for (idx, slot) in digits[6..15].iter_mut().enumerate() {
        *slot = ((idx as u8 + 1) * 3 + 2) % 10;
    }
    let mut sum = 0u32;
    for (idx_from_right, &d) in digits[..15].iter().rev().enumerate() {
        let mut val = u32::from(d);
        if idx_from_right % 2 == 0 {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
    }
    let valid_check = ((10 - (sum % 10)) % 10) as u8;
    digits[15] = (valid_check + 5) % 10;
    let raw: String = digits.iter().map(|d| (b'0' + d) as char).collect();
    let unit = format!(
        "\"{}-{}-{}-{}\" ",
        &raw[0..4],
        &raw[4..8],
        &raw[8..12],
        &raw[12..16]
    );
    repeat_to(unit.as_bytes(), size)
}

fn bench_redos(c: &mut Criterion) {
    let engine = Engine::default_ruleset();
    let strict_engine = Engine::strict_ruleset();
    let custom_engine = Engine::builder()
        .add_custom_rule(CustomRuleSpec {
            name: "AcmeNearMiss".to_string(),
            prefixes: vec![b"acme_tok_".to_vec()],
            pattern: r"acme_tok_[A-Za-z0-9]{24,48}".to_string(),
            max_len: 64,
            boundary: BoundaryMode::Identifier,
        })
        .expect("custom")
        .build()
        .expect("custom build");
    const SIZE_128K: usize = 128 * 1024;

    let jwt_128k = build_jwt_nearmiss(SIZE_128K);
    let prefix_128k = build_prefix_quote_storm(SIZE_128K);
    let card_128k = build_card_nearmiss(SIZE_128K);
    let twos_128k = vec![b'2'; SIZE_128K];
    let custom_nearmiss_128k = repeat_to(b"\"acme_tok_short1234\" ", SIZE_128K);
    let contextual_empty_128k = repeat_to(
        b"{\"password\":\"\",\"secret\":\"null\",\"api_key\":\"placeholder\",\"authorization\":\"\"} ",
        SIZE_128K,
    );

    let mut group = c.benchmark_group("redos_adversarial_128kib");
    group.throughput(Throughput::Bytes(SIZE_128K as u64));

    group.bench_function("digit_flood_twos_128k", |b| {
        b.iter(|| black_box(engine.scan_slice(black_box(&twos_128k))));
    });
    group.bench_function("jwt_nearmiss_quotes_128k", |b| {
        b.iter(|| black_box(engine.scan_slice(black_box(&jwt_128k))));
    });
    group.bench_function("prefix_quote_storm_128k", |b| {
        b.iter(|| black_box(engine.scan_slice(black_box(&prefix_128k))));
    });
    group.bench_function("card_luhn_nearmiss_128k", |b| {
        b.iter(|| black_box(engine.scan_slice(black_box(&card_128k))));
    });
    group.bench_function("custom_rule_nearmiss_128k", |b| {
        b.iter(|| black_box(custom_engine.scan_slice(black_box(&custom_nearmiss_128k))));
    });
    group.bench_function("contextual_empty_value_storm_128k", |b| {
        b.iter(|| black_box(strict_engine.scan_slice(black_box(&contextual_empty_128k))));
    });
    group.finish();

    let mut scale = c.benchmark_group("redos_scaling_ladder");
    for kib in [32usize, 64, 128, 256, 512] {
        let bytes = kib * 1024;
        let data = build_jwt_nearmiss(bytes);
        scale.throughput(Throughput::Bytes(bytes as u64));
        scale.bench_with_input(
            BenchmarkId::new("jwt_nearmiss", format!("{kib}k")),
            &data,
            |b, d| {
                b.iter(|| black_box(engine.scan_slice(black_box(d))));
            },
        );
        let ctx_data = repeat_to(
            b"{\"password\":\"\",\"secret\":\"null\",\"api_key\":\"placeholder\",\"authorization\":\"\"} ",
            bytes,
        );
        scale.bench_with_input(
            BenchmarkId::new("contextual_nearmiss", format!("{kib}k")),
            &ctx_data,
            |b, d| {
                b.iter(|| black_box(strict_engine.scan_slice(black_box(d))));
            },
        );
    }
    scale.finish();
}

criterion_group!(benches, bench_redos);
criterion_main!(benches);
