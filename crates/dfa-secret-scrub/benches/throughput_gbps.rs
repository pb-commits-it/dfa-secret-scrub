//! Single-core throughput benchmarks on realistic 1 MiB structured JSON/HTTP log streams.
//! All credential fixtures are synthesized in RAM at runtime.

use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};
use dfa_secret_scrub::{BoundaryMode, CustomRuleSpec, Engine, RedactionPolicy};

const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn synth_crc32_token(prefix: [u8; 4], seed: u32) -> String {
    let mut body = [b'0'; 30];
    let tag = b"SYNTHETICBENCH00";
    body[..tag.len()].copy_from_slice(tag);
    let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(17);
    for slot in &mut body[tag.len()..] {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *slot = BASE62[((x >> 16) % 62) as usize];
    }
    let mut crc = crc32_ieee(&body);
    let mut tail = [b'0'; 6];
    for slot in tail.iter_mut().rev() {
        *slot = BASE62[(crc % 62) as usize];
        crc /= 62;
    }
    let mut raw = Vec::with_capacity(40);
    raw.extend_from_slice(&prefix);
    raw.extend_from_slice(&body);
    raw.extend_from_slice(&tail);
    String::from_utf8(raw).expect("ascii")
}

fn build_json_http_log(target_bytes: usize, inject_secrets: bool) -> Vec<u8> {
    let tok_gh = synth_crc32_token(*b"ghp_", 1);
    let tok_npm = synth_crc32_token(*b"npm_", 2);
    let mut out = Vec::with_capacity(target_bytes + 512);
    let mut line_idx = 0usize;
    while out.len() < target_bytes {
        let status = match line_idx % 5 {
            0 => 200,
            1 => 201,
            2 => 204,
            3 => 304,
            _ => 404,
        };
        let lat_ms = 3 + (line_idx % 85);
        let bytes = 412 + (line_idx % 1800);
        if inject_secrets && line_idx % 40 == 17 {
            let tok = if (line_idx / 40) % 2 == 0 {
                &tok_gh
            } else {
                &tok_npm
            };
            let line = format!(
                "{{\"ts\":\"2026-12-23T12:04:18.012Z\",\"level\":\"WARN\",\"method\":\"POST\",\
                 \"path\":\"/v1/hooks/deliver\",\"status\":{status},\"latency_ms\":{lat_ms}.4,\
                 \"bytes\":{bytes},\"req_id\":\"req_9f8a7c6b5d4e3f2a\",\"auth\":\"{tok}\",\
                 \"region\":\"us-east-1\"}}\n"
            );
            out.extend_from_slice(line.as_bytes());
        } else {
            let line = format!(
                "{{\"ts\":\"2026-12-23T12:04:18.012Z\",\"level\":\"INFO\",\"method\":\"GET\",\
                 \"path\":\"/v1/orders/checkout/status\",\"status\":{status},\"latency_ms\":{lat_ms}.2,\
                 \"bytes\":{bytes},\"req_id\":\"req_9f8a7c6b5d4e3f2a\",\"user_agent\":\"sdk-go/1.18.2\",\
                 \"region\":\"us-east-1\"}}\n"
            );
            out.extend_from_slice(line.as_bytes());
        }
        line_idx += 1;
    }
    out.truncate(target_bytes);
    out
}

fn bench_throughput(c: &mut Criterion) {
    const ONE_MIB: usize = 1024 * 1024;
    let engine = Engine::default_ruleset();
    let clean_log = build_json_http_log(ONE_MIB, false);
    let mixed_log = build_json_http_log(ONE_MIB, true);
    let mask = b"[REDACTED]";
    let hmac_key: Vec<u8> = (0u8..32)
        .map(|i| i.wrapping_mul(29).wrapping_add(7))
        .collect();
    let hmac_policy = RedactionPolicy::hmac_sha256(hmac_key).expect("32-byte key");
    let custom_engine = Engine::builder()
        .add_custom_rule(CustomRuleSpec {
            name: "AcmeServiceToken".to_string(),
            prefixes: vec![b"acme_tok_".to_vec()],
            pattern: r"acme_tok_[A-Za-z0-9]{24,48}".to_string(),
            max_len: 64,
            boundary: BoundaryMode::Identifier,
        })
        .expect("r0")
        .add_custom_rule(CustomRuleSpec {
            name: "CorpV2Key".to_string(),
            prefixes: vec![b"corp_v2_".to_vec()],
            pattern: r"corp_v2_[A-Za-z0-9_-]{16,40}".to_string(),
            max_len: 64,
            boundary: BoundaryMode::Base64Url,
        })
        .expect("r1")
        .add_custom_rule(CustomRuleSpec {
            name: "VaultLease".to_string(),
            prefixes: vec![b"vlt_sec_".to_vec()],
            pattern: r"vlt_sec_[A-Za-z0-9]{20,40}".to_string(),
            max_len: 64,
            boundary: BoundaryMode::Identifier,
        })
        .expect("r2")
        .add_custom_rule(CustomRuleSpec {
            name: "BuildCanary".to_string(),
            prefixes: vec![b"cnry_".to_vec()],
            pattern: r"cnry_[0-9a-f]{16,32}".to_string(),
            max_len: 48,
            boundary: BoundaryMode::Identifier,
        })
        .expect("r3")
        .build()
        .expect("custom ruleset");

    let strict_engine = Engine::strict_ruleset();
    let mut group = c.benchmark_group("throughput_1mib_json_http");
    group.throughput(Throughput::Bytes(ONE_MIB as u64));

    group.bench_function("scan_slice_clean", |b| {
        b.iter(|| black_box(engine.scan_slice(black_box(&clean_log))));
    });

    group.bench_function("scrub_slice_clean", |b| {
        b.iter(|| black_box(engine.scrub_slice(black_box(&clean_log), mask)));
    });

    group.bench_function("scan_slice_mixed_secrets", |b| {
        b.iter(|| black_box(engine.scan_slice(black_box(&mixed_log))));
    });

    group.bench_function("scrub_slice_mixed_secrets", |b| {
        b.iter(|| black_box(engine.scrub_slice(black_box(&mixed_log), mask)));
    });

    group.bench_function("scrub_slice_hmac_sha256_mixed", |b| {
        b.iter(|| black_box(engine.scrub_slice_with_policy(black_box(&mixed_log), &hmac_policy)));
    });

    group.bench_function("scrub_slice_custom_rules_mixed", |b| {
        b.iter(|| black_box(custom_engine.scrub_slice(black_box(&mixed_log), mask)));
    });

    group.bench_function("stream_scrubber_64k_chunks_clean", |b| {
        b.iter(|| {
            let mut scrubber = engine.stream_scrubber(Vec::with_capacity(ONE_MIB), mask);
            for chunk in clean_log.chunks(65_536) {
                scrubber.write_chunk(black_box(chunk)).expect("write");
            }
            black_box(scrubber.finish().expect("finish"))
        });
    });

    group.bench_function("stream_scrubber_64k_chunks_mixed", |b| {
        b.iter(|| {
            let mut scrubber = engine.stream_scrubber(Vec::with_capacity(ONE_MIB), mask);
            for chunk in mixed_log.chunks(65_536) {
                scrubber.write_chunk(black_box(chunk)).expect("write");
            }
            black_box(scrubber.finish().expect("finish"))
        });
    });

    group.bench_function("stream_scrubber_64k_contextual_json", |b| {
        b.iter(|| {
            let mut scrubber = strict_engine.stream_scrubber(Vec::with_capacity(ONE_MIB), mask);
            for chunk in mixed_log.chunks(65_536) {
                scrubber.write_chunk(black_box(chunk)).expect("write");
            }
            black_box(scrubber.finish().expect("finish"))
        });
    });

    group.finish();
}

criterion_group!(benches, bench_throughput);
criterion_main!(benches);
