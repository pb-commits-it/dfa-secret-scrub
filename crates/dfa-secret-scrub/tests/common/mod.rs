//! Runtime synthetic credential generators shared across integration tests.
//! All full valid test tokens and checksum-failing decoys are synthesized in RAM at runtime.

#![allow(dead_code)]

const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B64U: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn test_crc32_ieee(bytes: &[u8]) -> u32 {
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

pub fn encode_base62_u32_be6(mut v: u32) -> [u8; 6] {
    let mut out = [b'0'; 6];
    for slot in out.iter_mut().rev() {
        *slot = BASE62[(v % 62) as usize];
        v /= 62;
    }
    out
}

pub fn b64url_encode(input: &[u8]) -> String {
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

pub fn synth_crc32_token(prefix: [u8; 4], seed: u32) -> String {
    let mut body = [b'0'; 30];
    let tag = b"SYNTHETICFIXTURE";
    body[..tag.len()].copy_from_slice(tag);
    let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(17);
    for slot in &mut body[tag.len()..] {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *slot = BASE62[((x >> 16) % 62) as usize];
    }
    let crc = encode_base62_u32_be6(test_crc32_ieee(&body));
    let mut raw = Vec::with_capacity(40);
    raw.extend_from_slice(&prefix);
    raw.extend_from_slice(&body);
    raw.extend_from_slice(&crc);
    String::from_utf8(raw).expect("ascii")
}

pub fn flip_tail_char(token: &str) -> String {
    let mut bytes = token.as_bytes().to_vec();
    let last = bytes.last_mut().expect("non-empty");
    *last = if *last == b'0' { b'1' } else { b'0' };
    String::from_utf8(bytes).expect("ascii")
}

pub fn synth_aws_key_id(prefix: [u8; 4], seed: u32) -> String {
    let mut raw = Vec::with_capacity(20);
    raw.extend_from_slice(&prefix);
    let mut x = seed ^ 0x5A5A_1234;
    for _ in 0..16 {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        raw.push(BASE32[((x >> 16) & 31) as usize]);
    }
    String::from_utf8(raw).expect("ascii")
}

pub fn synth_stripe_key(first: u8, payload_len: usize) -> String {
    let mut raw = vec![first, b'k', b'_', b'l', b'i', b'v', b'e', b'_'];
    for i in 0..payload_len {
        raw.push(BASE62[(i * 7 + 13) % 62]);
    }
    String::from_utf8(raw).expect("ascii")
}

pub fn synth_slack_token(kind: u8, tail_len: usize) -> String {
    let mut raw = vec![b'x', b'o', b'x', kind, b'-'];
    raw.extend_from_slice(b"1234567890-9876543210-");
    for i in 0..tail_len {
        raw.push(BASE62[(i * 11 + 5) % 62]);
    }
    String::from_utf8(raw).expect("ascii")
}

pub fn synth_pypi_macaroon(version: u8, loc: &[u8], id: &[u8]) -> String {
    let mut bin = Vec::new();
    bin.push(version);
    bin.push(0x01);
    bin.push(loc.len() as u8);
    bin.extend_from_slice(loc);
    bin.push(0x02);
    bin.push(id.len() as u8);
    bin.extend_from_slice(id);
    bin.push(0x00);
    bin.push(0x00);
    bin.push(0x06);
    bin.push(32);
    for i in 0..32u8 {
        bin.push(i.wrapping_mul(17).wrapping_add(3));
    }
    let mut out = String::from_utf8(vec![b'p', b'y', b'p', b'i', b'-']).expect("ascii");
    out.push_str(&b64url_encode(&bin));
    out
}

pub fn synth_jwt(header_json: &str, payload_json: &str, sig_bytes: usize) -> String {
    let sig: Vec<u8> = (0..sig_bytes)
        .map(|i| ((i * 29 + 7) & 0xFF) as u8)
        .collect();
    format!(
        "{}.{}.{}",
        b64url_encode(header_json.as_bytes()),
        b64url_encode(payload_json.as_bytes()),
        b64url_encode(&sig)
    )
}

fn luhn_check_digit(digits_without_check: &[u8]) -> u8 {
    let mut sum = 0u32;
    for (idx_from_right, &d) in digits_without_check.iter().rev().enumerate() {
        let mut val = u32::from(d);
        if idx_from_right % 2 == 0 {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
    }
    ((10 - (sum % 10)) % 10) as u8
}

pub fn synth_luhn_card(iin: &str, total_digits: usize, sep: Option<char>) -> String {
    synth_luhn_card_seeded(iin, total_digits, sep, 0)
}

pub fn synth_luhn_card_seeded(
    iin: &str,
    total_digits: usize,
    sep: Option<char>,
    seed: u32,
) -> String {
    let mut digits: Vec<u8> = iin.bytes().map(|b| b - b'0').collect();
    if seed == 0 {
        let mut i = 1u8;
        while digits.len() + 1 < total_digits {
            digits.push((i * 3 + 2) % 10);
            i = i.wrapping_add(1);
        }
    } else {
        let mut x = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        while digits.len() + 1 < total_digits {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            digits.push(((x >> 16) % 10) as u8);
        }
    }
    digits.push(luhn_check_digit(&digits));
    let raw: String = digits.iter().map(|d| (b'0' + d) as char).collect();
    match (sep, total_digits) {
        (Some(c), 16) => format!(
            "{}{}{}{}{}{}{}",
            &raw[0..4],
            c,
            &raw[4..8],
            c,
            &raw[8..12],
            c,
            &raw[12..16]
        ),
        (Some(c), 15) => format!("{}{}{}{}{}", &raw[0..4], c, &raw[4..10], c, &raw[10..15]),
        _ => raw,
    }
}

/// Runtime synthesizer for neutral opaque credential values (zero high-entropy literals in source).
pub fn synth_opaque_secret(len: usize, seed: u32) -> String {
    let mut x = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        out.push(BASE62[((x >> 16) % 62) as usize] as char);
    }
    out
}

/// Runtime synthesizer for PEM-formatted multi-line blocks (armor lines assembled in RAM).
/// With `body_lines = 26` and `line_len = 64`, produces a 28-line `>= 1,704`-byte RSA-2048-sized PEM.
pub fn synth_pem_block(label: &str, body_lines: usize, line_len: usize, line_sep: &str) -> String {
    let dashes = "-".repeat(5);
    let begin = format!("{dashes}BEGIN {label}{dashes}");
    let end = format!("{dashes}END {label}{dashes}");
    let mut out = String::with_capacity(begin.len() + end.len() + body_lines * (line_len + 2) + 8);
    out.push_str(&begin);
    out.push_str(line_sep);
    let b64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for row in 0..body_lines {
        for col in 0..line_len {
            let idx = (row * 31 + col * 17 + 9) % b64.len();
            out.push(b64[idx] as char);
        }
        out.push_str(line_sep);
    }
    out.push_str(&end);
    out
}

/// Runtime assembler for `"key": "value"` JSON field pairs.
pub fn synth_json_field(key: &str, value: &str) -> String {
    format!("\"{key}\": \"{value}\"")
}

/// Runtime assembler for `key<sep>value` KV or header pairs.
pub fn synth_kv_pair(key: &str, sep: &str, value: &str) -> String {
    format!("{key}{sep}{value}")
}
