//! Structural checksum and binary/JSON format validators (`CRC32`-Base62,
//! RFC 4648 Base32, PyPI Binary V2 Macaroon, JWT JSON header, and Luhn + IIN).

use crate::decode::{decode_b64url, is_valid_b64url_unpadded, json_header_has_alg};
use crate::{RuleKind, MAX_FINDING_BYTES};

/// Evaluates the structural validator for `rule` on a DFA-matched `candidate`.
/// Returns `Some(checksum_verified)` if valid, or `None` to reject as a decoy.
pub(crate) fn validate_candidate(rule: RuleKind, candidate: &[u8]) -> Option<bool> {
    if candidate.len() > MAX_FINDING_BYTES {
        return None;
    }
    match rule {
        RuleKind::GithubCrc32Token | RuleKind::NpmCrc32Token => {
            validate_crc32_base62_token(candidate).then_some(true)
        }
        RuleKind::AwsAccessKeyId => validate_aws_access_key_id(candidate).then_some(false),
        RuleKind::StripeApiKey => validate_stripe_api_key(candidate).then_some(false),
        RuleKind::SlackApiToken => validate_slack_api_token(candidate).then_some(false),
        RuleKind::PypiMacaroonToken => validate_pypi_macaroon(candidate).then_some(true),
        RuleKind::JwtThreeSegment => validate_jwt_three_segment(candidate).then_some(true),
        RuleKind::PaymentCardLuhn => validate_payment_card_luhn(candidate).then_some(true),
        RuleKind::Custom(_) | RuleKind::ContextualField => Some(false),
    }
}

#[inline]
fn base62_digit(b: u8) -> Option<u64> {
    match b {
        b'0'..=b'9' => Some(u64::from(b - b'0')),
        b'A'..=b'Z' => Some(u64::from(b - b'A' + 10)),
        b'a'..=b'z' => Some(u64::from(b - b'a' + 36)),
        _ => None,
    }
}

/// Verifies 4-byte prefix + 30-byte Base62 body + 6-byte big-endian Base62 IEEE CRC32.
pub(crate) fn validate_crc32_base62_token(token: &[u8]) -> bool {
    if token.len() != 40 {
        return false;
    }
    let body = &token[4..34];
    let tail = &token[34..40];
    let mut encoded: u64 = 0;
    for &b in tail {
        let Some(d) = base62_digit(b) else {
            return false;
        };
        encoded = encoded * 62 + d;
    }
    if encoded > u64::from(u32::MAX) {
        return false;
    }
    (encoded as u32) == crc32fast::hash(body)
}

/// Verifies fixed 20-byte AWS access key ID with RFC 4648 uppercase Base32 suffix.
pub(crate) fn validate_aws_access_key_id(token: &[u8]) -> bool {
    if token.len() != 20 {
        return false;
    }
    let body = &token[4..20];
    let first = body[0];
    let mut all_same = true;
    for &b in body {
        if !(b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b)) {
            return false;
        }
        if b != first {
            all_same = false;
        }
    }
    !all_same
}

fn validate_stripe_api_key(token: &[u8]) -> bool {
    (32..=256).contains(&token.len())
}

fn validate_slack_api_token(token: &[u8]) -> bool {
    (25..=128).contains(&token.len())
}

/// Reads an unsigned LEB128 varint (at most 2 bytes, capped at `<= 16383`) from `buf[pos..]`.
fn read_varint(buf: &[u8], pos: &mut usize) -> Option<usize> {
    let b0 = *buf.get(*pos)?;
    *pos += 1;
    if b0 & 0x80 == 0 {
        return Some(usize::from(b0));
    }
    let b1 = *buf.get(*pos)?;
    *pos += 1;
    if b1 & 0x80 != 0 {
        return None;
    }
    Some(usize::from(b0 & 0x7F) | (usize::from(b1) << 7))
}

/// Verifies a PyPI Binary V2 Macaroon header + framing (`0x02`, optional `0x01`
/// location, required `0x02` identifier, `0x00` EOS, optional caveats, `0x00`,
/// and 32-byte `0x06` signature packet).
pub(crate) fn validate_pypi_macaroon(token: &[u8]) -> bool {
    if token.len() < 45 || token.len() > 512 {
        return false;
    }
    let payload = &token[5..];
    let mut raw = [0u8; 384];
    let Some(len) = decode_b64url(payload, true, &mut raw) else {
        return false;
    };
    let buf = &raw[..len];
    if len < 10 || buf[0] != 0x02 {
        return false;
    }
    let mut pos = 1usize;

    // Optional location packet (0x01)
    if buf.get(pos) == Some(&0x01) {
        pos += 1;
        let Some(loc_len) = read_varint(buf, &mut pos) else {
            return false;
        };
        if loc_len == 0 || loc_len > 64 || pos + loc_len > len {
            return false;
        }
        if !buf[pos..pos + loc_len]
            .iter()
            .all(|&b| (0x21..=0x7E).contains(&b))
        {
            return false;
        }
        pos += loc_len;
    }

    // Required identifier packet (0x02)
    if buf.get(pos) != Some(&0x02) {
        return false;
    }
    pos += 1;
    let Some(id_len) = read_varint(buf, &mut pos) else {
        return false;
    };
    if id_len == 0 || id_len > 128 || pos + id_len > len {
        return false;
    }
    pos += id_len;

    // End of header section (0x00)
    if buf.get(pos) != Some(&0x00) {
        return false;
    }
    pos += 1;

    // Caveat sections terminated by empty section (0x00)
    while pos < len {
        if buf[pos] == 0x00 {
            pos += 1;
            break;
        }
        while pos < len && buf[pos] != 0x00 {
            let tag = buf[pos];
            if !matches!(tag, 0x01 | 0x02 | 0x04) {
                return false;
            }
            pos += 1;
            let Some(plen) = read_varint(buf, &mut pos) else {
                return false;
            };
            if pos + plen > len {
                return false;
            }
            pos += plen;
        }
        if buf.get(pos) != Some(&0x00) {
            return false;
        }
        pos += 1;
    }

    // Signature packet (0x06, length 32, exact remaining bytes)
    if buf.get(pos) != Some(&0x06) {
        return false;
    }
    pos += 1;
    let Some(sig_len) = read_varint(buf, &mut pos) else {
        return false;
    };
    sig_len == 32 && pos + sig_len == len
}

/// Verifies 3 URL-safe Base64 segments (`<= MAX_FINDING_BYTES`) and a structural
/// JSON object header containing a non-empty string `"alg"` field.
pub(crate) fn validate_jwt_three_segment(token: &[u8]) -> bool {
    if token.len() > MAX_FINDING_BYTES {
        return false;
    }
    let mut parts = token.split(|&b| b == b'.');
    let (Some(hdr), Some(pay), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if hdr.len() < 10 || pay.len() < 2 || sig.len() < 16 {
        return false;
    }
    if !is_valid_b64url_unpadded(pay) || !is_valid_b64url_unpadded(sig) {
        return false;
    }
    let mut decoded_hdr = [0u8; 768];
    let Some(hdr_len) = decode_b64url(hdr, false, &mut decoded_hdr) else {
        return false;
    };
    json_header_has_alg(&decoded_hdr[..hdr_len])
}

const TEST_IIN6: [u32; 8] = [
    400_000, 411_111, 424_242, 555_555, 378_282, 371_449, 601_111, 601_100,
];

const LUHN_DOUBLE: [u8; 10] = [0, 2, 4, 6, 8, 1, 3, 5, 7, 9];

/// Verifies 13..=19 digit payment card number: single-pass dual-parity Luhn
/// mod-10 checksum, digit diversity, non-test IIN filter, and network IIN + length.
pub(crate) fn validate_payment_card_luhn(token: &[u8]) -> bool {
    let mut head6 = [0u8; 6];
    let mut count = 0usize;
    let mut sum_even_dbl = 0u32;
    let mut sum_odd_dbl = 0u32;
    let mut seen_mask: u16 = 0;

    for &b in token {
        if b.is_ascii_digit() {
            if count >= 19 {
                return false;
            }
            let d = b - b'0';
            if count < 6 {
                head6[count] = d;
            }
            let dbl = u32::from(LUHN_DOUBLE[usize::from(d)]);
            let raw = u32::from(d);
            if count & 1 == 0 {
                sum_even_dbl += dbl;
                sum_odd_dbl += raw;
            } else {
                sum_even_dbl += raw;
                sum_odd_dbl += dbl;
            }
            seen_mask |= 1u16 << d;
            count += 1;
        } else if !matches!(b, b'-' | b' ') {
            return false;
        }
    }
    if !(13..=19).contains(&count) {
        return false;
    }

    let luhn_sum = if count & 1 == 0 {
        sum_even_dbl
    } else {
        sum_odd_dbl
    };
    if luhn_sum % 10 != 0 || seen_mask.count_ones() < 3 {
        return false;
    }

    let p2 = u32::from(head6[0]) * 10 + u32::from(head6[1]);
    let p3 = p2 * 10 + u32::from(head6[2]);
    let p4 = p3 * 10 + u32::from(head6[3]);
    let p6 = p4 * 100 + u32::from(head6[4]) * 10 + u32::from(head6[5]);

    if TEST_IIN6.contains(&p6) {
        return false;
    }

    (head6[0] == 4 && matches!(count, 13 | 16 | 19))
        || (((51..=55).contains(&p2) || (2221..=2720).contains(&p4)) && count == 16)
        || (matches!(p2, 34 | 37) && count == 15)
        || ((p4 == 6011 || (644..=649).contains(&p3) || p2 == 65) && (16..=19).contains(&count))
        || ((3528..=3589).contains(&p4) && (16..=19).contains(&count))
        || (((300..=305).contains(&p3) || matches!(p2, 36 | 38)) && (14..=19).contains(&count))
}
