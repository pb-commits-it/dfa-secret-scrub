//! Boundary predicates and SWAR 4-digit payment card candidate prefilter.

use crate::custom::BoundaryMode;
use crate::rules::RuleBoundary;
use crate::RuleKind;

#[inline]
fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn is_b64url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

#[inline]
pub(crate) fn custom_left_boundary_ok(mode: BoundaryMode, prev1: Option<u8>) -> bool {
    let Some(p1) = prev1 else {
        return true;
    };
    match mode {
        BoundaryMode::Identifier => !is_ident(p1),
        BoundaryMode::Base64Url => !is_b64url_char(p1),
        BoundaryMode::WhitespaceOrPunct => p1.is_ascii_whitespace() || p1.is_ascii_punctuation(),
        BoundaryMode::None => true,
    }
}

#[inline]
pub(crate) fn custom_right_boundary_ok(mode: BoundaryMode, next1: Option<u8>) -> bool {
    custom_left_boundary_ok(mode, next1)
}

#[inline]
pub(crate) fn rule_left_boundary_ok(
    boundary: RuleBoundary,
    prev0: Option<u8>,
    prev1: Option<u8>,
) -> bool {
    match boundary {
        RuleBoundary::Builtin(kind) => left_boundary_ok(kind, prev0, prev1),
        RuleBoundary::Custom(mode) => custom_left_boundary_ok(mode, prev1),
    }
}

#[inline]
pub(crate) fn rule_needs_second_right_byte(boundary: RuleBoundary, next1: u8) -> bool {
    match boundary {
        RuleBoundary::Builtin(kind) => needs_second_right_byte(kind, next1),
        RuleBoundary::Custom(_) => false,
    }
}

#[inline]
pub(crate) fn rule_right_boundary_ok(
    boundary: RuleBoundary,
    next1: Option<u8>,
    next2: Option<u8>,
) -> bool {
    match boundary {
        RuleBoundary::Builtin(kind) => right_boundary_ok(kind, next1, next2),
        RuleBoundary::Custom(mode) => custom_right_boundary_ok(mode, next1),
    }
}

#[inline]
pub(crate) fn left_boundary_ok(kind: RuleKind, prev0: Option<u8>, prev1: Option<u8>) -> bool {
    let Some(p1) = prev1 else {
        return true;
    };
    match kind {
        RuleKind::GithubCrc32Token
        | RuleKind::NpmCrc32Token
        | RuleKind::AwsAccessKeyId
        | RuleKind::StripeApiKey
        | RuleKind::SlackApiToken => !is_ident(p1),
        RuleKind::PypiMacaroonToken => !is_b64url_char(p1),
        RuleKind::JwtThreeSegment => !is_b64url_char(p1) && p1 != b'.',
        RuleKind::PaymentCardLuhn => {
            if p1.is_ascii_alphanumeric() {
                return false;
            }
            if matches!(p1, b'-' | b' ') && prev0.is_some_and(|p0| p0.is_ascii_digit()) {
                return false;
            }
            true
        }
        RuleKind::Custom(_) | RuleKind::ContextualField => true,
    }
}

#[inline]
pub(crate) fn needs_second_right_byte(kind: RuleKind, next1: u8) -> bool {
    match kind {
        RuleKind::JwtThreeSegment => next1 == b'.',
        RuleKind::PaymentCardLuhn => matches!(next1, b'-' | b' '),
        _ => false,
    }
}

#[inline]
pub(crate) fn right_boundary_ok(kind: RuleKind, next1: Option<u8>, next2: Option<u8>) -> bool {
    let Some(n1) = next1 else {
        return true;
    };
    match kind {
        RuleKind::GithubCrc32Token
        | RuleKind::NpmCrc32Token
        | RuleKind::AwsAccessKeyId
        | RuleKind::StripeApiKey
        | RuleKind::SlackApiToken => !is_ident(n1),
        RuleKind::PypiMacaroonToken => !is_b64url_char(n1) && n1 != b'=',
        RuleKind::JwtThreeSegment => {
            if is_b64url_char(n1) {
                return false;
            }
            if n1 == b'.' && next2.is_some_and(is_b64url_char) {
                return false;
            }
            true
        }
        RuleKind::PaymentCardLuhn => {
            if n1.is_ascii_alphanumeric() {
                return false;
            }
            if matches!(n1, b'-' | b' ') && next2.is_some_and(|n2| n2.is_ascii_digit()) {
                return false;
            }
            true
        }
        RuleKind::Custom(_) | RuleKind::ContextualField => true,
    }
}

/// Valid second-digit bitmasks for payment card leading digits `'2'..='6'`.
/// Eliminates non-card 4-digit runs (such as ISO years `2026`, HTTP ports, byte counts)
/// in a single bit-test without invoking the DFA.
const CARD_SECOND_DIGIT_MASK: [u16; 5] = [
    0b0000_0000_1111_1100, // '2': 22..=27 (Mastercard 2-series; rejects 20xx/21xx years)
    0b0000_0001_1111_0001, // '3': 30, 34, 35, 36, 37, 38 (Amex/JCB/Diners)
    0b0000_0011_1111_1111, // '4': 40..=49 (Visa)
    0b0000_0000_0011_1110, // '5': 51..=55 (Mastercard)
    0b0000_0000_0011_0001, // '6': 60, 64, 65 (Discover)
];

#[inline]
fn is_valid_card_start(slice: &[u8], j: usize, prev2: [Option<u8>; 2]) -> bool {
    let b0 = slice[j];
    if !(b'2'..=b'6').contains(&b0) {
        return false;
    }
    let b1 = slice[j + 1];
    if !b1.is_ascii_digit() {
        return false;
    }
    let mask = CARD_SECOND_DIGIT_MASK[(b0 - b'2') as usize];
    if (mask & (1u16 << (b1 - b'0'))) == 0 {
        return false;
    }
    if !slice[j + 2].is_ascii_digit() || !slice[j + 3].is_ascii_digit() {
        return false;
    }
    if let Some(&b4) = slice.get(j + 4) {
        if !(b4.is_ascii_digit() || matches!(b4, b'-' | b' ')) {
            return false;
        }
    }
    let prev1 = if j >= 1 { Some(slice[j - 1]) } else { prev2[1] };
    let prev0 = if j >= 2 {
        Some(slice[j - 2])
    } else if j == 1 {
        prev2[1]
    } else {
        prev2[0]
    };
    left_boundary_ok(RuleKind::PaymentCardLuhn, prev0, prev1)
}

#[inline(always)]
fn swar_four_digits_u64(word: u64) -> u64 {
    let low7 = word & 0x7F7F_7F7F_7F7F_7F7F;
    let ascii = !word & 0x8080_8080_8080_8080;
    let digits = (low7 + 0x5050_5050_5050_5050) & !(low7 + 0x4646_4646_4646_4646) & ascii;
    digits & (digits >> 8) & (digits >> 16) & (digits >> 24) & !(digits << 8)
}

/// Linear 2x-unrolled 8-byte SWAR prefilter locating the earliest valid card 4-digit
/// prefix in `slice[start..end]`. Overlapping stride-5 `u64` windows cover 10 bytes per
/// iteration across two independent ALU chains with zero tail false triggers.
#[inline]
pub(crate) fn find_card_candidate(
    slice: &[u8],
    start: usize,
    end: usize,
    prev2: [Option<u8>; 2],
) -> Option<usize> {
    let limit = end.min(slice.len().saturating_sub(3));
    if start >= limit {
        return None;
    }
    let mut i = start;

    // Unrolled 10-byte stride (two independent 8-byte SWAR windows: i..i+8 and i+5..i+13).
    while i + 10 <= limit {
        let w0 = u64::from_le_bytes(slice[i..i + 8].try_into().unwrap());
        let w1 = u64::from_le_bytes(slice[i + 5..i + 13].try_into().unwrap());
        let mut h0 = swar_four_digits_u64(w0);
        let mut h1 = swar_four_digits_u64(w1);
        if (h0 | h1) == 0 {
            i += 10;
            continue;
        }
        if h0 != 0 {
            if i > 0 && slice[i - 1].is_ascii_digit() {
                h0 &= !0xFF;
            }
            while h0 != 0 {
                let off = (h0.trailing_zeros() as usize) / 8;
                h0 &= h0 - 1;
                let p = i + off;
                if is_valid_card_start(slice, p, prev2) {
                    return Some(p);
                }
            }
        }
        if h1 != 0 {
            if slice[i + 4].is_ascii_digit() {
                h1 &= !0xFF;
            }
            while h1 != 0 {
                let off = (h1.trailing_zeros() as usize) / 8;
                h1 &= h1 - 1;
                let p = i + 5 + off;
                if is_valid_card_start(slice, p, prev2) {
                    return Some(p);
                }
            }
        }
        i += 10;
    }

    // 8-byte windows advancing by 5 bytes: every candidate p in i..i+5 has p+3 <= i+7.
    while i + 5 <= limit {
        let word = u64::from_le_bytes(slice[i..i + 8].try_into().unwrap());
        let mut hits = swar_four_digits_u64(word);
        if i > 0 && slice[i - 1].is_ascii_digit() {
            hits &= !0xFF;
        }
        while hits != 0 {
            let off = (hits.trailing_zeros() as usize) / 8;
            hits &= hits - 1;
            let p = i + off;
            if is_valid_card_start(slice, p, prev2) {
                return Some(p);
            }
        }
        i += 5;
    }

    while i < limit {
        if is_valid_card_start(slice, i, prev2) {
            return Some(i);
        }
        i += 1;
    }

    None
}
