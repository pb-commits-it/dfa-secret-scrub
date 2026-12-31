//! Redaction policies for static masks, rule-tagged masks, and keyed
//! deterministic `HMAC-SHA256` correlation placeholders.

use core::fmt;
use std::io::{self, Write};
use std::sync::Arc;

use crate::crypto::{format_hex_prefix, hmac_sha256, HmacSha256State, ZeroizingKey};

/// Maximum static mask length in bytes (`1024`).
pub const MAX_MASK_BYTES: usize = 1024;
/// Minimum HMAC-SHA256 key length in bytes (`16` = 128 bits).
pub const MIN_HMAC_KEY_BYTES: usize = 16;
/// Maximum HMAC-SHA256 key length in bytes (`1024`).
pub const MAX_HMAC_KEY_BYTES: usize = 1024;
/// Minimum lowercase hex characters emitted for HMAC tags (`16` = 64 bits).
pub const MIN_HMAC_HEX_CHARS: usize = 16;
/// Maximum lowercase hex characters emitted for HMAC tags (`64` = 256 bits).
pub const MAX_HMAC_HEX_CHARS: usize = 64;
/// Default lowercase hex characters emitted for HMAC tags (`16` = 64 bits).
pub const DEFAULT_HMAC_HEX_CHARS: usize = 16;
/// Default placeholder prefix emitted inside `[...]`.
pub const DEFAULT_HMAC_PREFIX: &[u8] = b"REDACTED:hmac:";
/// Maximum length of a custom HMAC placeholder prefix in bytes.
pub const MAX_HMAC_PREFIX_BYTES: usize = 128;

/// Validation error returned when constructing a [`RedactionPolicy`] or [`ZeroizingKey`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RedactionError {
    /// HMAC key length fell outside `16..=1024` bytes.
    InvalidKeyLength { len: usize, min: usize, max: usize },
    /// HMAC hex character count fell outside `16..=64`.
    InvalidHexLength {
        hex_chars: usize,
        min: usize,
        max: usize,
    },
    /// Static mask or placeholder prefix exceeded its maximum byte length.
    MaskTooLong { len: usize, max: usize },
    /// Placeholder prefix contained control characters, non-ASCII bytes, `"`, `\`, `[`, or `]`.
    UnsafePlaceholderBytes,
}

impl fmt::Display for RedactionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKeyLength { len, min, max } => {
                write!(
                    f,
                    "HMAC key length {len} outside allowed range {min}..={max}"
                )
            }
            Self::InvalidHexLength {
                hex_chars,
                min,
                max,
            } => write!(
                f,
                "HMAC hex_chars {hex_chars} outside allowed range {min}..={max}"
            ),
            Self::MaskTooLong { len, max } => {
                write!(f, "mask or prefix length {len} exceeds maximum {max} bytes")
            }
            Self::UnsafePlaceholderBytes => {
                write!(
                    f,
                    "placeholder prefix must contain only printable ASCII bytes excluding '\"', '\\\\', '[', and ']'"
                )
            }
        }
    }
}

impl std::error::Error for RedactionError {}

/// Replacement mode executed for each verified finding.
///
/// Unkeyed hashes are intentionally omitted because deterministic unkeyed digests
/// over low-entropy credentials (such as payment cards or short passwords) are
/// reversible via offline dictionary enumeration.
#[derive(Debug)]
#[non_exhaustive]
pub enum RedactionMode {
    /// Fixed byte slice replacement (for example `b"[REDACTED]"`).
    StaticMask(Vec<u8>),
    /// Rule-annotated placeholder `[REDACTED:<rule_name>]`.
    RuleTaggedMask,
    /// Keyed deterministic `HMAC-SHA256` placeholder `[<prefix><hex>]` (`16..=64` hex chars).
    HmacSha256Placeholder {
        key: ZeroizingKey,
        prefix: Vec<u8>,
        hex_chars: usize,
    },
}

/// Shareable redaction policy backed by `Arc<RedactionMode>`.
///
/// Cloning a [`RedactionPolicy`] increments a reference count without copying
/// any underlying [`ZeroizingKey`] bytes in memory.
#[derive(Clone, Debug)]
pub struct RedactionPolicy {
    inner: Arc<RedactionMode>,
}

fn validate_placeholder_prefix(prefix: &[u8]) -> Result<(), RedactionError> {
    if prefix.len() > MAX_HMAC_PREFIX_BYTES {
        return Err(RedactionError::MaskTooLong {
            len: prefix.len(),
            max: MAX_HMAC_PREFIX_BYTES,
        });
    }
    for &b in prefix {
        if !(0x20..=0x7E).contains(&b) || matches!(b, b'"' | b'\\' | b'[' | b']') {
            return Err(RedactionError::UnsafePlaceholderBytes);
        }
    }
    Ok(())
}

impl RedactionPolicy {
    /// Constructs a static mask policy (`<= 1024` bytes).
    pub fn static_mask(mask: impl Into<Vec<u8>>) -> Result<Self, RedactionError> {
        let mask = mask.into();
        if mask.len() > MAX_MASK_BYTES {
            return Err(RedactionError::MaskTooLong {
                len: mask.len(),
                max: MAX_MASK_BYTES,
            });
        }
        Ok(Self {
            inner: Arc::new(RedactionMode::StaticMask(mask)),
        })
    }

    /// Constructs a rule-tagged placeholder policy (`[REDACTED:<rule_name>]`).
    pub fn rule_tagged() -> Self {
        Self {
            inner: Arc::new(RedactionMode::RuleTaggedMask),
        }
    }

    /// Constructs a keyed `HMAC-SHA256` placeholder policy with default prefix
    /// (`REDACTED:hmac:`) and default length (`16` lowercase hex characters = 64 bits).
    pub fn hmac_sha256(key: Vec<u8>) -> Result<Self, RedactionError> {
        Self::hmac_sha256_with_options(key, DEFAULT_HMAC_PREFIX, DEFAULT_HMAC_HEX_CHARS)
    }

    /// Constructs a keyed `HMAC-SHA256` placeholder policy with a validated ASCII-safe
    /// prefix and `hex_chars` in `16..=64`.
    pub fn hmac_sha256_with_options(
        key: Vec<u8>,
        prefix: impl Into<Vec<u8>>,
        hex_chars: usize,
    ) -> Result<Self, RedactionError> {
        let key = ZeroizingKey::new(key)?;
        if !(MIN_HMAC_HEX_CHARS..=MAX_HMAC_HEX_CHARS).contains(&hex_chars) {
            return Err(RedactionError::InvalidHexLength {
                hex_chars,
                min: MIN_HMAC_HEX_CHARS,
                max: MAX_HMAC_HEX_CHARS,
            });
        }
        let prefix = prefix.into();
        validate_placeholder_prefix(&prefix)?;
        Ok(Self {
            inner: Arc::new(RedactionMode::HmacSha256Placeholder {
                key,
                prefix,
                hex_chars,
            }),
        })
    }

    /// Returns the underlying [`RedactionMode`].
    pub fn mode(&self) -> &RedactionMode {
        &self.inner
    }

    /// Starts an incremental `HMAC-SHA256` computation when this policy uses
    /// [`RedactionMode::HmacSha256Placeholder`], or returns `None` otherwise.
    #[inline]
    #[allow(dead_code)]
    pub(crate) fn begin_hmac(&self) -> Option<HmacSha256State> {
        match self.inner.as_ref() {
            RedactionMode::HmacSha256Placeholder { key, .. } => {
                Some(HmacSha256State::new(key.as_bytes()))
            }
            RedactionMode::StaticMask(_) | RedactionMode::RuleTaggedMask => None,
        }
    }

    /// Writes the replacement for a matched secret slice to `out` and returns the
    /// number of bytes written.
    pub(crate) fn write_replacement(
        &self,
        rule_name: &str,
        matched: &[u8],
        out: &mut impl Write,
    ) -> io::Result<usize> {
        match self.inner.as_ref() {
            RedactionMode::StaticMask(mask) => {
                out.write_all(mask)?;
                Ok(mask.len())
            }
            RedactionMode::RuleTaggedMask => {
                out.write_all(b"[REDACTED:")?;
                out.write_all(rule_name.as_bytes())?;
                out.write_all(b"]")?;
                Ok(10 + rule_name.len() + 1)
            }
            RedactionMode::HmacSha256Placeholder {
                key,
                prefix,
                hex_chars,
            } => {
                let digest = hmac_sha256(key.as_bytes(), matched);
                let mut hex_buf = [0u8; 64];
                let hex = format_hex_prefix(&digest, *hex_chars, &mut hex_buf);
                out.write_all(b"[")?;
                out.write_all(prefix)?;
                out.write_all(hex)?;
                out.write_all(b"]")?;
                Ok(1 + prefix.len() + hex.len() + 1)
            }
        }
    }

    /// Writes the replacement for an incrementally suppressed value using an
    /// optional finalized streaming HMAC digest.
    #[allow(dead_code)]
    pub(crate) fn write_streamed_hmac(
        &self,
        rule_name: &str,
        digest: Option<[u8; 32]>,
        out: &mut impl Write,
    ) -> io::Result<usize> {
        match self.inner.as_ref() {
            RedactionMode::StaticMask(mask) => {
                out.write_all(mask)?;
                Ok(mask.len())
            }
            RedactionMode::RuleTaggedMask => {
                out.write_all(b"[REDACTED:")?;
                out.write_all(rule_name.as_bytes())?;
                out.write_all(b"]")?;
                Ok(10 + rule_name.len() + 1)
            }
            RedactionMode::HmacSha256Placeholder {
                prefix, hex_chars, ..
            } => {
                let digest = digest.unwrap_or([0u8; 32]);
                let mut hex_buf = [0u8; 64];
                let hex = format_hex_prefix(&digest, *hex_chars, &mut hex_buf);
                out.write_all(b"[")?;
                out.write_all(prefix)?;
                out.write_all(hex)?;
                out.write_all(b"]")?;
                Ok(1 + prefix.len() + hex.len() + 1)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streamed_hmac_matches_oneshot_replacement_exactly() {
        let key: Vec<u8> = (0u8..32)
            .map(|i| i.wrapping_mul(13).wrapping_add(7))
            .collect();
        let policy = RedactionPolicy::hmac_sha256_with_options(key, b"h:", 24).expect("policy");
        let payload = b"sample-incremental-payload-spanning-multiple-blocks-0123456789abcdef";

        let mut oneshot = Vec::new();
        let n1 = policy
            .write_replacement("RuleA", payload, &mut oneshot)
            .expect("write");

        let mut state = policy.begin_hmac().expect("hmac state");
        for chunk in payload.chunks(3) {
            state.update(chunk);
        }
        let digest = state.finalize();
        let mut streamed = Vec::new();
        let n2 = policy
            .write_streamed_hmac("RuleA", Some(digest), &mut streamed)
            .expect("write");

        assert_eq!(n1, n2);
        assert_eq!(oneshot, streamed);
        assert_eq!(oneshot.len(), 1 + 2 + 24 + 1);
    }
}
