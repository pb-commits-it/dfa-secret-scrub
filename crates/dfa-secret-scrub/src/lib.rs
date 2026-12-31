//! Linear-time `O(n)` secret and credential detector and streaming scrubber.
//!
//! Combines SIMD `Aho-Corasick` prefix prefiltering, precompiled non-backtracking
//! deterministic finite automata, bounded-memory holdback carry across arbitrary
//! chunk splits, structural checksum validators (`CRC32`-Base62, `Luhn`,
//! Binary V2 Macaroon, and `JWT` JSON header inspection), and configurable
//! redaction policies (static masks, rule-tagged masks, and keyed `HMAC-SHA256`
//! correlation placeholders).

#![forbid(unsafe_code)]

mod boundaries;
mod crypto;
mod custom;
mod decode;
mod redact;
mod rules;
mod stream;
mod validators;

use core::ops::Range;
use std::io::Write;
use std::sync::Arc;

pub use crate::crypto::ZeroizingKey;
pub use crate::custom::{BoundaryMode, CompileError, CompileLimits, CustomRuleSpec, EngineBuilder};
pub use crate::redact::{RedactionError, RedactionMode, RedactionPolicy};
use crate::rules::{CandidateEval, CompiledRuleset};
use crate::stream::ScrubPolicy;
pub use crate::stream::{StreamMetrics, StreamScanner, StreamScrubber};

/// Maximum byte length of any single finding enforced identically in slice and
/// streaming modes.
pub const MAX_FINDING_BYTES: usize = 1024;

/// Bounded holdback buffer capacity (`2 * MAX_FINDING_BYTES`) for streaming scan
/// and scrub operations.
pub const STREAM_HOLDBACK_BYTES: usize = 2 * MAX_FINDING_BYTES;

/// Secret and credential rule classes supported by [`Engine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RuleKind {
    /// 4-byte GitHub token prefix + 36 Base62 characters verified by 6-char
    /// big-endian Base62 IEEE `CRC32`.
    GithubCrc32Token,
    /// 4-byte npm token prefix + 36 Base62 characters verified by 6-char
    /// big-endian Base62 IEEE `CRC32`.
    NpmCrc32Token,
    /// Fixed 20-character uppercase RFC 4648 Base32 AWS access key identifier.
    AwsAccessKeyId,
    /// Stripe live or restricted secret key prefix + `>= 24` Base62 characters.
    StripeApiKey,
    /// Multi-segment hyphenated numeric and Base62 Slack API token.
    SlackApiToken,
    /// PyPI Binary V2 macaroon URL-safe Base64 token with structural header check.
    PypiMacaroonToken,
    /// Three-segment URL-safe Base64 JWT (`<= MAX_FINDING_BYTES`) with structural
    /// JSON `{"alg": ...}` header verification.
    JwtThreeSegment,
    /// 13..=19 digit payment card number passing Luhn mod-10 and non-test IIN checks.
    PaymentCardLuhn,
    /// User-defined non-backtracking DFA rule (`0..64`, ABI id `16 + idx`).
    Custom(u8),
}

impl RuleKind {
    /// Stable canonical string identifier for this rule.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GithubCrc32Token => "GithubCrc32Token",
            Self::NpmCrc32Token => "NpmCrc32Token",
            Self::AwsAccessKeyId => "AwsAccessKeyId",
            Self::StripeApiKey => "StripeApiKey",
            Self::SlackApiToken => "SlackApiToken",
            Self::PypiMacaroonToken => "PypiMacaroonToken",
            Self::JwtThreeSegment => "JwtThreeSegment",
            Self::PaymentCardLuhn => "PaymentCardLuhn",
            Self::Custom(_) => "CustomRule",
        }
    }

    /// Compact numeric identifier (`0..=7` built-in, `16..=79` custom) for binary ABI encodings.
    pub const fn id(self) -> u8 {
        match self {
            Self::GithubCrc32Token => 0,
            Self::NpmCrc32Token => 1,
            Self::AwsAccessKeyId => 2,
            Self::StripeApiKey => 3,
            Self::SlackApiToken => 4,
            Self::PypiMacaroonToken => 5,
            Self::JwtThreeSegment => 6,
            Self::PaymentCardLuhn => 7,
            Self::Custom(idx) => 16u8.saturating_add(idx),
        }
    }

    #[inline]
    pub(crate) const fn builtin_index(self) -> Option<usize> {
        match self {
            Self::GithubCrc32Token => Some(0),
            Self::NpmCrc32Token => Some(1),
            Self::AwsAccessKeyId => Some(2),
            Self::StripeApiKey => Some(3),
            Self::SlackApiToken => Some(4),
            Self::PypiMacaroonToken => Some(5),
            Self::JwtThreeSegment => Some(6),
            Self::PaymentCardLuhn => Some(7),
            Self::Custom(_) => None,
        }
    }
}

/// A verified credential or secret match located at exact absolute byte offsets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// Rule class that produced this finding.
    pub rule: RuleKind,
    /// Exact absolute stream byte offsets `[start, end)`.
    pub byte_range: Range<u64>,
    /// `true` when verified by a mathematical checksum or binary/JSON structure check.
    pub checksum_verified: bool,
}

/// Compiled prefilter and non-backtracking DFA secret detection engine.
///
/// Cloning an [`Engine`] is cheap (`Arc`-shared compiled automata).
#[derive(Clone)]
pub struct Engine {
    pub(crate) inner: Arc<CompiledRuleset>,
}

impl core::fmt::Debug for Engine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Engine")
            .field("rule_count", &self.inner.rules.len())
            .finish()
    }
}

impl Default for Engine {
    fn default() -> Self {
        Self::default_ruleset()
    }
}

impl Engine {
    pub(crate) fn from_compiled(ruleset: CompiledRuleset) -> Self {
        Self {
            inner: Arc::new(ruleset),
        }
    }

    /// Creates an [`EngineBuilder`] initialized with all built-in rules enabled.
    pub fn builder() -> EngineBuilder {
        EngineBuilder::with_defaults()
    }

    /// Builds the default compiled ruleset covering all built-in [`RuleKind`] variants.
    pub fn default_ruleset() -> Self {
        Self::from_compiled(CompiledRuleset::build_default())
    }

    /// Resolves the canonical display name for `kind`, returning the user-defined
    /// rule name for [`RuleKind::Custom`] entries compiled into this engine.
    pub fn rule_name(&self, kind: RuleKind) -> &str {
        self.inner.rule_name(kind)
    }

    /// Returns total compiled dense DFA memory consumption in bytes across all
    /// rules enabled in this engine.
    pub fn dfa_memory_bytes(&self) -> usize {
        self.inner.total_dfa_bytes
    }

    /// Scans `input` in linear `O(n)` time and returns non-overlapping findings
    /// in ascending byte-offset order.
    pub fn scan_slice(&self, input: &[u8]) -> Vec<Finding> {
        self.scan_slice_with_metrics(input).0
    }

    /// Scans `input` in linear `O(n)` time and returns both non-overlapping
    /// findings and deterministic [`StreamMetrics`] work counters.
    pub fn scan_slice_with_metrics(&self, input: &[u8]) -> (Vec<Finding>, StreamMetrics) {
        let mut findings = Vec::new();
        let mut metrics = StreamMetrics {
            bytes_scanned: input.len() as u64,
            ..StreamMetrics::default()
        };
        let mut scanner = self.inner.window_scanner(input, [None, None]);
        let mut pos = 0usize;
        while pos < input.len() {
            let Some(hit) = scanner.next_candidate(pos) else {
                break;
            };
            match self.inner.eval_candidate(
                hit,
                input,
                [None, None],
                true,
                &mut metrics.dfa_transitions,
            ) {
                CandidateEval::Match {
                    end,
                    checksum_verified,
                } => {
                    findings.push(Finding {
                        rule: hit.kind,
                        byte_range: (hit.pos as u64)..(end as u64),
                        checksum_verified,
                    });
                    metrics.findings_count += 1;
                    metrics.bytes_redacted += (end - hit.pos) as u64;
                    pos = end;
                }
                CandidateEval::NoMatch | CandidateEval::NeedMoreBytes(_) => {
                    pos = hit.pos + 1;
                }
            }
        }
        metrics.prefilter_hits = scanner.prefilter_hits();
        (findings, metrics)
    }

    /// Scans `input` in linear `O(n)` time and replaces every verified finding
    /// with `replacement`.
    pub fn scrub_slice(&self, input: &[u8], replacement: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len());
        let mut scanner = self.inner.window_scanner(input, [None, None]);
        let mut emitted = 0usize;
        let mut pos = 0usize;
        let mut transitions = 0u64;

        while pos < input.len() {
            let Some(hit) = scanner.next_candidate(pos) else {
                break;
            };
            match self
                .inner
                .eval_candidate(hit, input, [None, None], true, &mut transitions)
            {
                CandidateEval::Match { end, .. } => {
                    out.extend_from_slice(&input[emitted..hit.pos]);
                    out.extend_from_slice(replacement);
                    emitted = end;
                    pos = end;
                }
                CandidateEval::NoMatch | CandidateEval::NeedMoreBytes(_) => {
                    pos = hit.pos + 1;
                }
            }
        }

        out.extend_from_slice(&input[emitted..]);
        out
    }

    /// Scans `input` in linear `O(n)` time and applies `policy` to every verified finding.
    pub fn scrub_slice_with_policy(&self, input: &[u8], policy: &RedactionPolicy) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len());
        let mut scanner = self.inner.window_scanner(input, [None, None]);
        let mut emitted = 0usize;
        let mut pos = 0usize;
        let mut transitions = 0u64;

        while pos < input.len() {
            let Some(hit) = scanner.next_candidate(pos) else {
                break;
            };
            match self
                .inner
                .eval_candidate(hit, input, [None, None], true, &mut transitions)
            {
                CandidateEval::Match { end, .. } => {
                    out.extend_from_slice(&input[emitted..hit.pos]);
                    let _ = policy.write_replacement(
                        self.inner.rule_name(hit.kind),
                        &input[hit.pos..end],
                        &mut out,
                    );
                    emitted = end;
                    pos = end;
                }
                CandidateEval::NoMatch | CandidateEval::NeedMoreBytes(_) => {
                    pos = hit.pos + 1;
                }
            }
        }

        out.extend_from_slice(&input[emitted..]);
        out
    }

    /// Creates a bounded `O(1)`-memory streaming scanner bound to this engine.
    pub fn stream_scanner(&self) -> StreamScanner<'_> {
        StreamScanner::new(Arc::clone(&self.inner))
    }

    /// Creates a bounded `O(1)`-memory streaming scrubber writing scrubbed output
    /// to `out` and replacing every verified finding with `mask`.
    pub fn stream_scrubber<'a, W: Write>(
        &'a self,
        out: W,
        mask: &'a [u8],
    ) -> StreamScrubber<'a, W> {
        StreamScrubber::new(
            Arc::clone(&self.inner),
            out,
            ScrubPolicy::BorrowedMask(mask),
        )
    }

    /// Creates a bounded `O(1)`-memory streaming scrubber taking ownership of `mask`.
    pub fn stream_scrubber_with_owned_mask<W: Write>(
        &self,
        out: W,
        mask: Vec<u8>,
    ) -> StreamScrubber<'_, W> {
        StreamScrubber::new(Arc::clone(&self.inner), out, ScrubPolicy::OwnedMask(mask))
    }

    /// Creates a bounded `O(1)`-memory streaming scrubber using `policy`.
    pub fn stream_scrubber_with_policy<W: Write>(
        &self,
        out: W,
        policy: RedactionPolicy,
    ) -> StreamScrubber<'_, W> {
        StreamScrubber::new(Arc::clone(&self.inner), out, ScrubPolicy::Policy(policy))
    }

    /// Creates a `'static`-lifetime bounded `O(1)`-memory streaming scrubber backed
    /// by an `Arc` clone of this engine's compiled ruleset and `policy`.
    pub fn owned_stream_scrubber<W: Write>(
        &self,
        out: W,
        policy: RedactionPolicy,
    ) -> StreamScrubber<'static, W> {
        StreamScrubber::new(Arc::clone(&self.inner), out, ScrubPolicy::Policy(policy))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{AC_PREFIXES, MAX_PREFIX_LEN};

    #[test]
    fn constants_and_empty_scan() {
        assert_eq!(MAX_FINDING_BYTES, 1024);
        assert_eq!(STREAM_HOLDBACK_BYTES, 2048);
        let engine = Engine::default_ruleset();
        assert!(engine.scan_slice(b"").is_empty());
        assert_eq!(engine.scrub_slice(b"hello", b"[REDACTED]"), b"hello");
        assert_eq!(RuleKind::GithubCrc32Token.as_str(), "GithubCrc32Token");
    }

    #[test]
    fn prefilter_prefixes_are_mutually_disjoint_and_bounded() {
        for &(p1, _) in AC_PREFIXES {
            assert!(p1.len() >= 3 && p1.len() <= MAX_PREFIX_LEN);
            assert!(!p1.iter().any(|b| b.is_ascii_digit()));
            for &(p2, _) in AC_PREFIXES {
                // No proper non-empty prefix of p1 may contain p2.
                for proper_len in 1..p1.len() {
                    let prefix = &p1[..proper_len];
                    assert!(
                        !prefix.windows(p2.len()).any(|w| w == p2),
                        "proper prefix of {p1:?} contains {p2:?}"
                    );
                }
            }
        }
    }
}
