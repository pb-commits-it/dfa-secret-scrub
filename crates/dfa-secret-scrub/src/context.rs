//! Fail-closed contextual secret detection and `O(1)`-memory streaming
//! suppression across JSON, KV/logfmt, HTTP `Authorization`/`Proxy-Authorization`
//! headers, URL queries, and multi-line / single-line PEM blocks.

use aho_corasick::{
    AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, Input as AcInput, MatchKind as AcMatchKind,
};

use crate::crypto::HmacSha256State;
use crate::custom::{trigger_violates_digit_invariant, CompileError};
use crate::rules::CompiledRuleset;
use crate::{RuleKind, MAX_FINDING_BYTES};

/// Hard upper bound (`64 KiB`) on bytes suppressed by a single `PemBlock` when
/// no matching `-----END <label>-----` trailer is encountered.
pub const MAX_PEM_SUPPRESSION_BYTES: usize = 65_536;

/// Maximum number of contextual keys allowed in [`ContextConfig`].
pub const MAX_CONTEXT_KEYS: usize = 64;
/// Minimum contextual key length in bytes.
pub const MIN_CONTEXT_KEY_LEN: usize = 3;
/// Maximum contextual key length in bytes.
pub const MAX_CONTEXT_KEY_LEN: usize = 48;
/// Minimum valid `min_value_len` setting.
pub const MIN_CONTEXT_VALUE_LEN: usize = 1;
/// Maximum valid `min_value_len` setting.
pub const MAX_CONTEXT_VALUE_LEN: usize = 64;

const MAX_SEPARATOR_WS: usize = 64;
const MAX_PEM_LABEL_LEN: usize = 48;
const PEM_BEGIN_PREFIX: &[u8] = b"-----BEGIN ";
const PEM_DASHES: &[u8] = b"-----";

const DEFAULT_SENSITIVE_KEYS: &[&[u8]] = &[
    b"password",
    b"passwd",
    b"secret",
    b"api_key",
    b"apikey",
    b"access_token",
    b"auth_token",
    b"refresh_token",
    b"client_secret",
    b"private_key",
    b"authorization",
    b"proxy-authorization",
    b"x-api-key",
    b"session_token",
    b"db_password",
    b"signing_key",
];

/// Configuration for structured contextual secret redaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextConfig {
    /// Sensitive field/header/query key names (`1..=64` ASCII keys, `3..=48` B each).
    pub keys: Vec<Vec<u8>>,
    /// Minimum non-placeholder value length to redact (`1..=64`, default `1`).
    pub min_value_len: usize,
    /// Enable JSON `"key": "value"` contextual redaction (default `true`).
    pub redact_json: bool,
    /// Enable KV / logfmt `key=value` and `key: value` contextual redaction (default `true`).
    pub redact_kv: bool,
    /// Enable HTTP header (`Authorization`, `Proxy-Authorization`, `X-Api-Key`, ...) redaction (default `true`).
    pub redact_headers: bool,
    /// Enable URL query `?key=value` / `&key=value` redaction (default `true`).
    pub redact_query: bool,
}

impl ContextConfig {
    /// Returns the 16 verified disjoint default sensitive contextual key names.
    pub fn default_sensitive_keys() -> Vec<Vec<u8>> {
        DEFAULT_SENSITIVE_KEYS
            .iter()
            .map(|k| (*k).to_vec())
            .collect()
    }

    /// Returns a JSON-only contextual configuration (`redact_json = true`, all
    /// other syntaxes disabled), matching newline-delimited JSONL workflows.
    pub fn json_only() -> Self {
        Self {
            keys: Self::default_sensitive_keys(),
            min_value_len: 1,
            redact_json: true,
            redact_kv: false,
            redact_headers: false,
            redact_query: false,
        }
    }
}

impl Default for ContextConfig {
    fn default() -> Self {
        Self {
            keys: Self::default_sensitive_keys(),
            min_value_len: 1,
            redact_json: true,
            redact_kv: true,
            redact_headers: true,
            redact_query: true,
        }
    }
}

pub(crate) struct ContextKeyMeta {
    pub(crate) name: String,
    pub(crate) len: usize,
    pub(crate) is_auth_header: bool,
}

pub(crate) struct CompiledContext {
    pub(crate) ac: AhoCorasick,
    pub(crate) keys: Vec<ContextKeyMeta>,
    pub(crate) max_key_len: usize,
    pub(crate) min_value_len: usize,
    pub(crate) redact_json: bool,
    pub(crate) redact_kv: bool,
    pub(crate) redact_headers: bool,
    pub(crate) redact_query: bool,
}

impl CompiledContext {
    pub(crate) fn validate_and_compile(config: ContextConfig) -> Result<Self, CompileError> {
        if config.keys.is_empty() || config.keys.len() > MAX_CONTEXT_KEYS {
            return Err(CompileError::InvalidContextConfig(format!(
                "contextual key count {} outside allowed 1..={MAX_CONTEXT_KEYS}",
                config.keys.len()
            )));
        }
        if !(MIN_CONTEXT_VALUE_LEN..=MAX_CONTEXT_VALUE_LEN).contains(&config.min_value_len) {
            return Err(CompileError::InvalidContextConfig(format!(
                "min_value_len {} outside allowed {MIN_CONTEXT_VALUE_LEN}..={MAX_CONTEXT_VALUE_LEN}",
                config.min_value_len
            )));
        }

        let mut keys = Vec::with_capacity(config.keys.len());
        let mut max_key_len = 0usize;
        for raw in &config.keys {
            if raw.len() < MIN_CONTEXT_KEY_LEN || raw.len() > MAX_CONTEXT_KEY_LEN {
                return Err(CompileError::InvalidPrefixLength {
                    rule: "ContextualField".to_string(),
                    len: raw.len(),
                    min: MIN_CONTEXT_KEY_LEN,
                    max: MAX_CONTEXT_KEY_LEN,
                });
            }
            if !raw.iter().all(|&b| {
                (0x21..=0x7E).contains(&b)
                    && !matches!(b, b'"' | b'\'' | b'\\' | b':' | b'=' | b'?' | b'&')
            }) {
                return Err(CompileError::InvalidContextConfig(format!(
                    "invalid byte in contextual key {:?}",
                    String::from_utf8_lossy(raw)
                )));
            }
            if trigger_violates_digit_invariant(raw) {
                return Err(CompileError::DigitPrefixCollision {
                    rule: "ContextualField".to_string(),
                    prefix: String::from_utf8_lossy(raw).into_owned(),
                });
            }
            let name = String::from_utf8(raw.clone()).map_err(|_| {
                CompileError::InvalidContextConfig("contextual key must be ASCII".to_string())
            })?;
            let is_auth_header = name.eq_ignore_ascii_case("authorization")
                || name.eq_ignore_ascii_case("proxy-authorization");
            max_key_len = max_key_len.max(raw.len());
            keys.push(ContextKeyMeta {
                name,
                len: raw.len(),
                is_auth_header,
            });
        }

        let ac = AhoCorasickBuilder::new()
            .kind(Some(AhoCorasickKind::DFA))
            .match_kind(AcMatchKind::LeftmostFirst)
            .ascii_case_insensitive(true)
            .prefilter(true)
            .build(&config.keys)
            .map_err(|err| CompileError::InvalidContextConfig(err.to_string()))?;

        Ok(Self {
            ac,
            keys,
            max_key_len,
            min_value_len: config.min_value_len,
            redact_json: config.redact_json,
            redact_kv: config.redact_kv,
            redact_headers: config.redact_headers,
            redact_query: config.redact_query,
        })
    }

    #[inline]
    pub(crate) fn find_next(&self, window: &[u8], start: usize) -> Option<(usize, usize)> {
        self.ac
            .find(AcInput::new(window).span(start..window.len()))
            .map(|m| (m.start(), m.pattern().as_usize()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ValueSyntax {
    JsonString,
    QuotedKv(u8),
    UnquotedKv,
    QueryValue,
    AuthHeaderLine,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PemMode {
    /// Complete `-----BEGIN <label>-----` armor seen; consuming optional horizontal
    /// whitespace (`' '` / `'\t'`) until raw CR/LF promotes to `Multiline` or any
    /// other byte settles to `SingleLine`.
    AwaitingArmorEol,
    Multiline,
    SingleLine,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum SuppressionKind {
    JsonString,
    QuotedKv(u8),
    UnquotedKv,
    QueryValue,
    AuthHeaderLine,
    PemBlock { syntax: ValueSyntax, mode: PemMode },
}

#[inline]
fn pem_syntax_flags(syntax: ValueSyntax, multiline: bool) -> (Option<u8>, bool, bool) {
    match syntax {
        ValueSyntax::JsonString => (Some(b'"'), false, true),
        ValueSyntax::QuotedKv(q) => (Some(q), false, true),
        ValueSyntax::UnquotedKv | ValueSyntax::QueryValue | ValueSyntax::AuthHeaderLine => {
            if multiline {
                (None, false, false)
            } else {
                (Some(b'"'), true, true)
            }
        }
    }
}

/// Fixed `O(1)`-memory line-scoped enclosing-quote nesting state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum QuoteNesting {
    #[default]
    None,
    Double,
    Single,
    DoubleThenSingle,
    SingleThenDouble,
}

/// Compact 4-byte `Copy` DFA tracking whether `"` or `'` is currently open on
/// the current physical line, synchronized identically across slice and stream execution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LineQuoteState {
    nesting: QuoteNesting,
    escaped: bool,
    prev_alnum: bool,
    prev_backslash: bool,
}

impl LineQuoteState {
    #[inline]
    pub(crate) fn step(&mut self, b: u8) {
        if b == b'\r' || b == b'\n' {
            *self = Self::default();
            return;
        }
        if self.nesting != QuoteNesting::None {
            if self.escaped {
                self.escaped = false;
                self.prev_alnum = b.is_ascii_alphanumeric();
                self.prev_backslash = false;
                return;
            }
            if b == b'\\' {
                self.escaped = true;
                self.prev_alnum = false;
                self.prev_backslash = true;
                return;
            }
            match (self.nesting, b) {
                (QuoteNesting::Double, b'"') => self.nesting = QuoteNesting::None,
                (QuoteNesting::Double, b'\'') if !self.prev_alnum => {
                    self.nesting = QuoteNesting::DoubleThenSingle;
                }
                (QuoteNesting::Single, b'\'') => self.nesting = QuoteNesting::None,
                (QuoteNesting::Single, b'"') if !self.prev_alnum => {
                    self.nesting = QuoteNesting::SingleThenDouble;
                }
                (QuoteNesting::DoubleThenSingle, b'\'') => self.nesting = QuoteNesting::Double,
                (QuoteNesting::DoubleThenSingle, b'"') => self.nesting = QuoteNesting::None,
                (QuoteNesting::SingleThenDouble, b'"') => self.nesting = QuoteNesting::Single,
                (QuoteNesting::SingleThenDouble, b'\'') => self.nesting = QuoteNesting::None,
                _ => {}
            }
            self.prev_alnum = b.is_ascii_alphanumeric();
            self.prev_backslash = false;
        } else {
            if b == b'"' && !self.prev_alnum && !self.prev_backslash {
                self.nesting = QuoteNesting::Double;
            } else if b == b'\'' && !self.prev_alnum && !self.prev_backslash {
                self.nesting = QuoteNesting::Single;
            }
            self.prev_backslash = (b == b'\\') && !self.prev_backslash;
            self.prev_alnum = b.is_ascii_alphanumeric();
        }
    }

    #[inline]
    pub(crate) fn advance_slice(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.step(b);
        }
    }

    #[inline]
    pub(crate) fn is_open(self, q: u8) -> bool {
        match q {
            b'"' => matches!(
                self.nesting,
                QuoteNesting::Double
                    | QuoteNesting::DoubleThenSingle
                    | QuoteNesting::SingleThenDouble
            ),
            b'\'' => matches!(
                self.nesting,
                QuoteNesting::Single
                    | QuoteNesting::DoubleThenSingle
                    | QuoteNesting::SingleThenDouble
            ),
            _ => false,
        }
    }

    /// Preserves enclosing quote nesting across a redacted contextual interior
    /// span while clearing transient escape and look-behind flags.
    #[inline]
    pub(crate) fn after_value(self) -> Self {
        Self {
            nesting: self.nesting,
            escaped: false,
            prev_alnum: false,
            prev_backslash: false,
        }
    }
}

/// Fixed `O(1)`-memory state machine skipping arbitrary horizontal separator
/// whitespace (`' '` / `'\t'`) after a validated KV or HTTP header `=` / `:`
/// separator without growing the streaming holdback buffer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ActiveContextWhitespace {
    pub(crate) key_id: usize,
    pub(crate) is_auth_header: bool,
    pub(crate) offset: u64,
    pub(crate) last2: [Option<u8>; 2],
    pub(crate) line_quote: LineQuoteState,
}

pub(crate) enum WhitespaceStep {
    /// All bytes of `input` were horizontal whitespace and should be emitted as plain.
    Continue,
    /// Whitespace run ended after `consumed` bytes (which should be emitted as plain),
    /// optionally transitioning to a detached contextual value scan at `input[consumed..]`.
    Done {
        consumed: usize,
        next_pending: Option<PendingContext>,
    },
}

impl ActiveContextWhitespace {
    pub(crate) fn new(
        key_id: usize,
        is_auth_header: bool,
        offset: u64,
        last2: [Option<u8>; 2],
        line_quote: LineQuoteState,
    ) -> Self {
        Self {
            key_id,
            is_auth_header,
            offset,
            last2,
            line_quote,
        }
    }

    pub(crate) fn consume(&mut self, input: &[u8]) -> WhitespaceStep {
        let mut i = 0usize;
        while i < input.len() && is_horiz_ws(input[i]) {
            i += 1;
        }
        if i == input.len() {
            if i > 0 {
                self.last2 = advance_prev2_slice(self.last2, input);
                self.line_quote.advance_slice(input);
                self.offset += i as u64;
            }
            return WhitespaceStep::Continue;
        }

        let b = input[i];
        if i > 0 {
            self.last2 = advance_prev2_slice(self.last2, &input[..i]);
            self.line_quote.advance_slice(&input[..i]);
            self.offset += i as u64;
        }
        if b == b'\r' || b == b'\n' {
            return WhitespaceStep::Done {
                consumed: i,
                next_pending: None,
            };
        }

        WhitespaceStep::Done {
            consumed: i,
            next_pending: Some(PendingContext::after_whitespace(
                self.key_id,
                self.is_auth_header,
            )),
        }
    }
}

/// Fixed `O(1)`-memory state machine suppressing an oversized contextual value
/// or PEM block directly from incoming byte slices without growing holdback memory.
pub(crate) struct ActiveContextSuppression {
    pub(crate) kind: SuppressionKind,
    pub(crate) key_id: usize,
    pub(crate) start_offset: u64,
    pub(crate) bytes_suppressed: u64,
    pub(crate) max_bytes: Option<u64>,
    pub(crate) escaped: bool,
    pub(crate) pending_quote: bool,
    pub(crate) last2: [Option<u8>; 2],
    line_quote_at_start: LineQuoteState,
    saw_newline: bool,
    end_target: [u8; 64],
    end_lps: [u8; 64],
    end_target_len: u8,
    end_match_pos: u8,
    pub(crate) hmac: Option<HmacSha256State>,
}

pub(crate) enum SuppressionStep {
    /// All bytes of the input slice were consumed; remain in suppression mode.
    Continue,
    /// Suppression terminated after consuming `consumed` bytes of the input slice.
    /// If `pending_quote_byte` is `true`, a quote byte held from a previous chunk
    /// belongs to plain output immediately after the redacted span and before
    /// `input[consumed..]`.
    Done {
        consumed: usize,
        pending_quote_byte: bool,
    },
}

impl ActiveContextSuppression {
    fn build_kmp(label: Option<&[u8]>) -> ([u8; 64], [u8; 64], u8) {
        let mut target = [0u8; 64];
        let mut lps = [0u8; 64];
        let Some(lbl) = label else {
            return (target, lps, 0);
        };
        let total = 9 + lbl.len() + 5;
        if lbl.is_empty() || total > 64 {
            return (target, lps, 0);
        }
        target[0..9].copy_from_slice(b"-----END ");
        target[9..9 + lbl.len()].copy_from_slice(lbl);
        target[9 + lbl.len()..total].copy_from_slice(b"-----");

        let mut len = 0usize;
        let mut i = 1usize;
        while i < total {
            if target[i] == target[len] {
                len += 1;
                lps[i] = len as u8;
                i += 1;
            } else if len > 0 {
                len = usize::from(lps[len - 1]);
            } else {
                lps[i] = 0;
                i += 1;
            }
        }
        (target, lps, total as u8)
    }

    pub(crate) fn new_single_line(
        syntax: ValueSyntax,
        key_id: usize,
        start_offset: u64,
        initial_bytes: &[u8],
        prev2_at_val_start: [Option<u8>; 2],
        line_quote_at_start: LineQuoteState,
        escaped: bool,
    ) -> Self {
        let kind = match syntax {
            ValueSyntax::JsonString => SuppressionKind::JsonString,
            ValueSyntax::QuotedKv(q) => SuppressionKind::QuotedKv(q),
            ValueSyntax::UnquotedKv => SuppressionKind::UnquotedKv,
            ValueSyntax::QueryValue => SuppressionKind::QueryValue,
            ValueSyntax::AuthHeaderLine => SuppressionKind::AuthHeaderLine,
        };
        let last2 = advance_prev2_slice(prev2_at_val_start, initial_bytes);
        Self {
            kind,
            key_id,
            start_offset,
            bytes_suppressed: initial_bytes.len() as u64,
            max_bytes: None,
            escaped,
            pending_quote: false,
            last2,
            line_quote_at_start,
            saw_newline: false,
            end_target: [0u8; 64],
            end_lps: [0u8; 64],
            end_target_len: 0,
            end_match_pos: 0,
            hmac: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_pem(
        syntax: ValueSyntax,
        mode: PemMode,
        label: Option<&[u8]>,
        key_id: usize,
        start_offset: u64,
        initial_bytes: &[u8],
        prev2_at_val_start: [Option<u8>; 2],
        line_quote_at_start: LineQuoteState,
    ) -> Self {
        let (end_target, end_lps, end_target_len) = Self::build_kmp(label);
        let last2 = advance_prev2_slice(prev2_at_val_start, initial_bytes);
        Self {
            kind: SuppressionKind::PemBlock { syntax, mode },
            key_id,
            start_offset,
            bytes_suppressed: initial_bytes.len() as u64,
            max_bytes: Some(MAX_PEM_SUPPRESSION_BYTES as u64),
            escaped: false,
            pending_quote: false,
            last2,
            line_quote_at_start,
            saw_newline: false,
            end_target,
            end_lps,
            end_target_len,
            end_match_pos: 0,
            hmac: None,
        }
    }

    #[inline]
    pub(crate) fn attach_hmac(&mut self, mut state: HmacSha256State, initial_bytes: &[u8]) {
        state.update(initial_bytes);
        self.hmac = Some(state);
    }

    #[inline]
    fn accept_byte(&mut self, b: u8) {
        self.bytes_suppressed += 1;
        self.last2 = [self.last2[1], Some(b)];
        if b == b'\r' || b == b'\n' {
            self.saw_newline = true;
        }
        if let Some(h) = self.hmac.as_mut() {
            h.update(&[b]);
        }
    }

    #[inline]
    pub(crate) fn final_line_quote(&self) -> LineQuoteState {
        let is_unquoted_multiline_pem = matches!(
            self.kind,
            SuppressionKind::PemBlock {
                syntax: ValueSyntax::UnquotedKv
                    | ValueSyntax::QueryValue
                    | ValueSyntax::AuthHeaderLine,
                mode: PemMode::Multiline,
            }
        );
        if self.saw_newline && is_unquoted_multiline_pem {
            LineQuoteState::default()
        } else {
            self.line_quote_at_start.after_value()
        }
    }

    #[inline]
    fn advance_end_matcher(&mut self, b: u8) -> bool {
        let tlen = usize::from(self.end_target_len);
        if tlen == 0 {
            return false;
        }
        let mut pos = usize::from(self.end_match_pos);
        while pos > 0 && self.end_target[pos] != b {
            pos = usize::from(self.end_lps[pos - 1]);
        }
        if self.end_target[pos] == b {
            pos += 1;
            if pos == tlen {
                self.end_match_pos = 0;
                return true;
            }
        }
        self.end_match_pos = pos as u8;
        false
    }

    #[inline]
    fn hit_cap(&self) -> bool {
        self.max_bytes
            .is_some_and(|cap| self.bytes_suppressed >= cap)
    }

    /// Consumes bytes from `input` in `O(1)` time per byte until a bounded
    /// termination condition is reached or `input` is exhausted.
    pub(crate) fn consume(&mut self, input: &[u8]) -> SuppressionStep {
        if self.hit_cap() {
            return SuppressionStep::Done {
                consumed: 0,
                pending_quote_byte: false,
            };
        }

        let mut i = 0usize;
        while i < input.len() {
            let b = input[i];

            // Resolve a deferred quote from the previous byte/chunk using the follower check.
            if self.pending_quote {
                self.pending_quote = false;
                if is_quote_close_follower(b) {
                    return SuppressionStep::Done {
                        consumed: i,
                        pending_quote_byte: true,
                    };
                }
                // Quote was part of the secret value itself; retroactively accept it.
                self.accept_byte(b'"');
                if self.advance_end_matcher(b'"') || self.hit_cap() {
                    return SuppressionStep::Done {
                        consumed: i,
                        pending_quote_byte: false,
                    };
                }
            }

            match self.kind {
                SuppressionKind::AuthHeaderLine => {
                    if b == b'\r' || b == b'\n' {
                        return SuppressionStep::Done {
                            consumed: i,
                            pending_quote_byte: false,
                        };
                    }
                    self.accept_byte(b);
                    i += 1;
                }
                SuppressionKind::JsonString => {
                    // Raw CR/LF always ends a single-line value, even right after a backslash.
                    if b == b'\r' || b == b'\n' {
                        return SuppressionStep::Done {
                            consumed: i,
                            pending_quote_byte: false,
                        };
                    }
                    if self.escaped {
                        self.escaped = false;
                        self.accept_byte(b);
                        i += 1;
                    } else if b == b'\\' {
                        self.escaped = true;
                        self.accept_byte(b);
                        i += 1;
                    } else if b == b'"' {
                        return SuppressionStep::Done {
                            consumed: i,
                            pending_quote_byte: false,
                        };
                    } else {
                        self.accept_byte(b);
                        i += 1;
                    }
                }
                SuppressionKind::QuotedKv(q) => {
                    if b == b'\r' || b == b'\n' {
                        return SuppressionStep::Done {
                            consumed: i,
                            pending_quote_byte: false,
                        };
                    }
                    if self.escaped {
                        self.escaped = false;
                        self.accept_byte(b);
                        i += 1;
                    } else if b == b'\\' {
                        self.escaped = true;
                        self.accept_byte(b);
                        i += 1;
                    } else if b == q {
                        return SuppressionStep::Done {
                            consumed: i,
                            pending_quote_byte: false,
                        };
                    } else {
                        self.accept_byte(b);
                        i += 1;
                    }
                }
                SuppressionKind::UnquotedKv | SuppressionKind::QueryValue => {
                    if b == b'\r' || b == b'\n' || matches!(b, b' ' | b'\t' | 0x0B | 0x0C) {
                        return SuppressionStep::Done {
                            consumed: i,
                            pending_quote_byte: false,
                        };
                    }
                    if matches!(self.kind, SuppressionKind::QueryValue) && matches!(b, b'&' | b'#')
                    {
                        return SuppressionStep::Done {
                            consumed: i,
                            pending_quote_byte: false,
                        };
                    }
                    if self.escaped {
                        self.escaped = false;
                        self.accept_byte(b);
                        i += 1;
                    } else if b == b'\\' {
                        self.escaped = true;
                        self.accept_byte(b);
                        i += 1;
                    } else if b == b'"' {
                        if let Some(&next) = input.get(i + 1) {
                            if is_quote_close_follower(next) {
                                return SuppressionStep::Done {
                                    consumed: i,
                                    pending_quote_byte: false,
                                };
                            }
                            self.accept_byte(b);
                            i += 1;
                        } else {
                            // Need the next chunk (or EOF) to decide if `"` closes an enclosing JSON string.
                            self.pending_quote = true;
                            return SuppressionStep::Continue;
                        }
                    } else {
                        self.accept_byte(b);
                        i += 1;
                    }
                }
                SuppressionKind::PemBlock { syntax, mode } => {
                    let mut cur_mode = mode;
                    if cur_mode == PemMode::AwaitingArmorEol {
                        if is_horiz_ws(b) {
                            self.accept_byte(b);
                            i += 1;
                            if self.hit_cap() {
                                return SuppressionStep::Done {
                                    consumed: i,
                                    pending_quote_byte: false,
                                };
                            }
                            continue;
                        }
                        if b == b'\r' || b == b'\n' {
                            self.kind = SuppressionKind::PemBlock {
                                syntax,
                                mode: PemMode::Multiline,
                            };
                            self.accept_byte(b);
                            i += 1;
                            if self.hit_cap() {
                                return SuppressionStep::Done {
                                    consumed: i,
                                    pending_quote_byte: false,
                                };
                            }
                            continue;
                        }
                        cur_mode = PemMode::SingleLine;
                        self.kind = SuppressionKind::PemBlock {
                            syntax,
                            mode: PemMode::SingleLine,
                        };
                    }

                    let multiline = cur_mode == PemMode::Multiline;
                    let (quote, quote_needs_follower, respect_escapes) =
                        pem_syntax_flags(syntax, multiline);

                    // Single-line PEM blocks always terminate on raw CR/LF even right after `\`.
                    if !multiline && (b == b'\r' || b == b'\n') {
                        return SuppressionStep::Done {
                            consumed: i,
                            pending_quote_byte: false,
                        };
                    }
                    if respect_escapes && self.escaped {
                        self.escaped = false;
                        self.accept_byte(b);
                        i += 1;
                        if self.advance_end_matcher(b) || self.hit_cap() {
                            return SuppressionStep::Done {
                                consumed: i,
                                pending_quote_byte: false,
                            };
                        }
                        continue;
                    }
                    if respect_escapes && b == b'\\' {
                        self.escaped = true;
                        self.accept_byte(b);
                        i += 1;
                        if self.advance_end_matcher(b) || self.hit_cap() {
                            return SuppressionStep::Done {
                                consumed: i,
                                pending_quote_byte: false,
                            };
                        }
                        continue;
                    }
                    if let Some(q) = quote {
                        let is_closing_quote = b == q || (!multiline && b == b'"');
                        if is_closing_quote {
                            if quote_needs_follower && b == b'"' {
                                if let Some(&next) = input.get(i + 1) {
                                    if is_quote_close_follower(next) {
                                        return SuppressionStep::Done {
                                            consumed: i,
                                            pending_quote_byte: false,
                                        };
                                    }
                                    self.accept_byte(b);
                                    i += 1;
                                    if self.advance_end_matcher(b) || self.hit_cap() {
                                        return SuppressionStep::Done {
                                            consumed: i,
                                            pending_quote_byte: false,
                                        };
                                    }
                                    continue;
                                } else {
                                    self.pending_quote = true;
                                    return SuppressionStep::Continue;
                                }
                            } else {
                                return SuppressionStep::Done {
                                    consumed: i,
                                    pending_quote_byte: false,
                                };
                            }
                        }
                    }

                    self.accept_byte(b);
                    i += 1;
                    if self.advance_end_matcher(b) || self.hit_cap() {
                        return SuppressionStep::Done {
                            consumed: i,
                            pending_quote_byte: false,
                        };
                    }
                }
            }
        }

        SuppressionStep::Continue
    }

    pub(crate) fn finalize_digest(&mut self) -> Option<[u8; 32]> {
        self.hmac.take().map(HmacSha256State::finalize)
    }

    pub(crate) fn take_pending_quote_at_eof(&mut self) -> bool {
        let had = self.pending_quote;
        self.pending_quote = false;
        had
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct PendingContext {
    pub(crate) key_id: usize,
    /// When `true`, the contextual key, separator, and horizontal whitespace were
    /// already emitted prior to `window[0]`, so `window[0]` is the first value
    /// boundary byte and a `NoMatch` must resume scanning at `pos = 0` rather
    /// than skipping `window[0]`.
    pub(crate) detached: bool,
    state: ContextScanState,
}

impl PendingContext {
    pub(crate) fn after_whitespace(key_id: usize, is_auth_header: bool) -> Self {
        Self {
            key_id,
            detached: true,
            state: ContextScanState::AfterWhitespace { is_auth_header },
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum ContextScanState {
    ParsingHeader,
    AfterWhitespace {
        is_auth_header: bool,
    },
    ScanningValue {
        syntax: ValueSyntax,
        /// Offset of `val_start` relative to `cand`.
        val_start_rel: usize,
        /// Current scan cursor relative to `cand`.
        cursor_rel: usize,
        escaped: bool,
    },
}

pub(crate) enum ContextEval {
    Match {
        redact_start: usize,
        end: usize,
        rule: RuleKind,
        checksum_verified: bool,
        key_id: usize,
    },
    BeginSuppression {
        redact_start: usize,
        consumed_to: usize,
        suppression: Box<ActiveContextSuppression>,
    },
    BeginWhitespace {
        consumed_to: usize,
        whitespace: ActiveContextWhitespace,
    },
    NoMatch,
    NeedMoreBytes(PendingContext),
}

#[inline]
fn advance_prev2_slice(prev2: [Option<u8>; 2], bytes: &[u8]) -> [Option<u8>; 2] {
    match bytes.len() {
        0 => prev2,
        1 => [prev2[1], Some(bytes[0])],
        n => [Some(bytes[n - 2]), Some(bytes[n - 1])],
    }
}

#[inline]
pub(crate) fn is_quote_close_follower(b: u8) -> bool {
    matches!(
        b,
        b',' | b'}' | b']' | b':' | b' ' | b'\t' | 0x0B | 0x0C | b'\r' | b'\n'
    )
}

#[inline]
fn is_json_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

#[inline]
fn is_horiz_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

#[inline]
fn is_pem_label_byte(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ' || b == b'-'
}

/// Explicit non-secret placeholder filter ONLY (`<= 32` bytes).
/// Intentionally does NOT filter short passwords, repeated digits like `"0000"`,
/// or real default passwords such as `"changeme"`.
pub(crate) fn is_non_secret_placeholder(val: &[u8]) -> bool {
    if val.is_empty() || val.len() > 32 {
        return false;
    }
    // Pre-masked ASCII '*' runs of length >= 3.
    if val.len() >= 3 && val.iter().all(|&b| b == b'*') {
        return true;
    }
    // Pre-masked UTF-8 bullet '•' (E2 80 A2) runs of >= 3 chars (9..=30 bytes).
    if val.len() >= 9 && val.len() % 3 == 0 && val.chunks_exact(3).all(|c| c == [0xE2, 0x80, 0xA2])
    {
        return true;
    }
    const LITERALS: &[&[u8]] = &[
        b"null",
        b"true",
        b"false",
        b"none",
        b"empty",
        b"undefined",
        b"[redacted]",
        b"<redacted>",
        b"redacted",
        b"placeholder",
    ];
    LITERALS.iter().any(|lit| val.eq_ignore_ascii_case(lit))
}

enum HeaderParse {
    Ready {
        syntax: ValueSyntax,
        val_start: usize,
    },
    SkipWhitespace {
        consumed_to: usize,
        is_auth_header: bool,
    },
    NeedMore,
    NoMatch,
}

fn parse_context_header(
    ctx: &CompiledContext,
    key_id: usize,
    cand: usize,
    window: &[u8],
    prev2: [Option<u8>; 2],
    line_quote: LineQuoteState,
    is_eof: bool,
) -> HeaderParse {
    let prev1 = if cand >= 1 {
        Some(window[cand - 1])
    } else {
        prev2[1]
    };
    let prev0 = if cand >= 2 {
        Some(window[cand - 2])
    } else if cand == 1 {
        prev2[1]
    } else {
        prev2[0]
    };
    let key = &ctx.keys[key_id];
    let key_end = cand + key.len;

    // 1. JSON `"key" : "value"` (bounded 2-byte look-behind prevents escaped `\"key\"`).
    if ctx.redact_json
        && prev1 == Some(b'"')
        && matches!(
            prev0,
            None | Some(b'{') | Some(b',') | Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n')
        )
    {
        match window.get(key_end) {
            None => {
                return if is_eof {
                    HeaderParse::NoMatch
                } else {
                    HeaderParse::NeedMore
                }
            }
            Some(b'"') => {
                let mut p = key_end + 1;
                let mut ws1 = 0usize;
                while ws1 < MAX_SEPARATOR_WS {
                    match window.get(p) {
                        None => {
                            return if is_eof {
                                HeaderParse::NoMatch
                            } else {
                                HeaderParse::NeedMore
                            }
                        }
                        Some(&b) if is_json_ws(b) => {
                            p += 1;
                            ws1 += 1;
                        }
                        Some(_) => break,
                    }
                }
                match window.get(p) {
                    None => {
                        return if is_eof {
                            HeaderParse::NoMatch
                        } else {
                            HeaderParse::NeedMore
                        }
                    }
                    Some(b':') => p += 1,
                    Some(_) => return HeaderParse::NoMatch,
                }
                let mut ws2 = 0usize;
                while ws2 < MAX_SEPARATOR_WS {
                    match window.get(p) {
                        None => {
                            return if is_eof {
                                HeaderParse::NoMatch
                            } else {
                                HeaderParse::NeedMore
                            }
                        }
                        Some(&b) if is_json_ws(b) => {
                            p += 1;
                            ws2 += 1;
                        }
                        Some(_) => break,
                    }
                }
                match window.get(p) {
                    None => {
                        return if is_eof {
                            HeaderParse::NoMatch
                        } else {
                            HeaderParse::NeedMore
                        }
                    }
                    Some(b'"') => {
                        return HeaderParse::Ready {
                            syntax: ValueSyntax::JsonString,
                            val_start: p + 1,
                        };
                    }
                    Some(_) => return HeaderParse::NoMatch,
                }
            }
            Some(_) => {
                // Not a closing JSON key quote; fall through to KV/header matching so
                // embedded secrets inside quoted strings (e.g. `{"msg": "password=..."}`,
                // `{"hdr": "Authorization: Bearer ..."}`, or `"password=..."` at start
                // of input) are still redacted.
            }
        }
    }

    // 2. URL Query (`?` or `&` boundary selects query rule before KV).
    if ctx.redact_query && matches!(prev1, Some(b'?') | Some(b'&')) {
        match window.get(key_end) {
            None => {
                return if is_eof {
                    HeaderParse::NoMatch
                } else {
                    HeaderParse::NeedMore
                }
            }
            Some(b'=') => {
                return HeaderParse::Ready {
                    syntax: ValueSyntax::QueryValue,
                    val_start: key_end + 1,
                };
            }
            Some(b':') if ctx.redact_headers || ctx.redact_kv => {
                // Fall through to header/KV path for `:` separator.
            }
            Some(_) => return HeaderParse::NoMatch,
        }
    }

    // 3. HTTP Header / KV (`=` or `:` + optional horizontal whitespace).
    if prev1.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return HeaderParse::NoMatch;
    }
    let sep = match window.get(key_end) {
        None => {
            return if is_eof {
                HeaderParse::NoMatch
            } else {
                HeaderParse::NeedMore
            }
        }
        Some(&b) if b == b'=' || b == b':' => b,
        Some(_) => return HeaderParse::NoMatch,
    };

    let enabled = if key.is_auth_header {
        ctx.redact_headers || ctx.redact_kv
    } else if sep == b'=' {
        ctx.redact_kv
    } else {
        ctx.redact_headers || ctx.redact_kv
    };
    if !enabled {
        return HeaderParse::NoMatch;
    }

    let mut p = key_end + 1;
    let mut ws = 0usize;
    while ws < MAX_SEPARATOR_WS {
        match window.get(p) {
            None => {
                return if is_eof {
                    HeaderParse::NoMatch
                } else {
                    HeaderParse::NeedMore
                }
            }
            Some(&b) if is_horiz_ws(b) => {
                p += 1;
                ws += 1;
            }
            Some(_) => break,
        }
    }
    if ws == MAX_SEPARATOR_WS {
        return HeaderParse::SkipWhitespace {
            consumed_to: p,
            is_auth_header: key.is_auth_header,
        };
    }

    let mut lq_at_p = line_quote;
    lq_at_p.advance_slice(&window[cand..p]);
    match resolve_value_start(window, p, key.is_auth_header, lq_at_p, is_eof) {
        ValueStart::Ready { syntax, val_start } => HeaderParse::Ready { syntax, val_start },
        ValueStart::NeedMore => HeaderParse::NeedMore,
        ValueStart::NoMatch => HeaderParse::NoMatch,
    }
}

/// Disjoint HTTP authentication scheme prefixes that carry no secret material
/// when followed only by horizontal whitespace before a closing string quote,
/// raw CR/LF, or EOF.
const AUTH_SCHEME_PREFIXES: &[&[u8]] = &[
    b"bearer",
    b"basic",
    b"digest",
    b"token",
    b"aws4-hmac-sha256",
    b"negotiate",
    b"ntlm",
    b"oauth",
    b"dpop",
    b"hoba",
    b"mutual",
    b"scram-sha-256",
    b"apikey",
    b"api-key",
];

/// Bounded lookahead cap for fail-closed closing-quote disambiguation.
/// Keeps worst-case contextual holdback well below `STREAM_HOLDBACK_BYTES` (`2048` B).
const MAX_QUOTE_PROBE_BYTES: usize = 256;
const MAX_STRUCTURAL_PROBE_DEPTH: u8 = 8;
const MAX_STRUCTURAL_PROBE_DEPTH_V020: u8 = 4;
const MAX_CONTAINER_STACK: usize = 8;
const MAX_LOGFMT_KEY_LEN: usize = 32;
const MAX_INTERVENING_LOGFMT_PAIRS: usize = 4;

#[cfg(test)]
mod probe_stats {
    use core::cell::Cell;

    thread_local! {
        static PROBE_CALLS: Cell<u64> = const { Cell::new(0) };
        static PROBE_DISTINCT_BYTES: Cell<u64> = const { Cell::new(0) };
        static MAX_PROBE_SPAN: Cell<usize> = const { Cell::new(0) };
        static ACTIVE: Cell<bool> = const { Cell::new(false) };
        static CURRENT_START: Cell<usize> = const { Cell::new(0) };
        static CURRENT_MAX_END: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) struct ProbeGuard;

    impl ProbeGuard {
        #[inline]
        pub(super) fn enter(start: usize) -> Self {
            ACTIVE.with(|a| a.set(true));
            CURRENT_START.with(|s| s.set(start));
            CURRENT_MAX_END.with(|e| e.set(start));
            Self
        }
    }

    impl Drop for ProbeGuard {
        fn drop(&mut self) {
            let start = CURRENT_START.with(Cell::get);
            let max_end = CURRENT_MAX_END.with(Cell::get);
            let span = max_end.saturating_sub(start);
            ACTIVE.with(|a| a.set(false));
            PROBE_CALLS.with(|c| c.set(c.get() + 1));
            PROBE_DISTINCT_BYTES.with(|b| b.set(b.get() + span as u64));
            MAX_PROBE_SPAN.with(|m| m.set(m.get().max(span)));
        }
    }

    #[inline]
    pub(super) fn note_offset(idx: usize) {
        ACTIVE.with(|a| {
            if a.get() {
                let start = CURRENT_START.with(Cell::get);
                if idx >= start {
                    CURRENT_MAX_END.with(|e| e.set(e.get().max(idx + 1)));
                }
            }
        });
    }

    #[inline]
    pub(super) fn note_range(start_idx: usize, end_idx: usize) {
        ACTIVE.with(|a| {
            if a.get() && end_idx > start_idx {
                let start = CURRENT_START.with(Cell::get);
                if end_idx > start {
                    CURRENT_MAX_END.with(|e| e.set(e.get().max(end_idx)));
                }
            }
        });
    }

    pub(super) fn reset() {
        PROBE_CALLS.with(|c| c.set(0));
        PROBE_DISTINCT_BYTES.with(|b| b.set(0));
        MAX_PROBE_SPAN.with(|m| m.set(0));
    }

    pub(super) fn snapshot() -> (u64, u64, usize) {
        (
            PROBE_CALLS.with(Cell::get),
            PROBE_DISTINCT_BYTES.with(Cell::get),
            MAX_PROBE_SPAN.with(Cell::get),
        )
    }
}

#[inline]
fn probe_get(window: &[u8], idx: usize) -> Option<u8> {
    #[cfg(test)]
    if idx < window.len() {
        probe_stats::note_offset(idx);
    }
    window.get(idx).copied()
}

#[inline]
fn probe_byte_at(window: &[u8], idx: usize) -> u8 {
    #[cfg(test)]
    probe_stats::note_offset(idx);
    window[idx]
}

#[derive(Clone, Copy)]
struct QuoteProbeCtx {
    q: u8,
    is_eof: bool,
    limit: usize,
}

#[derive(Clone, Copy, Default)]
struct ContainerStack {
    slots: [u8; MAX_CONTAINER_STACK],
    len: u8,
}

impl ContainerStack {
    #[inline]
    fn is_empty(self) -> bool {
        self.len == 0
    }

    #[inline]
    fn len(self) -> u8 {
        self.len
    }

    #[inline]
    fn top(self) -> Option<u8> {
        if self.len == 0 {
            None
        } else {
            Some(self.slots[usize::from(self.len - 1)])
        }
    }

    #[inline]
    fn push(&mut self, expected_close: u8) -> bool {
        let idx = usize::from(self.len);
        if idx >= MAX_CONTAINER_STACK {
            return false;
        }
        self.slots[idx] = expected_close;
        self.len += 1;
        true
    }

    #[inline]
    fn pop_matching(&mut self, close: u8) -> bool {
        if self.len == 0 {
            return false;
        }
        let idx = usize::from(self.len - 1);
        if self.slots[idx] != close {
            return false;
        }
        self.len -= 1;
        true
    }
}

#[derive(Clone, Copy, Default)]
struct SepSeed {
    in_object: bool,
    prior_unquoted: bool,
    prior_quoted: bool,
    prior_keyword: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClosingQuoteProbe {
    Closing,
    NotClosing,
    NeedMore,
}

enum StepPos {
    At(usize),
    Eof,
    NeedMore,
    Limit,
}

#[inline]
fn is_inline_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | 0x0B | 0x0C)
}

#[inline]
fn is_value_end_after_quote(b: u8, q: u8) -> bool {
    let other_q = if q == b'"' { b'\'' } else { b'"' };
    is_quote_close_follower(b) || b == other_q || matches!(b, b';' | b')')
}

fn skip_horiz_ws_bounded(window: &[u8], mut i: usize, is_eof: bool, limit: usize) -> StepPos {
    loop {
        if i >= limit {
            return StepPos::Limit;
        }
        match probe_get(window, i) {
            None => {
                return if is_eof {
                    StepPos::Eof
                } else {
                    StepPos::NeedMore
                };
            }
            Some(b) if is_horiz_ws(b) => i += 1,
            Some(_) => return StepPos::At(i),
        }
    }
}

fn scan_quoted_string_bounded(
    window: &[u8],
    open_q_pos: usize,
    q: u8,
    is_eof: bool,
    limit: usize,
) -> StepPos {
    let mut i = open_q_pos + 1;
    let mut escaped = false;
    loop {
        if i >= limit {
            return StepPos::Limit;
        }
        match probe_get(window, i) {
            None => {
                return if is_eof {
                    StepPos::Eof
                } else {
                    StepPos::NeedMore
                };
            }
            Some(b) => {
                if b == b'\r' || b == b'\n' {
                    return StepPos::Eof;
                }
                if escaped {
                    escaped = false;
                    i += 1;
                } else if b == b'\\' {
                    escaped = true;
                    i += 1;
                } else if b == q {
                    return StepPos::At(i);
                } else {
                    i += 1;
                }
            }
        }
    }
}

fn scan_json_literal_or_number_bounded(
    window: &[u8],
    start: usize,
    is_eof: bool,
    limit: usize,
) -> StepPos {
    let first = probe_byte_at(window, start);
    let lit: Option<&[u8]> = match first {
        b't' => Some(b"true"),
        b'f' => Some(b"false"),
        b'n' => Some(b"null"),
        _ => None,
    };
    if let Some(word) = lit {
        let end = start + word.len();
        if end > limit {
            return StepPos::Limit;
        }
        let rem = &window[start..];
        if rem.len() < word.len() {
            #[cfg(test)]
            probe_stats::note_range(start, window.len());
            return if word.starts_with(rem) && !is_eof {
                StepPos::NeedMore
            } else {
                StepPos::Limit
            };
        }
        #[cfg(test)]
        probe_stats::note_range(start, end);
        return if &rem[..word.len()] == word {
            StepPos::At(end)
        } else {
            StepPos::Limit
        };
    }

    let mut i = start;
    if first == b'-' {
        i += 1;
    }
    let mut saw_int_digit = false;
    loop {
        if i >= limit {
            return StepPos::Limit;
        }
        match probe_get(window, i) {
            None => {
                return if !is_eof {
                    StepPos::NeedMore
                } else if saw_int_digit {
                    StepPos::At(i)
                } else {
                    StepPos::Limit
                };
            }
            Some(b) if b.is_ascii_digit() => {
                saw_int_digit = true;
                i += 1;
            }
            Some(_) => break,
        }
    }
    if !saw_int_digit {
        return StepPos::Limit;
    }

    if probe_get(window, i) == Some(b'.') {
        i += 1;
        let mut saw_frac_digit = false;
        loop {
            if i >= limit {
                return StepPos::Limit;
            }
            match probe_get(window, i) {
                None => {
                    return if !is_eof {
                        StepPos::NeedMore
                    } else if saw_frac_digit {
                        StepPos::At(i)
                    } else {
                        StepPos::Limit
                    };
                }
                Some(b) if b.is_ascii_digit() => {
                    saw_frac_digit = true;
                    i += 1;
                }
                Some(_) => break,
            }
        }
        if !saw_frac_digit {
            return StepPos::Limit;
        }
    }

    if matches!(probe_get(window, i), Some(b'e' | b'E')) {
        i += 1;
        if i >= limit {
            return StepPos::Limit;
        }
        match probe_get(window, i) {
            None => {
                return if is_eof {
                    StepPos::Limit
                } else {
                    StepPos::NeedMore
                };
            }
            Some(b'+' | b'-') => i += 1,
            Some(_) => {}
        }
        let mut saw_exp_digit = false;
        loop {
            if i >= limit {
                return StepPos::Limit;
            }
            match probe_get(window, i) {
                None => {
                    return if !is_eof {
                        StepPos::NeedMore
                    } else if saw_exp_digit {
                        StepPos::At(i)
                    } else {
                        StepPos::Limit
                    };
                }
                Some(b) if b.is_ascii_digit() => {
                    saw_exp_digit = true;
                    i += 1;
                }
                Some(_) => break,
            }
        }
        if !saw_exp_digit {
            return StepPos::Limit;
        }
    }

    StepPos::At(i)
}

fn probe_closing_delims(
    window: &[u8],
    mut i: usize,
    ctx: QuoteProbeCtx,
    depth: u8,
    mut stack: ContainerStack,
    mut closed_outer: bool,
) -> ClosingQuoteProbe {
    if depth >= MAX_STRUCTURAL_PROBE_DEPTH {
        return ClosingQuoteProbe::NotClosing;
    }
    let mut saw_ws_after_delim = false;
    loop {
        if i >= ctx.limit {
            return ClosingQuoteProbe::NotClosing;
        }
        match probe_get(window, i) {
            None => {
                return if ctx.is_eof {
                    if stack.is_empty() && closed_outer {
                        ClosingQuoteProbe::Closing
                    } else {
                        ClosingQuoteProbe::NotClosing
                    }
                } else {
                    ClosingQuoteProbe::NeedMore
                };
            }
            Some(b @ (b'}' | b']')) => {
                if !stack.is_empty() {
                    if !stack.pop_matching(b) {
                        return ClosingQuoteProbe::NotClosing;
                    }
                } else {
                    closed_outer = true;
                }
                saw_ws_after_delim = false;
                i += 1;
            }
            Some(b) if is_horiz_ws(b) => {
                saw_ws_after_delim = true;
                i += 1;
            }
            Some(b'\r' | b'\n') => {
                return if stack.is_empty() && closed_outer {
                    ClosingQuoteProbe::Closing
                } else {
                    ClosingQuoteProbe::NotClosing
                };
            }
            Some(b',') => {
                let in_object = stack.top() == Some(b'}');
                return probe_after_sep(
                    window,
                    i,
                    ctx,
                    depth + 1,
                    stack,
                    closed_outer,
                    SepSeed {
                        in_object,
                        ..SepSeed::default()
                    },
                );
            }
            Some(b'{' | b'[') if saw_ws_after_delim => {
                if !stack.is_empty() || !closed_outer {
                    return ClosingQuoteProbe::NotClosing;
                }
                return probe_open_container(window, i, ctx, depth + 1, stack, true, true);
            }
            Some(_) => return ClosingQuoteProbe::NotClosing,
        }
    }
}

fn probe_open_container(
    window: &[u8],
    pos: usize,
    ctx: QuoteProbeCtx,
    depth: u8,
    mut stack: ContainerStack,
    closed_outer: bool,
    allow_eol: bool,
) -> ClosingQuoteProbe {
    if depth >= MAX_STRUCTURAL_PROBE_DEPTH {
        return ClosingQuoteProbe::NotClosing;
    }
    let open = probe_byte_at(window, pos);
    let close = if open == b'{' { b'}' } else { b']' };
    if !stack.push(close) {
        return ClosingQuoteProbe::NotClosing;
    }
    let i = match skip_horiz_ws_bounded(window, pos + 1, ctx.is_eof, ctx.limit) {
        StepPos::At(p) => p,
        StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
        StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
    };
    let b = probe_byte_at(window, i);
    if b == b'\r' || b == b'\n' {
        return if allow_eol && stack.len() == 1 {
            ClosingQuoteProbe::Closing
        } else {
            ClosingQuoteProbe::NotClosing
        };
    }
    if b == close {
        return probe_closing_delims(window, i, ctx, depth + 1, stack, closed_outer);
    }
    if open == b'{' {
        if b != ctx.q {
            return ClosingQuoteProbe::NotClosing;
        }
        let close_q = match scan_quoted_string_bounded(window, i, ctx.q, ctx.is_eof, ctx.limit) {
            StepPos::At(p) => p,
            StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
            StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
        };
        let after = match skip_horiz_ws_bounded(window, close_q + 1, ctx.is_eof, ctx.limit) {
            StepPos::At(p) => p,
            StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
            StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
        };
        if probe_byte_at(window, after) != b':' {
            return ClosingQuoteProbe::NotClosing;
        }
        return probe_after_sep(
            window,
            after,
            ctx,
            depth + 1,
            stack,
            closed_outer,
            SepSeed {
                in_object: true,
                prior_unquoted: false,
                prior_quoted: true,
                prior_keyword: false,
            },
        );
    }

    // `open == b'['`
    if b == ctx.q {
        let close_q = match scan_quoted_string_bounded(window, i, ctx.q, ctx.is_eof, ctx.limit) {
            StepPos::At(p) => p,
            StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
            StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
        };
        let after = match skip_horiz_ws_bounded(window, close_q + 1, ctx.is_eof, ctx.limit) {
            StepPos::At(p) => p,
            StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
            StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
        };
        return match probe_byte_at(window, after) {
            b'\r' | b'\n' if allow_eol && stack.len() == 1 && closed_outer => {
                ClosingQuoteProbe::Closing
            }
            b']' => probe_closing_delims(window, after, ctx, depth + 1, stack, closed_outer),
            b',' => probe_after_sep(
                window,
                after,
                ctx,
                depth + 1,
                stack,
                closed_outer,
                SepSeed {
                    in_object: false,
                    prior_unquoted: false,
                    prior_quoted: true,
                    prior_keyword: false,
                },
            ),
            _ => ClosingQuoteProbe::NotClosing,
        };
    }

    if b == b'{' || b == b'[' {
        return probe_open_container(window, i, ctx, depth + 1, stack, closed_outer, false);
    }

    if matches!(b, b't' | b'f' | b'n' | b'-' | b'0'..=b'9') {
        let is_keyword = matches!(b, b't' | b'f' | b'n');
        return match scan_json_literal_or_number_bounded(window, i, ctx.is_eof, ctx.limit) {
            StepPos::At(end) => {
                let after = match skip_horiz_ws_bounded(window, end, ctx.is_eof, ctx.limit) {
                    StepPos::At(p) => p,
                    StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
                    StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
                };
                match probe_byte_at(window, after) {
                    b']' if is_keyword => {
                        probe_closing_delims(window, after, ctx, depth + 1, stack, closed_outer)
                    }
                    b',' => probe_after_sep(
                        window,
                        after,
                        ctx,
                        depth + 1,
                        stack,
                        closed_outer,
                        SepSeed {
                            in_object: false,
                            prior_unquoted: true,
                            prior_quoted: false,
                            prior_keyword: is_keyword,
                        },
                    ),
                    _ => ClosingQuoteProbe::NotClosing,
                }
            }
            StepPos::NeedMore => ClosingQuoteProbe::NeedMore,
            StepPos::Eof | StepPos::Limit => ClosingQuoteProbe::NotClosing,
        };
    }

    ClosingQuoteProbe::NotClosing
}

fn probe_after_sep(
    window: &[u8],
    sep_pos: usize,
    ctx: QuoteProbeCtx,
    depth: u8,
    stack: ContainerStack,
    closed_outer: bool,
    seed: SepSeed,
) -> ClosingQuoteProbe {
    if depth >= MAX_STRUCTURAL_PROBE_DEPTH {
        return ClosingQuoteProbe::NotClosing;
    }
    let mut cur_sep_pos = sep_pos;
    let first_sep = probe_byte_at(window, sep_pos);
    let mut in_object = seed.in_object || first_sep == b':';
    let mut expect_key = if first_sep == b':' { false } else { in_object };
    let mut verified_quoted_elems = 0usize;
    let mut consumed_unquoted = seed.prior_unquoted;
    let mut saw_quoted_token = seed.prior_quoted;
    let mut saw_keyword = seed.prior_keyword;
    loop {
        let sep_b = probe_byte_at(window, cur_sep_pos);
        let i = match skip_horiz_ws_bounded(window, cur_sep_pos + 1, ctx.is_eof, ctx.limit) {
            StepPos::At(pos) => pos,
            StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
            StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
        };

        let b = probe_byte_at(window, i);
        if b == b'\r' || b == b'\n' {
            return if stack.is_empty() && (!consumed_unquoted || saw_quoted_token) {
                ClosingQuoteProbe::Closing
            } else {
                ClosingQuoteProbe::NotClosing
            };
        }

        if b == ctx.q {
            saw_quoted_token = true;
            let close_pos =
                match scan_quoted_string_bounded(window, i, ctx.q, ctx.is_eof, ctx.limit) {
                    StepPos::At(pos) => pos,
                    StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
                    StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
                };
            let after = match skip_horiz_ws_bounded(window, close_pos + 1, ctx.is_eof, ctx.limit) {
                StepPos::At(pos) => pos,
                StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
                StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
            };
            let next_b = probe_byte_at(window, after);
            if sep_b == b':' {
                match next_b {
                    b'\r' | b'\n' => {
                        return if stack.is_empty() {
                            ClosingQuoteProbe::Closing
                        } else {
                            ClosingQuoteProbe::NotClosing
                        };
                    }
                    b'}' => {
                        return probe_closing_delims(
                            window,
                            after,
                            ctx,
                            depth + 1,
                            stack,
                            closed_outer,
                        );
                    }
                    b',' => {
                        in_object = true;
                        expect_key = true;
                        cur_sep_pos = after;
                        continue;
                    }
                    _ => return ClosingQuoteProbe::NotClosing,
                }
            } else {
                match next_b {
                    b':' => {
                        if stack.is_empty() {
                            return ClosingQuoteProbe::Closing;
                        }
                        if in_object && expect_key {
                            return probe_after_sep(
                                window,
                                after,
                                ctx,
                                depth + 1,
                                stack,
                                closed_outer,
                                SepSeed {
                                    in_object: true,
                                    prior_unquoted: false,
                                    prior_quoted: true,
                                    prior_keyword: false,
                                },
                            );
                        }
                        return ClosingQuoteProbe::NotClosing;
                    }
                    b'\r' | b'\n' => {
                        return if stack.is_empty() && !expect_key && !consumed_unquoted {
                            ClosingQuoteProbe::Closing
                        } else {
                            ClosingQuoteProbe::NotClosing
                        };
                    }
                    b']' if !expect_key && !in_object => {
                        return probe_closing_delims(
                            window,
                            after,
                            ctx,
                            depth + 1,
                            stack,
                            closed_outer,
                        );
                    }
                    b',' if !expect_key => {
                        verified_quoted_elems += 1;
                        if verified_quoted_elems >= 2 && stack.is_empty() {
                            return ClosingQuoteProbe::Closing;
                        }
                        cur_sep_pos = after;
                        continue;
                    }
                    _ => return ClosingQuoteProbe::NotClosing,
                }
            }
        }

        if b == b'{' || b == b'[' {
            if expect_key {
                return ClosingQuoteProbe::NotClosing;
            }
            let allow_eol = stack.is_empty() && (!consumed_unquoted || saw_quoted_token);
            return probe_open_container(window, i, ctx, depth + 1, stack, closed_outer, allow_eol);
        }

        if matches!(b, b't' | b'f' | b'n' | b'-' | b'0'..=b'9') {
            if expect_key {
                return ClosingQuoteProbe::NotClosing;
            }
            let is_keyword = matches!(b, b't' | b'f' | b'n');
            consumed_unquoted = true;
            if is_keyword {
                saw_keyword = true;
            }
            match scan_json_literal_or_number_bounded(window, i, ctx.is_eof, ctx.limit) {
                StepPos::At(end) => {
                    let after = match skip_horiz_ws_bounded(window, end, ctx.is_eof, ctx.limit) {
                        StepPos::At(pos) => pos,
                        StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
                        StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
                    };
                    let next_b = probe_byte_at(window, after);
                    if next_b == b',' {
                        if in_object {
                            expect_key = true;
                        }
                        cur_sep_pos = after;
                        continue;
                    }
                    if (saw_quoted_token || saw_keyword)
                        && ((sep_b == b':' && next_b == b'}')
                            || (sep_b == b',' && !in_object && next_b == b']'))
                    {
                        return probe_closing_delims(
                            window,
                            after,
                            ctx,
                            depth + 1,
                            stack,
                            closed_outer,
                        );
                    }
                    return ClosingQuoteProbe::NotClosing;
                }
                StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
                StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
            }
        }

        return ClosingQuoteProbe::NotClosing;
    }
}

/// Verbatim `v0.2.0` JSON closing-delimiter lookahead helper (`MAX_STRUCTURAL_PROBE_DEPTH_V020 = 4`,
/// identical `256`-byte lookahead cap) conjoined with the container-balanced probe to guarantee
/// structural monotonicity (`v0.2.1` never redacts less than `v0.2.0` on any input).
fn probe_closing_delims_v020(
    window: &[u8],
    mut i: usize,
    ctx: QuoteProbeCtx,
    depth: u8,
) -> ClosingQuoteProbe {
    if depth >= MAX_STRUCTURAL_PROBE_DEPTH_V020 {
        return ClosingQuoteProbe::NotClosing;
    }
    let mut saw_ws_after_delim = false;
    loop {
        if i >= ctx.limit {
            return ClosingQuoteProbe::NotClosing;
        }
        match probe_get(window, i) {
            None => {
                return if ctx.is_eof {
                    ClosingQuoteProbe::Closing
                } else {
                    ClosingQuoteProbe::NeedMore
                };
            }
            Some(b'}' | b']') => {
                saw_ws_after_delim = false;
                i += 1;
            }
            Some(b) if is_horiz_ws(b) => {
                saw_ws_after_delim = true;
                i += 1;
            }
            Some(b'\r' | b'\n') => return ClosingQuoteProbe::Closing,
            Some(b',') => {
                return probe_after_sep_v020(window, i, ctx, depth + 1, false);
            }
            Some(b'{' | b'[') if saw_ws_after_delim => {
                return probe_open_container_v020(window, i, ctx, depth + 1, true);
            }
            Some(_) => return ClosingQuoteProbe::NotClosing,
        }
    }
}

/// Verbatim `v0.2.0` JSON open-container lookahead helper.
fn probe_open_container_v020(
    window: &[u8],
    pos: usize,
    ctx: QuoteProbeCtx,
    depth: u8,
    allow_eol: bool,
) -> ClosingQuoteProbe {
    if depth >= MAX_STRUCTURAL_PROBE_DEPTH_V020 {
        return ClosingQuoteProbe::NotClosing;
    }
    let open = probe_byte_at(window, pos);
    let close = if open == b'{' { b'}' } else { b']' };
    let i = match skip_horiz_ws_bounded(window, pos + 1, ctx.is_eof, ctx.limit) {
        StepPos::At(p) => p,
        StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
        StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
    };
    let b = probe_byte_at(window, i);
    if b == b'\r' || b == b'\n' {
        return if allow_eol {
            ClosingQuoteProbe::Closing
        } else {
            ClosingQuoteProbe::NotClosing
        };
    }
    if b == close {
        if !allow_eol {
            return ClosingQuoteProbe::NotClosing;
        }
        return probe_closing_delims_v020(window, i, ctx, depth + 1);
    }
    if open == b'{' {
        if b != ctx.q {
            return ClosingQuoteProbe::NotClosing;
        }
        let close_q = match scan_quoted_string_bounded(window, i, ctx.q, ctx.is_eof, ctx.limit) {
            StepPos::At(p) => p,
            StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
            StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
        };
        let after = match skip_horiz_ws_bounded(window, close_q + 1, ctx.is_eof, ctx.limit) {
            StepPos::At(p) => p,
            StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
            StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
        };
        return if probe_byte_at(window, after) == b':' {
            ClosingQuoteProbe::Closing
        } else {
            ClosingQuoteProbe::NotClosing
        };
    }

    if b == ctx.q {
        let close_q = match scan_quoted_string_bounded(window, i, ctx.q, ctx.is_eof, ctx.limit) {
            StepPos::At(p) => p,
            StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
            StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
        };
        let after = match skip_horiz_ws_bounded(window, close_q + 1, ctx.is_eof, ctx.limit) {
            StepPos::At(p) => p,
            StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
            StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
        };
        return match probe_byte_at(window, after) {
            b'\r' | b'\n' => ClosingQuoteProbe::Closing,
            b']' => probe_closing_delims_v020(window, after, ctx, depth + 1),
            b',' => probe_after_sep_v020(window, after, ctx, depth + 1, false),
            _ => ClosingQuoteProbe::NotClosing,
        };
    }

    if matches!(b, b't' | b'f' | b'n' | b'-' | b'0'..=b'9') {
        let is_keyword = matches!(b, b't' | b'f' | b'n');
        return match scan_json_literal_or_number_bounded(window, i, ctx.is_eof, ctx.limit) {
            StepPos::At(end) => {
                let after = match skip_horiz_ws_bounded(window, end, ctx.is_eof, ctx.limit) {
                    StepPos::At(p) => p,
                    StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
                    StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
                };
                match probe_byte_at(window, after) {
                    b']' if is_keyword => probe_closing_delims_v020(window, after, ctx, depth + 1),
                    b',' => probe_after_sep_v020(window, after, ctx, depth + 1, !is_keyword),
                    _ => ClosingQuoteProbe::NotClosing,
                }
            }
            StepPos::NeedMore => ClosingQuoteProbe::NeedMore,
            StepPos::Eof | StepPos::Limit => ClosingQuoteProbe::NotClosing,
        };
    }

    ClosingQuoteProbe::NotClosing
}

/// Verbatim `v0.2.0` JSON post-separator lookahead helper.
fn probe_after_sep_v020(
    window: &[u8],
    sep_pos: usize,
    ctx: QuoteProbeCtx,
    depth: u8,
    prior_ordinary: bool,
) -> ClosingQuoteProbe {
    if depth >= MAX_STRUCTURAL_PROBE_DEPTH_V020 {
        return ClosingQuoteProbe::NotClosing;
    }
    let mut cur_sep_pos = sep_pos;
    let mut verified_quoted_elems = 0usize;
    let mut consumed_ordinary = prior_ordinary;
    let mut saw_concrete_json_token = false;
    loop {
        let sep_b = probe_byte_at(window, cur_sep_pos);
        let i = match skip_horiz_ws_bounded(window, cur_sep_pos + 1, ctx.is_eof, ctx.limit) {
            StepPos::At(pos) => pos,
            StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
            StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
        };

        let b = probe_byte_at(window, i);
        if b == b'\r' || b == b'\n' {
            return if !consumed_ordinary || saw_concrete_json_token {
                ClosingQuoteProbe::Closing
            } else {
                ClosingQuoteProbe::NotClosing
            };
        }

        if b == ctx.q {
            saw_concrete_json_token = true;
            let close_pos =
                match scan_quoted_string_bounded(window, i, ctx.q, ctx.is_eof, ctx.limit) {
                    StepPos::At(pos) => pos,
                    StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
                    StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
                };
            let after = match skip_horiz_ws_bounded(window, close_pos + 1, ctx.is_eof, ctx.limit) {
                StepPos::At(pos) => pos,
                StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
                StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
            };
            let next_b = probe_byte_at(window, after);
            if sep_b == b':' {
                match next_b {
                    b'\r' | b'\n' => return ClosingQuoteProbe::Closing,
                    b'}' => {
                        return probe_closing_delims_v020(window, after, ctx, depth + 1);
                    }
                    b',' => {
                        cur_sep_pos = after;
                        continue;
                    }
                    _ => return ClosingQuoteProbe::NotClosing,
                }
            } else {
                match next_b {
                    b'\r' | b'\n' | b':' => return ClosingQuoteProbe::Closing,
                    b']' => {
                        return probe_closing_delims_v020(window, after, ctx, depth + 1);
                    }
                    b',' => {
                        verified_quoted_elems += 1;
                        if verified_quoted_elems >= 2 {
                            return ClosingQuoteProbe::Closing;
                        }
                        cur_sep_pos = after;
                        continue;
                    }
                    _ => return ClosingQuoteProbe::NotClosing,
                }
            }
        }

        if b == b'{' || b == b'[' {
            let allow_eol = !consumed_ordinary || saw_concrete_json_token;
            return probe_open_container_v020(window, i, ctx, depth + 1, allow_eol);
        }

        if matches!(b, b't' | b'f' | b'n' | b'-' | b'0'..=b'9') {
            let is_keyword = matches!(b, b't' | b'f' | b'n');
            if is_keyword {
                saw_concrete_json_token = true;
            } else {
                consumed_ordinary = true;
            }
            match scan_json_literal_or_number_bounded(window, i, ctx.is_eof, ctx.limit) {
                StepPos::At(end) => {
                    let after = match skip_horiz_ws_bounded(window, end, ctx.is_eof, ctx.limit) {
                        StepPos::At(pos) => pos,
                        StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
                        StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
                    };
                    let next_b = probe_byte_at(window, after);
                    if next_b == b',' {
                        cur_sep_pos = after;
                        continue;
                    }
                    if saw_concrete_json_token
                        && ((sep_b == b':' && next_b == b'}') || (sep_b == b',' && next_b == b']'))
                    {
                        return probe_closing_delims_v020(window, after, ctx, depth + 1);
                    }
                    return ClosingQuoteProbe::NotClosing;
                }
                StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
                StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
            }
        }

        return ClosingQuoteProbe::NotClosing;
    }
}

/// Structural monotonicity conjunction for `}`/`]` continuations: returns `Closing`
/// only when both the container-balanced probe and the verbatim `v0.2.0` decision
/// procedure return `Closing` (short-circuiting on `NotClosing` / `NeedMore`).
fn probe_json_closing_delims(window: &[u8], pos: usize, ctx: QuoteProbeCtx) -> ClosingQuoteProbe {
    match probe_closing_delims(window, pos, ctx, 0, ContainerStack::default(), false) {
        ClosingQuoteProbe::Closing => probe_closing_delims_v020(window, pos, ctx, 0),
        other => other,
    }
}

/// Structural monotonicity conjunction for `,`/`:` continuations: returns `Closing`
/// only when both the container-balanced probe and the verbatim `v0.2.0` decision
/// procedure return `Closing` (short-circuiting on `NotClosing` / `NeedMore`).
fn probe_json_after_sep(window: &[u8], pos: usize, ctx: QuoteProbeCtx) -> ClosingQuoteProbe {
    let first_sep = probe_byte_at(window, pos);
    match probe_after_sep(
        window,
        pos,
        ctx,
        0,
        ContainerStack::default(),
        false,
        SepSeed {
            in_object: first_sep == b':',
            ..SepSeed::default()
        },
    ) {
        ClosingQuoteProbe::Closing => probe_after_sep_v020(window, pos, ctx, 0, false),
        other => other,
    }
}

fn probe_after_whitespace_quote(
    window: &[u8],
    ws_start: usize,
    ctx: QuoteProbeCtx,
) -> ClosingQuoteProbe {
    let i = match skip_horiz_ws_bounded(window, ws_start, ctx.is_eof, ctx.limit) {
        StepPos::At(p) => p,
        StepPos::Eof => return ClosingQuoteProbe::Closing,
        StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
        StepPos::Limit => return ClosingQuoteProbe::NotClosing,
    };

    let first_non_ws = probe_byte_at(window, i);
    if first_non_ws == b'\r' || first_non_ws == b'\n' {
        return ClosingQuoteProbe::Closing;
    }
    if first_non_ws == b'}' || first_non_ws == b']' {
        return probe_json_closing_delims(window, i, ctx);
    }
    if first_non_ws == b',' || first_non_ws == b':' {
        return probe_json_after_sep(window, i, ctx);
    }
    if first_non_ws == ctx.q {
        return ClosingQuoteProbe::NotClosing;
    }

    // Layer 2A: accept ONLY 0..=MAX_INTERVENING_LOGFMT_PAIRS strict unquoted `key=val`
    // logfmt pairs followed immediately by a `<ident>=<q>...<q>` or `<ident>:<q>...<q>`
    // quoted field whose closing quote ends cleanly on the same line.
    let other_q = if ctx.q == b'"' { b'\'' } else { b'"' };
    let mut cur = i;
    for pairs in 0..=MAX_INTERVENING_LOGFMT_PAIRS {
        if cur >= ctx.limit {
            return ClosingQuoteProbe::NotClosing;
        }
        let first_key_b = match probe_get(window, cur) {
            None => {
                return if ctx.is_eof {
                    ClosingQuoteProbe::NotClosing
                } else {
                    ClosingQuoteProbe::NeedMore
                };
            }
            Some(b) => b,
        };
        if !(first_key_b.is_ascii_alphabetic() || first_key_b == b'_') {
            return ClosingQuoteProbe::NotClosing;
        }

        let mut k = cur + 1;
        let max_key_end = (cur + MAX_LOGFMT_KEY_LEN).min(ctx.limit);
        loop {
            if k >= ctx.limit {
                return ClosingQuoteProbe::NotClosing;
            }
            match probe_get(window, k) {
                None => {
                    return if ctx.is_eof {
                        ClosingQuoteProbe::NotClosing
                    } else {
                        ClosingQuoteProbe::NeedMore
                    };
                }
                Some(b) if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.') => {
                    if k >= max_key_end {
                        return ClosingQuoteProbe::NotClosing;
                    }
                    k += 1;
                }
                Some(_) => break,
            }
        }

        let sep = probe_byte_at(window, k);
        if sep != b'=' && sep != b':' {
            return ClosingQuoteProbe::NotClosing;
        }

        if k + 1 >= ctx.limit {
            return ClosingQuoteProbe::NotClosing;
        }
        let val_first = match probe_get(window, k + 1) {
            None => {
                return if ctx.is_eof {
                    ClosingQuoteProbe::NotClosing
                } else {
                    ClosingQuoteProbe::NeedMore
                };
            }
            Some(b) => b,
        };

        if val_first == ctx.q {
            if k + 2 >= ctx.limit {
                return ClosingQuoteProbe::NotClosing;
            }
            return match probe_get(window, k + 2) {
                None => {
                    if ctx.is_eof {
                        ClosingQuoteProbe::NotClosing
                    } else {
                        ClosingQuoteProbe::NeedMore
                    }
                }
                Some(after_q) if after_q.is_ascii_alphanumeric() || after_q == ctx.q => {
                    match scan_quoted_string_bounded(window, k + 1, ctx.q, ctx.is_eof, ctx.limit) {
                        StepPos::At(close2) => {
                            if close2 + 1 >= ctx.limit {
                                return ClosingQuoteProbe::NotClosing;
                            }
                            match probe_get(window, close2 + 1) {
                                None => {
                                    if ctx.is_eof {
                                        ClosingQuoteProbe::Closing
                                    } else {
                                        ClosingQuoteProbe::NeedMore
                                    }
                                }
                                Some(after2) if is_value_end_after_quote(after2, ctx.q) => {
                                    ClosingQuoteProbe::Closing
                                }
                                Some(_) => ClosingQuoteProbe::NotClosing,
                            }
                        }
                        StepPos::NeedMore => ClosingQuoteProbe::NeedMore,
                        StepPos::Eof | StepPos::Limit => ClosingQuoteProbe::NotClosing,
                    }
                }
                Some(_) => ClosingQuoteProbe::NotClosing,
            };
        }

        if sep == b'='
            && pairs < MAX_INTERVENING_LOGFMT_PAIRS
            && !is_inline_ws(val_first)
            && val_first != b'\r'
            && val_first != b'\n'
            && val_first != b'\\'
            && val_first != ctx.q
            && val_first != other_q
            && val_first != b'='
        {
            let mut v = k + 2;
            loop {
                if v >= ctx.limit {
                    return ClosingQuoteProbe::NotClosing;
                }
                match probe_get(window, v) {
                    None => {
                        return if ctx.is_eof {
                            ClosingQuoteProbe::NotClosing
                        } else {
                            ClosingQuoteProbe::NeedMore
                        };
                    }
                    Some(b) if is_horiz_ws(b) => break,
                    Some(b)
                        if is_inline_ws(b)
                            || b == b'\r'
                            || b == b'\n'
                            || b == b'\\'
                            || b == ctx.q
                            || b == other_q
                            || b == b'=' =>
                    {
                        return ClosingQuoteProbe::NotClosing;
                    }
                    Some(_) => v += 1,
                }
            }
            cur = match skip_horiz_ws_bounded(window, v, ctx.is_eof, ctx.limit) {
                StepPos::At(p) => p,
                StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
                StepPos::Eof | StepPos::Limit => return ClosingQuoteProbe::NotClosing,
            };
            continue;
        }

        return ClosingQuoteProbe::NotClosing;
    }

    ClosingQuoteProbe::NotClosing
}

/// Fail-closed bounded lookahead determining whether a quote byte (`"` or `'`)
/// immediately after a contextual separator (or bare auth scheme) closes an
/// enclosing quoted string rather than opening a quoted secret value whose first
/// content byte happens to be whitespace or structural punctuation.
fn probe_closing_quote(
    window: &[u8],
    quote_pos: usize,
    line_quote: LineQuoteState,
    is_eof: bool,
) -> ClosingQuoteProbe {
    #[cfg(test)]
    let _probe_guard = probe_stats::ProbeGuard::enter(quote_pos + 1);
    probe_closing_quote_inner(
        window,
        quote_pos,
        line_quote,
        is_eof,
        true,
        quote_pos + 1 + MAX_QUOTE_PROBE_BYTES,
    )
}

fn probe_closing_quote_inner(
    window: &[u8],
    quote_pos: usize,
    line_quote: LineQuoteState,
    is_eof: bool,
    allow_nested: bool,
    limit: usize,
) -> ClosingQuoteProbe {
    let q = window[quote_pos];
    debug_assert!(q == b'"' || q == b'\'');
    let other_q = if q == b'"' { b'\'' } else { b'"' };
    let next_pos = quote_pos + 1;

    // Layer 1 gate executes FIRST (before EOF/CR/LF early returns).
    let q_is_open = line_quote.is_open(q);
    let other_is_open = line_quote.is_open(other_q);
    if !q_is_open {
        if allow_nested && other_is_open {
            if next_pos >= limit {
                return ClosingQuoteProbe::NotClosing;
            }
            return match probe_get(window, next_pos) {
                None => {
                    if is_eof {
                        ClosingQuoteProbe::NotClosing
                    } else {
                        ClosingQuoteProbe::NeedMore
                    }
                }
                Some(b) if b == other_q => {
                    probe_closing_quote_inner(window, next_pos, line_quote, is_eof, false, limit)
                }
                Some(_) => ClosingQuoteProbe::NotClosing,
            };
        }
        return ClosingQuoteProbe::NotClosing;
    }

    if next_pos >= limit {
        return ClosingQuoteProbe::NotClosing;
    }
    let next = match probe_get(window, next_pos) {
        None => {
            return if is_eof {
                ClosingQuoteProbe::Closing
            } else {
                ClosingQuoteProbe::NeedMore
            };
        }
        Some(b) => b,
    };

    if next == b'\r' || next == b'\n' {
        return ClosingQuoteProbe::Closing;
    }

    let ctx = QuoteProbeCtx { q, is_eof, limit };

    if is_horiz_ws(next) {
        if !allow_nested {
            let i = match skip_horiz_ws_bounded(window, next_pos, ctx.is_eof, ctx.limit) {
                StepPos::At(p) => p,
                StepPos::Eof => return ClosingQuoteProbe::Closing,
                StepPos::NeedMore => return ClosingQuoteProbe::NeedMore,
                StepPos::Limit => return ClosingQuoteProbe::NotClosing,
            };
            let b = probe_byte_at(window, i);
            if b == b'\r' || b == b'\n' {
                return ClosingQuoteProbe::Closing;
            }
            if b == b'}' || b == b']' {
                return probe_json_closing_delims(window, i, ctx);
            }
            if b == b',' || b == b':' {
                return probe_json_after_sep(window, i, ctx);
            }
            return ClosingQuoteProbe::NotClosing;
        }
        return probe_after_whitespace_quote(window, next_pos, ctx);
    }

    if next == b'}' || next == b']' {
        return probe_json_closing_delims(window, next_pos, ctx);
    }

    if next == b',' || next == b':' {
        return probe_json_after_sep(window, next_pos, ctx);
    }

    if allow_nested && next == other_q {
        return probe_closing_quote_inner(window, next_pos, line_quote, is_eof, false, limit);
    }

    ClosingQuoteProbe::NotClosing
}

enum EmptyAuthSchemeProbe {
    Empty,
    HasValue,
    NeedMore,
}

/// Checks whether an `Authorization` / `Proxy-Authorization` value consists only
/// of a bare HTTP authentication scheme name plus optional horizontal whitespace
/// directly before a closing string quote, raw CR/LF, or EOF (e.g. `{"msg":"Authorization: Bearer "}`).
fn probe_empty_auth_scheme(
    window: &[u8],
    val_start: usize,
    line_quote: LineQuoteState,
    is_eof: bool,
) -> EmptyAuthSchemeProbe {
    let rem = &window[val_start..];
    let mut matched_len: Option<usize> = None;
    let mut partial_prefix = false;

    for &scheme in AUTH_SCHEME_PREFIXES {
        if rem.len() >= scheme.len() {
            if rem[..scheme.len()].eq_ignore_ascii_case(scheme) {
                matched_len = Some(scheme.len());
                break;
            }
        } else if scheme[..rem.len()].eq_ignore_ascii_case(rem) {
            partial_prefix = true;
        }
    }

    let Some(scheme_len) = matched_len else {
        return if partial_prefix && !is_eof {
            EmptyAuthSchemeProbe::NeedMore
        } else {
            EmptyAuthSchemeProbe::HasValue
        };
    };

    let mut q = val_start + scheme_len;
    let mut ws = 0usize;
    while ws < MAX_SEPARATOR_WS {
        match window.get(q) {
            None => {
                return if is_eof {
                    EmptyAuthSchemeProbe::Empty
                } else {
                    EmptyAuthSchemeProbe::NeedMore
                };
            }
            Some(&b) if is_horiz_ws(b) => {
                q += 1;
                ws += 1;
            }
            Some(_) => break,
        }
    }
    if ws == MAX_SEPARATOR_WS {
        return EmptyAuthSchemeProbe::HasValue;
    }

    match window.get(q) {
        None => {
            if is_eof {
                EmptyAuthSchemeProbe::Empty
            } else {
                EmptyAuthSchemeProbe::NeedMore
            }
        }
        Some(&b) if b == b'\r' || b == b'\n' => EmptyAuthSchemeProbe::Empty,
        Some(&b) if b == b'"' || b == b'\'' => {
            let mut lq_at_q = line_quote;
            lq_at_q.advance_slice(&window[val_start..q]);
            match probe_closing_quote(window, q, lq_at_q, is_eof) {
                ClosingQuoteProbe::Closing => EmptyAuthSchemeProbe::Empty,
                ClosingQuoteProbe::NeedMore => EmptyAuthSchemeProbe::NeedMore,
                ClosingQuoteProbe::NotClosing => EmptyAuthSchemeProbe::HasValue,
            }
        }
        Some(_) => EmptyAuthSchemeProbe::HasValue,
    }
}

enum ValueStart {
    Ready {
        syntax: ValueSyntax,
        val_start: usize,
    },
    NeedMore,
    NoMatch,
}

fn resolve_value_start(
    window: &[u8],
    pos: usize,
    is_auth_header: bool,
    line_quote: LineQuoteState,
    is_eof: bool,
) -> ValueStart {
    let first = match window.get(pos) {
        None => {
            return if is_eof {
                ValueStart::NoMatch
            } else {
                ValueStart::NeedMore
            };
        }
        Some(&b) => b,
    };

    if first == b'\r' || first == b'\n' {
        return ValueStart::NoMatch;
    }

    if first == b'"' || first == b'\'' {
        return match probe_closing_quote(window, pos, line_quote, is_eof) {
            ClosingQuoteProbe::Closing => ValueStart::NoMatch,
            ClosingQuoteProbe::NeedMore => ValueStart::NeedMore,
            ClosingQuoteProbe::NotClosing => {
                if is_auth_header {
                    ValueStart::Ready {
                        syntax: ValueSyntax::AuthHeaderLine,
                        val_start: pos,
                    }
                } else {
                    ValueStart::Ready {
                        syntax: ValueSyntax::QuotedKv(first),
                        val_start: pos + 1,
                    }
                }
            }
        };
    }

    if is_auth_header {
        return match probe_empty_auth_scheme(window, pos, line_quote, is_eof) {
            EmptyAuthSchemeProbe::Empty => ValueStart::NoMatch,
            EmptyAuthSchemeProbe::NeedMore => ValueStart::NeedMore,
            EmptyAuthSchemeProbe::HasValue => ValueStart::Ready {
                syntax: ValueSyntax::AuthHeaderLine,
                val_start: pos,
            },
        };
    }

    ValueStart::Ready {
        syntax: ValueSyntax::UnquotedKv,
        val_start: pos,
    }
}

enum PemProbe<'a> {
    NotPem,
    NeedMore,
    Begin {
        mode: PemMode,
        label: Option<&'a [u8]>,
        consumed_to: usize,
    },
}

fn probe_pem_begin(window: &[u8], val_start: usize, is_eof: bool) -> PemProbe<'_> {
    let rem = &window[val_start..];
    if rem.len() < PEM_BEGIN_PREFIX.len() {
        if PEM_BEGIN_PREFIX.starts_with(rem) && !is_eof {
            return PemProbe::NeedMore;
        }
        return PemProbe::NotPem;
    }
    if !rem.starts_with(PEM_BEGIN_PREFIX) {
        return PemProbe::NotPem;
    }

    let label_start = val_start + PEM_BEGIN_PREFIX.len();
    let max_label_end = label_start + MAX_PEM_LABEL_LEN;
    let mut j = label_start;

    loop {
        if window.len() >= j + PEM_DASHES.len() && &window[j..j + PEM_DASHES.len()] == PEM_DASHES {
            if j == label_start {
                // Empty label `-----BEGIN -----` is not a valid multi-line armor line.
                return PemProbe::Begin {
                    mode: PemMode::SingleLine,
                    label: None,
                    consumed_to: label_start,
                };
            }
            let label = &window[label_start..j];
            let after_dashes = j + PEM_DASHES.len();
            // Stream any length of trailing horizontal whitespace in O(1) inside
            // `ActiveContextSuppression` until raw CR/LF promotes to multi-line or
            // another byte settles to single-line.
            return PemProbe::Begin {
                mode: PemMode::AwaitingArmorEol,
                label: Some(label),
                consumed_to: after_dashes,
            };
        }

        if window.len() < j + PEM_DASHES.len() && PEM_DASHES.starts_with(&window[j..]) && !is_eof {
            return PemProbe::NeedMore;
        }

        if j >= max_label_end {
            return PemProbe::Begin {
                mode: PemMode::SingleLine,
                label: None,
                consumed_to: label_start,
            };
        }

        match window.get(j) {
            None => {
                if !is_eof {
                    return PemProbe::NeedMore;
                }
                return PemProbe::Begin {
                    mode: PemMode::SingleLine,
                    label: None,
                    consumed_to: label_start,
                };
            }
            Some(&b) if is_pem_label_byte(b) => {
                j += 1;
            }
            Some(_) => {
                return PemProbe::Begin {
                    mode: PemMode::SingleLine,
                    label: None,
                    consumed_to: label_start,
                };
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn eval_context_candidate(
    rules: &CompiledRuleset,
    ctx: &CompiledContext,
    key_id: usize,
    cand: usize,
    window: &[u8],
    prev2: [Option<u8>; 2],
    line_quote: LineQuoteState,
    base_offset: u64,
    is_eof: bool,
    dfa_transitions: &mut u64,
) -> ContextEval {
    let pending = PendingContext {
        key_id,
        detached: false,
        state: ContextScanState::ParsingHeader,
    };
    resume_context_candidate(
        rules,
        ctx,
        pending,
        cand,
        window,
        prev2,
        line_quote,
        base_offset,
        is_eof,
        dfa_transitions,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resume_context_candidate(
    rules: &CompiledRuleset,
    ctx: &CompiledContext,
    pending: PendingContext,
    cand: usize,
    window: &[u8],
    prev2: [Option<u8>; 2],
    line_quote: LineQuoteState,
    base_offset: u64,
    is_eof: bool,
    dfa_transitions: &mut u64,
) -> ContextEval {
    let key_id = pending.key_id;
    let detached = pending.detached;
    let (syntax, val_start, mut cursor, mut escaped) = match pending.state {
        ContextScanState::ParsingHeader => {
            let (syntax, val_start) =
                match parse_context_header(ctx, key_id, cand, window, prev2, line_quote, is_eof) {
                    HeaderParse::Ready { syntax, val_start } => (syntax, val_start),
                    HeaderParse::SkipWhitespace {
                        consumed_to,
                        is_auth_header,
                    } => {
                        let mut lq = line_quote;
                        lq.advance_slice(&window[cand..consumed_to]);
                        let whitespace = ActiveContextWhitespace::new(
                            key_id,
                            is_auth_header,
                            base_offset + consumed_to as u64,
                            advance_prev2_slice(prev2, &window[..consumed_to]),
                            lq,
                        );
                        return ContextEval::BeginWhitespace {
                            consumed_to,
                            whitespace,
                        };
                    }
                    HeaderParse::NeedMore => {
                        return ContextEval::NeedMoreBytes(PendingContext {
                            key_id,
                            detached,
                            state: ContextScanState::ParsingHeader,
                        });
                    }
                    HeaderParse::NoMatch => return ContextEval::NoMatch,
                };

            // Check for `-----BEGIN ` PEM armor in EVERY syntax before normal single-line scanning.
            match probe_pem_begin(window, val_start, is_eof) {
                PemProbe::NeedMore => {
                    return ContextEval::NeedMoreBytes(PendingContext {
                        key_id,
                        detached,
                        state: ContextScanState::ParsingHeader,
                    });
                }
                PemProbe::Begin {
                    mode,
                    label,
                    consumed_to,
                } => {
                    let prev2_at_val = advance_prev2_slice(prev2, &window[..val_start]);
                    let mut lq_at_val = line_quote;
                    lq_at_val.advance_slice(&window[cand..val_start]);
                    let sup = ActiveContextSuppression::new_pem(
                        syntax,
                        mode,
                        label,
                        key_id,
                        base_offset + val_start as u64,
                        &window[val_start..consumed_to],
                        prev2_at_val,
                        lq_at_val,
                    );
                    return ContextEval::BeginSuppression {
                        redact_start: val_start,
                        consumed_to,
                        suppression: Box::new(sup),
                    };
                }
                PemProbe::NotPem => {}
            }

            (syntax, val_start, val_start, false)
        }
        ContextScanState::AfterWhitespace { is_auth_header } => {
            let (syntax, val_start) =
                match resolve_value_start(window, cand, is_auth_header, line_quote, is_eof) {
                    ValueStart::Ready { syntax, val_start } => (syntax, val_start),
                    ValueStart::NeedMore => {
                        return ContextEval::NeedMoreBytes(PendingContext {
                            key_id,
                            detached,
                            state: ContextScanState::AfterWhitespace { is_auth_header },
                        });
                    }
                    ValueStart::NoMatch => return ContextEval::NoMatch,
                };
            match probe_pem_begin(window, val_start, is_eof) {
                PemProbe::NeedMore => {
                    return ContextEval::NeedMoreBytes(PendingContext {
                        key_id,
                        detached,
                        state: ContextScanState::AfterWhitespace { is_auth_header },
                    });
                }
                PemProbe::Begin {
                    mode,
                    label,
                    consumed_to,
                } => {
                    let prev2_at_val = advance_prev2_slice(prev2, &window[..val_start]);
                    let mut lq_at_val = line_quote;
                    lq_at_val.advance_slice(&window[cand..val_start]);
                    let sup = ActiveContextSuppression::new_pem(
                        syntax,
                        mode,
                        label,
                        key_id,
                        base_offset + val_start as u64,
                        &window[val_start..consumed_to],
                        prev2_at_val,
                        lq_at_val,
                    );
                    return ContextEval::BeginSuppression {
                        redact_start: val_start,
                        consumed_to,
                        suppression: Box::new(sup),
                    };
                }
                PemProbe::NotPem => {}
            }
            (syntax, val_start, val_start, false)
        }
        ContextScanState::ScanningValue {
            syntax,
            val_start_rel,
            cursor_rel,
            escaped,
        } => (syntax, cand + val_start_rel, cand + cursor_rel, escaped),
    };

    let val_end = loop {
        if cursor >= window.len() {
            if !is_eof {
                return ContextEval::NeedMoreBytes(PendingContext {
                    key_id,
                    detached,
                    state: ContextScanState::ScanningValue {
                        syntax,
                        val_start_rel: val_start - cand,
                        cursor_rel: cursor - cand,
                        escaped,
                    },
                });
            }
            break cursor;
        }

        let b = window[cursor];
        // Raw CR/LF ALWAYS ends a single-line value, even immediately after a backslash.
        if b == b'\r' || b == b'\n' {
            break cursor;
        }

        match syntax {
            ValueSyntax::AuthHeaderLine => {
                cursor += 1;
            }
            ValueSyntax::JsonString => {
                if escaped {
                    escaped = false;
                    cursor += 1;
                } else if b == b'\\' {
                    escaped = true;
                    cursor += 1;
                } else if b == b'"' {
                    break cursor;
                } else {
                    cursor += 1;
                }
            }
            ValueSyntax::QuotedKv(q) => {
                if escaped {
                    escaped = false;
                    cursor += 1;
                } else if b == b'\\' {
                    escaped = true;
                    cursor += 1;
                } else if b == q {
                    break cursor;
                } else {
                    cursor += 1;
                }
            }
            ValueSyntax::UnquotedKv | ValueSyntax::QueryValue => {
                if matches!(b, b' ' | b'\t' | 0x0B | 0x0C) {
                    break cursor;
                }
                if matches!(syntax, ValueSyntax::QueryValue) && matches!(b, b'&' | b'#') {
                    break cursor;
                }
                if escaped {
                    escaped = false;
                    cursor += 1;
                } else if b == b'\\' {
                    escaped = true;
                    cursor += 1;
                } else if b == b'"' {
                    match window.get(cursor + 1) {
                        None if !is_eof => {
                            return ContextEval::NeedMoreBytes(PendingContext {
                                key_id,
                                detached,
                                state: ContextScanState::ScanningValue {
                                    syntax,
                                    val_start_rel: val_start - cand,
                                    cursor_rel: cursor - cand,
                                    escaped,
                                },
                            });
                        }
                        None => break cursor,
                        Some(&next) if is_quote_close_follower(next) => break cursor,
                        Some(_) => cursor += 1,
                    }
                } else {
                    cursor += 1;
                }
            }
        }

        // Only transition to streaming suppression once strictly > MAX_FINDING_BYTES (1025 B)
        // are confirmed inside the value, preserving exact-span promotion for <= 1024 B tokens.
        if cursor - val_start > MAX_FINDING_BYTES {
            let prev2_at_val = advance_prev2_slice(prev2, &window[..val_start]);
            let mut lq_at_val = line_quote;
            lq_at_val.advance_slice(&window[cand..val_start]);
            let sup = ActiveContextSuppression::new_single_line(
                syntax,
                key_id,
                base_offset + val_start as u64,
                &window[val_start..cursor],
                prev2_at_val,
                lq_at_val,
                escaped,
            );
            return ContextEval::BeginSuppression {
                redact_start: val_start,
                consumed_to: cursor,
                suppression: Box::new(sup),
            };
        }
    };

    let val_len = val_end - val_start;
    if val_len < ctx.min_value_len {
        return ContextEval::NoMatch;
    }
    let val_slice = &window[val_start..val_end];
    if is_non_secret_placeholder(val_slice) {
        return ContextEval::NoMatch;
    }

    // Exact-span specificity promotion: if an enabled built-in or custom DFA rule matches
    // the exact span [val_start, val_end), promote RuleKind + checksum_verified while
    // retaining context_key for DetailedFinding.
    match rules.match_primary_exact_span(window, prev2, val_start, val_end, is_eof, dfa_transitions)
    {
        ExactSpanMatch::Match {
            kind,
            checksum_verified,
        } => ContextEval::Match {
            redact_start: val_start,
            end: val_end,
            rule: kind,
            checksum_verified,
            key_id,
        },
        ExactSpanMatch::NeedMore => ContextEval::NeedMoreBytes(PendingContext {
            key_id,
            detached,
            state: ContextScanState::ScanningValue {
                syntax,
                val_start_rel: val_start - cand,
                cursor_rel: val_end - cand,
                escaped,
            },
        }),
        ExactSpanMatch::None => ContextEval::Match {
            redact_start: val_start,
            end: val_end,
            rule: RuleKind::ContextualField,
            checksum_verified: false,
            key_id,
        },
    }
}

pub(crate) enum ExactSpanMatch {
    Match {
        kind: RuleKind,
        checksum_verified: bool,
    },
    NeedMore,
    None,
}

#[cfg(test)]
mod tests {
    use super::{
        probe_after_sep, probe_after_sep_v020, probe_closing_delims, probe_closing_delims_v020,
        probe_closing_quote, probe_stats, ClosingQuoteProbe, ContainerStack, LineQuoteState,
        QuoteNesting, QuoteProbeCtx, SepSeed, MAX_QUOTE_PROBE_BYTES,
    };
    use crate::Engine;

    #[test]
    fn line_quote_state_and_bounded_probe_work_are_linear() {
        // 1. LineQuoteState transitions: nesting, escapes, apostrophes, inch-marks, CR/LF, after_value.
        let mut s = LineQuoteState::default();
        assert_eq!(s.nesting, QuoteNesting::None);
        assert!(!s.is_open(b'"') && !s.is_open(b'\''));

        // Mid-word/possessive apostrophes and inch-marks do not open quotes.
        s.advance_slice(br#"note=don't users' len=12" "#);
        assert_eq!(s.nesting, QuoteNesting::None);

        // Escaped quotes outside quotes do not open quotes.
        s.advance_slice(br#"\" \' "#);
        assert_eq!(s.nesting, QuoteNesting::None);

        // Double -> DoubleThenSingle -> Double -> None, plus escaped quotes inside strings.
        s.advance_slice(br#"{"msg":"hello \" 'inner' ""#);
        assert_eq!(s.nesting, QuoteNesting::None);

        // Unclosed inner single quote terminated by outer double quote.
        s.advance_slice(br#"" 'unclosed""#);
        assert_eq!(s.nesting, QuoteNesting::None);

        // Single -> SingleThenDouble -> Single -> None, and outer single closes inner double.
        s.advance_slice(br#"'outer "inner" '"#);
        assert_eq!(s.nesting, QuoteNesting::None);
        s.advance_slice(br#"'outer "unclosed'"#);
        assert_eq!(s.nesting, QuoteNesting::None);

        // Raw CR/LF resets state completely even immediately after a backslash.
        s.advance_slice(b"\"abc\\\n");
        assert_eq!(s.nesting, QuoteNesting::None);
        assert!(!s.escaped && !s.prev_alnum && !s.prev_backslash);
        s.advance_slice(b"'xyz\\\r");
        assert_eq!(s.nesting, QuoteNesting::None);

        // after_value preserves nesting while clearing transient escape/alnum/backslash flags.
        s.advance_slice(b"\"abc\\");
        assert_eq!(s.nesting, QuoteNesting::Double);
        assert!(s.escaped && s.prev_backslash);
        let cleared = s.after_value();
        assert_eq!(cleared.nesting, QuoteNesting::Double);
        assert!(!cleared.escaped && !cleared.prev_alnum && !cleared.prev_backslash);
        assert!(cleared.is_open(b'"') && !cleared.is_open(b'\''));

        // 2. Thread-local probe-byte linearity across 64 KiB -> 128 KiB adversarial inputs.
        let engine = Engine::strict_ruleset();
        let pw = ["pass", "word"].concat();
        let repeat_to = |unit: &[u8], target: usize| -> Vec<u8> {
            let mut out = Vec::with_capacity(target);
            while out.len() < target {
                let rem = target - out.len();
                out.extend_from_slice(&unit[..rem.min(unit.len())]);
            }
            out
        };

        // 2a. Top-level Class (a) & Class (b) inputs short-circuit at 0 distinct probe bytes via Layer 1.
        let top_a = format!("{pw}=\" syntheticVal tag=\"v1\"\n");
        let top_b = format!("{pw}=\",123456789012,true]\n");
        for unit in [top_a.as_bytes(), top_b.as_bytes()] {
            let buf = repeat_to(unit, 64 * 1024);
            probe_stats::reset();
            let findings = engine.scan_slice(&buf);
            let (calls, bytes, max_span) = probe_stats::snapshot();
            assert!(!findings.is_empty());
            assert!(calls > 0);
            assert_eq!(
                bytes, 0,
                "Layer 1 must short-circuit top-level quotes at 0 probe bytes"
            );
            assert_eq!(max_span, 0);
        }

        // 2b. Open-quote Class (a) & Class (b) inputs exercise full Layer 2A and Layer 2B bounded
        //     probes up to MAX_QUOTE_PROBE_BYTES: verify <= 256 distinct bytes per candidate and
        //     linear scaling <= 2.05x across 64 KiB -> 128 KiB.
        let long_seg = "x".repeat(48);
        let open_a_unit = format!(
            "err=\"trunc; {pw}=\" a={long_seg} b={long_seg} c={long_seg} d={long_seg} e={long_seg} f=\"v1\"\n"
        );
        let open_b_unit = format!(
            "err=\"trunc; {pw}=\",[[[[123456,true,false,null,123456,true,false,null,123456,true,false,null,123456,true,false,null,123456,true,false,null,123456,true,false,null,123456,true,false,null,123456,true,false,null,123456,true,false,null]]]]\n"
        );

        const K64: usize = 64 * 1024;
        const K128: usize = 128 * 1024;
        for (label, unit) in [
            ("open_class_a", open_a_unit.as_bytes()),
            ("open_class_b", open_b_unit.as_bytes()),
        ] {
            let buf128 = repeat_to(unit, K128);

            probe_stats::reset();
            let f64 = engine.scan_slice(&buf128[..K64]);
            let (c64, b64, span64) = probe_stats::snapshot();

            probe_stats::reset();
            let f128 = engine.scan_slice(&buf128);
            let (c128, b128, span128) = probe_stats::snapshot();

            assert!(!f64.is_empty() && !f128.is_empty(), "{label} must redact");
            assert!(c64 > 0 && b64 > 0, "{label} probe stats must be non-zero");
            assert!(
                span64 <= MAX_QUOTE_PROBE_BYTES && span128 <= MAX_QUOTE_PROBE_BYTES,
                "{label} exceeded MAX_QUOTE_PROBE_BYTES: {span64}, {span128}"
            );
            let ratio = b128 as f64 / b64 as f64;
            assert!(
                ratio <= 2.05,
                "{label} non-linear probe-byte ratio {ratio:.4} > 2.05 (64k={b64}, 128k={b128}, calls={c64}->{c128})"
            );
        }
    }

    #[test]
    fn json_closing_quote_probe_is_monotone_tightening_relative_to_v020() {
        // 1. Direct verification of all 4 open-quote JSON regression families + variants.
        let mut open_double = LineQuoteState::default();
        open_double.step(b'"');
        let mut open_single = LineQuoteState::default();
        open_single.step(b'\'');

        let direct_fail_closed: &[(&[u8], LineQuoteState)] = &[
            (b"\",123456789012,[]]", open_double),
            (b"\",123456789012,{}]", open_double),
            (b"\",[[123456789012,true]]]", open_double),
            (b"\",[true,123456789012]]", open_double),
            (b"',[true,123456789012]]", open_single),
            (b"\",[null,123456789012]]", open_double),
            (b"\": [true],123456789012,false]", open_double),
            (b"\":[true],123456789012,false]", open_double),
        ];
        for &(tail, lq) in direct_fail_closed {
            assert_eq!(
                probe_closing_quote(tail, 0, lq, true),
                ClosingQuoteProbe::NotClosing,
                "expected NotClosing for {:?}",
                String::from_utf8_lossy(tail)
            );
        }

        // 2. Seeded 12,000-trial differential check: whenever the v0.2.0 JSON decision procedure
        //    returns NotClosing, the combined v0.2.1 probe MUST also return NotClosing (0 loosenings),
        //    bounded within MAX_QUOTE_PROBE_BYTES with exact streaming prefix stability.
        let mut rng: u64 = 0xA11C_E021_50D7_83F1;
        let mut next_u64 = || -> u64 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        let quotes = *b"\"'";
        let lead_ws: [&[u8]; 3] = [b"", b" ", b"\t"];
        let first_seps = *b",:}]";
        let atoms_dq: [&[u8]; 18] = [
            b"123456789012",
            b"42",
            b"true",
            b"false",
            b"null",
            b"\"x\"",
            b"\"k\":\"v\"",
            b"[]",
            b"{}",
            b"[",
            b"{",
            b"[[",
            b"[true,123456789012]",
            b"[null,123456789012]",
            b"[123456789012,true]",
            b"[\"a\",123456789012]",
            b"{\"nested\":42}",
            b"[true]",
        ];
        let atoms_sq: [&[u8]; 18] = [
            b"123456789012",
            b"42",
            b"true",
            b"false",
            b"null",
            b"'x'",
            b"'k':'v'",
            b"[]",
            b"{}",
            b"[",
            b"{",
            b"[[",
            b"[true,123456789012]",
            b"[null,123456789012]",
            b"[123456789012,true]",
            b"['a',123456789012]",
            b"{'nested':42}",
            b"[true]",
        ];
        let joins: [&[u8]; 8] = [b",", b":", b", ", b"]", b"}", b"],", b"},", b"]]"];
        let tails: [&[u8]; 8] = [b"]", b"}", b"]]", b"}]", b"}}", b",\n", b"\n", b""];

        let mut buf = Vec::with_capacity(256);
        let mut conjunction_tightened_over_raw = 0usize;
        let mut v021_tightened_over_v020 = 0usize;
        let mut both_closing = 0usize;

        for trial in 0..12_000usize {
            let q = quotes[(next_u64() as usize) & 1];
            let lq = if q == b'"' { open_double } else { open_single };
            let ws = lead_ws[(next_u64() as usize) % lead_ws.len()];
            let first = first_seps[(next_u64() as usize) % first_seps.len()];
            let atoms = if q == b'"' { &atoms_dq } else { &atoms_sq };

            buf.clear();
            buf.push(q);
            buf.extend_from_slice(ws);
            let start_pos = buf.len();
            buf.push(first);

            let parts = 1 + ((next_u64() as usize) % 5);
            for part in 0..parts {
                if part > 0 {
                    buf.extend_from_slice(joins[(next_u64() as usize) % joins.len()]);
                }
                buf.extend_from_slice(atoms[(next_u64() as usize) % atoms.len()]);
            }
            buf.extend_from_slice(tails[(next_u64() as usize) % tails.len()]);

            let ctx = QuoteProbeCtx {
                q,
                is_eof: true,
                limit: 1 + MAX_QUOTE_PROBE_BYTES,
            };
            let v020 = if first == b'}' || first == b']' {
                probe_closing_delims_v020(&buf, start_pos, ctx, 0)
            } else {
                probe_after_sep_v020(&buf, start_pos, ctx, 0, false)
            };
            let v021_raw = if first == b'}' || first == b']' {
                probe_closing_delims(&buf, start_pos, ctx, 0, ContainerStack::default(), false)
            } else {
                probe_after_sep(
                    &buf,
                    start_pos,
                    ctx,
                    0,
                    ContainerStack::default(),
                    false,
                    SepSeed {
                        in_object: first == b':',
                        ..SepSeed::default()
                    },
                )
            };

            probe_stats::reset();
            let combined = probe_closing_quote(&buf, 0, lq, true);
            let (_, _, max_span) = probe_stats::snapshot();
            assert!(
                max_span <= MAX_QUOTE_PROBE_BYTES,
                "trial {trial} exceeded MAX_QUOTE_PROBE_BYTES ({max_span})"
            );

            if v020 == ClosingQuoteProbe::NotClosing {
                assert_eq!(
                    combined,
                    ClosingQuoteProbe::NotClosing,
                    "monotonicity violation on trial {trial}: v0.2.0 returned NotClosing but combined returned {combined:?} for {:?}",
                    String::from_utf8_lossy(&buf)
                );
            }
            let expected_combined =
                if v020 == ClosingQuoteProbe::Closing && v021_raw == ClosingQuoteProbe::Closing {
                    ClosingQuoteProbe::Closing
                } else {
                    ClosingQuoteProbe::NotClosing
                };
            assert_eq!(
                combined,
                expected_combined,
                "conjunction mismatch on trial {trial} for {:?}",
                String::from_utf8_lossy(&buf)
            );

            if v021_raw == ClosingQuoteProbe::Closing && v020 == ClosingQuoteProbe::NotClosing {
                conjunction_tightened_over_raw += 1;
            }
            if v020 == ClosingQuoteProbe::Closing && combined == ClosingQuoteProbe::NotClosing {
                v021_tightened_over_v020 += 1;
            }
            if combined == ClosingQuoteProbe::Closing {
                both_closing += 1;
            }

            // Streaming prefix stability across every cut 1..buf.len() on sampled trials.
            if trial % 24 == 0 {
                for cut in 1..buf.len() {
                    let prefix_res = probe_closing_quote(&buf[..cut], 0, lq, false);
                    if prefix_res != ClosingQuoteProbe::NeedMore {
                        assert_eq!(
                            prefix_res,
                            combined,
                            "streaming prefix instability at cut {cut} of trial {trial} for {:?}",
                            String::from_utf8_lossy(&buf)
                        );
                    }
                }
            }
        }

        assert!(
            conjunction_tightened_over_raw > 0,
            "differential generator must exercise tails tightened by v0.2.0 conjunction"
        );
        assert!(
            v021_tightened_over_v020 > 0,
            "differential generator must exercise tails tightened by v0.2.1 structural probe"
        );
        assert!(
            both_closing > 0,
            "differential generator must exercise valid JSON controls preserved by both probes"
        );
    }
}
