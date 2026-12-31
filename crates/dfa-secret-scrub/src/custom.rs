//! User-defined non-backtracking DFA rule compiler with fail-closed anti-DoS
//! size caps, sound digit/prefix trigger validation, and bounded JSON loading.

use core::fmt;
use std::collections::{BTreeSet, VecDeque};

use regex_automata::dfa::dense::{self, DFA};
use regex_automata::dfa::{Automaton, StartKind};
use regex_automata::nfa::thompson;
use regex_automata::util::primitives::StateID;
use regex_automata::{Anchored, MatchKind};
use regex_syntax::hir::{Hir, HirKind};
use regex_syntax::ParserBuilder;

use crate::boundaries::custom_left_boundary_ok;
use crate::context::{CompiledContext, ContextConfig};
use crate::rules::{CompiledCustomRule, CompiledRule, CompiledRuleset, RuleBoundary, AC_PREFIXES};
use crate::{Engine, RuleKind, MAX_FINDING_BYTES};

/// Maximum JSON custom-rules configuration size in bytes (`64 KiB`).
pub const MAX_CUSTOM_RULES_JSON_BYTES: usize = 65_536;
/// Hard ceiling for `CompileLimits::max_none_boundary_len`.
pub const HARD_MAX_UNBOUNDED_LEN: usize = 128;
/// Maximum number of custom rules supported per [`Engine`].
pub const HARD_MAX_CUSTOM_RULES: usize = 64;
/// Maximum prefix length supported for custom DFA rules.
pub const HARD_MAX_PREFIX_LEN: usize = 32;
/// Minimum prefix length required for custom DFA rules.
pub const HARD_MIN_PREFIX_LEN: usize = 3;

const MAX_REACHABILITY_BFS_STATES: usize = 2048;

/// Left/right token boundary guard applied to a [`CustomRuleSpec`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BoundaryMode {
    /// Rejects matches immediately adjacent to ASCII identifier characters `[A-Za-z0-9_]`.
    #[default]
    Identifier,
    /// Rejects matches immediately adjacent to URL-safe Base64 characters `[A-Za-z0-9_-]`.
    Base64Url,
    /// Requires surrounding bytes (when present) to be ASCII whitespace or ASCII punctuation.
    WhitespaceOrPunct,
    /// Applies no left or right boundary check (`max_len` capped by `max_none_boundary_len`).
    None,
}

/// Specification of a single user-defined non-backtracking DFA rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomRuleSpec {
    /// Canonical rule name (`[A-Za-z][A-Za-z0-9_-]{0,63}`).
    pub name: String,
    /// Non-empty list of literal trigger prefixes (`3..=32` printable ASCII bytes each).
    pub prefixes: Vec<Vec<u8>>,
    /// Anchored regular expression compiled without look-around or backtracking.
    pub pattern: String,
    /// Maximum match length in bytes (`<= MAX_FINDING_BYTES`).
    pub max_len: usize,
    /// Left and right boundary guard mode.
    pub boundary: BoundaryMode,
}

/// Fail-closed compile-time resource and anti-DoS bounds for [`EngineBuilder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompileLimits {
    /// Maximum number of custom rules (`<= 64`, default `64`).
    pub max_custom_rules: usize,
    /// Maximum literal trigger prefixes per custom rule (default `16`).
    pub max_prefixes_per_rule: usize,
    /// Minimum prefix length in bytes (`>= 3`, default `3`).
    pub min_prefix_len: usize,
    /// Maximum prefix length in bytes (`<= 32`, default `32`).
    pub max_prefix_len: usize,
    /// Maximum `max_len` for rules whose scans can overlap (`<= 128`, default `64`).
    pub max_none_boundary_len: usize,
    /// Maximum regex pattern length in bytes (default `512`).
    pub max_pattern_bytes: usize,
    /// Maximum Thompson NFA size per custom rule in bytes (default `256 KiB`).
    pub max_nfa_size_bytes: usize,
    /// Maximum dense DFA size per custom rule in bytes (default `512 KiB`).
    pub max_dfa_size_bytes: usize,
    /// Maximum cumulative DFA memory across all compiled rule and prefilter automata in bytes (default `4 MiB`).
    pub max_total_dfa_bytes: usize,
    /// Maximum regex syntax AST nesting depth (default `16`).
    pub max_syntax_nest_limit: u32,
}

impl Default for CompileLimits {
    fn default() -> Self {
        Self {
            max_custom_rules: HARD_MAX_CUSTOM_RULES,
            max_prefixes_per_rule: 16,
            min_prefix_len: HARD_MIN_PREFIX_LEN,
            max_prefix_len: HARD_MAX_PREFIX_LEN,
            max_none_boundary_len: 64,
            max_pattern_bytes: 512,
            max_nfa_size_bytes: 256 * 1024,
            max_dfa_size_bytes: 512 * 1024,
            max_total_dfa_bytes: 4 * 1024 * 1024,
            max_syntax_nest_limit: 16,
        }
    }
}

/// Fail-closed compilation error returned by [`EngineBuilder`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CompileError {
    /// Custom rule name did not match `[A-Za-z][A-Za-z0-9_-]{0,63}`.
    InvalidRuleName(String),
    /// Custom rule name collided with a built-in rule or an earlier custom rule.
    DuplicateRuleName(String),
    /// Rule count exceeded `CompileLimits::max_custom_rules`.
    TooManyRules { count: usize, max: usize },
    /// Custom rule specified an empty prefix list or exceeded `max_prefixes_per_rule`.
    EmptyPrefixes(String),
    /// Trigger prefix length fell outside allowed bounds or contained non-printable bytes.
    InvalidPrefixLength {
        rule: String,
        len: usize,
        min: usize,
        max: usize,
    },
    /// Trigger prefix is all ASCII digits or contains 4 consecutive ASCII digits.
    DigitPrefixCollision { rule: String, prefix: String },
    /// Exact duplicate trigger prefix across enabled rules.
    DuplicatePrefix { prefix: String },
    /// Proper prefix of one trigger contains another trigger, breaking leftmost-first parity.
    OverlappingTrigger { outer: String, inner: String },
    /// Rule `max_len` fell outside `longest_prefix..=MAX_FINDING_BYTES`.
    InvalidMaxLen {
        rule: String,
        max_len: usize,
        min: usize,
        max: usize,
    },
    /// Rule allows overlapping live scans and exceeds `max_none_boundary_len`.
    UnboundedRuleTooLong {
        rule: String,
        max_len: usize,
        limit: usize,
    },
    /// Pattern string was empty or exceeded `max_pattern_bytes`.
    PatternTooLong {
        rule: String,
        len: usize,
        max: usize,
    },
    /// Pattern contained a look-around assertion (`^`, `$`, `\b`, `\B`, `\A`, `\z`).
    UnsupportedLookAround { rule: String },
    /// Regex syntax parsing failed.
    SyntaxError { rule: String, message: String },
    /// Thompson NFA exceeded `max_nfa_size_bytes`.
    NfaSizeLimitExceeded { rule: String, message: String },
    /// Dense DFA determinization or size exceeded `max_dfa_size_bytes`.
    DfaSizeLimitExceeded { rule: String, message: String },
    /// Cumulative DFA memory across all compiled rule and prefilter automata exceeded `max_total_dfa_bytes`.
    TotalDfaBudgetExceeded { total: usize, max: usize },
    /// Trigger prefix reached a dead or quit state in its own rule's DFA.
    PrefixNotMatchedByPattern { rule: String, prefix: String },
    /// Rule pattern matched strictly inside its own trigger prefix.
    MatchWithinPrefix { rule: String, prefix: String },
    /// JSON custom-rule configuration failed strict bounded parsing.
    JsonConfigError(String),
    /// Contextual redaction configuration failed validation.
    InvalidContextConfig(String),
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRuleName(name) => write!(f, "invalid custom rule name: {name:?}"),
            Self::DuplicateRuleName(name) => write!(f, "duplicate rule name: {name:?}"),
            Self::TooManyRules { count, max } => {
                write!(f, "too many custom rules ({count} > max {max})")
            }
            Self::EmptyPrefixes(rule) => write!(f, "rule {rule:?} has invalid prefix count"),
            Self::InvalidPrefixLength {
                rule,
                len,
                min,
                max,
            } => write!(
                f,
                "rule {rule:?} has prefix length {len} outside {min}..={max} printable ASCII bytes"
            ),
            Self::DigitPrefixCollision { rule, prefix } => write!(
                f,
                "rule {rule:?} prefix {prefix:?} violates card-safe digit invariant (no all-digit or 4-consecutive-digit triggers)"
            ),
            Self::DuplicatePrefix { prefix } => write!(f, "duplicate trigger prefix: {prefix:?}"),
            Self::OverlappingTrigger { outer, inner } => write!(
                f,
                "trigger {outer:?} contains {inner:?} inside a proper prefix"
            ),
            Self::InvalidMaxLen {
                rule,
                max_len,
                min,
                max,
            } => write!(
                f,
                "rule {rule:?} max_len {max_len} outside {min}..={max}"
            ),
            Self::UnboundedRuleTooLong {
                rule,
                max_len,
                limit,
            } => write!(
                f,
                "rule {rule:?} permits overlapping live scans with max_len {max_len} > limit {limit}"
            ),
            Self::PatternTooLong { rule, len, max } => {
                write!(f, "rule {rule:?} pattern length {len} outside 1..={max}")
            }
            Self::UnsupportedLookAround { rule } => {
                write!(f, "rule {rule:?} uses unsupported look-around assertion")
            }
            Self::SyntaxError { rule, message } => {
                write!(f, "rule {rule:?} syntax error: {message}")
            }
            Self::NfaSizeLimitExceeded { rule, message } => {
                write!(f, "rule {rule:?} NFA size limit exceeded: {message}")
            }
            Self::DfaSizeLimitExceeded { rule, message } => {
                write!(f, "rule {rule:?} DFA size limit exceeded: {message}")
            }
            Self::TotalDfaBudgetExceeded { total, max } => {
                write!(f, "total compiled DFA memory {total} exceeds limit {max}")
            }
            Self::PrefixNotMatchedByPattern { rule, prefix } => write!(
                f,
                "rule {rule:?} prefix {prefix:?} is not accepted by pattern"
            ),
            Self::MatchWithinPrefix { rule, prefix } => write!(
                f,
                "rule {rule:?} pattern matches strictly inside its own prefix {prefix:?}"
            ),
            Self::JsonConfigError(msg) => write!(f, "invalid JSON rules config: {msg}"),
            Self::InvalidContextConfig(msg) => write!(f, "invalid context config: {msg}"),
        }
    }
}

impl std::error::Error for CompileError {}

/// Checks the sound card-safe digit invariant on any trigger byte sequence:
/// rejects all-digit triggers and any run of 4 consecutive ASCII digits.
pub(crate) fn trigger_violates_digit_invariant(trigger: &[u8]) -> bool {
    if trigger.is_empty() {
        return true;
    }
    if trigger.iter().all(u8::is_ascii_digit) {
        return true;
    }
    trigger.windows(4).any(|w| w.iter().all(u8::is_ascii_digit))
}

/// Validates trigger disjointness across a list of `(bytes, case_insensitive)` triggers.
pub(crate) fn validate_trigger_set(triggers: &[(&[u8], bool)]) -> Result<(), CompileError> {
    for (i, &(t1, ci1)) in triggers.iter().enumerate() {
        for (j, &(t2, ci2)) in triggers.iter().enumerate() {
            if i == j {
                continue;
            }
            let fold = ci1 || ci2;
            if slices_equal(t1, t2, fold) {
                return Err(CompileError::DuplicatePrefix {
                    prefix: String::from_utf8_lossy(t1).into_owned(),
                });
            }
            if t1.len() > 1 && t2.len() < t1.len() {
                let proper = &t1[..t1.len() - 1];
                if proper.windows(t2.len()).any(|w| slices_equal(w, t2, fold)) {
                    return Err(CompileError::OverlappingTrigger {
                        outer: String::from_utf8_lossy(t1).into_owned(),
                        inner: String::from_utf8_lossy(t2).into_owned(),
                    });
                }
            }
        }
    }
    Ok(())
}

#[inline]
fn slices_equal(a: &[u8], b: &[u8], case_insensitive: bool) -> bool {
    if a.len() != b.len() {
        return false;
    }
    if case_insensitive {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn validate_rule_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn is_builtin_rule_name(name: &str) -> bool {
    matches!(
        name,
        "GithubCrc32Token"
            | "NpmCrc32Token"
            | "AwsAccessKeyId"
            | "StripeApiKey"
            | "SlackApiToken"
            | "PypiMacaroonToken"
            | "JwtThreeSegment"
            | "PaymentCardLuhn"
            | "ContextualField"
            | "CustomRule"
    )
}

fn hir_has_lookaround(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Look(_) => true,
        HirKind::Empty | HirKind::Literal(_) | HirKind::Class(_) => false,
        HirKind::Repetition(rep) => hir_has_lookaround(&rep.sub),
        HirKind::Capture(cap) => hir_has_lookaround(&cap.sub),
        HirKind::Concat(subs) | HirKind::Alternation(subs) => subs.iter().any(hir_has_lookaround),
    }
}

fn dfa_can_overlap_live_scans(
    dfa: &DFA<Vec<u32>>,
    start: StateID,
    post_prefix_states: &[StateID],
    prefixes: &[Vec<u8>],
    boundary: BoundaryMode,
) -> bool {
    if boundary == BoundaryMode::None {
        return true;
    }
    // Any prefix whose first byte satisfies the rule's own left boundary can self-restart.
    for p in prefixes {
        if custom_left_boundary_ok(boundary, Some(p[0])) {
            return true;
        }
    }

    // Collect all states reachable from `start` along prefixes and from every post-prefix state.
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();

    for p in prefixes {
        let mut s = start;
        for &b in p {
            s = dfa.next_state(s, b);
            if !dfa.is_dead_state(s) && !dfa.is_quit_state(s) && visited.insert(s) {
                queue.push_back(s);
            }
        }
    }
    for &s in post_prefix_states {
        if !dfa.is_dead_state(s) && !dfa.is_quit_state(s) && visited.insert(s) {
            queue.push_back(s);
        }
    }

    while let Some(state) = queue.pop_front() {
        if visited.len() > MAX_REACHABILITY_BFS_STATES {
            // Fail closed on unusually large DFAs rather than spending unbounded compile time.
            return true;
        }
        for b in 0u8..=255u8 {
            let next = dfa.next_state(state, b);
            if dfa.is_dead_state(next) || dfa.is_quit_state(next) {
                continue;
            }
            if custom_left_boundary_ok(boundary, Some(b)) {
                // Check whether any prefix of this rule can stay live from `next` (indicating
                // a nested candidate could start after `b` while the earlier scan stays alive).
                for p in prefixes {
                    let mut probe = next;
                    let mut alive = true;
                    for &pb in p {
                        probe = dfa.next_state(probe, pb);
                        if dfa.is_dead_state(probe) || dfa.is_quit_state(probe) {
                            alive = false;
                            break;
                        }
                    }
                    if alive {
                        return true;
                    }
                }
            }
            if visited.insert(next) {
                queue.push_back(next);
            }
        }
    }

    false
}

/// Builder for compiling custom and built-in non-backtracking DFA rulesets into an [`Engine`].
#[derive(Clone, Debug)]
pub struct EngineBuilder {
    builtins_enabled: [bool; 8],
    custom_rules: Vec<CustomRuleSpec>,
    context_config: Option<ContextConfig>,
    limits: CompileLimits,
}

impl Default for EngineBuilder {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl EngineBuilder {
    /// Creates a builder with all 8 built-in rules enabled and default [`CompileLimits`].
    pub fn with_defaults() -> Self {
        Self {
            builtins_enabled: [true; 8],
            custom_rules: Vec::new(),
            context_config: None,
            limits: CompileLimits::default(),
        }
    }

    /// Creates a builder with all built-in rules disabled and default [`CompileLimits`].
    pub fn empty() -> Self {
        Self {
            builtins_enabled: [false; 8],
            custom_rules: Vec::new(),
            context_config: None,
            limits: CompileLimits::default(),
        }
    }

    /// Enables structured contextual redaction (JSON, KV/logfmt, HTTP headers,
    /// URL queries, and PEM blocks) using `config`.
    pub fn with_context_config(mut self, config: ContextConfig) -> Self {
        self.context_config = Some(config);
        self
    }

    /// Overrides the compile-time anti-DoS [`CompileLimits`].
    pub fn with_limits(mut self, limits: CompileLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Enables or disables a single built-in [`RuleKind`].
    pub fn enable_builtin(mut self, kind: RuleKind, enabled: bool) -> Self {
        if let Some(idx) = kind.builtin_index() {
            self.builtins_enabled[idx] = enabled;
        }
        self
    }

    /// Appends a [`CustomRuleSpec`] after validating basic rule metadata and prefix syntax.
    pub fn add_custom_rule(mut self, spec: CustomRuleSpec) -> Result<Self, CompileError> {
        let max_rules = self.limits.max_custom_rules.min(HARD_MAX_CUSTOM_RULES);
        if self.custom_rules.len() >= max_rules {
            return Err(CompileError::TooManyRules {
                count: self.custom_rules.len() + 1,
                max: max_rules,
            });
        }
        if !validate_rule_name(&spec.name) {
            return Err(CompileError::InvalidRuleName(spec.name));
        }
        if is_builtin_rule_name(&spec.name) || self.custom_rules.iter().any(|r| r.name == spec.name)
        {
            return Err(CompileError::DuplicateRuleName(spec.name));
        }
        self.custom_rules.push(spec);
        Ok(self)
    }

    /// Parses and appends custom rules from a bounded RFC 8259 JSON payload (`<= 64 KiB`).
    ///
    /// Accepts either a JSON array `[ { ... }, ... ]` or an object `{ "rules": [ ... ] }`.
    pub fn add_custom_rules_json(mut self, json: &[u8]) -> Result<Self, CompileError> {
        let specs = parse_custom_rules_json(json)?;
        for spec in specs {
            self = self.add_custom_rule(spec)?;
        }
        Ok(self)
    }

    /// Compiles all enabled built-in and custom rules into an immutable [`Engine`].
    pub fn build(self) -> Result<Engine, CompileError> {
        let max_rules = self.limits.max_custom_rules.min(HARD_MAX_CUSTOM_RULES);
        if self.custom_rules.len() > max_rules {
            return Err(CompileError::TooManyRules {
                count: self.custom_rules.len(),
                max: max_rules,
            });
        }
        let min_pfx = self.limits.min_prefix_len.max(HARD_MIN_PREFIX_LEN);
        let max_pfx = self.limits.max_prefix_len.min(HARD_MAX_PREFIX_LEN);
        let overlap_cap = self
            .limits
            .max_none_boundary_len
            .min(HARD_MAX_UNBOUNDED_LEN);

        // 1. Validate names, prefixes, digit invariant, and pattern sizes on all custom rules.
        let mut seen_names = BTreeSet::new();
        for spec in &self.custom_rules {
            if !validate_rule_name(&spec.name) {
                return Err(CompileError::InvalidRuleName(spec.name.clone()));
            }
            if is_builtin_rule_name(&spec.name) || !seen_names.insert(spec.name.as_str()) {
                return Err(CompileError::DuplicateRuleName(spec.name.clone()));
            }
            if spec.prefixes.is_empty() || spec.prefixes.len() > self.limits.max_prefixes_per_rule {
                return Err(CompileError::EmptyPrefixes(spec.name.clone()));
            }
            let mut longest_rule_prefix = 0usize;
            for p in &spec.prefixes {
                if p.len() < min_pfx
                    || p.len() > max_pfx
                    || !p.iter().all(|&b| (0x20..=0x7E).contains(&b))
                {
                    return Err(CompileError::InvalidPrefixLength {
                        rule: spec.name.clone(),
                        len: p.len(),
                        min: min_pfx,
                        max: max_pfx,
                    });
                }
                if trigger_violates_digit_invariant(p) {
                    return Err(CompileError::DigitPrefixCollision {
                        rule: spec.name.clone(),
                        prefix: String::from_utf8_lossy(p).into_owned(),
                    });
                }
                longest_rule_prefix = longest_rule_prefix.max(p.len());
            }
            if spec.max_len < longest_rule_prefix || spec.max_len > MAX_FINDING_BYTES {
                return Err(CompileError::InvalidMaxLen {
                    rule: spec.name.clone(),
                    max_len: spec.max_len,
                    min: longest_rule_prefix,
                    max: MAX_FINDING_BYTES,
                });
            }
            if spec.pattern.is_empty() || spec.pattern.len() > self.limits.max_pattern_bytes {
                return Err(CompileError::PatternTooLong {
                    rule: spec.name.clone(),
                    len: spec.pattern.len(),
                    max: self.limits.max_pattern_bytes,
                });
            }
        }

        // 2. Validate contextual config (if enabled) and unified pairwise trigger disjointness
        //    across the full union: built-in prefixes ∪ custom prefixes ∪ contextual keys.
        let compiled_context = match self.context_config {
            Some(cfg) => {
                let ctx = CompiledContext::validate_and_compile(cfg)?;
                let ctx_bytes = ctx.ac.memory_usage();
                if ctx_bytes > self.limits.max_total_dfa_bytes {
                    return Err(CompileError::TotalDfaBudgetExceeded {
                        total: ctx_bytes,
                        max: self.limits.max_total_dfa_bytes,
                    });
                }
                Some(ctx)
            }
            None => None,
        };

        let mut all_triggers: Vec<(&[u8], bool)> = Vec::new();
        for &(p, kind) in AC_PREFIXES {
            if let Some(idx) = kind.builtin_index() {
                if self.builtins_enabled[idx] {
                    all_triggers.push((p, false));
                }
            }
        }
        for spec in &self.custom_rules {
            for p in &spec.prefixes {
                all_triggers.push((p.as_slice(), false));
            }
        }
        if let Some(ctx) = &compiled_context {
            for k in &ctx.keys {
                all_triggers.push((k.name.as_bytes(), true));
            }
        }
        validate_trigger_set(&all_triggers)?;

        // 3. Compile custom DFAs directly from validated look-around-free HIR.
        let mut compiled_customs: Vec<CompiledCustomRule> =
            Vec::with_capacity(self.custom_rules.len());
        let mut running_dfa_bytes = compiled_context
            .as_ref()
            .map_or(0, |ctx| ctx.ac.memory_usage());

        for spec in self.custom_rules {
            let hir = ParserBuilder::new()
                .unicode(false)
                .utf8(false)
                .nest_limit(self.limits.max_syntax_nest_limit)
                .build()
                .parse(&spec.pattern)
                .map_err(|err| CompileError::SyntaxError {
                    rule: spec.name.clone(),
                    message: err.to_string(),
                })?;

            if hir_has_lookaround(&hir) {
                return Err(CompileError::UnsupportedLookAround { rule: spec.name });
            }

            let nfa = thompson::Compiler::new()
                .configure(
                    thompson::Config::new()
                        .utf8(false)
                        .nfa_size_limit(Some(self.limits.max_nfa_size_bytes)),
                )
                .build_from_hir(&hir)
                .map_err(|err| CompileError::NfaSizeLimitExceeded {
                    rule: spec.name.clone(),
                    message: err.to_string(),
                })?;

            let dfa = dense::Builder::new()
                .configure(
                    dense::Config::new()
                        .start_kind(StartKind::Anchored)
                        .match_kind(MatchKind::All)
                        .minimize(true)
                        .accelerate(true)
                        .dfa_size_limit(Some(self.limits.max_dfa_size_bytes))
                        .determinize_size_limit(Some(self.limits.max_dfa_size_bytes)),
                )
                .build_from_nfa(&nfa)
                .map_err(|err| CompileError::DfaSizeLimitExceeded {
                    rule: spec.name.clone(),
                    message: err.to_string(),
                })?;

            running_dfa_bytes = running_dfa_bytes.saturating_add(dfa.memory_usage());
            if running_dfa_bytes > self.limits.max_total_dfa_bytes {
                return Err(CompileError::TotalDfaBudgetExceeded {
                    total: running_dfa_bytes,
                    max: self.limits.max_total_dfa_bytes,
                });
            }

            let start = dfa.universal_start_state(Anchored::Yes).ok_or_else(|| {
                CompileError::UnsupportedLookAround {
                    rule: spec.name.clone(),
                }
            })?;

            let mut prefix_states = Vec::with_capacity(spec.prefixes.len());
            let mut post_states = Vec::with_capacity(spec.prefixes.len());
            for p in &spec.prefixes {
                let mut state = start;
                for &b in p {
                    state = dfa.next_state(state, b);
                    if dfa.is_dead_state(state) || dfa.is_quit_state(state) {
                        return Err(CompileError::PrefixNotMatchedByPattern {
                            rule: spec.name.clone(),
                            prefix: String::from_utf8_lossy(p).into_owned(),
                        });
                    }
                    if dfa.is_match_state(state) {
                        return Err(CompileError::MatchWithinPrefix {
                            rule: spec.name.clone(),
                            prefix: String::from_utf8_lossy(p).into_owned(),
                        });
                    }
                    // Accelerated states (`is_accel_state`) are explicitly permitted.
                }
                post_states.push(state);
                prefix_states.push((p.clone(), state));
            }

            if spec.max_len > overlap_cap
                && dfa_can_overlap_live_scans(
                    &dfa,
                    start,
                    &post_states,
                    &spec.prefixes,
                    spec.boundary,
                )
            {
                return Err(CompileError::UnboundedRuleTooLong {
                    rule: spec.name,
                    max_len: spec.max_len,
                    limit: overlap_cap,
                });
            }

            let rule = CompiledRule {
                max_len: spec.max_len,
                dfa,
                start,
                boundary: RuleBoundary::Custom(spec.boundary),
            };
            compiled_customs.push(CompiledCustomRule {
                name: spec.name,
                rule,
                prefix_states,
            });
        }

        // 4. Assemble final CompiledRuleset and enforce cumulative DFA memory budget.
        let ruleset = CompiledRuleset::build_from_parts(
            self.builtins_enabled,
            compiled_customs,
            compiled_context,
            self.limits.max_total_dfa_bytes,
        )?;
        Ok(Engine::from_compiled(ruleset))
    }
}

/// Parses a bounded JSON array or `{"rules": [...]}` document into [`CustomRuleSpec`]s.
pub(crate) fn parse_custom_rules_json(input: &[u8]) -> Result<Vec<CustomRuleSpec>, CompileError> {
    if input.len() > MAX_CUSTOM_RULES_JSON_BYTES {
        return Err(CompileError::JsonConfigError(format!(
            "JSON config exceeds {MAX_CUSTOM_RULES_JSON_BYTES} bytes"
        )));
    }
    let mut p = ConfigJsonParser::new(input);
    p.skip_ws();
    let specs = match p.peek() {
        Some(b'[') => p.parse_rule_array(1)?,
        Some(b'{') => p.parse_rules_wrapper_object(1)?,
        _ => {
            return Err(CompileError::JsonConfigError(
                "expected JSON array or object with \"rules\" array".to_string(),
            ));
        }
    };
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(CompileError::JsonConfigError(
            "unexpected trailing bytes after JSON document".to_string(),
        ));
    }
    Ok(specs)
}

struct ConfigJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ConfigJsonParser<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    #[inline]
    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), CompileError> {
        if self.next_byte() == Some(expected) {
            Ok(())
        } else {
            Err(CompileError::JsonConfigError(format!(
                "expected '{}' at byte offset {}",
                expected as char, self.pos
            )))
        }
    }

    fn parse_rules_wrapper_object(
        &mut self,
        depth: u8,
    ) -> Result<Vec<CustomRuleSpec>, CompileError> {
        if depth > 6 {
            return Err(CompileError::JsonConfigError(
                "JSON nesting too deep".to_string(),
            ));
        }
        self.expect_byte(b'{')?;
        self.skip_ws();
        let mut rules: Option<Vec<CustomRuleSpec>> = None;
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Err(CompileError::JsonConfigError(
                "missing required \"rules\" field".to_string(),
            ));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect_byte(b':')?;
            self.skip_ws();
            if key == "rules" {
                if rules.is_some() {
                    return Err(CompileError::JsonConfigError(
                        "duplicate \"rules\" key".to_string(),
                    ));
                }
                rules = Some(self.parse_rule_array(depth + 1)?);
            } else {
                return Err(CompileError::JsonConfigError(format!(
                    "unknown top-level key {key:?}"
                )));
            }
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => {
                    return Err(CompileError::JsonConfigError(
                        "expected ',' or '}' in top-level object".to_string(),
                    ));
                }
            }
        }
        rules.ok_or_else(|| {
            CompileError::JsonConfigError("missing required \"rules\" field".to_string())
        })
    }

    fn parse_rule_array(&mut self, depth: u8) -> Result<Vec<CustomRuleSpec>, CompileError> {
        if depth > 6 {
            return Err(CompileError::JsonConfigError(
                "JSON nesting too deep".to_string(),
            ));
        }
        self.expect_byte(b'[')?;
        self.skip_ws();
        let mut out = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(out);
        }
        loop {
            self.skip_ws();
            if out.len() >= HARD_MAX_CUSTOM_RULES {
                return Err(CompileError::TooManyRules {
                    count: out.len() + 1,
                    max: HARD_MAX_CUSTOM_RULES,
                });
            }
            out.push(self.parse_rule_object(depth + 1)?);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b']') => break,
                _ => {
                    return Err(CompileError::JsonConfigError(
                        "expected ',' or ']' in rules array".to_string(),
                    ));
                }
            }
        }
        Ok(out)
    }

    fn parse_rule_object(&mut self, depth: u8) -> Result<CustomRuleSpec, CompileError> {
        if depth > 6 {
            return Err(CompileError::JsonConfigError(
                "JSON nesting too deep".to_string(),
            ));
        }
        self.expect_byte(b'{')?;
        self.skip_ws();
        let mut name: Option<String> = None;
        let mut prefixes: Option<Vec<Vec<u8>>> = None;
        let mut pattern: Option<String> = None;
        let mut max_len: Option<usize> = None;
        let mut boundary: Option<BoundaryMode> = None;

        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Err(CompileError::JsonConfigError(
                "empty rule object".to_string(),
            ));
        }

        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect_byte(b':')?;
            self.skip_ws();
            match key.as_str() {
                "name" => {
                    if name.is_some() {
                        return Err(CompileError::JsonConfigError(
                            "duplicate \"name\"".to_string(),
                        ));
                    }
                    name = Some(self.parse_string()?);
                }
                "prefixes" => {
                    if prefixes.is_some() {
                        return Err(CompileError::JsonConfigError(
                            "duplicate \"prefixes\"".to_string(),
                        ));
                    }
                    prefixes = Some(self.parse_string_array(depth + 1)?);
                }
                "pattern" => {
                    if pattern.is_some() {
                        return Err(CompileError::JsonConfigError(
                            "duplicate \"pattern\"".to_string(),
                        ));
                    }
                    pattern = Some(self.parse_string()?);
                }
                "max_len" | "maxLen" => {
                    if max_len.is_some() {
                        return Err(CompileError::JsonConfigError(
                            "duplicate \"max_len\"".to_string(),
                        ));
                    }
                    max_len = Some(self.parse_usize()?);
                }
                "boundary" => {
                    if boundary.is_some() {
                        return Err(CompileError::JsonConfigError(
                            "duplicate \"boundary\"".to_string(),
                        ));
                    }
                    let raw = self.parse_string()?;
                    boundary = Some(parse_boundary_mode(&raw)?);
                }
                other => {
                    return Err(CompileError::JsonConfigError(format!(
                        "unknown rule field {other:?}"
                    )));
                }
            }
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => {
                    return Err(CompileError::JsonConfigError(
                        "expected ',' or '}' in rule object".to_string(),
                    ));
                }
            }
        }

        Ok(CustomRuleSpec {
            name: name.ok_or_else(|| {
                CompileError::JsonConfigError("missing required field \"name\"".to_string())
            })?,
            prefixes: prefixes.ok_or_else(|| {
                CompileError::JsonConfigError("missing required field \"prefixes\"".to_string())
            })?,
            pattern: pattern.ok_or_else(|| {
                CompileError::JsonConfigError("missing required field \"pattern\"".to_string())
            })?,
            max_len: max_len.ok_or_else(|| {
                CompileError::JsonConfigError("missing required field \"max_len\"".to_string())
            })?,
            boundary: boundary.unwrap_or(BoundaryMode::Identifier),
        })
    }

    fn parse_string_array(&mut self, depth: u8) -> Result<Vec<Vec<u8>>, CompileError> {
        if depth > 6 {
            return Err(CompileError::JsonConfigError(
                "JSON nesting too deep".to_string(),
            ));
        }
        self.expect_byte(b'[')?;
        self.skip_ws();
        let mut out = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(out);
        }
        loop {
            self.skip_ws();
            let s = self.parse_string()?;
            out.push(s.into_bytes());
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b']') => break,
                _ => {
                    return Err(CompileError::JsonConfigError(
                        "expected ',' or ']' in string array".to_string(),
                    ));
                }
            }
        }
        Ok(out)
    }

    fn parse_usize(&mut self) -> Result<usize, CompileError> {
        let start = self.pos;
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(CompileError::JsonConfigError(format!(
                    "expected non-negative integer at byte offset {}",
                    self.pos
                )));
            }
        }
        let s = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| CompileError::JsonConfigError("invalid UTF-8 in integer".to_string()))?;
        s.parse::<usize>()
            .map_err(|_| CompileError::JsonConfigError(format!("integer out of range: {s}")))
    }

    fn parse_string(&mut self) -> Result<String, CompileError> {
        self.expect_byte(b'"')?;
        let mut out = Vec::new();
        while let Some(b) = self.next_byte() {
            match b {
                b'"' => {
                    return String::from_utf8(out).map_err(|_| {
                        CompileError::JsonConfigError("invalid UTF-8 in JSON string".to_string())
                    });
                }
                b'\\' => {
                    let esc = self.next_byte().ok_or_else(|| {
                        CompileError::JsonConfigError("unterminated escape".to_string())
                    })?;
                    match esc {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0C),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                CompileError::JsonConfigError(
                                    "unsupported surrogate \\u escape".to_string(),
                                )
                            })?;
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => {
                            return Err(CompileError::JsonConfigError(format!(
                                "invalid JSON escape \\{}",
                                esc as char
                            )));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(CompileError::JsonConfigError(
                        "unescaped control character in JSON string".to_string(),
                    ));
                }
                other => out.push(other),
            }
        }
        Err(CompileError::JsonConfigError(
            "unterminated JSON string".to_string(),
        ))
    }

    fn parse_hex4(&mut self) -> Result<u16, CompileError> {
        let mut v: u16 = 0;
        for _ in 0..4 {
            let b = self.next_byte().ok_or_else(|| {
                CompileError::JsonConfigError("truncated \\uXXXX escape".to_string())
            })?;
            let d = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => {
                    return Err(CompileError::JsonConfigError(
                        "invalid hex digit in \\uXXXX escape".to_string(),
                    ));
                }
            };
            v = (v << 4) | d;
        }
        Ok(v)
    }
}

pub(crate) fn parse_boundary_mode(raw: &str) -> Result<BoundaryMode, CompileError> {
    match raw.to_ascii_lowercase().as_str() {
        "identifier" => Ok(BoundaryMode::Identifier),
        "base64url" | "base64_url" => Ok(BoundaryMode::Base64Url),
        "whitespace_or_punct" | "whitespaceorpunct" => Ok(BoundaryMode::WhitespaceOrPunct),
        "none" => Ok(BoundaryMode::None),
        _ => Err(CompileError::JsonConfigError(format!(
            "unknown boundary mode {raw:?}"
        ))),
    }
}
