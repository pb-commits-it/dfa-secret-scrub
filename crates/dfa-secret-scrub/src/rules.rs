//! SIMD `Aho-Corasick` prefix prefilter, autovectorized 4-digit card prefilter,
//! contextual key prefilter, and precompiled anchored non-backtracking `DFA` matchers.

use aho_corasick::{
    AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, Input as AcInput, MatchKind as AcMatchKind,
};
use regex_automata::dfa::dense::{self, DFA};
use regex_automata::dfa::{Automaton, StartKind};
use regex_automata::nfa::thompson;
use regex_automata::util::primitives::StateID;
use regex_automata::util::syntax;
use regex_automata::{Anchored, MatchKind};

use crate::boundaries::{
    find_card_candidate, rule_left_boundary_ok, rule_needs_second_right_byte,
    rule_right_boundary_ok,
};
use crate::context::{CompiledContext, ExactSpanMatch};
use crate::custom::{BoundaryMode, CompileError};
use crate::validators::validate_candidate;
use crate::{RuleKind, MAX_FINDING_BYTES};

/// Longest built-in prefilter prefix (`sk_live_` / `rk_live_` = 8 bytes).
#[cfg(test)]
pub(crate) const MAX_PREFIX_LEN: usize = 8;

/// Maximum lookahead from a candidate start (`MAX_FINDING_BYTES` + 2 right-boundary bytes).
#[allow(dead_code)]
pub(crate) const MAX_LOOKAHEAD_BYTES: usize = MAX_FINDING_BYTES + 2;

/// Disjoint literal prefixes routed through SIMD `Aho-Corasick` (`min_len = 3`).
pub(crate) const AC_PREFIXES: &[(&[u8], RuleKind)] = &[
    (b"ghp_", RuleKind::GithubCrc32Token),
    (b"gho_", RuleKind::GithubCrc32Token),
    (b"ghu_", RuleKind::GithubCrc32Token),
    (b"ghs_", RuleKind::GithubCrc32Token),
    (b"ghr_", RuleKind::GithubCrc32Token),
    (b"npm_", RuleKind::NpmCrc32Token),
    (b"AKIA", RuleKind::AwsAccessKeyId),
    (b"ASIA", RuleKind::AwsAccessKeyId),
    (b"AIDA", RuleKind::AwsAccessKeyId),
    (b"AROA", RuleKind::AwsAccessKeyId),
    (b"AIPA", RuleKind::AwsAccessKeyId),
    (b"ANPA", RuleKind::AwsAccessKeyId),
    (b"ANVA", RuleKind::AwsAccessKeyId),
    (b"AGPA", RuleKind::AwsAccessKeyId),
    (b"sk_live_", RuleKind::StripeApiKey),
    (b"rk_live_", RuleKind::StripeApiKey),
    (b"xox", RuleKind::SlackApiToken),
    (b"pypi-Ag", RuleKind::PypiMacaroonToken),
    (b"eyJ", RuleKind::JwtThreeSegment),
];

const BUILTIN_SPECS: [(RuleKind, usize, &str); 8] = [
    (RuleKind::GithubCrc32Token, 40, r"gh[pousr]_[A-Za-z0-9]{36}"),
    (RuleKind::NpmCrc32Token, 40, r"npm_[A-Za-z0-9]{36}"),
    (
        RuleKind::AwsAccessKeyId,
        20,
        r"A(?:KIA|SIA|IDA|ROA|IPA|NPA|NVA|GPA)[A-Z2-7]{16}",
    ),
    (RuleKind::StripeApiKey, 256, r"[sr]k_live_[A-Za-z0-9]{24,}"),
    (
        RuleKind::SlackApiToken,
        128,
        r"xox[bpars]-[0-9]{1,16}(?:-[0-9]{1,16}){1,3}-[A-Za-z0-9]{16,}",
    ),
    (
        RuleKind::PypiMacaroonToken,
        512,
        r"pypi-Ag[E-L][A-Za-z0-9_-]{37,}={0,2}",
    ),
    (
        RuleKind::JwtThreeSegment,
        MAX_FINDING_BYTES,
        r"eyJ[A-Za-z0-9_-]{7,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{16,}",
    ),
    (
        RuleKind::PaymentCardLuhn,
        23,
        r"[2-6][0-9]{12,18}|[2-6][0-9]{3}-[0-9]{4}-[0-9]{4}-[0-9]{4}(?:-[0-9]{3})?|[2-6][0-9]{3} [0-9]{4} [0-9]{4} [0-9]{4}(?: [0-9]{3})?|[2-6][0-9]{3}-[0-9]{6}-[0-9]{4,5}|[2-6][0-9]{3} [0-9]{6} [0-9]{4,5}",
    ),
];

#[derive(Clone, Copy, Debug)]
pub(crate) enum RuleBoundary {
    Builtin(RuleKind),
    Custom(BoundaryMode),
}

pub(crate) struct CompiledRule {
    pub(crate) max_len: usize,
    pub(crate) dfa: DFA<Vec<u32>>,
    pub(crate) start: StateID,
    pub(crate) boundary: RuleBoundary,
}

pub(crate) struct CompiledCustomRule {
    pub(crate) name: String,
    pub(crate) rule: CompiledRule,
    pub(crate) prefix_states: Vec<(Vec<u8>, StateID)>,
}

pub(crate) struct AcPatternMeta {
    pub(crate) kind: RuleKind,
    pub(crate) prefix_len: usize,
    pub(crate) post_prefix_state: StateID,
}

pub(crate) struct CompiledRuleset {
    pub(crate) ac: Option<AhoCorasick>,
    pub(crate) ac_meta: Vec<AcPatternMeta>,
    pub(crate) card_enabled: bool,
    pub(crate) card_post4_state: StateID,
    pub(crate) rules: Vec<CompiledRule>,
    pub(crate) builtin_rule_idx: [Option<usize>; 8],
    pub(crate) custom_rule_base: usize,
    pub(crate) custom_names: Vec<String>,
    pub(crate) context: Option<CompiledContext>,
    pub(crate) max_trigger_len: usize,
    pub(crate) total_dfa_bytes: usize,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct CandidateHit {
    pub(crate) pos: usize,
    pub(crate) kind: RuleKind,
    pub(crate) start_state: StateID,
    pub(crate) prefed: usize,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum WindowCandidate {
    Dfa(CandidateHit),
    Context { pos: usize, key_id: usize },
}

pub(crate) struct WindowCandidateBatch {
    pub(crate) pos: usize,
    pub(crate) items: [Option<WindowCandidate>; 3],
    pub(crate) len: usize,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct PendingCandidate {
    pub(crate) kind: RuleKind,
    state: StateID,
    fed: usize,
    last_match: Option<usize>,
    dead: bool,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum CandidateEval {
    Match { end: usize, checksum_verified: bool },
    NoMatch,
    NeedMoreBytes(PendingCandidate),
}

/// Stateful per-window cursor caching the next `Aho-Corasick` prefix hit and
/// optional contextual key hit so interleaved candidates never trigger quadratic re-scanning.
pub(crate) struct WindowScanner<'a, 'b> {
    rules: &'a CompiledRuleset,
    window: &'b [u8],
    prev2: [Option<u8>; 2],
    next_ac: Option<Option<CandidateHit>>,
    next_ctx: Option<Option<(usize, usize)>>,
    prefilter_hits: u64,
}

impl<'a, 'b> WindowScanner<'a, 'b> {
    #[inline]
    pub(crate) fn new(
        rules: &'a CompiledRuleset,
        window: &'b [u8],
        prev2: [Option<u8>; 2],
    ) -> Self {
        Self {
            rules,
            window,
            prev2,
            next_ac: None,
            next_ctx: None,
            prefilter_hits: 0,
        }
    }

    #[inline]
    pub(crate) fn prefilter_hits(&self) -> u64 {
        self.prefilter_hits
    }

    #[inline]
    fn poll_ac(&mut self, start: usize) -> Option<CandidateHit> {
        if let Some(Some(hit)) = self.next_ac {
            if hit.pos < start {
                self.next_ac = None;
            }
        }
        match self.next_ac {
            Some(cached) => cached,
            None => {
                let hit = self.rules.ac.as_ref().and_then(|ac| {
                    ac.find(AcInput::new(self.window).span(start..self.window.len()))
                        .map(|m| {
                            let meta = &self.rules.ac_meta[m.pattern().as_usize()];
                            CandidateHit {
                                pos: m.start(),
                                kind: meta.kind,
                                start_state: meta.post_prefix_state,
                                prefed: meta.prefix_len,
                            }
                        })
                });
                self.next_ac = Some(hit);
                hit
            }
        }
    }

    #[inline]
    pub(crate) fn next_candidates(&mut self, start: usize) -> Option<WindowCandidateBatch> {
        let ac_hit = self.poll_ac(start);

        // Fast path for Engine::default_ruleset() and custom-only rulesets (zero contextual overhead).
        let Some(ctx) = &self.rules.context else {
            if self.rules.card_enabled {
                let card_limit = ac_hit.map_or(self.window.len(), |h| h.pos);
                if let Some(card_pos) =
                    find_card_candidate(self.window, start, card_limit, self.prev2)
                {
                    self.prefilter_hits += 1;
                    let card_hit = CandidateHit {
                        pos: card_pos,
                        kind: RuleKind::PaymentCardLuhn,
                        start_state: self.rules.card_post4_state,
                        prefed: 4,
                    };
                    return Some(WindowCandidateBatch {
                        pos: card_pos,
                        items: [Some(WindowCandidate::Dfa(card_hit)), None, None],
                        len: 1,
                    });
                }
            }
            if let Some(hit) = ac_hit {
                self.prefilter_hits += 1;
                return Some(WindowCandidateBatch {
                    pos: hit.pos,
                    items: [Some(WindowCandidate::Dfa(hit)), None, None],
                    len: 1,
                });
            }
            return None;
        };

        // Contextual path: merge primary AC, contextual AC, and SWAR card cursors monotonically.
        if let Some(Some((pos, _))) = self.next_ctx {
            if pos < start {
                self.next_ctx = None;
            }
        }
        let ctx_hit = match self.next_ctx {
            Some(cached) => cached,
            None => {
                let hit = ctx.find_next(self.window, start);
                self.next_ctx = Some(hit);
                hit
            }
        };

        let earliest_non_card = match (ac_hit, ctx_hit) {
            (Some(a), Some((cpos, _))) => a.pos.min(cpos),
            (Some(a), None) => a.pos,
            (None, Some((cpos, _))) => cpos,
            (None, None) => self.window.len(),
        };

        let card_hit = if self.rules.card_enabled {
            let card_limit = earliest_non_card.saturating_add(1).min(self.window.len());
            find_card_candidate(self.window, start, card_limit, self.prev2).map(|card_pos| {
                CandidateHit {
                    pos: card_pos,
                    kind: RuleKind::PaymentCardLuhn,
                    start_state: self.rules.card_post4_state,
                    prefed: 4,
                }
            })
        } else {
            None
        };

        let mut min_pos = usize::MAX;
        if let Some(h) = ac_hit {
            min_pos = min_pos.min(h.pos);
        }
        if let Some((pos, _)) = ctx_hit {
            min_pos = min_pos.min(pos);
        }
        if let Some(h) = card_hit {
            min_pos = min_pos.min(h.pos);
        }
        if min_pos == usize::MAX {
            return None;
        }

        let mut items = [None, None, None];
        let mut len = 0usize;
        if let Some(h) = ac_hit {
            if h.pos == min_pos {
                items[len] = Some(WindowCandidate::Dfa(h));
                len += 1;
            }
        }
        if let Some((pos, key_id)) = ctx_hit {
            if pos == min_pos {
                items[len] = Some(WindowCandidate::Context { pos, key_id });
                len += 1;
            }
        }
        if let Some(h) = card_hit {
            if h.pos == min_pos {
                items[len] = Some(WindowCandidate::Dfa(h));
                len += 1;
            }
        }
        self.prefilter_hits += len as u64;
        Some(WindowCandidateBatch {
            pos: min_pos,
            items,
            len,
        })
    }
}

fn build_anchored_dfa(pattern: &str) -> (DFA<Vec<u32>>, StateID) {
    let dfa = dense::Builder::new()
        .syntax(syntax::Config::new().unicode(false).utf8(false))
        .thompson(thompson::Config::new().utf8(false))
        .configure(
            dense::Config::new()
                .start_kind(StartKind::Anchored)
                .match_kind(MatchKind::All)
                .minimize(true)
                .accelerate(true),
        )
        .build(pattern)
        .expect("static DFA pattern must compile");
    let start = dfa
        .universal_start_state(Anchored::Yes)
        .expect("look-around-free anchored DFA has universal start state");
    (dfa, start)
}

fn compile_builtin_rule(kind: RuleKind, max_len: usize, pattern: &str) -> CompiledRule {
    debug_assert!(max_len <= MAX_FINDING_BYTES);
    let (dfa, start) = build_anchored_dfa(pattern);
    CompiledRule {
        max_len,
        dfa,
        start,
        boundary: RuleBoundary::Builtin(kind),
    }
}

impl CompiledRuleset {
    pub(crate) fn build_default() -> Self {
        Self::build_from_parts([true; 8], Vec::new(), None, usize::MAX)
            .expect("default ruleset must always compile")
    }

    pub(crate) fn build_from_parts(
        builtins_enabled: [bool; 8],
        compiled_customs: Vec<CompiledCustomRule>,
        context: Option<CompiledContext>,
        max_total_dfa_bytes: usize,
    ) -> Result<Self, CompileError> {
        let mut rules: Vec<CompiledRule> = Vec::with_capacity(8 + compiled_customs.len());
        let mut builtin_rule_idx = [None; 8];
        let mut total_dfa_bytes = 0usize;

        for (slot, &(kind, max_len, pattern)) in BUILTIN_SPECS.iter().enumerate() {
            if builtins_enabled[slot] {
                let rule = compile_builtin_rule(kind, max_len, pattern);
                total_dfa_bytes = total_dfa_bytes.saturating_add(rule.dfa.memory_usage());
                if total_dfa_bytes > max_total_dfa_bytes {
                    return Err(CompileError::TotalDfaBudgetExceeded {
                        total: total_dfa_bytes,
                        max: max_total_dfa_bytes,
                    });
                }
                builtin_rule_idx[slot] = Some(rules.len());
                rules.push(rule);
            }
        }

        if let Some(ctx) = &context {
            total_dfa_bytes = total_dfa_bytes.saturating_add(ctx.ac.memory_usage());
            if total_dfa_bytes > max_total_dfa_bytes {
                return Err(CompileError::TotalDfaBudgetExceeded {
                    total: total_dfa_bytes,
                    max: max_total_dfa_bytes,
                });
            }
        }

        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut ac_meta: Vec<AcPatternMeta> = Vec::new();
        let mut max_prefix_len = 1usize;

        for &(prefix, kind) in AC_PREFIXES {
            if let Some(slot) = kind.builtin_index() {
                if let Some(rule_idx) = builtin_rule_idx[slot] {
                    let rule = &rules[rule_idx];
                    let mut state = rule.start;
                    for &b in prefix {
                        state = rule.dfa.next_state(state, b);
                        debug_assert!(
                            !rule.dfa.is_dead_state(state)
                                && !rule.dfa.is_quit_state(state)
                                && !rule.dfa.is_match_state(state)
                        );
                    }
                    max_prefix_len = max_prefix_len.max(prefix.len());
                    patterns.push(prefix.to_vec());
                    ac_meta.push(AcPatternMeta {
                        kind,
                        prefix_len: prefix.len(),
                        post_prefix_state: state,
                    });
                }
            }
        }

        let custom_rule_base = rules.len();
        let mut custom_names = Vec::with_capacity(compiled_customs.len());

        for (
            custom_idx,
            CompiledCustomRule {
                name,
                rule,
                prefix_states,
            },
        ) in compiled_customs.into_iter().enumerate()
        {
            total_dfa_bytes = total_dfa_bytes.saturating_add(rule.dfa.memory_usage());
            if total_dfa_bytes > max_total_dfa_bytes {
                return Err(CompileError::TotalDfaBudgetExceeded {
                    total: total_dfa_bytes,
                    max: max_total_dfa_bytes,
                });
            }
            let kind = RuleKind::Custom(custom_idx as u8);
            for (prefix, post_state) in prefix_states {
                max_prefix_len = max_prefix_len.max(prefix.len());
                ac_meta.push(AcPatternMeta {
                    kind,
                    prefix_len: prefix.len(),
                    post_prefix_state: post_state,
                });
                patterns.push(prefix);
            }
            custom_names.push(name);
            rules.push(rule);
        }

        let ac = if patterns.is_empty() {
            None
        } else {
            let built = AhoCorasickBuilder::new()
                .kind(Some(AhoCorasickKind::DFA))
                .match_kind(AcMatchKind::LeftmostFirst)
                .prefilter(true)
                .build(&patterns)
                .expect("validated Aho-Corasick prefilter must compile");
            total_dfa_bytes = total_dfa_bytes.saturating_add(built.memory_usage());
            if total_dfa_bytes > max_total_dfa_bytes {
                return Err(CompileError::TotalDfaBudgetExceeded {
                    total: total_dfa_bytes,
                    max: max_total_dfa_bytes,
                });
            }
            Some(built)
        };

        let card_enabled = builtin_rule_idx[7].is_some();
        let card_post4_state = if let Some(card_idx) = builtin_rule_idx[7] {
            max_prefix_len = max_prefix_len.max(4);
            let card_rule = &rules[card_idx];
            let mut st = card_rule.start;
            for &b in b"4000" {
                st = card_rule.dfa.next_state(st, b);
                debug_assert!(
                    !card_rule.dfa.is_dead_state(st)
                        && !card_rule.dfa.is_quit_state(st)
                        && !card_rule.dfa.is_match_state(st)
                );
            }
            st
        } else {
            StateID::ZERO
        };

        let ctx_max_key_len = context.as_ref().map_or(0, |c| c.max_key_len);
        let max_trigger_len = max_prefix_len.max(ctx_max_key_len).max(1);

        Ok(Self {
            ac,
            ac_meta,
            card_enabled,
            card_post4_state,
            rules,
            builtin_rule_idx,
            custom_rule_base,
            custom_names,
            context,
            max_trigger_len,
            total_dfa_bytes,
        })
    }

    #[inline]
    pub(crate) fn rule_for(&self, kind: RuleKind) -> &CompiledRule {
        match kind.builtin_index() {
            Some(slot) => {
                let idx = self.builtin_rule_idx[slot].expect("enabled builtin rule");
                &self.rules[idx]
            }
            None => match kind {
                RuleKind::Custom(c) => &self.rules[self.custom_rule_base + usize::from(c)],
                _ => unreachable!("non-DFA rule kind passed to rule_for"),
            },
        }
    }

    #[inline]
    pub(crate) fn rule_name(&self, kind: RuleKind) -> &str {
        match kind {
            RuleKind::Custom(idx) => self
                .custom_names
                .get(usize::from(idx))
                .map_or("CustomRule", String::as_str),
            other => other.as_str(),
        }
    }

    #[inline]
    pub(crate) fn context_key_name(&self, key_id: usize) -> Option<&str> {
        self.context
            .as_ref()
            .and_then(|ctx| ctx.keys.get(key_id))
            .map(|k| k.name.as_str())
    }

    /// Checks whether any enabled primary (built-in or custom) DFA rule matches
    /// the exact span `[val_start, val_end)` inside `window`.
    pub(crate) fn match_primary_exact_span(
        &self,
        window: &[u8],
        prev2: [Option<u8>; 2],
        val_start: usize,
        val_end: usize,
        is_eof: bool,
        dfa_transitions: &mut u64,
    ) -> ExactSpanMatch {
        if let Some(ac) = &self.ac {
            let probe_end = val_start.saturating_add(self.max_trigger_len).min(val_end);
            if let Some(m) = ac.find(AcInput::new(window).span(val_start..probe_end)) {
                if m.start() == val_start {
                    let meta = &self.ac_meta[m.pattern().as_usize()];
                    let hit = CandidateHit {
                        pos: val_start,
                        kind: meta.kind,
                        start_state: meta.post_prefix_state,
                        prefed: meta.prefix_len,
                    };
                    match self.eval_candidate(hit, window, prev2, is_eof, dfa_transitions) {
                        CandidateEval::Match {
                            end,
                            checksum_verified,
                        } if end == val_end => {
                            return ExactSpanMatch::Match {
                                kind: hit.kind,
                                checksum_verified,
                            };
                        }
                        CandidateEval::NeedMoreBytes(_) => return ExactSpanMatch::NeedMore,
                        _ => {}
                    }
                }
            }
        }
        let span_len = val_end - val_start;
        if self.card_enabled && (13..=23).contains(&span_len) {
            if let Some(card_pos) =
                find_card_candidate(window, val_start, (val_start + 1).min(val_end), prev2)
            {
                if card_pos == val_start {
                    let hit = CandidateHit {
                        pos: val_start,
                        kind: RuleKind::PaymentCardLuhn,
                        start_state: self.card_post4_state,
                        prefed: 4,
                    };
                    match self.eval_candidate(hit, window, prev2, is_eof, dfa_transitions) {
                        CandidateEval::Match {
                            end,
                            checksum_verified,
                        } if end == val_end => {
                            return ExactSpanMatch::Match {
                                kind: RuleKind::PaymentCardLuhn,
                                checksum_verified,
                            };
                        }
                        CandidateEval::NeedMoreBytes(_) => return ExactSpanMatch::NeedMore,
                        _ => {}
                    }
                }
            }
        }
        ExactSpanMatch::None
    }

    /// Creates a linear-time cached candidate cursor over `window`.
    #[inline]
    pub(crate) fn window_scanner<'a, 'b>(
        &'a self,
        window: &'b [u8],
        prev2: [Option<u8>; 2],
    ) -> WindowScanner<'a, 'b> {
        WindowScanner::new(self, window, prev2)
    }

    /// Evaluates a candidate starting at `hit.pos` identically in slice and stream modes,
    /// resuming from the precomputed post-prefix DFA state to avoid re-scanning literal prefixes.
    #[inline]
    pub(crate) fn eval_candidate(
        &self,
        hit: CandidateHit,
        window: &[u8],
        prev2: [Option<u8>; 2],
        is_eof: bool,
        dfa_transitions: &mut u64,
    ) -> CandidateEval {
        let cand = hit.pos;
        let kind = hit.kind;
        if kind != RuleKind::PaymentCardLuhn {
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
            let rule = self.rule_for(kind);
            if !rule_left_boundary_ok(rule.boundary, prev0, prev1) {
                return CandidateEval::NoMatch;
            }
        }

        let pending = PendingCandidate {
            kind,
            state: hit.start_state,
            fed: hit.prefed,
            last_match: None,
            dead: false,
        };
        self.resume_candidate(pending, window, cand, is_eof, dfa_transitions)
    }

    /// Incrementally advances an in-flight candidate DFA from `pending.fed` so
    /// 1-byte streaming chunks perform `O(1)` work per new byte.
    pub(crate) fn resume_candidate(
        &self,
        mut pending: PendingCandidate,
        window: &[u8],
        cand: usize,
        is_eof: bool,
        dfa_transitions: &mut u64,
    ) -> CandidateEval {
        let kind = pending.kind;
        let rule = self.rule_for(kind);
        let limit = window.len().min(cand + rule.max_len + 1);
        let slice = &window[cand..limit];

        if !pending.dead {
            let initial_fed = pending.fed;
            let mut state = pending.state;
            let mut last_match = pending.last_match;
            let mut dead = false;
            let mut offset = initial_fed;
            while offset < slice.len() {
                state = rule.dfa.next_state(state, slice[offset]);
                if rule.dfa.is_special_state(state) {
                    if rule.dfa.is_match_state(state) {
                        last_match = Some(offset);
                    } else if rule.dfa.is_dead_state(state) || rule.dfa.is_quit_state(state) {
                        dead = true;
                        offset += 1;
                        break;
                    }
                }
                offset += 1;
            }
            *dfa_transitions += (offset - initial_fed) as u64;
            pending.state = state;
            pending.last_match = last_match;
            pending.dead = dead;
            pending.fed = offset;
        }

        if !pending.dead {
            if is_eof && limit == window.len() {
                let eoi = rule.dfa.next_eoi_state(pending.state);
                if rule.dfa.is_match_state(eoi) && slice.len() <= rule.max_len {
                    pending.last_match = Some(slice.len());
                }
            } else if slice.len() < rule.max_len + 1 {
                return CandidateEval::NeedMoreBytes(pending);
            }
        }

        let Some(match_len) = pending.last_match else {
            return CandidateEval::NoMatch;
        };
        let end = cand + match_len;
        let next1 = window.get(end).copied();
        let next2 = window.get(end + 1).copied();

        if !is_eof {
            let Some(n1) = next1 else {
                return CandidateEval::NeedMoreBytes(pending);
            };
            if rule_needs_second_right_byte(rule.boundary, n1) && next2.is_none() {
                return CandidateEval::NeedMoreBytes(pending);
            }
        }

        if !rule_right_boundary_ok(rule.boundary, next1, next2) {
            return CandidateEval::NoMatch;
        }

        match validate_candidate(kind, &window[cand..end]) {
            Some(checksum_verified) => CandidateEval::Match {
                end,
                checksum_verified,
            },
            None => CandidateEval::NoMatch,
        }
    }
}
