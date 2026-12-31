//! SIMD `Aho-Corasick` prefix prefilter, autovectorized 4-digit card prefilter,
//! and precompiled anchored non-backtracking `DFA` matchers.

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
    find_card_candidate, left_boundary_ok, needs_second_right_byte, right_boundary_ok,
};
use crate::validators::validate_candidate;
use crate::{RuleKind, MAX_FINDING_BYTES};

/// Longest prefilter prefix across all rules (`sk_live_` / `rk_live_` = 8 bytes).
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

pub(crate) struct CompiledRule {
    pub(crate) max_len: usize,
    pub(crate) dfa: DFA<Vec<u32>>,
    pub(crate) start: StateID,
}

pub(crate) struct AcPatternMeta {
    pub(crate) kind: RuleKind,
    pub(crate) prefix_len: usize,
    pub(crate) post_prefix_state: StateID,
}

pub(crate) struct CompiledRuleset {
    pub(crate) ac: AhoCorasick,
    pub(crate) ac_meta: Vec<AcPatternMeta>,
    pub(crate) card_post4_state: StateID,
    pub(crate) rules: [CompiledRule; 8],
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct CandidateHit {
    pub(crate) pos: usize,
    pub(crate) kind: RuleKind,
    pub(crate) start_state: StateID,
    pub(crate) prefed: usize,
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

/// Stateful per-window cursor caching the next `Aho-Corasick` prefix hit so
/// interleaved card candidates never trigger quadratic re-scanning.
pub(crate) struct WindowScanner<'a, 'b> {
    rules: &'a CompiledRuleset,
    window: &'b [u8],
    prev2: [Option<u8>; 2],
    next_ac: Option<Option<CandidateHit>>,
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
            prefilter_hits: 0,
        }
    }

    #[inline]
    pub(crate) fn prefilter_hits(&self) -> u64 {
        self.prefilter_hits
    }

    #[inline]
    pub(crate) fn next_candidate(&mut self, start: usize) -> Option<CandidateHit> {
        if let Some(Some(hit)) = self.next_ac {
            if hit.pos < start {
                self.next_ac = None;
            }
        }
        let ac_hit = match self.next_ac {
            Some(cached) => cached,
            None => {
                let hit = self
                    .rules
                    .ac
                    .find(AcInput::new(self.window).span(start..self.window.len()))
                    .map(|m| {
                        let meta = &self.rules.ac_meta[m.pattern().as_usize()];
                        CandidateHit {
                            pos: m.start(),
                            kind: meta.kind,
                            start_state: meta.post_prefix_state,
                            prefed: meta.prefix_len,
                        }
                    });
                self.next_ac = Some(hit);
                hit
            }
        };
        let card_limit = ac_hit.map_or(self.window.len(), |h| h.pos);
        if let Some(card_pos) = find_card_candidate(self.window, start, card_limit, self.prev2) {
            self.prefilter_hits += 1;
            return Some(CandidateHit {
                pos: card_pos,
                kind: RuleKind::PaymentCardLuhn,
                start_state: self.rules.card_post4_state,
                prefed: 4,
            });
        }
        if ac_hit.is_some() {
            self.prefilter_hits += 1;
        }
        ac_hit
    }
}

impl RuleKind {
    #[inline]
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::GithubCrc32Token => 0,
            Self::NpmCrc32Token => 1,
            Self::AwsAccessKeyId => 2,
            Self::StripeApiKey => 3,
            Self::SlackApiToken => 4,
            Self::PypiMacaroonToken => 5,
            Self::JwtThreeSegment => 6,
            Self::PaymentCardLuhn => 7,
        }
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

fn compile_rule(max_len: usize, pattern: &str) -> CompiledRule {
    debug_assert!(max_len <= MAX_FINDING_BYTES);
    let (dfa, start) = build_anchored_dfa(pattern);
    CompiledRule {
        max_len,
        dfa,
        start,
    }
}

impl CompiledRuleset {
    pub(crate) fn build_default() -> Self {
        let patterns: Vec<&[u8]> = AC_PREFIXES.iter().map(|(p, _)| *p).collect();
        let ac = AhoCorasickBuilder::new()
            .kind(Some(AhoCorasickKind::DFA))
            .match_kind(AcMatchKind::LeftmostFirst)
            .prefilter(true)
            .build(&patterns)
            .expect("static Aho-Corasick prefilter must compile");

        let rules = [
            compile_rule(40, r"gh[pousr]_[A-Za-z0-9]{36}"),
            compile_rule(40, r"npm_[A-Za-z0-9]{36}"),
            compile_rule(20, r"A(?:KIA|SIA|IDA|ROA|IPA|NPA|NVA|GPA)[A-Z2-7]{16}"),
            compile_rule(256, r"[sr]k_live_[A-Za-z0-9]{24,}"),
            compile_rule(
                128,
                r"xox[bpars]-[0-9]{1,16}(?:-[0-9]{1,16}){1,3}-[A-Za-z0-9]{16,}",
            ),
            compile_rule(512, r"pypi-Ag[E-L][A-Za-z0-9_-]{37,}={0,2}"),
            compile_rule(
                MAX_FINDING_BYTES,
                r"eyJ[A-Za-z0-9_-]{7,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{16,}",
            ),
            compile_rule(
                23,
                r"[2-6][0-9]{12,18}|[2-6][0-9]{3}-[0-9]{4}-[0-9]{4}-[0-9]{4}(?:-[0-9]{3})?|[2-6][0-9]{3} [0-9]{4} [0-9]{4} [0-9]{4}(?: [0-9]{3})?|[2-6][0-9]{3}-[0-9]{6}-[0-9]{4,5}|[2-6][0-9]{3} [0-9]{6} [0-9]{4,5}",
            ),
        ];

        let ac_meta = AC_PREFIXES
            .iter()
            .map(|&(prefix, kind)| {
                let rule = &rules[kind.index()];
                let mut state = rule.start;
                for &b in prefix {
                    state = rule.dfa.next_state(state, b);
                    debug_assert!(!rule.dfa.is_special_state(state));
                }
                AcPatternMeta {
                    kind,
                    prefix_len: prefix.len(),
                    post_prefix_state: state,
                }
            })
            .collect();

        let card_rule = &rules[RuleKind::PaymentCardLuhn.index()];
        let mut card_post4_state = card_rule.start;
        for &b in b"4000" {
            card_post4_state = card_rule.dfa.next_state(card_post4_state, b);
            debug_assert!(!card_rule.dfa.is_special_state(card_post4_state));
        }

        Self {
            ac,
            ac_meta,
            card_post4_state,
            rules,
        }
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
            if !left_boundary_ok(kind, prev0, prev1) {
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
        let rule = &self.rules[kind.index()];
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
            if needs_second_right_byte(kind, n1) && next2.is_none() {
                return CandidateEval::NeedMoreBytes(pending);
            }
        }

        if !right_boundary_ok(kind, next1, next2) {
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
