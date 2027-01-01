//! Bounded-memory `O(1)` streaming scanner and scrubber guaranteed to match
//! `Engine::scan_slice` and `Engine::scrub_slice_with_policy` across arbitrary
//! `1..=65536` byte chunk splits with zero secret-prefix bleed.

use core::marker::PhantomData;
use std::io::{self, Write};
use std::sync::Arc;

use crate::context::{
    eval_context_candidate, resume_context_candidate, ActiveContextSuppression,
    ActiveContextWhitespace, ContextEval, LineQuoteState, PendingContext, SuppressionStep,
    WhitespaceStep,
};
use crate::crypto::{zeroize_bytes, HmacSha256State};
use crate::redact::RedactionPolicy;
use crate::rules::{
    CandidateEval, CompiledRuleset, PendingCandidate, WindowCandidate, WindowCandidateBatch,
};
use crate::{DetailedFinding, Finding, RuleKind, STREAM_HOLDBACK_BYTES};

/// Deterministic work, redaction, and memory-bound counters collected during
/// slice or streaming execution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StreamMetrics {
    /// Total input bytes scanned.
    pub bytes_scanned: u64,
    /// Total verified findings emitted.
    pub findings_count: u64,
    /// Total matched secret bytes redacted.
    pub bytes_redacted: u64,
    /// Total prefilter candidate hits evaluated.
    pub prefilter_hits: u64,
    /// Total anchored DFA byte transitions executed.
    pub dfa_transitions: u64,
    /// Peak holdback buffer occupancy in bytes (`<= STREAM_HOLDBACK_BYTES`).
    pub peak_holdback_bytes: usize,
}

#[inline]
fn advance_prev2(prev2: [Option<u8>; 2], window: &[u8], consumed: usize) -> [Option<u8>; 2] {
    match consumed {
        0 => prev2,
        1 => [prev2[1], Some(window[0])],
        n => [Some(window[n - 2]), Some(window[n - 1])],
    }
}

pub(crate) trait StreamSink {
    type Error;
    fn on_plain(&mut self, bytes: &[u8]) -> Result<(), Self::Error>;
    fn on_finding(
        &mut self,
        finding: Finding,
        rule_name: &str,
        context_key: Option<&str>,
        matched: &[u8],
    ) -> Result<(), Self::Error>;
    fn begin_suppression_hmac(&self) -> Option<HmacSha256State>;
    fn on_suppressed_finding(
        &mut self,
        finding: Finding,
        rule_name: &str,
        context_key: Option<&str>,
        digest: Option<[u8; 32]>,
    ) -> Result<(), Self::Error>;
}

#[derive(Clone, Copy, Debug)]
enum PendingWork {
    Dfa(PendingCandidate),
    Context(PendingContext),
}

enum WindowOutcome {
    Resolved {
        consumed: usize,
        pending: Option<PendingWork>,
        line_quote: LineQuoteState,
    },
    BeginSuppression {
        consumed: usize,
        suppression: Box<ActiveContextSuppression>,
    },
    BeginWhitespace {
        consumed: usize,
        whitespace: ActiveContextWhitespace,
    },
}

struct BestMatch {
    redact_start: usize,
    end: usize,
    rule: RuleKind,
    checksum_verified: bool,
    key_id: Option<usize>,
}

enum BatchOutcome {
    Match(BestMatch),
    BeginSuppression {
        redact_start: usize,
        consumed_to: usize,
        suppression: Box<ActiveContextSuppression>,
    },
    BeginWhitespace {
        consumed_to: usize,
        whitespace: ActiveContextWhitespace,
    },
    NeedMore(PendingWork),
    NoMatch,
}

#[allow(clippy::too_many_arguments)]
fn eval_candidate_batch(
    rules: &CompiledRuleset,
    batch: WindowCandidateBatch,
    window: &[u8],
    prev2: [Option<u8>; 2],
    line_quote: LineQuoteState,
    base_offset: u64,
    is_eof: bool,
    dfa_transitions: &mut u64,
) -> BatchOutcome {
    // Fast 1-candidate path (always taken under unified trigger validation).
    if batch.len == 1 {
        let Some(cand) = batch.items[0] else {
            return BatchOutcome::NoMatch;
        };
        return match cand {
            WindowCandidate::Dfa(hit) => {
                match rules.eval_candidate(hit, window, prev2, is_eof, dfa_transitions) {
                    CandidateEval::Match {
                        end,
                        checksum_verified,
                    } => BatchOutcome::Match(BestMatch {
                        redact_start: hit.pos,
                        end,
                        rule: hit.kind,
                        checksum_verified,
                        key_id: None,
                    }),
                    CandidateEval::NoMatch => BatchOutcome::NoMatch,
                    CandidateEval::NeedMoreBytes(p) => BatchOutcome::NeedMore(PendingWork::Dfa(p)),
                }
            }
            WindowCandidate::Context { pos, key_id } => {
                let ctx = rules.context.as_ref().expect("context enabled");
                match eval_context_candidate(
                    rules,
                    ctx,
                    key_id,
                    pos,
                    window,
                    prev2,
                    line_quote,
                    base_offset,
                    is_eof,
                    dfa_transitions,
                ) {
                    ContextEval::Match {
                        redact_start,
                        end,
                        rule,
                        checksum_verified,
                        key_id,
                    } => BatchOutcome::Match(BestMatch {
                        redact_start,
                        end,
                        rule,
                        checksum_verified,
                        key_id: Some(key_id),
                    }),
                    ContextEval::BeginSuppression {
                        redact_start,
                        consumed_to,
                        suppression,
                    } => BatchOutcome::BeginSuppression {
                        redact_start,
                        consumed_to,
                        suppression,
                    },
                    ContextEval::BeginWhitespace {
                        consumed_to,
                        whitespace,
                    } => BatchOutcome::BeginWhitespace {
                        consumed_to,
                        whitespace,
                    },
                    ContextEval::NeedMoreBytes(p) => {
                        BatchOutcome::NeedMore(PendingWork::Context(p))
                    }
                    ContextEval::NoMatch => BatchOutcome::NoMatch,
                }
            }
        };
    }

    // Defense-in-depth same-offset resolution across multiple candidate sources:
    // evaluate every candidate at `batch.pos`, hold back if any needs more bytes,
    // and select the longest-safe coverage when multiple match.
    let mut best: Option<BestMatch> = None;
    let mut best_sup: Option<(usize, usize, Box<ActiveContextSuppression>)> = None;
    let mut best_ws: Option<(usize, ActiveContextWhitespace)> = None;

    for slot in batch.items.iter().take(batch.len) {
        let Some(cand) = *slot else {
            continue;
        };
        match cand {
            WindowCandidate::Dfa(hit) => {
                match rules.eval_candidate(hit, window, prev2, is_eof, dfa_transitions) {
                    CandidateEval::NeedMoreBytes(p) => {
                        return BatchOutcome::NeedMore(PendingWork::Dfa(p));
                    }
                    CandidateEval::Match {
                        end,
                        checksum_verified,
                    } => {
                        if best.as_ref().is_none_or(|b| end > b.end) {
                            best = Some(BestMatch {
                                redact_start: hit.pos,
                                end,
                                rule: hit.kind,
                                checksum_verified,
                                key_id: None,
                            });
                        }
                    }
                    CandidateEval::NoMatch => {}
                }
            }
            WindowCandidate::Context { pos, key_id } => {
                let ctx = rules.context.as_ref().expect("context enabled");
                match eval_context_candidate(
                    rules,
                    ctx,
                    key_id,
                    pos,
                    window,
                    prev2,
                    line_quote,
                    base_offset,
                    is_eof,
                    dfa_transitions,
                ) {
                    ContextEval::NeedMoreBytes(p) => {
                        return BatchOutcome::NeedMore(PendingWork::Context(p));
                    }
                    ContextEval::BeginSuppression {
                        redact_start,
                        consumed_to,
                        suppression,
                    } => {
                        best_sup = Some((redact_start, consumed_to, suppression));
                    }
                    ContextEval::BeginWhitespace {
                        consumed_to,
                        whitespace,
                    } => {
                        best_ws = Some((consumed_to, whitespace));
                    }
                    ContextEval::Match {
                        redact_start,
                        end,
                        rule,
                        checksum_verified,
                        key_id,
                    } => {
                        if best.as_ref().is_none_or(|b| end > b.end) {
                            best = Some(BestMatch {
                                redact_start,
                                end,
                                rule,
                                checksum_verified,
                                key_id: Some(key_id),
                            });
                        }
                    }
                    ContextEval::NoMatch => {}
                }
            }
        }
    }

    if let Some((redact_start, consumed_to, suppression)) = best_sup {
        return BatchOutcome::BeginSuppression {
            redact_start,
            consumed_to,
            suppression,
        };
    }
    if let Some(m) = best {
        return BatchOutcome::Match(m);
    }
    if let Some((consumed_to, whitespace)) = best_ws {
        return BatchOutcome::BeginWhitespace {
            consumed_to,
            whitespace,
        };
    }
    BatchOutcome::NoMatch
}

/// Resolves all provably decided bytes in `window`, invoking `sink.on_plain` for safe
/// byte runs and `sink.on_finding` for verified findings.
#[allow(clippy::too_many_arguments)]
fn process_window<S: StreamSink>(
    rules: &CompiledRuleset,
    window: &[u8],
    base_offset: u64,
    prev2: [Option<u8>; 2],
    mut line_quote: LineQuoteState,
    initial_pending: Option<PendingWork>,
    is_eof: bool,
    metrics: &mut StreamMetrics,
    sink: &mut S,
) -> Result<WindowOutcome, S::Error> {
    let track_quotes = rules.context.is_some();
    let mut line_quote_pos = 0usize;
    let mut emitted = 0usize;
    let mut pos = 0usize;

    if let Some(pending) = initial_pending {
        match pending {
            PendingWork::Dfa(p) => {
                let kind = p.kind;
                match rules.resume_candidate(p, window, 0, is_eof, &mut metrics.dfa_transitions) {
                    CandidateEval::Match {
                        end,
                        checksum_verified,
                    } => {
                        let finding = Finding {
                            rule: kind,
                            byte_range: base_offset..(base_offset + end as u64),
                            checksum_verified,
                        };
                        sink.on_finding(finding, rules.rule_name(kind), None, &window[..end])?;
                        metrics.findings_count += 1;
                        metrics.bytes_redacted += end as u64;
                        if track_quotes && end > line_quote_pos {
                            line_quote.advance_slice(&window[line_quote_pos..end]);
                            line_quote_pos = end;
                        }
                        emitted = end;
                        pos = end;
                    }
                    CandidateEval::NoMatch => {
                        pos = 1;
                    }
                    CandidateEval::NeedMoreBytes(next_pending) => {
                        debug_assert!(!is_eof);
                        return Ok(WindowOutcome::Resolved {
                            consumed: 0,
                            pending: Some(PendingWork::Dfa(next_pending)),
                            line_quote,
                        });
                    }
                }
            }
            PendingWork::Context(p) => {
                let ctx = rules.context.as_ref().expect("context enabled");
                match resume_context_candidate(
                    rules,
                    ctx,
                    p,
                    0,
                    window,
                    prev2,
                    line_quote,
                    base_offset,
                    is_eof,
                    &mut metrics.dfa_transitions,
                ) {
                    ContextEval::Match {
                        redact_start,
                        end,
                        rule,
                        checksum_verified,
                        key_id,
                    } => {
                        if redact_start > emitted {
                            sink.on_plain(&window[emitted..redact_start])?;
                        }
                        let finding = Finding {
                            rule,
                            byte_range: (base_offset + redact_start as u64)
                                ..(base_offset + end as u64),
                            checksum_verified,
                        };
                        sink.on_finding(
                            finding,
                            rules.rule_name(rule),
                            rules.context_key_name(key_id),
                            &window[redact_start..end],
                        )?;
                        metrics.findings_count += 1;
                        metrics.bytes_redacted += (end - redact_start) as u64;
                        if track_quotes {
                            if redact_start > line_quote_pos {
                                line_quote.advance_slice(&window[line_quote_pos..redact_start]);
                            }
                            line_quote = line_quote.after_value();
                            line_quote_pos = end;
                        }
                        emitted = end;
                        pos = end;
                    }
                    ContextEval::BeginSuppression {
                        redact_start,
                        consumed_to,
                        mut suppression,
                    } => {
                        if redact_start > emitted {
                            sink.on_plain(&window[emitted..redact_start])?;
                        }
                        if let Some(h) = sink.begin_suppression_hmac() {
                            suppression.attach_hmac(h, &window[redact_start..consumed_to]);
                        }
                        return Ok(WindowOutcome::BeginSuppression {
                            consumed: consumed_to,
                            suppression,
                        });
                    }
                    ContextEval::BeginWhitespace {
                        consumed_to,
                        whitespace,
                    } => {
                        if consumed_to > emitted {
                            sink.on_plain(&window[emitted..consumed_to])?;
                        }
                        return Ok(WindowOutcome::BeginWhitespace {
                            consumed: consumed_to,
                            whitespace,
                        });
                    }
                    ContextEval::NoMatch => {
                        pos = if p.detached { 0 } else { 1 };
                    }
                    ContextEval::NeedMoreBytes(next_pending) => {
                        debug_assert!(!is_eof);
                        return Ok(WindowOutcome::Resolved {
                            consumed: 0,
                            pending: Some(PendingWork::Context(next_pending)),
                            line_quote,
                        });
                    }
                }
            }
        }
    }

    let mut scanner = rules.window_scanner(window, prev2);
    let result = loop {
        if pos >= window.len() {
            if window.len() > emitted {
                if let Err(err) = sink.on_plain(&window[emitted..]) {
                    break Err(err);
                }
                emitted = window.len();
            }
            if track_quotes && emitted > line_quote_pos {
                line_quote.advance_slice(&window[line_quote_pos..emitted]);
            }
            break Ok(WindowOutcome::Resolved {
                consumed: emitted,
                pending: None,
                line_quote,
            });
        }

        let Some(batch) = scanner.next_candidates(pos) else {
            let flush_to = if is_eof {
                window.len()
            } else {
                window
                    .len()
                    .saturating_sub(rules.max_trigger_len - 1)
                    .max(pos)
            };
            if flush_to > emitted {
                if let Err(err) = sink.on_plain(&window[emitted..flush_to]) {
                    break Err(err);
                }
                emitted = flush_to;
            }
            if track_quotes && emitted > line_quote_pos {
                line_quote.advance_slice(&window[line_quote_pos..emitted]);
            }
            break Ok(WindowOutcome::Resolved {
                consumed: emitted,
                pending: None,
                line_quote,
            });
        };

        let cand = batch.pos;
        if cand > emitted {
            if let Err(err) = sink.on_plain(&window[emitted..cand]) {
                break Err(err);
            }
            emitted = cand;
        }
        if track_quotes && cand > line_quote_pos {
            line_quote.advance_slice(&window[line_quote_pos..cand]);
            line_quote_pos = cand;
        }

        match eval_candidate_batch(
            rules,
            batch,
            window,
            prev2,
            line_quote,
            base_offset,
            is_eof,
            &mut metrics.dfa_transitions,
        ) {
            BatchOutcome::Match(m) => {
                if m.redact_start > emitted {
                    if let Err(err) = sink.on_plain(&window[emitted..m.redact_start]) {
                        break Err(err);
                    }
                }
                let finding = Finding {
                    rule: m.rule,
                    byte_range: (base_offset + m.redact_start as u64)..(base_offset + m.end as u64),
                    checksum_verified: m.checksum_verified,
                };
                let ctx_key = m.key_id.and_then(|id| rules.context_key_name(id));
                if let Err(err) = sink.on_finding(
                    finding,
                    rules.rule_name(m.rule),
                    ctx_key,
                    &window[m.redact_start..m.end],
                ) {
                    break Err(err);
                }
                metrics.findings_count += 1;
                metrics.bytes_redacted += (m.end - m.redact_start) as u64;
                if track_quotes {
                    if m.key_id.is_some() {
                        if m.redact_start > line_quote_pos {
                            line_quote.advance_slice(&window[line_quote_pos..m.redact_start]);
                        }
                        line_quote = line_quote.after_value();
                    } else if m.end > line_quote_pos {
                        line_quote.advance_slice(&window[line_quote_pos..m.end]);
                    }
                    line_quote_pos = m.end;
                }
                emitted = m.end;
                pos = m.end;
            }
            BatchOutcome::BeginSuppression {
                redact_start,
                consumed_to,
                mut suppression,
            } => {
                if redact_start > emitted {
                    if let Err(err) = sink.on_plain(&window[emitted..redact_start]) {
                        break Err(err);
                    }
                }
                if let Some(h) = sink.begin_suppression_hmac() {
                    suppression.attach_hmac(h, &window[redact_start..consumed_to]);
                }
                break Ok(WindowOutcome::BeginSuppression {
                    consumed: consumed_to,
                    suppression,
                });
            }
            BatchOutcome::BeginWhitespace {
                consumed_to,
                whitespace,
            } => {
                if consumed_to > emitted {
                    if let Err(err) = sink.on_plain(&window[emitted..consumed_to]) {
                        break Err(err);
                    }
                }
                break Ok(WindowOutcome::BeginWhitespace {
                    consumed: consumed_to,
                    whitespace,
                });
            }
            BatchOutcome::NoMatch => {
                pos = cand + 1;
            }
            BatchOutcome::NeedMore(next_pending) => {
                debug_assert!(!is_eof);
                if track_quotes && emitted > line_quote_pos {
                    line_quote.advance_slice(&window[line_quote_pos..emitted]);
                }
                break Ok(WindowOutcome::Resolved {
                    consumed: emitted,
                    pending: Some(next_pending),
                    line_quote,
                });
            }
        }
    };

    metrics.prefilter_hits += scanner.prefilter_hits();
    result
}

/// Zero-copy slice driver executing the exact same window & suppression logic
/// as [`StreamCore`], guaranteeing bit-for-bit slice/stream parity.
pub(crate) fn run_slice<S: StreamSink>(
    rules: &CompiledRuleset,
    input: &[u8],
    sink: &mut S,
) -> Result<StreamMetrics, S::Error> {
    let mut metrics = StreamMetrics {
        bytes_scanned: input.len() as u64,
        ..StreamMetrics::default()
    };
    let track_quotes = rules.context.is_some();
    let mut cursor = 0usize;
    let mut prev2 = [None, None];
    let mut line_quote = LineQuoteState::default();
    let mut pending: Option<PendingWork> = None;

    while cursor < input.len() {
        let window = &input[cursor..];
        match process_window(
            rules,
            window,
            cursor as u64,
            prev2,
            line_quote,
            pending.take(),
            true,
            &mut metrics,
            sink,
        )? {
            WindowOutcome::Resolved {
                consumed,
                line_quote: next_lq,
                ..
            } => {
                prev2 = advance_prev2(prev2, window, consumed);
                line_quote = next_lq;
                cursor += consumed;
            }
            WindowOutcome::BeginWhitespace {
                consumed,
                mut whitespace,
            } => {
                let rest = &window[consumed..];
                match whitespace.consume(rest) {
                    WhitespaceStep::Continue => {
                        if !rest.is_empty() {
                            sink.on_plain(rest)?;
                        }
                        prev2 = whitespace.last2;
                        line_quote = whitespace.line_quote;
                        cursor = input.len();
                    }
                    WhitespaceStep::Done {
                        consumed: ws_c,
                        next_pending,
                    } => {
                        if ws_c > 0 {
                            sink.on_plain(&rest[..ws_c])?;
                        }
                        prev2 = whitespace.last2;
                        line_quote = whitespace.line_quote;
                        pending = next_pending.map(PendingWork::Context);
                        cursor += consumed + ws_c;
                    }
                }
            }
            WindowOutcome::BeginSuppression {
                consumed,
                mut suppression,
            } => {
                let rest = &window[consumed..];
                let (sup_consumed, pending_quote_byte) = match suppression.consume(rest) {
                    SuppressionStep::Continue => {
                        let pq = suppression.take_pending_quote_at_eof();
                        (rest.len(), pq)
                    }
                    SuppressionStep::Done {
                        consumed: c,
                        pending_quote_byte,
                    } => (c, pending_quote_byte),
                };
                let digest = suppression.finalize_digest();
                let finding = Finding {
                    rule: RuleKind::ContextualField,
                    byte_range: suppression.start_offset
                        ..(suppression.start_offset + suppression.bytes_suppressed),
                    checksum_verified: false,
                };
                let ctx_key = rules.context_key_name(suppression.key_id);
                sink.on_suppressed_finding(
                    finding,
                    RuleKind::ContextualField.as_str(),
                    ctx_key,
                    digest,
                )?;
                metrics.findings_count += 1;
                metrics.bytes_redacted += suppression.bytes_suppressed;
                let mut post_lq = suppression.final_line_quote();
                if pending_quote_byte {
                    sink.on_plain(b"\"")?;
                    prev2 = [suppression.last2[1], Some(b'"')];
                    if track_quotes {
                        post_lq.step(b'"');
                    }
                } else {
                    prev2 = suppression.last2;
                }
                line_quote = post_lq;
                cursor += consumed + sup_consumed;
            }
        }
    }

    Ok(metrics)
}

struct StreamCore {
    rules: Arc<CompiledRuleset>,
    buf: Vec<u8>,
    base_offset: u64,
    prev2: [Option<u8>; 2],
    line_quote: LineQuoteState,
    pending: Option<PendingWork>,
    suppression: Option<Box<ActiveContextSuppression>>,
    whitespace: Option<ActiveContextWhitespace>,
    metrics: StreamMetrics,
}

impl StreamCore {
    fn new(rules: Arc<CompiledRuleset>) -> Self {
        Self {
            rules,
            buf: Vec::with_capacity(STREAM_HOLDBACK_BYTES),
            base_offset: 0,
            prev2: [None, None],
            line_quote: LineQuoteState::default(),
            pending: None,
            suppression: None,
            whitespace: None,
            metrics: StreamMetrics::default(),
        }
    }

    fn clear_sensitive(&mut self) {
        zeroize_bytes(&mut self.buf);
        self.buf.clear();
        self.line_quote = LineQuoteState::default();
        self.pending = None;
        self.suppression = None;
        self.whitespace = None;
    }

    fn finish_suppression<S: StreamSink>(
        &mut self,
        mut sup: Box<ActiveContextSuppression>,
        sink: &mut S,
    ) -> Result<(), S::Error> {
        let digest = sup.finalize_digest();
        let end_offset = sup.start_offset + sup.bytes_suppressed;
        let finding = Finding {
            rule: RuleKind::ContextualField,
            byte_range: sup.start_offset..end_offset,
            checksum_verified: false,
        };
        let ctx_key = self.rules.context_key_name(sup.key_id);
        sink.on_suppressed_finding(finding, RuleKind::ContextualField.as_str(), ctx_key, digest)?;
        self.metrics.findings_count += 1;
        self.metrics.bytes_redacted += sup.bytes_suppressed;
        self.prev2 = sup.last2;
        self.line_quote = sup.final_line_quote();
        self.base_offset = end_offset;
        Ok(())
    }

    fn push_chunk<S: StreamSink>(
        &mut self,
        mut chunk: &[u8],
        sink: &mut S,
    ) -> Result<(), S::Error> {
        if chunk.is_empty() {
            return Ok(());
        }
        self.metrics.bytes_scanned += chunk.len() as u64;

        loop {
            if let Some(mut sup) = self.suppression.take() {
                match sup.consume(chunk) {
                    SuppressionStep::Continue => {
                        self.suppression = Some(sup);
                        return Ok(());
                    }
                    SuppressionStep::Done {
                        consumed,
                        pending_quote_byte,
                    } => {
                        self.finish_suppression(sup, sink)?;
                        if pending_quote_byte {
                            // Re-queue the deferred quote byte into `self.buf` so it is
                            // scanned identically to slice mode (covering custom prefixes
                            // that start with `"`).
                            debug_assert!(self.buf.is_empty());
                            self.buf.push(b'"');
                            self.metrics.peak_holdback_bytes =
                                self.metrics.peak_holdback_bytes.max(self.buf.len());
                        }
                        chunk = &chunk[consumed..];
                    }
                }
            }

            if let Some(mut ws) = self.whitespace.take() {
                match ws.consume(chunk) {
                    WhitespaceStep::Continue => {
                        if !chunk.is_empty() {
                            sink.on_plain(chunk)?;
                        }
                        self.prev2 = ws.last2;
                        self.line_quote = ws.line_quote;
                        self.base_offset = ws.offset;
                        self.whitespace = Some(ws);
                        return Ok(());
                    }
                    WhitespaceStep::Done {
                        consumed,
                        next_pending,
                    } => {
                        if consumed > 0 {
                            sink.on_plain(&chunk[..consumed])?;
                        }
                        self.prev2 = ws.last2;
                        self.line_quote = ws.line_quote;
                        self.base_offset = ws.offset;
                        self.pending = next_pending.map(PendingWork::Context);
                        chunk = &chunk[consumed..];
                    }
                }
            }

            if !self.buf.is_empty() {
                let old_len = self.buf.len();
                let space = STREAM_HOLDBACK_BYTES - old_len;
                let take = space.min(chunk.len());
                if take > 0 {
                    self.buf.extend_from_slice(&chunk[..take]);
                    self.metrics.peak_holdback_bytes =
                        self.metrics.peak_holdback_bytes.max(self.buf.len());
                }

                match process_window(
                    &self.rules,
                    &self.buf,
                    self.base_offset,
                    self.prev2,
                    self.line_quote,
                    self.pending.take(),
                    false,
                    &mut self.metrics,
                    sink,
                )? {
                    WindowOutcome::Resolved {
                        consumed,
                        pending,
                        line_quote,
                    } => {
                        self.prev2 = advance_prev2(self.prev2, &self.buf, consumed);
                        self.line_quote = line_quote;
                        self.base_offset += consumed as u64;

                        if consumed >= old_len && take < chunk.len() {
                            self.buf.clear();
                            self.pending = None;
                            chunk = &chunk[consumed - old_len..];
                            continue;
                        }
                        self.buf.drain(..consumed);
                        self.pending = pending;
                        chunk = &chunk[take..];
                        if chunk.is_empty() {
                            return Ok(());
                        }
                        continue;
                    }
                    WindowOutcome::BeginWhitespace {
                        consumed,
                        mut whitespace,
                    } => {
                        let rest = &self.buf[consumed..];
                        match whitespace.consume(rest) {
                            WhitespaceStep::Continue => {
                                if !rest.is_empty() {
                                    sink.on_plain(rest)?;
                                }
                                self.prev2 = whitespace.last2;
                                self.line_quote = whitespace.line_quote;
                                self.base_offset = whitespace.offset;
                                zeroize_bytes(&mut self.buf);
                                self.buf.clear();
                                self.pending = None;
                                self.whitespace = Some(whitespace);
                                chunk = &chunk[take..];
                                if chunk.is_empty() {
                                    return Ok(());
                                }
                                continue;
                            }
                            WhitespaceStep::Done {
                                consumed: ws_c,
                                next_pending,
                            } => {
                                if ws_c > 0 {
                                    sink.on_plain(&rest[..ws_c])?;
                                }
                                self.prev2 = whitespace.last2;
                                self.line_quote = whitespace.line_quote;
                                self.base_offset = whitespace.offset;
                                let total_c = consumed + ws_c;
                                if total_c >= old_len && take < chunk.len() {
                                    self.buf.clear();
                                    self.pending = next_pending.map(PendingWork::Context);
                                    chunk = &chunk[total_c - old_len..];
                                    continue;
                                }
                                self.buf.drain(..total_c);
                                self.pending = next_pending.map(PendingWork::Context);
                                chunk = &chunk[take..];
                                continue;
                            }
                        }
                    }
                    WindowOutcome::BeginSuppression {
                        consumed,
                        mut suppression,
                    } => match suppression.consume(&self.buf[consumed..]) {
                        SuppressionStep::Continue => {
                            zeroize_bytes(&mut self.buf);
                            self.buf.clear();
                            self.pending = None;
                            self.suppression = Some(suppression);
                            chunk = &chunk[take..];
                            if chunk.is_empty() {
                                return Ok(());
                            }
                            continue;
                        }
                        SuppressionStep::Done {
                            consumed: sup_c,
                            pending_quote_byte,
                        } => {
                            debug_assert!(!pending_quote_byte);
                            self.finish_suppression(suppression, sink)?;
                            let total_c = consumed + sup_c;
                            if total_c >= old_len && take < chunk.len() {
                                self.buf.clear();
                                self.pending = None;
                                chunk = &chunk[total_c - old_len..];
                                continue;
                            }
                            self.buf.drain(..total_c);
                            self.pending = None;
                            chunk = &chunk[take..];
                            continue;
                        }
                    },
                }
            }

            if chunk.is_empty() {
                return Ok(());
            }

            debug_assert!(self.buf.is_empty());
            match process_window(
                &self.rules,
                chunk,
                self.base_offset,
                self.prev2,
                self.line_quote,
                self.pending.take(),
                false,
                &mut self.metrics,
                sink,
            )? {
                WindowOutcome::Resolved {
                    consumed,
                    pending,
                    line_quote,
                } => {
                    self.prev2 = advance_prev2(self.prev2, chunk, consumed);
                    self.line_quote = line_quote;
                    self.base_offset += consumed as u64;
                    let tail = &chunk[consumed..];
                    debug_assert!(tail.len() <= STREAM_HOLDBACK_BYTES);
                    self.buf.extend_from_slice(tail);
                    self.metrics.peak_holdback_bytes =
                        self.metrics.peak_holdback_bytes.max(self.buf.len());
                    self.pending = pending;
                    return Ok(());
                }
                WindowOutcome::BeginWhitespace {
                    consumed,
                    whitespace,
                } => {
                    self.prev2 = whitespace.last2;
                    self.line_quote = whitespace.line_quote;
                    self.base_offset = whitespace.offset;
                    self.whitespace = Some(whitespace);
                    chunk = &chunk[consumed..];
                    continue;
                }
                WindowOutcome::BeginSuppression {
                    consumed,
                    suppression,
                } => {
                    self.suppression = Some(suppression);
                    chunk = &chunk[consumed..];
                    continue;
                }
            }
        }
    }

    fn finish<S: StreamSink>(&mut self, sink: &mut S) -> Result<(), S::Error> {
        loop {
            if let Some(mut sup) = self.suppression.take() {
                let pq = sup.take_pending_quote_at_eof();
                self.finish_suppression(sup, sink)?;
                if pq {
                    debug_assert!(self.buf.is_empty());
                    self.buf.push(b'"');
                    self.metrics.peak_holdback_bytes =
                        self.metrics.peak_holdback_bytes.max(self.buf.len());
                }
            }
            if let Some(ws) = self.whitespace.take() {
                self.prev2 = ws.last2;
                self.line_quote = ws.line_quote;
                self.base_offset = ws.offset;
            }

            if self.buf.is_empty() {
                break;
            }

            match process_window(
                &self.rules,
                &self.buf,
                self.base_offset,
                self.prev2,
                self.line_quote,
                self.pending.take(),
                true,
                &mut self.metrics,
                sink,
            )? {
                WindowOutcome::Resolved {
                    consumed,
                    line_quote,
                    ..
                } => {
                    self.prev2 = advance_prev2(self.prev2, &self.buf, consumed);
                    self.line_quote = line_quote;
                    self.base_offset += consumed as u64;
                    zeroize_bytes(&mut self.buf);
                    self.buf.clear();
                }
                WindowOutcome::BeginWhitespace {
                    consumed,
                    mut whitespace,
                } => {
                    let rest = &self.buf[consumed..];
                    match whitespace.consume(rest) {
                        WhitespaceStep::Continue => {
                            if !rest.is_empty() {
                                sink.on_plain(rest)?;
                            }
                            self.prev2 = whitespace.last2;
                            self.line_quote = whitespace.line_quote;
                            self.base_offset = whitespace.offset;
                            zeroize_bytes(&mut self.buf);
                            self.buf.clear();
                            self.whitespace = Some(whitespace);
                        }
                        WhitespaceStep::Done {
                            consumed: ws_c,
                            next_pending,
                        } => {
                            if ws_c > 0 {
                                sink.on_plain(&rest[..ws_c])?;
                            }
                            self.prev2 = whitespace.last2;
                            self.line_quote = whitespace.line_quote;
                            self.base_offset = whitespace.offset;
                            self.pending = next_pending.map(PendingWork::Context);
                            self.buf.drain(..consumed + ws_c);
                        }
                    }
                }
                WindowOutcome::BeginSuppression {
                    consumed,
                    mut suppression,
                } => match suppression.consume(&self.buf[consumed..]) {
                    SuppressionStep::Continue => {
                        zeroize_bytes(&mut self.buf);
                        self.buf.clear();
                        self.suppression = Some(suppression);
                    }
                    SuppressionStep::Done {
                        consumed: sup_c,
                        pending_quote_byte,
                    } => {
                        debug_assert!(!pending_quote_byte);
                        self.finish_suppression(suppression, sink)?;
                        self.buf.drain(..consumed + sup_c);
                    }
                },
            }
        }
        self.pending = None;
        Ok(())
    }
}

impl Drop for StreamCore {
    fn drop(&mut self) {
        self.clear_sensitive();
    }
}

pub(crate) struct FindingsSink<'a>(pub(crate) &'a mut Vec<Finding>);

impl StreamSink for FindingsSink<'_> {
    type Error = core::convert::Infallible;

    #[inline]
    fn on_plain(&mut self, _bytes: &[u8]) -> Result<(), Self::Error> {
        Ok(())
    }

    #[inline]
    fn on_finding(
        &mut self,
        finding: Finding,
        _rule_name: &str,
        _context_key: Option<&str>,
        _matched: &[u8],
    ) -> Result<(), Self::Error> {
        self.0.push(finding);
        Ok(())
    }

    #[inline]
    fn begin_suppression_hmac(&self) -> Option<HmacSha256State> {
        None
    }

    #[inline]
    fn on_suppressed_finding(
        &mut self,
        finding: Finding,
        _rule_name: &str,
        _context_key: Option<&str>,
        _digest: Option<[u8; 32]>,
    ) -> Result<(), Self::Error> {
        self.0.push(finding);
        Ok(())
    }
}

pub(crate) struct DetailedFindingsSink<'a>(pub(crate) &'a mut Vec<DetailedFinding>);

impl StreamSink for DetailedFindingsSink<'_> {
    type Error = core::convert::Infallible;

    #[inline]
    fn on_plain(&mut self, _bytes: &[u8]) -> Result<(), Self::Error> {
        Ok(())
    }

    #[inline]
    fn on_finding(
        &mut self,
        finding: Finding,
        rule_name: &str,
        context_key: Option<&str>,
        _matched: &[u8],
    ) -> Result<(), Self::Error> {
        self.0.push(DetailedFinding {
            finding,
            rule_name: rule_name.to_string(),
            context_key: context_key.map(str::to_string),
        });
        Ok(())
    }

    #[inline]
    fn begin_suppression_hmac(&self) -> Option<HmacSha256State> {
        None
    }

    #[inline]
    fn on_suppressed_finding(
        &mut self,
        finding: Finding,
        rule_name: &str,
        context_key: Option<&str>,
        _digest: Option<[u8; 32]>,
    ) -> Result<(), Self::Error> {
        self.0.push(DetailedFinding {
            finding,
            rule_name: rule_name.to_string(),
            context_key: context_key.map(str::to_string),
        });
        Ok(())
    }
}

pub(crate) struct SliceMaskSink<'a> {
    pub(crate) out: &'a mut Vec<u8>,
    pub(crate) mask: &'a [u8],
}

impl StreamSink for SliceMaskSink<'_> {
    type Error = core::convert::Infallible;

    #[inline]
    fn on_plain(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        self.out.extend_from_slice(bytes);
        Ok(())
    }

    #[inline]
    fn on_finding(
        &mut self,
        _finding: Finding,
        _rule_name: &str,
        _context_key: Option<&str>,
        _matched: &[u8],
    ) -> Result<(), Self::Error> {
        self.out.extend_from_slice(self.mask);
        Ok(())
    }

    #[inline]
    fn begin_suppression_hmac(&self) -> Option<HmacSha256State> {
        None
    }

    #[inline]
    fn on_suppressed_finding(
        &mut self,
        _finding: Finding,
        _rule_name: &str,
        _context_key: Option<&str>,
        _digest: Option<[u8; 32]>,
    ) -> Result<(), Self::Error> {
        self.out.extend_from_slice(self.mask);
        Ok(())
    }
}

pub(crate) struct SlicePolicySink<'a> {
    pub(crate) out: &'a mut Vec<u8>,
    pub(crate) policy: &'a RedactionPolicy,
}

impl StreamSink for SlicePolicySink<'_> {
    type Error = core::convert::Infallible;

    #[inline]
    fn on_plain(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        self.out.extend_from_slice(bytes);
        Ok(())
    }

    #[inline]
    fn on_finding(
        &mut self,
        _finding: Finding,
        rule_name: &str,
        _context_key: Option<&str>,
        matched: &[u8],
    ) -> Result<(), Self::Error> {
        let _ = self.policy.write_replacement(rule_name, matched, self.out);
        Ok(())
    }

    #[inline]
    fn begin_suppression_hmac(&self) -> Option<HmacSha256State> {
        self.policy.begin_hmac()
    }

    #[inline]
    fn on_suppressed_finding(
        &mut self,
        _finding: Finding,
        rule_name: &str,
        _context_key: Option<&str>,
        digest: Option<[u8; 32]>,
    ) -> Result<(), Self::Error> {
        let _ = self.policy.write_streamed_hmac(rule_name, digest, self.out);
        Ok(())
    }
}

pub(crate) enum ScrubPolicy<'a> {
    BorrowedMask(&'a [u8]),
    OwnedMask(Vec<u8>),
    Policy(RedactionPolicy),
}

struct ScrubSink<'a, 'b, W: Write> {
    out: &'a mut W,
    policy: &'a ScrubPolicy<'b>,
    findings: &'a mut Vec<Finding>,
    detailed_enabled: bool,
    detailed_findings: &'a mut Vec<DetailedFinding>,
}

impl<W: Write> StreamSink for ScrubSink<'_, '_, W> {
    type Error = io::Error;

    #[inline]
    fn on_plain(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.out.write_all(bytes)
    }

    #[inline]
    fn on_finding(
        &mut self,
        finding: Finding,
        rule_name: &str,
        context_key: Option<&str>,
        matched: &[u8],
    ) -> io::Result<()> {
        match self.policy {
            ScrubPolicy::BorrowedMask(mask) => self.out.write_all(mask)?,
            ScrubPolicy::OwnedMask(mask) => self.out.write_all(mask)?,
            ScrubPolicy::Policy(policy) => {
                policy.write_replacement(rule_name, matched, self.out)?;
            }
        }
        if self.detailed_enabled {
            self.detailed_findings.push(DetailedFinding {
                finding: finding.clone(),
                rule_name: rule_name.to_string(),
                context_key: context_key.map(str::to_string),
            });
        }
        self.findings.push(finding);
        Ok(())
    }

    #[inline]
    fn begin_suppression_hmac(&self) -> Option<HmacSha256State> {
        match self.policy {
            ScrubPolicy::BorrowedMask(_) | ScrubPolicy::OwnedMask(_) => None,
            ScrubPolicy::Policy(policy) => policy.begin_hmac(),
        }
    }

    #[inline]
    fn on_suppressed_finding(
        &mut self,
        finding: Finding,
        rule_name: &str,
        context_key: Option<&str>,
        digest: Option<[u8; 32]>,
    ) -> io::Result<()> {
        match self.policy {
            ScrubPolicy::BorrowedMask(mask) => self.out.write_all(mask)?,
            ScrubPolicy::OwnedMask(mask) => self.out.write_all(mask)?,
            ScrubPolicy::Policy(policy) => {
                policy.write_streamed_hmac(rule_name, digest, self.out)?;
            }
        }
        if self.detailed_enabled {
            self.detailed_findings.push(DetailedFinding {
                finding: finding.clone(),
                rule_name: rule_name.to_string(),
                context_key: context_key.map(str::to_string),
            });
        }
        self.findings.push(finding);
        Ok(())
    }
}

/// Bounded `O(1)`-memory streaming detector returning exact absolute byte offsets.
pub struct StreamScanner<'a> {
    core: StreamCore,
    _marker: PhantomData<&'a ()>,
}

impl StreamScanner<'_> {
    pub(crate) fn new(rules: Arc<CompiledRuleset>) -> Self {
        Self {
            core: StreamCore::new(rules),
            _marker: PhantomData,
        }
    }

    /// Processes `chunk` and returns all findings resolved so far.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<Finding> {
        let mut out = Vec::new();
        let mut sink = FindingsSink(&mut out);
        let Ok(()) = self.core.push_chunk(chunk, &mut sink);
        out
    }

    /// Signals EOF and returns any remaining findings resolved from the holdback buffer.
    pub fn finish(mut self) -> Vec<Finding> {
        let mut out = Vec::new();
        let mut sink = FindingsSink(&mut out);
        let Ok(()) = self.core.finish(&mut sink);
        out
    }

    /// Number of bytes currently retained in the holdback buffer (`<= STREAM_HOLDBACK_BYTES`).
    pub fn buffered_len(&self) -> usize {
        self.core.buf.len()
    }

    /// Allocated capacity of the holdback buffer (`<= STREAM_HOLDBACK_BYTES`).
    pub fn buffer_capacity(&self) -> usize {
        self.core.buf.capacity()
    }

    /// Snapshot of deterministic streaming work and holdback counters collected so far.
    pub fn metrics(&self) -> StreamMetrics {
        self.core.metrics
    }

    /// Lowest absolute stream byte offset that may still produce a future finding
    /// (the active suppression start offset, or `bytes_scanned - buffered_len()`).
    pub fn oldest_unresolved_offset(&self) -> u64 {
        match &self.core.suppression {
            Some(sup) => sup.start_offset,
            None => self.core.base_offset,
        }
    }
}

/// Bounded `O(1)`-memory streaming scrubber safe across `1`-byte chunk splits.
///
/// If the underlying writer returns an error during [`Self::write_chunk`] or
/// [`Self::finish`], the scrubber enters a poisoned state, performs best-effort
/// zeroization and discards any held-back bytes so partial secrets cannot leak
/// on retry, and returns an error on all subsequent calls.
pub struct StreamScrubber<'a, W: Write> {
    core: StreamCore,
    out: W,
    policy: ScrubPolicy<'a>,
    findings: Vec<Finding>,
    detailed_enabled: bool,
    detailed_findings: Vec<DetailedFinding>,
    poisoned: bool,
}

impl<'a, W: Write> StreamScrubber<'a, W> {
    pub(crate) fn new(rules: Arc<CompiledRuleset>, out: W, policy: ScrubPolicy<'a>) -> Self {
        Self {
            core: StreamCore::new(rules),
            out,
            policy,
            findings: Vec::new(),
            detailed_enabled: false,
            detailed_findings: Vec::new(),
            poisoned: false,
        }
    }

    /// Enables or disables collection of [`DetailedFinding`] records (with
    /// resolved custom rule names and contextual keys). Disabled by default
    /// so hot paths allocate zero `String`s.
    pub fn with_detailed_findings(mut self, enabled: bool) -> Self {
        self.detailed_enabled = enabled;
        self
    }

    fn poisoned_error() -> io::Error {
        io::Error::new(
            io::ErrorKind::BrokenPipe,
            "stream scrubber is poisoned after a prior write failure",
        )
    }

    /// Processes all bytes in `chunk`, flushing provably safe scrubbed bytes to `out`,
    /// and returns `chunk.len()`.
    pub fn write_chunk(&mut self, chunk: &[u8]) -> io::Result<usize> {
        if self.poisoned {
            return Err(Self::poisoned_error());
        }
        let mut sink = ScrubSink {
            out: &mut self.out,
            policy: &self.policy,
            findings: &mut self.findings,
            detailed_enabled: self.detailed_enabled,
            detailed_findings: &mut self.detailed_findings,
        };
        if let Err(err) = self.core.push_chunk(chunk, &mut sink) {
            self.poisoned = true;
            self.core.clear_sensitive();
            return Err(err);
        }
        Ok(chunk.len())
    }

    /// Drains findings accumulated since the previous drain, allowing long-lived
    /// streaming consumers to bound finding memory to `O(1)`.
    pub fn drain_findings(&mut self) -> Vec<Finding> {
        core::mem::take(&mut self.findings)
    }

    /// Drains [`DetailedFinding`] records accumulated since the previous drain
    /// (populated only when [`Self::with_detailed_findings`] was enabled).
    pub fn drain_detailed_findings(&mut self) -> Vec<DetailedFinding> {
        core::mem::take(&mut self.detailed_findings)
    }

    /// Signals EOF, flushes the remaining holdback buffer to `out`, and returns
    /// `(out, findings)`.
    pub fn finish(mut self) -> io::Result<(W, Vec<Finding>)> {
        if self.poisoned {
            return Err(Self::poisoned_error());
        }
        let mut sink = ScrubSink {
            out: &mut self.out,
            policy: &self.policy,
            findings: &mut self.findings,
            detailed_enabled: self.detailed_enabled,
            detailed_findings: &mut self.detailed_findings,
        };
        if let Err(err) = self.core.finish(&mut sink) {
            self.poisoned = true;
            self.core.clear_sensitive();
            return Err(err);
        }
        Ok((self.out, self.findings))
    }

    /// Signals EOF, flushes the remaining holdback buffer to `out`, and returns
    /// `(out, detailed_findings, final_metrics)` for streams with
    /// [`Self::with_detailed_findings`] enabled.
    pub fn finish_detailed(mut self) -> io::Result<(W, Vec<DetailedFinding>, StreamMetrics)> {
        if self.poisoned {
            return Err(Self::poisoned_error());
        }
        let mut sink = ScrubSink {
            out: &mut self.out,
            policy: &self.policy,
            findings: &mut self.findings,
            detailed_enabled: true,
            detailed_findings: &mut self.detailed_findings,
        };
        if let Err(err) = self.core.finish(&mut sink) {
            self.poisoned = true;
            self.core.clear_sensitive();
            return Err(err);
        }
        Ok((self.out, self.detailed_findings, self.core.metrics))
    }

    /// Number of bytes currently retained in the holdback buffer (`<= STREAM_HOLDBACK_BYTES`).
    pub fn buffered_len(&self) -> usize {
        self.core.buf.len()
    }

    /// Allocated capacity of the holdback buffer (`<= STREAM_HOLDBACK_BYTES`).
    pub fn buffer_capacity(&self) -> usize {
        self.core.buf.capacity()
    }

    /// Lowest absolute stream byte offset that may still produce a future finding
    /// (the active suppression start offset, or `bytes_scanned - buffered_len()`).
    pub fn oldest_unresolved_offset(&self) -> u64 {
        match &self.core.suppression {
            Some(sup) => sup.start_offset,
            None => self.core.base_offset,
        }
    }

    /// Snapshot of deterministic streaming work and holdback counters collected so far.
    pub fn metrics(&self) -> StreamMetrics {
        self.core.metrics
    }

    /// Shared reference to the underlying writer.
    pub fn writer_ref(&self) -> &W {
        &self.out
    }

    /// Mutable reference to the underlying writer.
    pub fn writer_mut(&mut self) -> &mut W {
        &mut self.out
    }
}
