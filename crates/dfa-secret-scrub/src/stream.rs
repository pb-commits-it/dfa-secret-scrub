//! Bounded-memory `O(1)` streaming scanner and scrubber guaranteed to match
//! `Engine::scan_slice` and `Engine::scrub_slice_with_policy` across arbitrary
//! `1..=65536` byte chunk splits with zero secret-prefix bleed.

use core::marker::PhantomData;
use std::io::{self, Write};
use std::sync::Arc;

use crate::crypto::zeroize_bytes;
use crate::redact::RedactionPolicy;
use crate::rules::{CandidateEval, CompiledRuleset, PendingCandidate};
use crate::{Finding, STREAM_HOLDBACK_BYTES};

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

trait StreamSink {
    type Error;
    fn on_plain(&mut self, bytes: &[u8]) -> Result<(), Self::Error>;
    fn on_finding(
        &mut self,
        finding: Finding,
        rule_name: &str,
        matched: &[u8],
    ) -> Result<(), Self::Error>;
}

/// Resolves all provably decided bytes in `window`, invoking `sink.on_plain` for safe
/// byte runs and `sink.on_finding` for verified findings. Returns `(consumed, pending)`,
/// where `window[consumed..]` is the unresolved tail (`<= MAX_FINDING_BYTES + 1` bytes
/// when `!is_eof`, or `0` at EOF) and `pending`, if `Some`, is anchored at `window[consumed]`.
#[allow(clippy::too_many_arguments)]
fn process_window<S: StreamSink>(
    rules: &CompiledRuleset,
    window: &[u8],
    base_offset: u64,
    prev2: [Option<u8>; 2],
    initial_pending: Option<PendingCandidate>,
    is_eof: bool,
    metrics: &mut StreamMetrics,
    sink: &mut S,
) -> Result<(usize, Option<PendingCandidate>), S::Error> {
    let mut emitted = 0usize;
    let mut pos = 0usize;

    if let Some(pending) = initial_pending {
        let kind = pending.kind;
        match rules.resume_candidate(pending, window, 0, is_eof, &mut metrics.dfa_transitions) {
            CandidateEval::Match {
                end,
                checksum_verified,
            } => {
                let finding = Finding {
                    rule: kind,
                    byte_range: base_offset..(base_offset + end as u64),
                    checksum_verified,
                };
                sink.on_finding(finding, rules.rule_name(kind), &window[..end])?;
                metrics.findings_count += 1;
                metrics.bytes_redacted += end as u64;
                emitted = end;
                pos = end;
            }
            CandidateEval::NoMatch => {
                pos = 1;
            }
            CandidateEval::NeedMoreBytes(next_pending) => {
                debug_assert!(!is_eof);
                return Ok((0, Some(next_pending)));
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
            break Ok((emitted, None));
        }

        let Some(hit) = scanner.next_candidate(pos) else {
            let flush_to = if is_eof {
                window.len()
            } else {
                window
                    .len()
                    .saturating_sub(rules.max_prefix_len - 1)
                    .max(pos)
            };
            if flush_to > emitted {
                if let Err(err) = sink.on_plain(&window[emitted..flush_to]) {
                    break Err(err);
                }
                emitted = flush_to;
            }
            break Ok((emitted, None));
        };

        let cand = hit.pos;
        if cand > emitted {
            if let Err(err) = sink.on_plain(&window[emitted..cand]) {
                break Err(err);
            }
            emitted = cand;
        }

        match rules.eval_candidate(hit, window, prev2, is_eof, &mut metrics.dfa_transitions) {
            CandidateEval::Match {
                end,
                checksum_verified,
            } => {
                let finding = Finding {
                    rule: hit.kind,
                    byte_range: (base_offset + cand as u64)..(base_offset + end as u64),
                    checksum_verified,
                };
                if let Err(err) =
                    sink.on_finding(finding, rules.rule_name(hit.kind), &window[cand..end])
                {
                    break Err(err);
                }
                metrics.findings_count += 1;
                metrics.bytes_redacted += (end - cand) as u64;
                emitted = end;
                pos = end;
            }
            CandidateEval::NoMatch => {
                pos = cand + 1;
            }
            CandidateEval::NeedMoreBytes(next_pending) => {
                debug_assert!(!is_eof);
                break Ok((emitted, Some(next_pending)));
            }
        }
    };

    metrics.prefilter_hits += scanner.prefilter_hits();
    result
}

struct StreamCore {
    rules: Arc<CompiledRuleset>,
    buf: Vec<u8>,
    base_offset: u64,
    prev2: [Option<u8>; 2],
    pending: Option<PendingCandidate>,
    metrics: StreamMetrics,
}

impl StreamCore {
    fn new(rules: Arc<CompiledRuleset>) -> Self {
        Self {
            rules,
            buf: Vec::with_capacity(STREAM_HOLDBACK_BYTES),
            base_offset: 0,
            prev2: [None, None],
            pending: None,
            metrics: StreamMetrics::default(),
        }
    }

    fn clear_sensitive(&mut self) {
        zeroize_bytes(&mut self.buf);
        self.buf.clear();
        self.pending = None;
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

        while !self.buf.is_empty() && !chunk.is_empty() {
            let old_len = self.buf.len();
            let space = STREAM_HOLDBACK_BYTES - old_len;
            let take = space.min(chunk.len());
            self.buf.extend_from_slice(&chunk[..take]);
            self.metrics.peak_holdback_bytes = self.metrics.peak_holdback_bytes.max(self.buf.len());

            let (consumed, next_pending) = process_window(
                &self.rules,
                &self.buf,
                self.base_offset,
                self.prev2,
                self.pending.take(),
                false,
                &mut self.metrics,
                sink,
            )?;
            self.prev2 = advance_prev2(self.prev2, &self.buf, consumed);
            self.base_offset += consumed as u64;

            if consumed >= old_len && take < chunk.len() {
                // Seam resolved with more input waiting: switch to zero-copy scan on remaining `chunk`.
                self.buf.clear();
                self.pending = None;
                chunk = &chunk[consumed - old_len..];
                break;
            }
            self.buf.drain(..consumed);
            self.pending = next_pending;
            chunk = &chunk[take..];
        }

        if !chunk.is_empty() {
            debug_assert!(self.buf.is_empty());
            debug_assert!(self.pending.is_none());
            let (consumed, next_pending) = process_window(
                &self.rules,
                chunk,
                self.base_offset,
                self.prev2,
                None,
                false,
                &mut self.metrics,
                sink,
            )?;
            self.prev2 = advance_prev2(self.prev2, chunk, consumed);
            self.base_offset += consumed as u64;
            let tail = &chunk[consumed..];
            debug_assert!(tail.len() <= STREAM_HOLDBACK_BYTES);
            self.buf.extend_from_slice(tail);
            self.metrics.peak_holdback_bytes = self.metrics.peak_holdback_bytes.max(self.buf.len());
            self.pending = next_pending;
        }

        Ok(())
    }

    fn finish<S: StreamSink>(&mut self, sink: &mut S) -> Result<(), S::Error> {
        if !self.buf.is_empty() {
            let (consumed, _) = process_window(
                &self.rules,
                &self.buf,
                self.base_offset,
                self.prev2,
                self.pending.take(),
                true,
                &mut self.metrics,
                sink,
            )?;
            self.prev2 = advance_prev2(self.prev2, &self.buf, consumed);
            self.base_offset += consumed as u64;
            zeroize_bytes(&mut self.buf);
            self.buf.clear();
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

struct FindingsSink<'a>(&'a mut Vec<Finding>);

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
        _matched: &[u8],
    ) -> Result<(), Self::Error> {
        self.0.push(finding);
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
}

impl<W: Write> StreamSink for ScrubSink<'_, '_, W> {
    type Error = io::Error;

    #[inline]
    fn on_plain(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.out.write_all(bytes)
    }

    #[inline]
    fn on_finding(&mut self, finding: Finding, rule_name: &str, matched: &[u8]) -> io::Result<()> {
        match self.policy {
            ScrubPolicy::BorrowedMask(mask) => self.out.write_all(mask)?,
            ScrubPolicy::OwnedMask(mask) => self.out.write_all(mask)?,
            ScrubPolicy::Policy(policy) => {
                policy.write_replacement(rule_name, matched, self.out)?;
            }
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
    poisoned: bool,
}

impl<'a, W: Write> StreamScrubber<'a, W> {
    pub(crate) fn new(rules: Arc<CompiledRuleset>, out: W, policy: ScrubPolicy<'a>) -> Self {
        Self {
            core: StreamCore::new(rules),
            out,
            policy,
            findings: Vec::new(),
            poisoned: false,
        }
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
        };
        if let Err(err) = self.core.finish(&mut sink) {
            self.poisoned = true;
            self.core.clear_sensitive();
            return Err(err);
        }
        Ok((self.out, self.findings))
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

    /// Shared reference to the underlying writer.
    pub fn writer_ref(&self) -> &W {
        &self.out
    }

    /// Mutable reference to the underlying writer.
    pub fn writer_mut(&mut self) -> &mut W {
        &mut self.out
    }
}
