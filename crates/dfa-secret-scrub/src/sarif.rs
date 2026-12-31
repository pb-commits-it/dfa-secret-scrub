//! Zero-dependency SARIF 2.1.0 serializer, RFC 8259 JSON string escaper, and
//! bounded `O(1)`-memory Unicode code-point line/column tracker.
//!
//! Fail-closed privacy invariant: types in this module never accept, store, or
//! emit raw secret slices (`snippet.text` is intentionally omitted).

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Write};

/// SARIF 2.1.0 JSON schema URL.
pub const SARIF_SCHEMA_URL: &str = "https://json.schemastore.org/sarif-2.1.0.json";
/// Repository information URI embedded in SARIF `tool.driver.informationUri`.
pub const TOOL_INFO_URI: &str = "https://github.com/pb-commits-it/dfa-secret-scrub";

/// Writes `s` as an RFC 8259 double-quoted JSON string to `out`.
pub fn write_json_escaped_str(out: &mut impl Write, s: &str) -> io::Result<()> {
    out.write_all(b"\"")?;
    let bytes = s.as_bytes();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let esc: Option<&[u8]> = match b {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            0x08 => Some(b"\\b"),
            0x0C => Some(b"\\f"),
            b'\n' => Some(b"\\n"),
            b'\r' => Some(b"\\r"),
            b'\t' => Some(b"\\t"),
            0x00..=0x1F => None,
            _ => continue,
        };
        if i > start {
            out.write_all(&bytes[start..i])?;
        }
        if let Some(seq) = esc {
            out.write_all(seq)?;
        } else {
            let hex = b"0123456789abcdef";
            let buf = [
                b'\\',
                b'u',
                b'0',
                b'0',
                hex[usize::from(b >> 4)],
                hex[usize::from(b & 0x0F)],
            ];
            out.write_all(&buf)?;
        }
        start = i + 1;
    }
    if start < bytes.len() {
        out.write_all(&bytes[start..])?;
    }
    out.write_all(b"\"")
}

/// Bounded `O(1)`-memory incremental tracker computing 1-based line numbers
/// (`\n` / `\r\n`) and 1-based Unicode code-point columns (`unicodeCodePoints`)
/// across streaming chunk splits.
#[derive(Clone, Debug)]
pub struct LineColTracker {
    buf: VecDeque<u8>,
    base_offset: u64,
    base_line: u64,
    base_col: u64,
    end_offset: u64,
    end_line: u64,
    end_col: u64,
    pinned: Option<(u64, u64, u64)>,
}

impl Default for LineColTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl LineColTracker {
    /// Creates a fresh tracker initialized at byte offset `0`, line `1`, column `1`.
    pub fn new() -> Self {
        Self {
            buf: VecDeque::new(),
            base_offset: 0,
            base_line: 1,
            base_col: 1,
            end_offset: 0,
            end_line: 1,
            end_col: 1,
            pinned: None,
        }
    }

    /// Feeds the next input `chunk` into the tracker.
    pub fn push_chunk(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        for &b in chunk {
            if b == b'\n' {
                self.end_line += 1;
                self.end_col = 1;
            } else if (b & 0xC0) != 0x80 {
                self.end_col += 1;
            }
        }
        self.end_offset += chunk.len() as u64;
        self.buf.extend(chunk.iter().copied());
    }

    /// Resolves `(start_line, start_column)` (1-based line and 1-based Unicode
    /// code-point column) for `byte_offset` if it is pinned or within the
    /// retained unresolved window.
    pub fn locate(&self, byte_offset: u64) -> Option<(u64, u64)> {
        if let Some((po, pl, pc)) = self.pinned {
            if po == byte_offset {
                return Some((pl, pc));
            }
        }
        if byte_offset < self.base_offset || byte_offset > self.end_offset {
            return None;
        }
        let rel = (byte_offset - self.base_offset) as usize;
        if rel > self.buf.len() {
            return None;
        }
        let mut line = self.base_line;
        let mut col = self.base_col;
        for &b in self.buf.iter().take(rel) {
            if b == b'\n' {
                line += 1;
                col = 1;
            } else if (b & 0xC0) != 0x80 {
                col += 1;
            }
        }
        Some((line, col))
    }

    /// Pins the `(line, column)` coordinates of an in-flight finding starting at
    /// `byte_offset` (such as an active multi-chunk PEM suppression) so older
    /// bytes can be pruned immediately in `O(1)` memory.
    pub fn pin_offset(&mut self, byte_offset: u64) {
        if self.pinned.is_some_and(|(po, _, _)| po == byte_offset) {
            return;
        }
        if let Some((line, col)) = self.locate(byte_offset) {
            self.pinned = Some((byte_offset, line, col));
        }
    }

    /// Clears any pinned offset that is strictly below `min_offset`.
    pub fn clear_pin_before(&mut self, min_offset: u64) {
        if self.pinned.is_some_and(|(po, _, _)| po < min_offset) {
            self.pinned = None;
        }
    }

    /// Prunes buffered bytes strictly before `min_offset`, keeping memory `O(1)`
    /// (`<= STREAM_HOLDBACK_BYTES` between chunks).
    pub fn prune_before(&mut self, min_offset: u64) {
        let target = min_offset.min(self.end_offset);
        if target <= self.base_offset {
            return;
        }
        let drop_n = (target - self.base_offset) as usize;
        if drop_n >= self.buf.len() {
            self.buf.clear();
            self.base_offset = self.end_offset;
            self.base_line = self.end_line;
            self.base_col = self.end_col;
        } else {
            for b in self.buf.drain(..drop_n) {
                if b == b'\n' {
                    self.base_line += 1;
                    self.base_col = 1;
                } else if (b & 0xC0) != 0x80 {
                    self.base_col += 1;
                }
            }
            self.base_offset = target;
        }
    }

    /// Number of bytes currently retained in the unresolved window.
    pub fn retained_len(&self) -> usize {
        self.buf.len()
    }
}

/// Metadata-only finding record exported in SARIF 2.1.0 or JSONL reports
/// (contains zero raw secret bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SarifFinding {
    /// Logical artifact URI (file path or `"stdin"`).
    pub artifact_uri: String,
    /// Canonical rule identifier (built-in, `"ContextualField"`, or custom rule name).
    pub rule_id: String,
    /// Exact 0-based byte offset of the finding start.
    pub byte_offset: u64,
    /// Exact byte length of the finding.
    pub byte_length: u64,
    /// 1-based line number (`\n` / `\r\n`).
    pub start_line: u64,
    /// 1-based Unicode code-point column (`columnKind = "unicodeCodePoints"`).
    pub start_column: u64,
    /// Whether the finding passed a mathematical checksum or structural validation.
    pub checksum_verified: bool,
    /// Contextual key name when triggered via structured contextual parsing.
    pub context_key: Option<String>,
}

impl SarifFinding {
    /// Writes a single newline-terminated JSONL finding object (zero secret bytes).
    pub fn write_jsonl_line(&self, out: &mut impl Write) -> io::Result<()> {
        out.write_all(b"{\"artifact\":")?;
        write_json_escaped_str(out, &self.artifact_uri)?;
        out.write_all(b",\"ruleId\":")?;
        write_json_escaped_str(out, &self.rule_id)?;
        write!(
            out,
            ",\"startLine\":{},\"startColumn\":{},\"byteOffset\":{},\"byteLength\":{},\"checksumVerified\":{},\"contextKey\":",
            self.start_line,
            self.start_column,
            self.byte_offset,
            self.byte_length,
            self.checksum_verified
        )?;
        match &self.context_key {
            Some(key) => write_json_escaped_str(out, key)?,
            None => out.write_all(b"null")?,
        }
        out.write_all(b"}\n")
    }
}

/// SARIF 2.1.0 report builder (`columnKind: "unicodeCodePoints"`).
#[derive(Clone, Debug)]
pub struct SarifReport {
    tool_version: String,
    rules: BTreeMap<String, String>,
    findings: Vec<SarifFinding>,
}

impl SarifReport {
    /// Creates an empty SARIF 2.1.0 report for tool version `tool_version`.
    pub fn new(tool_version: impl Into<String>) -> Self {
        Self {
            tool_version: tool_version.into(),
            rules: BTreeMap::new(),
            findings: Vec::new(),
        }
    }

    /// Appends a [`SarifFinding`] and registers its rule identifier in `driver.rules`.
    pub fn push_finding(&mut self, finding: SarifFinding) {
        self.rules
            .entry(finding.rule_id.clone())
            .or_insert_with(|| format!("Linear-time DFA detector rule {}", finding.rule_id));
        self.findings.push(finding);
    }

    /// Number of findings recorded in this report.
    pub fn len(&self) -> usize {
        self.findings.len()
    }

    /// Returns `true` if no findings have been recorded.
    pub fn is_empty(&self) -> bool {
        self.findings.is_empty()
    }

    /// Serializes the report as valid SARIF 2.1.0 JSON to `out`.
    pub fn write_json(&self, out: &mut impl Write) -> io::Result<()> {
        out.write_all(b"{\"$schema\":")?;
        write_json_escaped_str(out, SARIF_SCHEMA_URL)?;
        out.write_all(b",\"version\":\"2.1.0\",\"runs\":[{\"columnKind\":\"unicodeCodePoints\",\"tool\":{\"driver\":{\"name\":\"dfa-secret-scrub\",\"version\":")?;
        write_json_escaped_str(out, &self.tool_version)?;
        out.write_all(b",\"informationUri\":")?;
        write_json_escaped_str(out, TOOL_INFO_URI)?;
        out.write_all(b",\"rules\":[")?;

        for (idx, (rule_id, desc)) in self.rules.iter().enumerate() {
            if idx > 0 {
                out.write_all(b",")?;
            }
            out.write_all(b"{\"id\":")?;
            write_json_escaped_str(out, rule_id)?;
            out.write_all(b",\"name\":")?;
            write_json_escaped_str(out, rule_id)?;
            out.write_all(b",\"shortDescription\":{\"text\":")?;
            write_json_escaped_str(out, desc)?;
            out.write_all(b"}}")?;
        }

        out.write_all(b"]}},\"results\":[")?;

        for (idx, f) in self.findings.iter().enumerate() {
            if idx > 0 {
                out.write_all(b",")?;
            }
            let msg = format!(
                "Detected potential secret matching rule {} ({} bytes)",
                f.rule_id, f.byte_length
            );
            out.write_all(b"{\"ruleId\":")?;
            write_json_escaped_str(out, &f.rule_id)?;
            out.write_all(b",\"level\":\"error\",\"message\":{\"text\":")?;
            write_json_escaped_str(out, &msg)?;
            out.write_all(
                b"},\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":",
            )?;
            write_json_escaped_str(out, &f.artifact_uri)?;
            write!(
                out,
                "}},\"region\":{{\"startLine\":{},\"startColumn\":{},\"byteOffset\":{},\"byteLength\":{}}}}}}}]",
                f.start_line, f.start_column, f.byte_offset, f.byte_length
            )?;
            write!(
                out,
                ",\"properties\":{{\"checksumVerified\":{},\"contextKey\":",
                f.checksum_verified
            )?;
            match &f.context_key {
                Some(key) => write_json_escaped_str(out, key)?,
                None => out.write_all(b"null")?,
            }
            out.write_all(b"}}")?;
        }

        out.write_all(b"]}]}\n")
    }

    /// Serializes the report into an owned SARIF 2.1.0 JSON `String`.
    pub fn to_json_string(&self) -> String {
        let mut buf = Vec::new();
        self.write_json(&mut buf)
            .expect("writing to Vec<u8> is infallible");
        String::from_utf8(buf).expect("valid UTF-8 JSON")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_col_tracker_handles_utf8_crlf_pruning_and_pinned_suppressions() {
        let sample = "first\r\ncafé 🔑 tok\nthird";
        let mut t = LineColTracker::new();
        for (idx, chunk) in sample.as_bytes().chunks(2).enumerate() {
            t.push_chunk(chunk);
            if idx == 3 {
                // Pin byte offset 7 ('c' on line 2, col 1) before pruning.
                t.pin_offset(7);
            }
            let total = t.end_offset;
            t.prune_before(total.saturating_sub(12));
        }
        // Pinned start of line 2 survives pruning.
        assert_eq!(t.locate(7), Some((2, 1)));
        // 't' of "tok" on line 2: "café 🔑 " = 7 code points (11 bytes) -> byte 18, col 8.
        let tok_off = sample.find("tok").expect("tok") as u64;
        assert_eq!(tok_off, 18);
        assert_eq!(t.locate(tok_off), Some((2, 8)));
        assert!(t.retained_len() <= 12);
    }

    #[test]
    fn json_string_escaper_handles_control_and_special_chars() {
        let mut buf = Vec::new();
        write_json_escaped_str(&mut buf, "a\"b\\c\n\r\t\x01").expect("write");
        assert_eq!(buf, br#""a\"b\\c\n\r\t\u0001""#);
    }
}
