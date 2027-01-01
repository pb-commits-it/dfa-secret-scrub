# `dfa-secret-scrub`

Linear-time `O(n)` secret and credential detector and streaming scrubber written in `#![forbid(unsafe_code)]` Rust with a zero-dependency WebAssembly `TransformStream` for Node.js 22+.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-benchmark-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-benchmark-light.svg" />
  <img alt="dfa-secret-scrub streaming automata architecture and measured CPU benchmarks" src="docs/assets/architecture-benchmark-light.svg" width="100%" />
</picture>

## Why This Exists

Log pipelines, Server-Sent Events (SSE) proxies, and CI output collectors face three failure modes with naive regex scrubbers:

1. **Backtracking ReDoS:** Pathological repeated prefixes or near-miss JWT/card strings trigger exponential or quadratic blowup in PCRE/backtracking engines.
2. **Chunk-Boundary Prefix Bleed:** A credential split across arbitrary `1`-byte TCP or SSE chunks either escapes detection or leaks its first bytes before the validator finishes.
3. **Aborted-Decoy Masking:** A failed long prefix such as a truncated JWT header followed by a valid credential (`<jwt-header>.<valid-token>!`) can hide the embedded credential if the stream flushes the aborted buffer without re-scanning from `cand + 1`.

`dfa-secret-scrub` solves all three deterministically:

- **Dual linear prefilter (`0` backtracking):** A `19`-prefix SIMD `Aho-Corasick` DFA (`aho-corasick`) paired with a `2x`-unrolled `u64` SWAR 4-digit payment-card prefilter and a cached per-window cursor (`O(n)` even on `1 MiB` digit floods).
- **Precompiled anchored dense DFAs:** Built with `regex-automata::dfa::dense::DFA` (`MatchKind::All`, minimized) and precomputed post-prefix transition states; no backtracking regex engine is linked.
- **Exact slice/stream equivalence:** `MAX_FINDING_BYTES = 1024` and `STREAM_HOLDBACK_BYTES = 2048` (`2 KiB`) are enforced identically across `scan_slice`, `scrub_slice`, `StreamScanner`, and `StreamScrubber`. Deterministic boundary tests plus `proptest` (`128`-case randomized equivalence and `1`-byte zero-prefix-bleed suites across all `8` rules, plus `32`-case multi-KiB `0..=65,536`-byte split seam tests) verify bit-for-bit slice/stream equality, strict `1`-byte zero prefix bleed, and `O(1)` (`<= 2 KiB`) holdback capacity.
- **Fail-closed I/O poisoning & best-effort zeroization:** If the underlying `std::io::Write` fails, `StreamScrubber` performs best-effort zeroization (`fill(0)` + `core::hint::black_box` barrier) on its holdback buffer and poisons itself so retries cannot leak held bytes or duplicate findings; `StreamCore::drop`, `ZeroizingKey`, and internal SHA-256 / HMAC-SHA256 states likewise perform best-effort zeroization on drop (best-effort under `#![forbid(unsafe_code)]` Rust without external zeroize crates).
- **Configurable redaction policies & deterministic metrics:** `RedactionPolicy` supports fixed static masks, `[REDACTED:<rule>]` rule-tagged masks, and keyed RFC 2104 `HMAC-SHA256` correlation placeholders (`16..=64` lowercase hex characters = `>= 64` bits). Unkeyed SHA-256 hashes are intentionally omitted because deterministic unkeyed digests over low-entropy credentials (payment cards, short passwords) can be reversed via offline dictionary enumeration. Note that deterministic keyed HMAC tags still allow a log reader to correlate equal values and rank their frequency. `StreamMetrics` exposes exact `bytes_scanned`, `findings_count`, `bytes_redacted`, `prefilter_hits`, `dfa_transitions`, and `peak_holdback_bytes` (`<= 2048` B).

## Supported Rules & Structural Validators

| `RuleKind` | Lexical Grammar & Cap | Structural Validator | `checksum_verified` |
|---|---|---|---|
| `GithubCrc32Token` | `gh[pousr]_` + `36` Base62 chars (`40` B) | 6-char big-endian Base62 IEEE `CRC32` over 30-byte body | `true` |
| `NpmCrc32Token` | `npm_` + `36` Base62 chars (`40` B) | 6-char big-endian Base62 IEEE `CRC32` over 30-byte body | `true` |
| `AwsAccessKeyId` | Official IAM 4-byte prefix + `16` chars (`20` B) | Strict RFC 4648 uppercase Base32 `[A-Z2-7]{16}` | `false` |
| `StripeApiKey` | Live/restricted prefix + `24..=248` Base62 (`<= 256` B) | Bounded Base62 payload + identifier boundaries | `false` |
| `SlackApiToken` | `xox[bpars]-` + numeric segments + Base62 (`<= 128` B) | Multi-segment hyphenated structure | `false` |
| `PypiMacaroonToken` | `pypi-Ag[E-L]` + URL-safe Base64 (`<= 512` B) | Binary V2 macaroon framing (`0x02`, location/id, caveats, 32-byte `0x06` sig) | `true` |
| `JwtThreeSegment` | `eyJ` + 3 URL-safe Base64 segments (`<= 1024` B) | Canonical Base64url + bounded `O(k)` JSON object parser requiring string `"alg"` | `true` |
| `PaymentCardLuhn` | `13..=19` digits (contiguous or `4-4-4-4` / `4-6-5`, `<= 23` B) | Single-pass Luhn mod-10 + network IIN/length + non-test IIN filter + 2-byte boundary guard | `true` |
| `ContextualField` | Structured JSON, KV/logfmt, HTTP header, URL query, and PEM values (`min_value_len = 1`) | Bounded 2-byte look-behind, placeholder filter, specificity promotion, `O(1)` fail-closed suppression (`<= 64 KiB` PEM cap) | `false` |
| `Custom(u8)` | User-defined anchored dense DFA (`3..=32` B literal triggers, `<= 1024` B) | Look-around-free HIR compiled directly to minimized dense DFA with bounded NFA/DFA caps | `false` |

> **Pre-1.0 API Evolution (`0.1` -> `0.2`):** `RuleKind` is marked `#[non_exhaustive]` and adds `RuleKind::ContextualField` (ABI id `8`) and `RuleKind::Custom(u8)` (ABI id `16 + idx`) so all rules resolve cleanly via `Engine::rule_name(kind)` without breaking `0..=7` built-in ABI IDs.

### Fail-Closed Contextual Redaction (`ContextConfig` & `Engine::strict_ruleset()`)

`Engine::default_ruleset()` preserves `v0.1.0` prefix/SWAR-only behavior and throughput. Opt into structured contextual redaction via `Engine::strict_ruleset()` (all 8 built-in rules + 16 verified disjoint default keys: `password`, `passwd`, `secret`, `api_key`, `apikey`, `access_token`, `auth_token`, `refresh_token`, `client_secret`, `private_key`, `authorization`, `proxy-authorization`, `x-api-key`, `session_token`, `db_password`, `signing_key`) or customize via `EngineBuilder::with_context_config(ContextConfig)`:

- **Bounded fail-closed `O(1)` streaming suppression:** Values exceeding `MAX_FINDING_BYTES` (`1024` B) or starting with PEM armor (`-----BEGIN `) transition into fixed-size `O(1)` suppression without growing the `2048`-byte holdback ring, while feeding incremental `HMAC-SHA256` state when keyed placeholders are active.
  - **Single-line syntaxes** (JSON strings, quoted/unquoted KV, headers, URL queries) always terminate at their closing delimiter, a raw CR or LF (even immediately after a backslash `\`, preventing truncated records from merging JSONL lines), or EOF.
  - **PEM blocks** are treated as multi-line ONLY when their BEGIN armor line is complete (`-----BEGIN <label>-----` followed by optional horizontal whitespace and a raw CR or LF), terminating at the matching `-----END <label>-----` trailer (KMP streaming match), the `MAX_PEM_SUPPRESSION_BYTES` (`65_536` B / `64 KiB`) cap, an unescaped quote in JSON/quoted context, or EOF. Incomplete armor markers or single-line flattened PEMs (JSON-escaped `\n`, rsyslog `#012`, spaces) are single-line and terminate at the END trailer, an unescaped quote, a raw CR or LF, the `64 KiB` cap, or EOF — preventing injected `-----BEGIN ` markers inside quoted access-log or JSON fields from suppressing subsequent lines. Only formats that end a physical line with an unquoted, attacker-controlled field retaining a complete `-----BEGIN <label>-----\n` armor line retain the `64 KiB`-per-marker suppression window.
- **`Authorization` & `Proxy-Authorization` full-line redaction:** Non-JSON `Authorization` and `Proxy-Authorization` fields redact the entire value through raw CR/LF (or EOF) across both `:` and `=` separators with or without horizontal whitespace (covering `Basic`, `Bearer`, `Token`, `Digest`, `AWS4-HMAC-SHA256`, and custom schemes). Note the fail-closed trade-off: if a raw `Authorization: ...` header is embedded unquoted inside a JSON string, redacting to EOL also removes the trailing JSON fields on that line; structured JSON `"Authorization": "..."` preserves valid JSON quotes.
- **Unquoted delimiters & short values:** `min_value_len` defaults to `1` (redacting short 1–7 char passwords and real default passwords like `changeme`, while passing through explicit placeholders such as `""`, `null`, `true`, `false`, `none`, `empty`, `undefined`, `[redacted]`, `<redacted>`, `redacted`, `placeholder`, and runs of `>= 3` `*` or `•`). Unquoted KV values end only at ASCII whitespace (`' '`, `'\t'`, `'\x0b'`, `'\x0c'`), raw CR/LF, EOF, or an unescaped `"` followed by a JSON-closing delimiter (`,`, `}`, `]`, `:`, whitespace, CR/LF, or EOF) — retaining `(),;<>?[]{}\`, non-ASCII UTF-8 bytes, and plain-text internal quotes inside the redacted span while preserving enclosing JSON strings. `?` and `&` boundaries select the URL query rule (stopping at `&` and `#`).
- **Unified trigger disjointness & env-style keys:** Enabled built-in prefixes, custom prefixes, and contextual keys are validated together for card-safe digit rules and case-folded proper-prefix disjointness. Adding a key that contains an enabled shorter key before its final byte (such as `secret_key` alongside `secret`, or `password_hash` alongside `password`) fails closed at build time; remove the shorter key from `ContextConfig::keys` when registering longer prefix-sharing keys. Because the KV left boundary rejects `_`, env-style keys such as `POSTGRES_PASSWORD=` are not matched by `password`; register env keys explicitly (suffix-sharing keys such as `db_password` alongside `password` are accepted).
- **Specificity promotion & `DetailedFinding`:** If a contextual value (`<= 1024` B) matches an enabled built-in or custom DFA rule across its exact span, the finding is promoted to that specific `RuleKind` (and `checksum_verified` flag) while preserving `context_key` in `DetailedFinding` (`Engine::scan_slice_detailed`, `StreamScrubber::with_detailed_findings`).
- **Closing-quote disambiguation (`v0.2.1`):** Contextual KV and header scanning tracks a compact 4-byte line-scoped enclosing-quote state (`LineQuoteState`, gated behind contextual mode so `Engine::default_ruleset()` incurs zero extra per-byte overhead) paired with bounded logfmt (`0..=4` strict unquoted `k=v` pairs preceding `<ident>=<q>...<q>`) and container-balanced JSON structural lookahead (`<= 256` B, fixed 8-slot container stack). This fails closed on logfmt-glued values and unterminated JSON-keyword tails whenever the value quote is not already open on the current physical line (top level, after balanced quotes, after mid-word/possessive apostrophes such as `don't` / `users'` or inch-marks such as `12"`, and inside strings enclosing the other quote type), as well as non-ambiguous unbalanced-quote tails (bare non-logfmt tokens before `<ident>=<q>`, unterminated `,` / `:` before CR/LF after numbers or keywords, missing outer container closes, and keywords or numbers in object-key position). **Documented residual boundary:** when an earlier unclosed same-type quote appears on the same physical line (including a stale open state if an enclosing string's closing quote sat inside a redacted unquoted value skipped across redaction) and is followed by any suffix accepted by the bounded continuation probes — for example, a direct `<ident>=<q>...<q>` or `<= 4`-pair `k=v` logfmt continuation (`err="...; <key>=" env=<val> tag="v1"`), or a balanced JSON tail closing an outer container (`err="...; <key>=",<digits>,false,null]`, `err="...; <key>=":true}`) — the probe classifies that quote as closing the enclosing string so harmless controls such as `msg="Enter <key>:" level=info user="alice"` and `["<Key>:", 123, true, null]` remain unredacted with deterministic slice/stream parity.
- **Documented scope boundaries:** JSON numeric values, double-escaped JSON embedded inside JSON strings, YAML multi-word spaced scalars, and standalone PEM private keys without a preceding sensitive key name are outside contextual field scope.

### Custom User-Defined DFA Rules (`EngineBuilder`)

Use `Engine::builder()` (or `EngineBuilder::empty()`) with `CustomRuleSpec` or `add_custom_rules_json(&[u8])` (accepting either a JSON array or `{"rules": [...]}` up to `64 KiB`) to compile additional non-backtracking dense DFAs with strict fail-closed anti-DoS `CompileLimits`:

- **Anti-DoS resource caps:** Default limits bound each custom rule to `<= 512` B pattern length, `<= 16` syntax AST nesting depth, `<= 256 KiB` Thompson NFA, `<= 512 KiB` dense DFA, and `<= 4 MiB` cumulative DFA memory across all compiled rule DFAs and Aho-Corasick prefilter DFAs (`Engine::dfa_memory_bytes()`). Look-around assertions (`^`, `$`, `\b`) and patterns matching strictly inside their own trigger prefix are rejected at build time.
- **Sound digit & trigger disjointness:** Every trigger (`3..=32` printable ASCII bytes) must neither be all ASCII digits nor contain 4 consecutive ASCII digits (preserving zero shadowing and exact slice/stream parity with the 4-digit SWAR card prefilter while permitting versioned prefixes like `corp_v2_` or `acme_v123_`). No proper prefix of any trigger may contain another trigger.
- **Overlapping-scan amplification bound:** Custom rules with `BoundaryMode::None`, self-boundary prefixes, or compiled DFA states that can consume a valid left-boundary byte and remain live across a trigger prefix are capped at `max_none_boundary_len` (default `64` B, hard ceiling `128` B), bounding worst-case linear amplification across all boundary modes.

```rust
use dfa_secret_scrub::{BoundaryMode, CustomRuleSpec, Engine};

let engine = Engine::builder()
    .add_custom_rule(CustomRuleSpec {
        name: "AcmeServiceToken".to_string(),
        prefixes: vec![b"acme_tok_".to_vec()],
        pattern: r"acme_tok_[A-Za-z0-9]{24,48}".to_string(),
        max_len: 64,
        boundary: BoundaryMode::Identifier,
    })?
    .build()?;
```

## Usage

### Rust (`crates/dfa-secret-scrub`)

```rust
use dfa_secret_scrub::{Engine, RedactionPolicy};

let engine = Engine::default_ruleset();

// Single-buffer scan and scrub (with deterministic StreamMetrics)
let (findings, metrics) = engine.scan_slice_with_metrics(log_bytes);
let clean = engine.scrub_slice(log_bytes, b"[REDACTED]");

// Keyed HMAC-SHA256 correlation policy (16..=1024 B key, 16..=64 hex chars)
let policy = RedactionPolicy::hmac_sha256(key_bytes)?;
let correlated = engine.scrub_slice_with_policy(log_bytes, &policy);

// Bounded O(1)-memory (<= 2 KiB holdback) streaming scrubber
let mut scrubber = engine.stream_scrubber_with_policy(Vec::new(), policy);
for chunk in log_bytes.chunks(1) {
    scrubber.write_chunk(chunk)?;
}
let stream_metrics = scrubber.metrics();
let (scrubbed_bytes, stream_findings) = scrubber.finish()?;
assert_eq!(scrubbed_bytes, correlated);
assert_eq!(stream_findings, findings);
assert!(stream_metrics.peak_holdback_bytes <= dfa_secret_scrub::STREAM_HOLDBACK_BYTES);
```

### Streaming CLI (`dfa-secret-scrub`)

Zero-dependency streaming CLI for files, stdin (`-`), and newline-delimited JSONL pipelines with audit exit codes (`0` clean, `1` findings, `2` error), `(dev, ino)` in-place collision refusal before truncation, env/file-only HMAC keys, and privacy-preserving SARIF 2.1.0 export (`"columnKind": "unicodeCodePoints"`, zero raw secret bytes):

```bash
# Scrub stdin with keyed HMAC-SHA256 placeholders (key supplied via env or file only)
export SCRUB_HMAC_KEY="<16..=1024 byte key>"
cat app.log | cargo run --locked --release --bin dfa-secret-scrub -- \
  scrub --contextual --redact-mode hmac-sha256 --hex-chars 16 --hmac-key-env SCRUB_HMAC_KEY -

# Audit files and emit SARIF 2.1.0 with Unicode code-point columns (exits 1 on findings)
cargo run --locked --release --bin dfa-secret-scrub -- \
  scan --jsonl --format sarif --report-out findings.sarif events.jsonl
```

### Zero-Dependency Node.js 22+ WebAssembly `TransformStream` (`packages/dfa-secret-scrub-wasm`)

`packages/dfa-secret-scrub-wasm` is currently a source-built private workspace package (`"private": true`); build the WASM artifact with `cargo build -p dfa-secret-scrub-wasm --target wasm32-unknown-unknown --locked --release` before importing locally.

```ts
import {
  compileRuleset,
  createSecretScrubTransformStream,
} from "dfa-secret-scrub-wasm";

const ruleset = compileRuleset({
  includeDefaults: true,
  contextual: true,
  customRules: [
    {
      name: "AcmeServiceToken",
      prefixes: ["acme_tok_"],
      pattern: "acme_tok_[A-Za-z0-9]{24,48}",
      maxLen: 64,
      boundary: "identifier",
    },
  ],
});

const scrub = createSecretScrubTransformStream({
  ruleset,
  redaction: { mode: "hmac-sha256", key: hmacKeyBytes, hexChars: 16 },
  onFinding: (finding) => {
    console.error(finding.rule, finding.startOffset, finding.endOffset, finding.checksumVerified);
  },
  onMetrics: (metrics) => {
    console.error(metrics.bytesScanned, metrics.peakHoldbackBytes);
  },
});

const safeStream = sseByteStream.pipeThrough(scrub);
// Call ruleset.dispose() (or `using ruleset = compileRuleset(...)`) when done.
```

The WASM crate (`crates/dfa-secret-scrub-wasm`) uses a validated guest allocation registry, opaque handle tables, and a global `16 MiB` compiled-engine DFA memory cap (including rule DFAs and Aho-Corasick prefilter DFAs, held until the last referencing scrubber is freed) with zero `unsafe {}` blocks in `src/` (`#![deny(unsafe_code)]`; only the `#[no_mangle]` export attributes are scoped, while integration tests under `tests/` emulate guest-memory host reads/writes) and performs best-effort zeroization on transient input, output, and guest HMAC key buffers after use. Runtime JS ships as Node.js 22+ ES modules (`src/index.mjs`, `src/stream.mjs`) paired with strict TypeScript declarations (`src/index.d.ts`, widening `RuleName` with `"ContextualField"` and custom rule strings as a pre-1.0 `0.1` -> `0.2` evolution) and zero npm dependencies.

## Measured Performance

Single-core CPU measurements recorded for `v0.2.0` via `cargo +1.85.0 bench --locked -p dfa-secret-scrub --benches` (Criterion `0.5.1`, `n = 100` samples, point estimate and 95% confidence interval) on **AMD Ryzen 7 9700X (8-Core Processor)**, `rustc 1.85.0` (`bench` profile with thin LTO and `codegen-units = 1`, shared multi-tenant host load average ~60–104 during session; same-host `v0.1.0` baseline comparison verified zero regression on default ruleset workloads).

| Workload | Input Size | Time (est `[95% CI]`) | Throughput (est `[95% CI]`) | GPU |
|---|---:|---:|---:|---|
| `scan_slice` (clean JSON/HTTP logs) | `1 MiB` | `190.2 us` `[187.6, 193.2]` | `5.13 GiB/s` (`5.51 GB/s`) `[5.06, 5.21]` | not measured |
| `scan_slice` (mixed JSON/HTTP + secrets) | `1 MiB` | `194.9 us` `[194.3, 195.6]` | `5.01 GiB/s` (`5.38 GB/s`) `[4.99, 5.03]` | not measured |
| `scrub_slice` (clean JSON/HTTP logs) | `1 MiB` | `196.6 us` `[195.2, 198.5]` | `4.97 GiB/s` (`5.33 GB/s`) `[4.92, 5.00]` | not measured |
| `scrub_slice` (8 built-in + 4 custom DFAs) | `1 MiB` | `208.2 us` `[207.3, 209.2]` | `4.69 GiB/s` (`5.04 GB/s`) `[4.67, 4.71]` | not measured |
| `scrub_slice` (mixed JSON/HTTP + secrets) | `1 MiB` | `208.7 us` `[207.8, 209.6]` | `4.68 GiB/s` (`5.02 GB/s`) `[4.66, 4.70]` | not measured |
| `StreamScrubber` (`64 KiB` chunks, clean) | `1 MiB` | `228.7 us` `[218.8, 240.1]` | `4.27 GiB/s` (`4.58 GB/s`) `[4.07, 4.46]` | not measured |
| `StreamScrubber` (`64 KiB` chunks, mixed) | `1 MiB` | `235.6 us` `[228.2, 244.3]` | `4.15 GiB/s` (`4.45 GB/s`) `[4.00, 4.28]` | not measured |
| `scrub_slice` (`HMAC-SHA256` placeholders, mixed) | `1 MiB` | `293.8 us` `[290.6, 297.4]` | `3.32 GiB/s` (`3.57 GB/s`) `[3.28, 3.36]` | not measured |
| `StreamScrubber` (`64 KiB`, `strict_ruleset` contextual JSON) | `1 MiB` | `1422.8 us` `[1410.8, 1437.0]` | `702.8 MiB/s` (`0.69 GiB/s`) `[695.9, 708.8]` | not measured |
| Adversarial `digit_flood_twos` | `128 KiB` | `39.0 us` `[35.8, 42.8]` | `3.13 GiB/s` `[2.85, 3.41]` | not measured |
| Adversarial `jwt_nearmiss_quotes` | `128 KiB` | `197.5 us` `[193.1, 202.9]` | `633.0 MiB/s` `[616.0, 647.3]` | not measured |
| Adversarial `custom_rule_nearmiss` | `128 KiB` | `241.2 us` `[240.4, 242.3]` | `518.2 MiB/s` `[516.0, 520.1]` | not measured |
| Adversarial `card_luhn_nearmiss` | `128 KiB` | `425.7 us` `[394.8, 453.8]` | `293.6 MiB/s` `[275.5, 316.6]` | not measured |
| Adversarial `prefix_quote_storm` | `128 KiB` | `427.3 us` `[393.2, 465.6]` | `292.5 MiB/s` `[268.4, 317.9]` | not measured |
| Adversarial `contextual_empty_value_storm` | `128 KiB` | `431.1 us` `[408.8, 454.3]` | `290.0 MiB/s` `[275.2, 305.8]` | not measured |

Linear ReDoS scaling ladders (Criterion `n = 100`):
- `redos_scaling_ladder/jwt_nearmiss`: `32 KiB = 47.7 us [47.4, 48.2]` -> `64 KiB = 94.1 us [93.7, 94.5]` -> `128 KiB = 187.7 us [186.9, 188.5]` -> `256 KiB = 374.3 us [373.0, 375.8]` -> `512 KiB = 776.4 us [771.5, 782.4]` (`16.26x` elapsed time for `16x` input bytes).
- `redos_scaling_ladder/contextual_nearmiss`: `32 KiB = 91.3 us [90.7, 92.0]` -> `64 KiB = 178.1 us [177.4, 179.1]` -> `128 KiB = 363.4 us [360.5, 366.7]` -> `256 KiB = 759.8 us [745.1, 777.3]` -> `512 KiB = 1489.5 us [1472.1, 1511.4]` (`16.31x` elapsed time for `16x` input bytes).

## Release Notes (v0.2.1)

- **Contextual closing-quote hardening:** Added a compact 4-byte `LineQuoteState` DFA synchronized identically across slice, streaming, `ActiveContextWhitespace`, and `ActiveContextSuppression` paths, paired with bounded `0..=4`-pair strict logfmt field-opener lookahead and container-balanced JSON structural probes (`<= 256` B).
- **Expanded verification coverage:** Added unit coverage for `LineQuoteState` transitions and thread-local linear probe-byte bounds, stratified runtime-synthesized differential fuzzing (`8,192` non-residual leak-free + `1,024` documented-residual parity trials), `64`-case arbitrary chunk-split `proptest` coverage across all three redaction policies, strict-ruleset contextual adversarial corpora in `redos_linear_bound`, and Node.js WebAssembly `1`-byte / `7`-byte streaming tests.
- **Contributor hygiene & unchanged performance baseline:** Made strict archive-tree filesystem walking (`DFA_SCRUB_CHECK_ARCHIVE_TREE=1`, worktree `.git`-safe) and release wall-clock latency ceilings (`DFA_SCRUB_BUDGET_US=<us>`) explicitly opt-in. The `v0.2.0` single-core CPU Criterion measurements above remain the unchanged reference baseline (`Engine::default_ruleset()` hot path untouched, zero new dependencies, MSRV `1.85.0`).

## Verification & Synthetic-Fixture Hygiene

No real credentials and no full synthetic credential fixtures are committed in source, tests, benchmarks, or documentation (only short lexical detector prefixes, DFA grammars, and 6-digit test-IIN filter constants appear in rule definitions and boundary tests). All valid test/benchmark tokens and full checksum-failing decoys are synthesized in RAM at runtime. Local verification via `./scripts/verify.sh` requires `rustup` with the MSRV `1.85.0` toolchain (including the `wasm32-unknown-unknown` target) and Node.js 22+. Run local secret scanning with `gitleaks dir --redact --exit-code 1` and `gitleaks git --redact --exit-code 1` (invoked automatically by `./scripts/verify.sh` when `gitleaks` is installed, or enforced fail-closed with `VERIFY_REQUIRE_SECURITY=1`).

Optional fail-closed verification flags:
- `DFA_SCRUB_CHECK_ARCHIVE_TREE=1`: enforces the strict top-level filesystem allowlist walk in `repo_hygiene` (skipping `.git` files/directories and build directories).
- `DFA_SCRUB_BUDGET_US=<microseconds>`: enables the release-only `128 KiB` wall-clock latency ceiling in `redos_linear_bound` across default and contextual adversarial corpora (fails closed on invalid or zero values).
- `VERIFY_REQUIRE_SECURITY=1`: fails closed in `./scripts/verify.sh` if `gitleaks`, `cargo-audit`, or `cargo-deny` is absent from `PATH`.

```bash
# Local verification (zero-.github check, fmt, clippy on Rust 1.85.0, debug + release tests, WASM build, node --test, quick bench)
./scripts/verify.sh

# Strict offline verification with fail-closed security scanners (gitleaks, cargo-audit, cargo-deny)
(TARGET_DIR="$(mktemp -d)"; trap 'rm -rf "$TARGET_DIR"' EXIT; \
  VERIFY_REQUIRE_SECURITY=1 CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$TARGET_DIR" ./scripts/verify.sh)

# Full Criterion benchmarks
cargo bench --locked -p dfa-secret-scrub --benches
```

## License

MIT License — Copyright (c) 2026 pb-commits-it. See [`LICENSE`](LICENSE).
