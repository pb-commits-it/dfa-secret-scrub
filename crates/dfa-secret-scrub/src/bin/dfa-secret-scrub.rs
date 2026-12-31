//! Zero-dependency streaming secret scanner and scrubber CLI (`dfa-secret-scrub`).
//!
//! Exit codes:
//! - `0`: clean (`scan` with 0 findings, or `scrub` without findings / `--fail-on-findings`)
//! - `1`: findings detected (`scan` with >= 1 finding, or `scrub --fail-on-findings` with >= 1 finding)
//! - `2`: usage, compile, output-collision, missing-key, or I/O error

#![forbid(unsafe_code)]

use core::hint::black_box;
use std::env;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use dfa_secret_scrub::sarif::{LineColTracker, SarifFinding, SarifReport};
use dfa_secret_scrub::{
    ContextConfig, DetailedFinding, Engine, EngineBuilder, RedactionPolicy, StreamMetrics,
};

const DEFAULT_CHUNK_SIZE: usize = 65_536;
const MIN_CHUNK_SIZE: usize = 1;
const MAX_CHUNK_SIZE: usize = 1_048_576;
const MAX_CONFIG_FILE_BYTES: u64 = 65_536;
const MAX_KEY_FILE_BYTES: u64 = 1024;
const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy, PartialEq, Eq)]
enum Subcommand {
    Scrub,
    Scan,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReportFormat {
    Text,
    Jsonl,
    Sarif,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CliRedactMode {
    Static,
    Rule,
    HmacSha256,
}

struct CliArgs {
    subcommand: Subcommand,
    inputs: Vec<String>,
    output: Option<String>,
    report_out: Option<String>,
    chunk_size: usize,
    custom_rules: Option<PathBuf>,
    contextual: bool,
    jsonl: bool,
    no_defaults: bool,
    mask: String,
    redact_mode: CliRedactMode,
    hex_chars: usize,
    hmac_prefix: String,
    hmac_key_env: Option<String>,
    hmac_key_file: Option<PathBuf>,
    format: ReportFormat,
    fail_on_findings: bool,
    metrics_stderr: bool,
}

fn print_help() {
    let help = "\
dfa-secret-scrub - Linear-time O(n) streaming secret scanner and scrubber

USAGE:
  dfa-secret-scrub scrub [OPTIONS] [PATH...]
  dfa-secret-scrub scan  [OPTIONS] [PATH...]
  dfa-secret-scrub --help | --version

INPUTS:
  PATH...                 Files to process, or '-' for stdin (default when omitted)
  --chunk-size <N>        Streaming read chunk size in bytes (1..=1048576, default 65536)

RULES:
  --custom-rules <FILE>   Load custom non-backtracking DFA rules from JSON file (<= 64 KiB)
  --contextual            Enable fail-closed JSON/KV/Header/Query/PEM contextual redaction
  --jsonl                 Continuous JSONL stream mode (enables JSON-only contextual redaction
                          unless --contextual is also set; line numbers match JSONL records)
  --no-defaults           Disable built-in prefix and payment-card rules

REDACTION (scrub):
  -o, --output <PATH>     Scrubbed output path or '-' for stdout (default '-')
  --mask <STR>            Static replacement mask (default '[REDACTED]')
  --redact-mode <MODE>    static | rule | hmac-sha256 (unkeyed sha256 is intentionally disallowed)
  --hex-chars <16..=64>   Hex length for hmac-sha256 tags (default 16)
  --hmac-prefix <STR>     ASCII-safe prefix inside [...] for hmac-sha256 tags
  --hmac-key-env <VAR>    Environment variable containing HMAC key (16..=1024 bytes)
  --hmac-key-file <FILE>  File containing HMAC key (16..=1024 bytes)

REPORTING & AUDIT:
  --format <FMT>          text | jsonl | sarif (SARIF 2.1.0, unicodeCodePoints, zero secret bytes)
  --report-out <PATH>     Report destination path or '-' for stdout (default '-' for scan)
  --fail-on-findings      Exit 1 when >= 1 finding is redacted in scrub mode (always 1 for scan)
  --metrics-stderr        Print deterministic StreamMetrics summary to stderr

EXIT CODES:
  0  Clean (no findings, or scrub without --fail-on-findings)
  1  Findings detected
  2  Usage, rule compilation, output collision, missing key, or I/O error
";
    let _ = io::stdout().write_all(help.as_bytes());
}

fn parse_args() -> Result<Option<CliArgs>, String> {
    let mut args = env::args().skip(1);
    let Some(first) = args.next() else {
        return Err("missing subcommand ('scrub' or 'scan'); pass --help for usage".to_string());
    };
    match first.as_str() {
        "-h" | "--help" => {
            print_help();
            return Ok(None);
        }
        "-V" | "--version" => {
            println!("dfa-secret-scrub {PKG_VERSION}");
            return Ok(None);
        }
        _ => {}
    }

    let subcommand = match first.as_str() {
        "scrub" => Subcommand::Scrub,
        "scan" => Subcommand::Scan,
        other => {
            return Err(format!(
                "unknown subcommand {other:?}; expected 'scrub' or 'scan'"
            ));
        }
    };

    let mut cfg = CliArgs {
        subcommand,
        inputs: Vec::new(),
        output: None,
        report_out: None,
        chunk_size: DEFAULT_CHUNK_SIZE,
        custom_rules: None,
        contextual: false,
        jsonl: false,
        no_defaults: false,
        mask: "[REDACTED]".to_string(),
        redact_mode: CliRedactMode::Static,
        hex_chars: 16,
        hmac_prefix: "REDACTED:hmac:".to_string(),
        hmac_key_env: None,
        hmac_key_file: None,
        format: ReportFormat::Text,
        fail_on_findings: false,
        metrics_stderr: false,
    };

    let mut after_double_dash = false;
    while let Some(arg) = args.next() {
        if after_double_dash {
            cfg.inputs.push(arg);
            continue;
        }
        match arg.as_str() {
            "--" => after_double_dash = true,
            "-h" | "--help" => {
                print_help();
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("dfa-secret-scrub {PKG_VERSION}");
                return Ok(None);
            }
            "-o" | "--output" => {
                let val = args
                    .next()
                    .ok_or_else(|| format!("missing path value after {arg}"))?;
                cfg.output = Some(val);
            }
            "--report-out" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing path value after --report-out".to_string())?;
                cfg.report_out = Some(val);
            }
            "--chunk-size" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "missing integer value after --chunk-size".to_string())?;
                let parsed: usize = raw
                    .parse()
                    .map_err(|_| format!("invalid --chunk-size value {raw:?}"))?;
                if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&parsed) {
                    return Err(format!(
                        "--chunk-size {parsed} outside allowed range {MIN_CHUNK_SIZE}..={MAX_CHUNK_SIZE}"
                    ));
                }
                cfg.chunk_size = parsed;
            }
            "--custom-rules" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing file path after --custom-rules".to_string())?;
                cfg.custom_rules = Some(PathBuf::from(val));
            }
            "--contextual" => cfg.contextual = true,
            "--jsonl" => cfg.jsonl = true,
            "--no-defaults" => cfg.no_defaults = true,
            "--mask" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing string value after --mask".to_string())?;
                cfg.mask = val;
            }
            "--redact-mode" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing mode after --redact-mode".to_string())?;
                cfg.redact_mode = match val.as_str() {
                    "static" => CliRedactMode::Static,
                    "rule" => CliRedactMode::Rule,
                    "hmac-sha256" => CliRedactMode::HmacSha256,
                    "sha256" => {
                        return Err(
                            "unkeyed 'sha256' redaction mode is disallowed (vulnerable to low-entropy dictionary reversal); use '--redact-mode hmac-sha256'"
                                .to_string(),
                        );
                    }
                    other => {
                        return Err(format!(
                            "invalid --redact-mode {other:?}; expected static, rule, or hmac-sha256"
                        ));
                    }
                };
            }
            "--hex-chars" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "missing integer after --hex-chars".to_string())?;
                let parsed: usize = raw
                    .parse()
                    .map_err(|_| format!("invalid --hex-chars value {raw:?}"))?;
                if !(16..=64).contains(&parsed) {
                    return Err(format!(
                        "--hex-chars {parsed} outside allowed range 16..=64"
                    ));
                }
                cfg.hex_chars = parsed;
            }
            "--hmac-prefix" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing string after --hmac-prefix".to_string())?;
                cfg.hmac_prefix = val;
            }
            "--hmac-key" => {
                return Err(
                    "literal --hmac-key CLI arguments are disallowed (process-list exposure); use --hmac-key-env <VAR> or --hmac-key-file <PATH>"
                        .to_string(),
                );
            }
            "--hmac-key-env" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing env var name after --hmac-key-env".to_string())?;
                cfg.hmac_key_env = Some(val);
            }
            "--hmac-key-file" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing path after --hmac-key-file".to_string())?;
                cfg.hmac_key_file = Some(PathBuf::from(val));
            }
            "--format" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing format after --format".to_string())?;
                cfg.format = match val.as_str() {
                    "text" => ReportFormat::Text,
                    "jsonl" => ReportFormat::Jsonl,
                    "sarif" => ReportFormat::Sarif,
                    other => {
                        return Err(format!(
                            "invalid --format {other:?}; expected text, jsonl, or sarif"
                        ));
                    }
                };
            }
            "--fail-on-findings" => cfg.fail_on_findings = true,
            "--metrics-stderr" => cfg.metrics_stderr = true,
            "-" => cfg.inputs.push("-".to_string()),
            other if other.starts_with("--hmac-key=") => {
                return Err(
                    "literal --hmac-key CLI arguments are disallowed (process-list exposure); use --hmac-key-env <VAR> or --hmac-key-file <PATH>"
                        .to_string(),
                );
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option {other:?}; pass --help for usage"));
            }
            path => cfg.inputs.push(path.to_string()),
        }
    }

    if cfg.inputs.is_empty() {
        cfg.inputs.push("-".to_string());
    }
    if cfg.subcommand == Subcommand::Scan && cfg.output.is_some() {
        return Err("-o/--output is only valid with the 'scrub' subcommand".to_string());
    }
    let stdin_count = cfg.inputs.iter().filter(|p| p.as_str() == "-").count();
    if stdin_count > 1 {
        return Err("stdin ('-') may be specified at most once".to_string());
    }

    Ok(Some(cfg))
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FileIdentity {
    #[cfg(unix)]
    DevIno(u64, u64),
    CanonicalPath(PathBuf),
}

fn resolve_file_identity(path: &Path) -> Result<Option<FileIdentity>, String> {
    match fs::metadata(path) {
        Ok(meta) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                Ok(Some(FileIdentity::DevIno(meta.dev(), meta.ino())))
            }
            #[cfg(not(unix))]
            {
                let canon = fs::canonicalize(path)
                    .map_err(|e| format!("failed to canonicalize {}: {e}", path.display()))?;
                Ok(Some(FileIdentity::CanonicalPath(canon)))
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            // File does not yet exist; resolve canonical parent directory + leaf name
            // so two output flags targeting the same non-existent file are still caught.
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let leaf = path
                .file_name()
                .ok_or_else(|| format!("invalid output path: {}", path.display()))?;
            let canon_parent = fs::canonicalize(parent).map_err(|e| {
                format!(
                    "output parent directory {} does not exist or is inaccessible: {e}",
                    parent.display()
                )
            })?;
            Ok(Some(FileIdentity::CanonicalPath(canon_parent.join(leaf))))
        }
        Err(err) => Err(format!("failed to stat {}: {err}", path.display())),
    }
}

fn check_output_collisions(cfg: &CliArgs) -> Result<(), String> {
    let scrub_dest: Option<&str> = match cfg.subcommand {
        Subcommand::Scrub => Some(cfg.output.as_deref().unwrap_or("-")),
        Subcommand::Scan => None,
    };
    let report_dest: Option<&str> = match cfg.subcommand {
        Subcommand::Scrub => cfg.report_out.as_deref(),
        Subcommand::Scan => Some(cfg.report_out.as_deref().unwrap_or("-")),
    };

    if scrub_dest == Some("-") && report_dest == Some("-") {
        return Err(
            "output ('-o -') and report ('--report-out -') cannot both write to stdout".to_string(),
        );
    }

    let mut input_ids: Vec<(String, FileIdentity)> = Vec::new();
    for inp in &cfg.inputs {
        if inp == "-" {
            continue;
        }
        let p = Path::new(inp);
        let meta = fs::metadata(p).map_err(|e| format!("cannot read input {inp:?}: {e}"))?;
        if meta.is_dir() {
            return Err(format!("input path {inp:?} is a directory"));
        }
        if let Some(id) = resolve_file_identity(p)? {
            input_ids.push((inp.clone(), id));
        }
    }

    let scrub_id = match scrub_dest {
        Some(p) if p != "-" => resolve_file_identity(Path::new(p))?.map(|id| (p.to_string(), id)),
        _ => None,
    };
    let report_id = match report_dest {
        Some(p) if p != "-" => resolve_file_identity(Path::new(p))?.map(|id| (p.to_string(), id)),
        _ => None,
    };

    if let (Some((sp, sid)), Some((rp, rid))) = (&scrub_id, &report_id) {
        if sid == rid {
            return Err(format!(
                "output path {sp:?} collides with --report-out path {rp:?}"
            ));
        }
    }
    for (label, dest) in [("output", &scrub_id), ("--report-out", &report_id)] {
        if let Some((dp, did)) = dest {
            for (ip, iid) in &input_ids {
                if did == iid {
                    return Err(format!(
                        "{label} path {dp:?} collides with input file {ip:?} (in-place truncation refused)"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn read_bounded_file(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path)
        .map_err(|e| format!("failed to stat {label} {}: {e}", path.display()))?;
    if meta.len() > max_bytes {
        return Err(format!(
            "{label} {} exceeds maximum size ({} > {max_bytes} bytes)",
            path.display(),
            meta.len()
        ));
    }
    let file =
        File::open(path).map_err(|e| format!("failed to open {label} {}: {e}", path.display()))?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {label} {}: {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        buf.fill(0);
        black_box(&mut buf);
        return Err(format!(
            "{label} {} exceeds maximum size ({max_bytes} bytes)",
            path.display()
        ));
    }
    Ok(buf)
}

fn build_engine(cfg: &CliArgs) -> Result<Engine, String> {
    let mut builder = if cfg.no_defaults {
        EngineBuilder::empty()
    } else {
        EngineBuilder::with_defaults()
    };

    if let Some(rules_path) = &cfg.custom_rules {
        let json_bytes = read_bounded_file(rules_path, MAX_CONFIG_FILE_BYTES, "custom rules file")?;
        builder = builder
            .add_custom_rules_json(&json_bytes)
            .map_err(|e| format!("failed to load custom rules: {e}"))?;
    }

    if cfg.contextual {
        builder = builder.with_context_config(ContextConfig::default());
    } else if cfg.jsonl {
        builder = builder.with_context_config(ContextConfig::json_only());
    }

    builder
        .build()
        .map_err(|e| format!("failed to compile ruleset: {e}"))
}

fn build_policy(cfg: &CliArgs) -> Result<RedactionPolicy, String> {
    match cfg.redact_mode {
        CliRedactMode::Static => RedactionPolicy::static_mask(cfg.mask.as_bytes().to_vec())
            .map_err(|e| format!("invalid --mask: {e}")),
        CliRedactMode::Rule => Ok(RedactionPolicy::rule_tagged()),
        CliRedactMode::HmacSha256 => {
            let mut key_bytes = match (&cfg.hmac_key_env, &cfg.hmac_key_file) {
                (Some(_), Some(_)) => {
                    return Err(
                        "specify only one of --hmac-key-env or --hmac-key-file, not both"
                            .to_string(),
                    );
                }
                (None, None) => {
                    return Err(
                        "--redact-mode hmac-sha256 requires --hmac-key-env <VAR> or --hmac-key-file <PATH>"
                            .to_string(),
                    );
                }
                (Some(var_name), None) => {
                    let val = env::var(var_name).map_err(|_| {
                        format!(
                            "HMAC key environment variable {var_name:?} is not set or not UTF-8"
                        )
                    })?;
                    val.into_bytes()
                }
                (None, Some(path)) => read_bounded_file(path, MAX_KEY_FILE_BYTES, "HMAC key file")?,
            };
            let res = RedactionPolicy::hmac_sha256_with_options(
                core::mem::take(&mut key_bytes),
                cfg.hmac_prefix.as_bytes().to_vec(),
                cfg.hex_chars,
            );
            key_bytes.fill(0);
            black_box(&mut key_bytes);
            res.map_err(|e| format!("invalid HMAC policy: {e}"))
        }
    }
}

struct SinkWriter(Box<dyn Write>);

impl Write for SinkWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

fn open_output_writer(dest: &str) -> Result<Box<dyn Write>, String> {
    if dest == "-" {
        Ok(Box::new(BufWriter::new(io::stdout().lock())))
    } else {
        let file = File::create(dest)
            .map_err(|e| format!("failed to create output file {dest:?}: {e}"))?;
        Ok(Box::new(BufWriter::new(file)))
    }
}

struct ReportContext {
    format: ReportFormat,
    writer: Option<Box<dyn Write>>,
    sarif: Option<SarifReport>,
}

fn emit_findings(
    artifact: &str,
    detailed: Vec<DetailedFinding>,
    tracker: &LineColTracker,
    report: &mut ReportContext,
) -> Result<u64, String> {
    let mut count = 0u64;
    for d in detailed {
        count += 1;
        let start = d.finding.byte_range.start;
        let len = d.finding.byte_range.end.saturating_sub(start);
        let (start_line, start_column) = tracker.locate(start).unwrap_or((1, 1));
        let sf = SarifFinding {
            artifact_uri: artifact.to_string(),
            rule_id: d.rule_name,
            byte_offset: start,
            byte_length: len,
            start_line,
            start_column,
            checksum_verified: d.finding.checksum_verified,
            context_key: d.context_key,
        };
        if let Some(rep) = report.sarif.as_mut() {
            rep.push_finding(sf);
        } else if let Some(w) = report.writer.as_mut() {
            match report.format {
                ReportFormat::Jsonl => sf
                    .write_jsonl_line(w)
                    .map_err(|e| format!("failed to write JSONL report: {e}"))?,
                ReportFormat::Text => {
                    let ctx_part = match &sf.context_key {
                        Some(k) => format!(" key={k}"),
                        None => String::new(),
                    };
                    writeln!(
                        w,
                        "{}:{}:{} rule={} offset={} len={} verified={}{ctx_part}",
                        sf.artifact_uri,
                        sf.start_line,
                        sf.start_column,
                        sf.rule_id,
                        sf.byte_offset,
                        sf.byte_length,
                        sf.checksum_verified
                    )
                    .map_err(|e| format!("failed to write text report: {e}"))?;
                }
                ReportFormat::Sarif => {}
            }
        }
    }
    Ok(count)
}

fn process_stream(
    engine: &Engine,
    policy: &RedactionPolicy,
    reader: &mut dyn Read,
    scrub_out: Box<dyn Write>,
    artifact_uri: &str,
    chunk_size: usize,
    report: &mut ReportContext,
) -> Result<(Box<dyn Write>, u64, StreamMetrics), String> {
    let mut scrubber = engine
        .stream_scrubber_with_policy(SinkWriter(scrub_out), policy.clone())
        .with_detailed_findings(true);
    let mut tracker = LineColTracker::new();
    let mut buf = vec![0u8; chunk_size];
    let mut total_pushed = 0u64;
    let mut total_findings = 0u64;

    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("failed reading {artifact_uri:?}: {e}"))?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        tracker.push_chunk(slice);
        total_pushed += n as u64;

        scrubber
            .write_chunk(slice)
            .map_err(|e| format!("failed writing scrubbed output for {artifact_uri:?}: {e}"))?;

        let detailed = scrubber.drain_detailed_findings();
        total_findings += emit_findings(artifact_uri, detailed, &tracker, report)?;

        let oldest = scrubber.oldest_unresolved_offset();
        let holdback_start = total_pushed.saturating_sub(scrubber.buffered_len() as u64);
        if oldest < holdback_start {
            tracker.pin_offset(oldest);
        } else {
            tracker.clear_pin_before(holdback_start);
        }
        tracker.prune_before(holdback_start);
    }

    buf.fill(0);
    black_box(&mut buf);

    let (SinkWriter(mut out), tail_detailed, final_metrics) = scrubber
        .finish_detailed()
        .map_err(|e| format!("failed finalizing stream for {artifact_uri:?}: {e}"))?;
    let final_findings = emit_findings(artifact_uri, tail_detailed, &tracker, report)?;
    total_findings += final_findings;
    out.flush()
        .map_err(|e| format!("failed flushing output for {artifact_uri:?}: {e}"))?;

    Ok((out, total_findings, final_metrics))
}

fn run() -> Result<ExitCode, String> {
    let Some(cfg) = parse_args()? else {
        return Ok(ExitCode::SUCCESS);
    };

    check_output_collisions(&cfg)?;
    let engine = build_engine(&cfg)?;
    let policy = match cfg.subcommand {
        Subcommand::Scrub => build_policy(&cfg)?,
        Subcommand::Scan => RedactionPolicy::static_mask(Vec::new())
            .map_err(|e| format!("internal policy error: {e}"))?,
    };

    let mut scrub_writer: Box<dyn Write> = match cfg.subcommand {
        Subcommand::Scrub => open_output_writer(cfg.output.as_deref().unwrap_or("-"))?,
        Subcommand::Scan => Box::new(io::sink()),
    };

    let report_dest: Option<&str> = match cfg.subcommand {
        Subcommand::Scrub => cfg.report_out.as_deref(),
        Subcommand::Scan => Some(cfg.report_out.as_deref().unwrap_or("-")),
    };
    let writer = match report_dest {
        Some(dest) => Some(open_output_writer(dest)?),
        None => None,
    };
    let sarif = if writer.is_some() && cfg.format == ReportFormat::Sarif {
        Some(SarifReport::new(PKG_VERSION))
    } else {
        None
    };
    let mut report = ReportContext {
        format: cfg.format,
        writer,
        sarif,
    };

    let mut total_findings = 0u64;
    let mut agg_metrics = StreamMetrics::default();

    for inp in &cfg.inputs {
        let (artifact_uri, mut reader): (String, Box<dyn Read>) = if inp == "-" {
            (
                "stdin".to_string(),
                Box::new(BufReader::new(io::stdin().lock())),
            )
        } else {
            let file = File::open(inp).map_err(|e| format!("failed to open input {inp:?}: {e}"))?;
            (inp.clone(), Box::new(BufReader::new(file)))
        };

        let (returned_writer, file_findings, m) = process_stream(
            &engine,
            &policy,
            reader.as_mut(),
            scrub_writer,
            &artifact_uri,
            cfg.chunk_size,
            &mut report,
        )?;
        scrub_writer = returned_writer;
        total_findings += file_findings;
        agg_metrics.bytes_scanned += m.bytes_scanned;
        agg_metrics.findings_count += file_findings;
        agg_metrics.bytes_redacted += m.bytes_redacted;
        agg_metrics.prefilter_hits += m.prefilter_hits;
        agg_metrics.dfa_transitions += m.dfa_transitions;
        agg_metrics.peak_holdback_bytes =
            agg_metrics.peak_holdback_bytes.max(m.peak_holdback_bytes);
    }

    if let (Some(rep), Some(w)) = (report.sarif.as_ref(), report.writer.as_mut()) {
        rep.write_json(w)
            .map_err(|e| format!("failed to write SARIF report: {e}"))?;
    }
    if let Some(w) = report.writer.as_mut() {
        w.flush()
            .map_err(|e| format!("failed to flush report output: {e}"))?;
    }
    scrub_writer
        .flush()
        .map_err(|e| format!("failed to flush scrubbed output: {e}"))?;

    if cfg.metrics_stderr {
        let _ = writeln!(
            io::stderr(),
            "metrics bytes_scanned={} findings_count={} bytes_redacted={} prefilter_hits={} dfa_transitions={} peak_holdback_bytes={}",
            agg_metrics.bytes_scanned,
            agg_metrics.findings_count,
            agg_metrics.bytes_redacted,
            agg_metrics.prefilter_hits,
            agg_metrics.dfa_transitions,
            agg_metrics.peak_holdback_bytes
        );
    }

    let should_exit_1 = match cfg.subcommand {
        Subcommand::Scan => total_findings > 0,
        Subcommand::Scrub => cfg.fail_on_findings && total_findings > 0,
    };
    if should_exit_1 {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "error: {msg}");
            ExitCode::from(2)
        }
    }
}
