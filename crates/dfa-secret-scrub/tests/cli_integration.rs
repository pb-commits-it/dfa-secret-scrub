//! Integration tests for the zero-dependency `dfa-secret-scrub` CLI binary,
//! audit exit codes, `(dev, ino)` collision safety, `--jsonl` mode, and
//! Unicode-accurate SARIF 2.1.0 / JSONL reporting.
//! All credential fixtures are synthesized in RAM at runtime.

mod common;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use common::{synth_crc32_token, synth_json_field, synth_opaque_secret};
use dfa_secret_scrub::sarif::LineColTracker;
use dfa_secret_scrub::{Engine, RedactionPolicy};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("dss-cli-test-{tag}-{pid}-{id}"));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_dfa-secret-scrub")
}

fn run_cli_stdin(args: &[&str], stdin_bytes: &[u8], envs: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new(cli_bin());
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn cli");
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(err) = stdin.write_all(stdin_bytes) {
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::BrokenPipe,
                "unexpected stdin write error: {err}"
            );
        }
    }
    child.wait_with_output().expect("wait cli")
}

fn run_cli(args: &[&str], envs: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new(cli_bin());
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("run cli")
}

/// Minimal strict RFC 8259 JSON syntax check to prove SARIF and JSONL outputs parse cleanly.
fn assert_valid_json(bytes: &[u8], label: &str) {
    struct P<'a> {
        b: &'a [u8],
        i: usize,
    }
    impl P<'_> {
        fn ws(&mut self) {
            while let Some(&c) = self.b.get(self.i) {
                if matches!(c, b' ' | b'\t' | b'\r' | b'\n') {
                    self.i += 1;
                } else {
                    break;
                }
            }
        }
        fn str_val(&mut self) -> bool {
            if self.b.get(self.i) != Some(&b'"') {
                return false;
            }
            self.i += 1;
            while let Some(&c) = self.b.get(self.i) {
                self.i += 1;
                match c {
                    b'"' => return true,
                    b'\\' => {
                        let Some(&e) = self.b.get(self.i) else {
                            return false;
                        };
                        self.i += 1;
                        if e == b'u' {
                            for _ in 0..4 {
                                let Some(&h) = self.b.get(self.i) else {
                                    return false;
                                };
                                if !h.is_ascii_hexdigit() {
                                    return false;
                                }
                                self.i += 1;
                            }
                        } else if !matches!(
                            e,
                            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't'
                        ) {
                            return false;
                        }
                    }
                    0x00..=0x1F => return false,
                    _ => {}
                }
            }
            false
        }
        fn val(&mut self, depth: u8) -> bool {
            if depth > 24 {
                return false;
            }
            self.ws();
            match self.b.get(self.i) {
                Some(b'"') => self.str_val(),
                Some(b'{') => {
                    self.i += 1;
                    self.ws();
                    if self.b.get(self.i) == Some(&b'}') {
                        self.i += 1;
                        return true;
                    }
                    loop {
                        self.ws();
                        if !self.str_val() {
                            return false;
                        }
                        self.ws();
                        if self.b.get(self.i) != Some(&b':') {
                            return false;
                        }
                        self.i += 1;
                        if !self.val(depth + 1) {
                            return false;
                        }
                        self.ws();
                        match self.b.get(self.i) {
                            Some(b',') => self.i += 1,
                            Some(b'}') => {
                                self.i += 1;
                                return true;
                            }
                            _ => return false,
                        }
                    }
                }
                Some(b'[') => {
                    self.i += 1;
                    self.ws();
                    if self.b.get(self.i) == Some(&b']') {
                        self.i += 1;
                        return true;
                    }
                    loop {
                        if !self.val(depth + 1) {
                            return false;
                        }
                        self.ws();
                        match self.b.get(self.i) {
                            Some(b',') => self.i += 1,
                            Some(b']') => {
                                self.i += 1;
                                return true;
                            }
                            _ => return false,
                        }
                    }
                }
                Some(b't') if self.b.get(self.i..self.i + 4) == Some(b"true") => {
                    self.i += 4;
                    true
                }
                Some(b'f') if self.b.get(self.i..self.i + 5) == Some(b"false") => {
                    self.i += 5;
                    true
                }
                Some(b'n') if self.b.get(self.i..self.i + 4) == Some(b"null") => {
                    self.i += 4;
                    true
                }
                Some(b'-' | b'0'..=b'9') => {
                    if self.b.get(self.i) == Some(&b'-') {
                        self.i += 1;
                    }
                    if !self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
                        return false;
                    }
                    while self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
                        self.i += 1;
                    }
                    true
                }
                _ => false,
            }
        }
    }
    let mut p = P { b: bytes, i: 0 };
    assert!(
        p.val(0) && {
            p.ws();
            p.i == bytes.len()
        },
        "{label}: invalid JSON output:\n{}",
        String::from_utf8_lossy(bytes)
    );
}

#[test]
fn cli_stdin_scrub_matches_engine_across_chunk_sizes_and_hmac_mode() {
    let engine = Engine::default_ruleset();
    let gh = synth_crc32_token(*b"ghp_", 101);
    let npm = synth_crc32_token(*b"npm_", 202);
    let payload = format!("line1 {gh}\nline2 {npm}\n");
    let expected = engine.scrub_slice(payload.as_bytes(), b"[MASK]");

    for chunk in ["1", "512", "65536"] {
        let out = run_cli_stdin(
            &["scrub", "--mask", "[MASK]", "--chunk-size", chunk, "-"],
            payload.as_bytes(),
            &[],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout, expected, "chunk size {chunk} mismatch");
    }

    // --fail-on-findings returns exit code 1 when secrets were scrubbed.
    let out_fail = run_cli_stdin(
        &["scrub", "--fail-on-findings", "--metrics-stderr", "-"],
        payload.as_bytes(),
        &[],
    );
    assert_eq!(out_fail.status.code(), Some(1));
    let stderr_str = String::from_utf8_lossy(&out_fail.stderr);
    assert!(stderr_str.contains("bytes_scanned="));
    assert!(stderr_str.contains("findings_count=2"));
    assert!(!stderr_str.contains(&gh));

    // Keyed HMAC-SHA256 via environment variable matches library policy bit-for-bit.
    let sample_hex: String = (0u8..16)
        .map(|n| char::from_digit(u32::from(n), 16).expect("hex"))
        .collect();
    let key_str = sample_hex.repeat(2);
    let policy = RedactionPolicy::hmac_sha256_with_options(
        key_str.as_bytes().to_vec(),
        b"REDACTED:hmac:",
        24,
    )
    .expect("policy");
    let expected_hmac = engine.scrub_slice_with_policy(payload.as_bytes(), &policy);
    let out_hmac = run_cli_stdin(
        &[
            "scrub",
            "--redact-mode",
            "hmac-sha256",
            "--hex-chars",
            "24",
            "--hmac-key-env",
            "DSS_TEST_HMAC_KEY",
            "-",
        ],
        payload.as_bytes(),
        &[("DSS_TEST_HMAC_KEY", key_str.as_str())],
    );
    assert_eq!(out_hmac.status.code(), Some(0));
    assert_eq!(out_hmac.stdout, expected_hmac);
}

#[test]
fn cli_exit_codes_security_rejections_and_inode_collision_guard() {
    let dir = TempDir::new("guard");
    let input_path = dir.join("input.log");
    let secret = synth_crc32_token(*b"ghp_", 55);
    fs::write(&input_path, format!("hello {secret}\n")).expect("write input");

    // --version exits 0.
    let ver = run_cli(&["--version"], &[]);
    assert_eq!(ver.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ver.stdout).contains("dfa-secret-scrub"));

    // Clean scan exits 0.
    let clean = run_cli_stdin(&["scan", "-"], b"hello clean log\n", &[]);
    assert_eq!(clean.status.code(), Some(0));

    // Finding scan exits 1.
    let found = run_cli(&["scan", input_path.to_str().unwrap()], &[]);
    assert_eq!(found.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&found.stdout).contains(&secret));

    // Reject unkeyed sha256 mode with exit 2.
    let bad_mode = run_cli_stdin(&["scrub", "--redact-mode", "sha256", "-"], b"ok\n", &[]);
    assert_eq!(bad_mode.status.code(), Some(2));

    // Reject hex_chars < 16 with exit 2.
    let sample_hex: String = (0u8..16)
        .map(|n| char::from_digit(u32::from(n), 16).expect("hex"))
        .collect();
    let bad_hex = run_cli_stdin(
        &[
            "scrub",
            "--redact-mode",
            "hmac-sha256",
            "--hex-chars",
            "8",
            "--hmac-key-env",
            "DSS_TEST_HMAC_KEY",
            "-",
        ],
        b"ok\n",
        &[("DSS_TEST_HMAC_KEY", sample_hex.as_str())],
    );
    assert_eq!(bad_hex.status.code(), Some(2));

    // Reject literal --hmac-key flag and missing env var with exit 2.
    let bad_flag = run_cli_stdin(
        &["scrub", "--hmac-key", sample_hex.as_str(), "-"],
        b"ok\n",
        &[],
    );
    assert_eq!(bad_flag.status.code(), Some(2));
    let missing_env = run_cli_stdin(
        &[
            "scrub",
            "--redact-mode",
            "hmac-sha256",
            "--hmac-key-env",
            "DSS_MISSING_VAR_XYZ",
            "-",
        ],
        b"ok\n",
        &[],
    );
    assert_eq!(missing_env.status.code(), Some(2));

    // Reject DFA explosion custom rules config with exit 2.
    let bad_rules = dir.join("explosive.json");
    fs::write(
        &bad_rules,
        br#"[{"name":"Boom","prefixes":["acme_"],"pattern":"acme_[ab]{1,200}a[ab]{25}","max_len":300}]"#,
    )
    .expect("write bad rules");
    let bad_cfg = run_cli(
        &[
            "scan",
            "--custom-rules",
            bad_rules.to_str().unwrap(),
            input_path.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(bad_cfg.status.code(), Some(2));

    // Inode collision guard: direct, symlink, hardlink, and -o vs --report-out must ALL fail with exit 2
    // BEFORE truncating the input file!
    let direct = run_cli(
        &[
            "scrub",
            "-o",
            input_path.to_str().unwrap(),
            input_path.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(direct.status.code(), Some(2));

    #[cfg(unix)]
    {
        let sym = dir.join("input_sym.log");
        let hard = dir.join("input_hard.log");
        std::os::unix::fs::symlink(&input_path, &sym).expect("symlink");
        fs::hard_link(&input_path, &hard).expect("hardlink");

        let r_sym = run_cli(
            &[
                "scrub",
                "-o",
                sym.to_str().unwrap(),
                input_path.to_str().unwrap(),
            ],
            &[],
        );
        assert_eq!(r_sym.status.code(), Some(2));

        let r_hard = run_cli(
            &[
                "scan",
                "--format",
                "sarif",
                "--report-out",
                hard.to_str().unwrap(),
                input_path.to_str().unwrap(),
            ],
            &[],
        );
        assert_eq!(r_hard.status.code(), Some(2));
    }

    // Verify input file was NEVER truncated!
    let preserved = fs::read_to_string(&input_path).expect("read input");
    assert!(preserved.contains(&secret));

    // Collision between -o and --report-out (both stdout `-`, or same file).
    let same_stdout = run_cli_stdin(
        &["scrub", "-o", "-", "--report-out", "-", "-"],
        b"ok\n",
        &[],
    );
    assert_eq!(same_stdout.status.code(), Some(2));
    let out_same = dir.join("same.out");
    let same_file = run_cli(
        &[
            "scrub",
            "-o",
            out_same.to_str().unwrap(),
            "--report-out",
            out_same.to_str().unwrap(),
            input_path.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(same_file.status.code(), Some(2));
}

#[test]
fn cli_sarif_unicode_columns_jsonl_mode_and_custom_rules_never_leak_secrets() {
    let dir = TempDir::new("sarif");
    let f1 = dir.join("multi_utf8.log");
    let f2 = dir.join("records.jsonl");
    let rules_file = dir.join("custom.json");

    let gh = synth_crc32_token(*b"ghp_", 707);
    let opaque = synth_opaque_secret(16, 909);
    let custom_tok = format!("acme_tok_{}", synth_opaque_secret(24, 303));

    // Line 1 (CRLF): clean
    // Line 2 (LF): "café 🔑 " -> 'c'(1) 'a'(2) 'f'(3) 'é'(4, 2B) ' '(5) '🔑'(6, 4B) ' '(7) => token starts at col 8, byte offset after line 1!
    let line1 = "clean line\r\n";
    let prefix_line2 = "café 🔑 ";
    let content_f1 = format!("{line1}{prefix_line2}{gh}\nplain {custom_tok}\n");
    fs::write(&f1, &content_f1).expect("write f1");

    let expected_byte_offset = line1.len() + prefix_line2.len();
    assert_eq!(prefix_line2.chars().count(), 7); // 7 Unicode code points -> startColumn == 8!
    assert_eq!(prefix_line2.len(), 11); // 11 UTF-8 bytes (distinct from code points!)

    // LineColTracker unit verification across 1-byte chunks matches exact Unicode code points.
    let mut tracker = LineColTracker::new();
    for b in content_f1.as_bytes().chunks(1) {
        tracker.push_chunk(b);
    }
    assert_eq!(tracker.locate(expected_byte_offset as u64), Some((2, 8)));

    // JSONL file with JSON secret + non-JSON KV string on line 2 (to test --jsonl JSON-only contextual).
    let content_f2 = format!(
        "{{\"ok\":true}}\n{{{}}}\n{{\"note\":\"plain\"}}\n",
        synth_json_field("password", &opaque)
    );
    fs::write(&f2, &content_f2).expect("write f2");

    fs::write(
        &rules_file,
        br#"{"rules":[{"name":"AcmeTok","prefixes":["acme_tok_"],"pattern":"acme_tok_[A-Za-z0-9]{20,40}","max_len":64}]}"#,
    )
    .expect("write custom rules");

    // 1. Multi-file SARIF 2.1.0 scan with custom rules + contextual.
    let sarif_out = run_cli(
        &[
            "scan",
            "--format",
            "sarif",
            "--chunk-size",
            "7",
            "--contextual",
            "--custom-rules",
            rules_file.to_str().unwrap(),
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(
        sarif_out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&sarif_out.stderr)
    );
    assert_valid_json(&sarif_out.stdout, "SARIF 2.1.0");
    let sarif_str = String::from_utf8(sarif_out.stdout).expect("utf8");
    let sarif_err = String::from_utf8_lossy(&sarif_out.stderr);

    assert!(sarif_str.contains(r#""version":"2.1.0""#));
    assert!(sarif_str.contains(r#""columnKind":"unicodeCodePoints""#));
    assert!(sarif_str.contains(r#""ruleId":"GithubCrc32Token""#));
    assert!(sarif_str.contains(r#""ruleId":"AcmeTok""#));
    assert!(sarif_str.contains(r#""ruleId":"ContextualField""#));
    assert!(sarif_str.contains(r#""contextKey":"password""#));
    assert!(sarif_str.contains(&format!(
        r#""startLine":2,"startColumn":8,"byteOffset":{expected_byte_offset},"byteLength":40"#
    )));

    // Fail-closed privacy invariant: ZERO raw secret bytes anywhere in SARIF or stderr!
    for secret in [&gh, &opaque, &custom_tok] {
        assert!(!sarif_str.contains(secret), "secret leaked into SARIF");
        assert!(!sarif_err.contains(secret), "secret leaked into stderr");
    }

    // 2. --format jsonl + --jsonl mode (JSON-only contextual, line 2 matches record 2).
    let jsonl_out = run_cli(
        &[
            "scan",
            "--jsonl",
            "--format",
            "jsonl",
            "--chunk-size",
            "5",
            f2.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(jsonl_out.status.code(), Some(1));
    let jsonl_str = String::from_utf8(jsonl_out.stdout).expect("utf8");
    let lines: Vec<&str> = jsonl_str.lines().collect();
    assert_eq!(lines.len(), 1);
    assert_valid_json(lines[0].as_bytes(), "JSONL finding");
    assert!(lines[0].contains(r#""startLine":2"#));
    assert!(lines[0].contains(r#""ruleId":"ContextualField""#));
    assert!(lines[0].contains(r#""contextKey":"password""#));
    assert!(!lines[0].contains(&opaque));

    // Verify --jsonl enables JSON-only contextual (ignores raw KV `password=...` unless --contextual is also passed).
    let kv_line = format!("password={opaque}\n");
    let jsonl_kv = run_cli_stdin(&["scrub", "--jsonl", "-"], kv_line.as_bytes(), &[]);
    assert_eq!(jsonl_kv.status.code(), Some(0));
    assert_eq!(jsonl_kv.stdout, kv_line.as_bytes());

    let jsonl_plus_ctx = run_cli_stdin(
        &["scrub", "--jsonl", "--contextual", "-"],
        kv_line.as_bytes(),
        &[],
    );
    assert_eq!(jsonl_plus_ctx.status.code(), Some(0));
    assert_eq!(jsonl_plus_ctx.stdout, b"password=[REDACTED]\n");

    // Verify --hmac-key-file works cleanly too.
    let key_file = dir.join("hmac.key");
    let file_key: Vec<u8> = (0u8..32)
        .map(|i| i.wrapping_mul(17).wrapping_add(33))
        .collect();
    fs::write(&key_file, &file_key).expect("write key file");
    let scrub_out = dir.join("scrubbed.log");
    let r_kf = run_cli(
        &[
            "scrub",
            "--redact-mode",
            "hmac-sha256",
            "--hmac-key-file",
            key_file.to_str().unwrap(),
            "-o",
            scrub_out.to_str().unwrap(),
            f1.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(r_kf.status.code(), Some(0));
    let scrubbed_text = fs::read_to_string(&scrub_out).expect("read scrubbed");
    assert!(scrubbed_text.contains("[REDACTED:hmac:"));
    assert!(!scrubbed_text.contains(&gh));
    let _ = Path::new(&scrub_out);
}
