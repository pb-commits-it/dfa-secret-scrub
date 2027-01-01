//! Repository release-hygiene, documentation parity, and SVG asset checks.
//! Designed to pass identically in git checkouts and `.git`-less archive exports.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace_root() -> PathBuf {
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    manifest_dir
        .parent()
        .expect("crates/ parent")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn read_text(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
}

fn extract_proptest_blocks(source: &str) -> String {
    let mut blocks = String::new();
    let bytes = source.as_bytes();
    let needle = b"proptest!";
    let mut i = 0usize;

    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let mut j = i + needle.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'{' {
                let start = j;
                let mut depth = 0usize;
                let mut in_string = false;
                let mut escape = false;
                while j < bytes.len() {
                    let b = bytes[j];
                    if in_string {
                        if escape {
                            escape = false;
                        } else if b == b'\\' {
                            escape = true;
                        } else if b == b'"' {
                            in_string = false;
                        }
                    } else {
                        match b {
                            b'"' => in_string = true,
                            b'{' => depth += 1,
                            b'}' => {
                                depth -= 1;
                                if depth == 0 {
                                    blocks.push_str(&source[start..=j]);
                                    blocks.push('\n');
                                    j += 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }

    blocks
}

fn assert_valid_xml_comments(svg: &str, label: &str) {
    let mut rest = svg;
    while let Some(open) = rest.find("<!--") {
        let after_open = &rest[open + 4..];
        let close = after_open
            .find("-->")
            .unwrap_or_else(|| panic!("{label}: unterminated XML comment"));
        let body = &after_open[..close];
        assert!(
            !body.contains("--"),
            "{label}: XML 1.0 section 2.5 violation (`--` inside comment): {body:?}"
        );
        assert!(
            !body.ends_with('-'),
            "{label}: XML 1.0 section 2.5 violation (comment ends with `--->`): {body:?}"
        );
        rest = &after_open[close + 3..];
    }
}

fn collect_http_uris(text: &str) -> Vec<String> {
    let mut uris = Vec::new();
    for scheme in ["http://", "https://"] {
        let mut offset = 0usize;
        while let Some(rel) = text[offset..].find(scheme) {
            let start = offset + rel;
            let tail = &text[start..];
            let end = tail
                .find(['"', '\'', '<', '>', ' ', '\t', '\n', '\r'])
                .unwrap_or(tail.len());
            uris.push(tail[..end].to_string());
            offset = start + end;
        }
    }
    uris
}

fn assert_no_protocol_relative_or_css_imports(lower_svg: &str, label: &str) {
    assert!(
        !lower_svg.contains("@import"),
        "{label}: must not contain CSS @import"
    );
    assert!(
        !lower_svg.contains("href=\"//") && !lower_svg.contains("href='//"),
        "{label}: must not contain protocol-relative href=\"//...\""
    );
    let mut offset = 0usize;
    while let Some(rel) = lower_svg[offset..].find("url(") {
        let after = &lower_svg[offset + rel + 4..];
        let trimmed = after.trim_start().trim_start_matches(['"', '\'']);
        assert!(
            !trimmed.starts_with("//"),
            "{label}: must not contain protocol-relative url(//...)"
        );
        offset += rel + 4;
    }
}

fn package_section_sets_publish_false(manifest: &str) -> bool {
    let mut in_package = false;
    for raw_line in manifest.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_package = line == "[package]";
            continue;
        }
        if in_package {
            if let Some((key, val)) = line.split_once('=') {
                if key.trim() == "publish" && val.trim() == "false" {
                    return true;
                }
            }
        }
    }
    false
}

#[test]
fn no_github_actions_directory_exists() {
    let github_dir = workspace_root().join(".github");
    assert!(
        !github_dir.exists() && github_dir.symlink_metadata().is_err(),
        "forbidden .github/ directory exists at {}",
        github_dir.display()
    );
}

#[test]
fn readme_and_test_headers_have_accurate_fixture_hygiene_claims() {
    let root = workspace_root();
    let readme = read_text(&root.join("README.md"));
    let common_mod = read_text(&root.join("crates/dfa-secret-scrub/tests/common/mod.rs"));
    let validator_vectors =
        read_text(&root.join("crates/dfa-secret-scrub/tests/validator_vectors.rs"));
    let redos_test = read_text(&root.join("crates/dfa-secret-scrub/tests/redos_linear_bound.rs"));

    assert!(
        !readme.contains("Zero literal credential strings are committed"),
        "README.md must not claim zero literal credential strings are committed anywhere"
    );
    assert!(
        !readme.contains("on every commit"),
        "README.md must not claim automated per-commit CI scanning"
    );
    assert!(
        readme.contains("CI output collectors"),
        "README.md must preserve the end-user CI output collectors use case"
    );
    assert!(
        readme.contains("synthesized in RAM at runtime"),
        "README.md must document runtime RAM fixture synthesis"
    );
    assert!(
        readme.contains("./scripts/verify.sh")
            && readme.contains("gitleaks dir --redact")
            && readme.contains("gitleaks git --redact"),
        "README.md must document local verification and gitleaks --redact commands"
    );
    assert!(
        readme.contains("\"private\": true")
            && readme.contains(
                "cargo build -p dfa-secret-scrub-wasm --target wasm32-unknown-unknown --locked --release"
            ),
        "README.md must document the source-built private WASM package build prerequisite"
    );

    assert!(
        !common_mod.contains("Zero literal credential strings are committed"),
        "tests/common/mod.rs must use accurate runtime-synthesis wording"
    );
    assert!(
        !validator_vectors.contains("Zero literal credential strings are committed"),
        "tests/validator_vectors.rs must use accurate runtime-synthesis wording"
    );
    assert!(
        !redos_test.contains("CI-safe"),
        "tests/redos_linear_bound.rs must not reference hosted CI"
    );
}

#[test]
fn readme_proptest_claims_match_chunk_split_proptest_source() {
    let root = workspace_root();
    let readme = read_text(&root.join("README.md"));
    let proptest_src =
        read_text(&root.join("crates/dfa-secret-scrub/tests/chunk_split_proptest.rs"));
    let proptest_body = extract_proptest_blocks(&proptest_src);

    assert!(
        !proptest_body.is_empty(),
        "chunk_split_proptest.rs must define at least one proptest! block"
    );

    let proptest_line = readme
        .lines()
        .find(|line| line.contains("`proptest`"))
        .expect("README.md must describe proptest coverage");

    let proptest_has_65536 = proptest_body.contains("65_536") || proptest_body.contains("65536");
    let proptest_has_prefix_bleed = proptest_body.contains("writer_ref()")
        && proptest_body.to_ascii_lowercase().contains("prefix bleed");

    if let Some(after_proptest) = proptest_line.split("`proptest`").nth(1) {
        if after_proptest.contains("65,536") || after_proptest.contains("65536") {
            assert!(
                proptest_has_65536,
                "README.md attributes 65,536-byte split coverage to proptest, but proptest! does not generate 65,536-byte splits"
            );
        }
        if after_proptest.to_ascii_lowercase().contains("prefix bleed")
            || after_proptest.to_ascii_lowercase().contains("prefix-bleed")
        {
            assert!(
                proptest_has_prefix_bleed,
                "README.md attributes zero-prefix-bleed coverage to proptest, but proptest! has no writer_ref() prefix-bleed assertion"
            );
        }
    }

    let doc_header: String = proptest_src
        .lines()
        .take_while(|line| line.starts_with("//!"))
        .collect::<Vec<_>>()
        .join("\n");
    if doc_header.to_ascii_lowercase().contains("property") {
        if doc_header.contains("65536") || doc_header.contains("65,536") {
            assert!(
                proptest_has_65536,
                "chunk_split_proptest.rs doc header claims 65,536-byte property tests, but proptest! lacks 65,536-byte splits"
            );
        }
        if doc_header.to_ascii_lowercase().contains("prefix-bleed")
            || doc_header.to_ascii_lowercase().contains("prefix bleed")
        {
            assert!(
                proptest_has_prefix_bleed,
                "chunk_split_proptest.rs doc header claims prefix-bleed property tests, but proptest! lacks a prefix-bleed property"
            );
        }
    }
}

#[test]
fn deny_toml_and_private_workspace_manifests_are_configured() {
    let root = workspace_root();
    let deny_path = root.join("deny.toml");
    assert!(
        deny_path.is_file(),
        "missing dependency policy file at {}",
        deny_path.display()
    );
    let deny_toml = read_text(&deny_path);
    assert!(
        deny_toml.contains("[licenses]")
            && deny_toml.contains("[bans]")
            && deny_toml.contains("[sources]"),
        "deny.toml must define [licenses], [bans], and [sources]"
    );

    for rel in [
        "crates/dfa-secret-scrub/Cargo.toml",
        "crates/dfa-secret-scrub-wasm/Cargo.toml",
    ] {
        let manifest = read_text(&root.join(rel));
        assert!(
            package_section_sets_publish_false(&manifest),
            "{rel}: [package] must set `publish = false`"
        );
    }
}

#[test]
fn svg_plates_have_no_external_fetches_or_unattributed_embedded_fonts() {
    let root = workspace_root();
    for rel in [
        "docs/assets/architecture-benchmark-light.svg",
        "docs/assets/architecture-benchmark-dark.svg",
    ] {
        let svg = read_text(&root.join(rel));
        let trimmed = svg.trim();
        assert!(trimmed.starts_with("<svg "), "{rel}: must start with <svg");
        assert!(trimmed.ends_with("</svg>"), "{rel}: must end with </svg>");
        assert_valid_xml_comments(&svg, rel);

        let lower = svg.to_ascii_lowercase();
        assert!(
            !lower.contains("<script"),
            "{rel}: must not contain <script>"
        );
        assert!(!lower.contains("<image"), "{rel}: must not contain <image>");
        assert_no_protocol_relative_or_css_imports(&lower, rel);

        let uris = collect_http_uris(&svg);
        assert!(!uris.is_empty(), "{rel}: expected SVG XML namespace URI");
        for uri in uris {
            assert_eq!(
                uri, "http://www.w3.org/2000/svg",
                "{rel}: unexpected external URI {uri}"
            );
        }

        let meta_start = svg
            .find("<metadata>")
            .unwrap_or_else(|| panic!("{rel}: missing <metadata> element"));
        let meta_end = svg
            .find("</metadata>")
            .unwrap_or_else(|| panic!("{rel}: missing </metadata> closing tag"));
        assert!(meta_start < meta_end, "{rel}: malformed <metadata> element");
        let metadata = &svg[meta_start..meta_end];

        let embeds_fonts = lower.contains("@font-face")
            || lower.contains("woff")
            || lower.contains("truetype")
            || lower.contains("opentype");
        if embeds_fonts {
            assert!(
                root.join("THIRD_PARTY_NOTICES.md").is_file(),
                "{rel}: embedded fonts require THIRD_PARTY_NOTICES.md"
            );
            assert!(
                metadata.contains("OFL"),
                "{rel}: embedded fonts require OFL notice inside <metadata>"
            );
        } else {
            assert!(
                metadata.contains("MIT"),
                "{rel}: standalone SVG <metadata> must state MIT license"
            );
        }

        assert!(
            svg.contains("REV 0.2.0"),
            "{rel}: title block must report REV 0.2.0"
        );
        assert!(
            svg.contains("128 KiB ladder: 188 us"),
            "{rel}: Panel 03 128 KiB leader callout must match measured v0.2.0 scaling ladder"
        );
        assert!(
            svg.contains("jwt_quotes_128k"),
            "{rel}: Panel 03 readout card must disambiguate jwt_quotes_128k"
        );
        assert!(
            !svg.contains("jwt_nearmiss     :"),
            "{rel}: Panel 03 readout card must not reuse ambiguous jwt_nearmiss label"
        );
    }
}

#[test]
fn public_repository_layout_matches_positive_allowlist() {
    let root = workspace_root();
    let force_archive_walk = std::env::var("DFA_SCRUB_CHECK_ARCHIVE_TREE").as_deref() == Ok("1");
    let has_git = root.join(".git").symlink_metadata().is_ok();

    let allowed_top_tracked: BTreeSet<&str> = [
        "Cargo.toml",
        "Cargo.lock",
        "LICENSE",
        "README.md",
        "deny.toml",
        "crates",
        "docs",
        "packages",
        "scripts",
        ".gitignore",
    ]
    .into_iter()
    .collect();
    let allowed_docs: BTreeSet<&str> = ["assets"].into_iter().collect();

    if force_archive_walk {
        let mut allowed_top_fs = allowed_top_tracked;
        for extra in [".git", "target", ".toolchain", ".scratch", "node_modules"] {
            allowed_top_fs.insert(extra);
        }
        for entry in fs::read_dir(&root).expect("read workspace root") {
            let entry = entry.expect("dir entry");
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            assert!(
                allowed_top_fs.contains(name_str.as_ref()),
                "unexpected top-level archive entry {name_str:?}"
            );
        }
        let docs_dir = root.join("docs");
        if docs_dir.is_dir() {
            for entry in fs::read_dir(&docs_dir).expect("read docs/") {
                let entry = entry.expect("docs entry");
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                assert!(
                    allowed_docs.contains(name_str.as_ref()),
                    "unexpected docs/ archive entry {name_str:?}"
                );
            }
        }
    } else if has_git {
        let out = Command::new("git")
            .args(["-C", root.to_str().expect("utf8 root"), "ls-files", "-z"])
            .output()
            .expect("git ls-files");
        assert!(
            out.status.success(),
            "git ls-files failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        for raw_entry in out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
            let rel = std::str::from_utf8(raw_entry).expect("utf8 tracked path");
            let mut comps = rel.split('/');
            let top = comps.next().expect("top component");
            assert!(
                allowed_top_tracked.contains(top),
                "unexpected tracked top-level path {top:?} (from {rel:?})"
            );
            if top == "docs" {
                if let Some(sub) = comps.next() {
                    assert!(
                        allowed_docs.contains(sub),
                        "unexpected tracked docs/ entry {sub:?} (from {rel:?})"
                    );
                }
            }
        }
    } else {
        // Unpacked source archive without `.git` and without `DFA_SCRUB_CHECK_ARCHIVE_TREE=1`:
        // verify required core repository manifests and source directories exist without rejecting
        // local contributor notes or editor files.
        for req in [
            "Cargo.toml",
            "Cargo.lock",
            "LICENSE",
            "README.md",
            "deny.toml",
            "crates",
            "docs/assets",
            "packages",
            "scripts",
        ] {
            assert!(
                root.join(req).exists(),
                "missing required repository path {req:?} in archive root"
            );
        }
    }
}

#[test]
fn release_version_and_typescript_exports_stay_in_parity() {
    let root = workspace_root();
    let expected_version = "0.2.1";

    let root_toml = read_text(&root.join("Cargo.toml"));
    assert!(
        root_toml.contains(&format!("version = \"{expected_version}\"")),
        "Cargo.toml workspace version must be {expected_version}"
    );

    let wasm_toml = read_text(&root.join("crates/dfa-secret-scrub-wasm/Cargo.toml"));
    assert!(
        wasm_toml.contains(&format!("version = \"{expected_version}\"")),
        "crates/dfa-secret-scrub-wasm/Cargo.toml path dependency version must be {expected_version}"
    );

    let pkg_json = read_text(&root.join("packages/dfa-secret-scrub-wasm/package.json"));
    assert!(
        pkg_json.contains(&format!("\"version\": \"{expected_version}\"")),
        "packages/dfa-secret-scrub-wasm/package.json version must be {expected_version}"
    );

    let mjs = read_text(&root.join("packages/dfa-secret-scrub-wasm/src/index.mjs"));
    let dts = read_text(&root.join("packages/dfa-secret-scrub-wasm/src/index.d.ts"));
    for sym in [
        "compileRuleset",
        "createSecretScrubTransformStream",
        "scrubBytes",
    ] {
        assert!(mjs.contains(sym), "index.mjs missing export {sym}");
        assert!(
            dts.contains(&format!("export function {sym}")),
            "index.d.ts missing declaration for {sym}"
        );
    }

    let readme = read_text(&root.join("README.md"));
    assert!(
        readme.contains("5.13 GiB/s") && readme.contains("187.7 us") && readme.contains("363.4 us"),
        "README.md throughput and ReDoS tables must match measured v0.2.0 Criterion results"
    );
    assert!(
        readme.contains("## Release Notes (v0.2.1)")
            && readme.contains("LineQuoteState")
            && readme.contains("unclosed same-type quote")
            && readme.contains("bounded continuation probes"),
        "README.md must document v0.2.1 closing-quote hardening and its residual scope boundary"
    );
    assert!(
        readme.contains("DFA_SCRUB_CHECK_ARCHIVE_TREE=1")
            && readme.contains("DFA_SCRUB_BUDGET_US")
            && readme.contains("VERIFY_REQUIRE_SECURITY=1"),
        "README.md must document opt-in verification flags"
    );
}

#[test]
fn license_and_readme_copyright_lines_match() {
    let root = workspace_root();
    let license = read_text(&root.join("LICENSE"));
    let readme = read_text(&root.join("README.md"));

    let copyright_line = license
        .lines()
        .find(|line| line.starts_with("Copyright (c) "))
        .expect("LICENSE must contain a Copyright (c) line")
        .trim();

    let after_prefix = copyright_line
        .strip_prefix("Copyright (c) ")
        .expect("prefix");
    let mut parts = after_prefix.splitn(2, ' ');
    let year = parts.next().expect("year");
    let holder = parts.next().expect("copyright holder").trim();
    assert!(
        year.len() == 4 && year.bytes().all(|b| b.is_ascii_digit()),
        "unexpected copyright year in LICENSE: {year}"
    );
    assert!(
        !holder.is_empty(),
        "LICENSE copyright holder must not be empty"
    );

    let expected_readme_fragment = format!("{copyright_line}.");
    assert!(
        readme.contains(&expected_readme_fragment),
        "README.md must contain `{expected_readme_fragment}` matching LICENSE"
    );

    let expected_svg_credit = format!("· {holder}</text>");
    for rel in [
        "docs/assets/architecture-benchmark-light.svg",
        "docs/assets/architecture-benchmark-dark.svg",
    ] {
        let svg = read_text(&root.join(rel));
        assert!(
            svg.contains(&expected_svg_credit),
            "{rel}: title-block attribution must match LICENSE holder `{holder}`"
        );
    }
}
