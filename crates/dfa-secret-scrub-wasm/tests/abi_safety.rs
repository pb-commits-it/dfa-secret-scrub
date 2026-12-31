//! Native ABI boundary safety tests for `dfa-secret-scrub-wasm`.

use std::sync::Mutex;

use dfa_secret_scrub_wasm::{
    alloc, dealloc, engine_compile, engine_free, engine_rule_names_len, engine_rule_names_ptr,
    last_error_len, last_error_ptr, scrubber_findings_len, scrubber_finish, scrubber_free,
    scrubber_metrics_len, scrubber_metrics_ptr, scrubber_new, scrubber_new_with_config,
    scrubber_out_len, scrubber_out_ptr, scrubber_push,
};

// All tests in this integration binary share the module's global WASM state singleton.
static TEST_LOCK: Mutex<()> = Mutex::new(());

fn write_guest(bytes: &[u8]) -> (*mut u8, usize) {
    if bytes.is_empty() {
        return (core::ptr::null_mut(), 0);
    }
    let ptr = alloc(bytes.len());
    assert!(!ptr.is_null(), "alloc({}) failed", bytes.len());
    // SAFETY: `alloc` returns a valid writable buffer of `bytes.len()` bytes; this test runs natively.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
    }
    (ptr, bytes.len())
}

fn read_bytes(ptr: *const u8, len: usize) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }
    assert!(!ptr.is_null());
    // SAFETY: Pointer and length come directly from a live handle/error buffer owned by WasmState.
    unsafe { core::slice::from_raw_parts(ptr, len).to_vec() }
}

fn read_last_error() -> String {
    let bytes = read_bytes(last_error_ptr(), last_error_len());
    String::from_utf8_lossy(&bytes).into_owned()
}

fn decode_metrics_48(bytes: &[u8]) -> [u64; 6] {
    assert_eq!(bytes.len(), 48);
    core::array::from_fn(|i| {
        u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().expect("8 bytes"))
    })
}

#[test]
fn rejects_invalid_allocs_forged_pointers_and_bad_handles() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    assert!(alloc(0).is_null());
    assert!(alloc(32 * 1024 * 1024).is_null());

    // Forged non-registered pointer must be rejected cleanly with 0 / negative error.
    let stack_byte = 42u8;
    assert_eq!(scrubber_new(&stack_byte as *const u8, 1), 0);
    assert_eq!(scrubber_new(core::ptr::null(), 1025), 0);
    assert_eq!(engine_compile(&stack_byte as *const u8, 1), 0);
    assert!(!read_last_error().is_empty());
    assert_eq!(
        scrubber_new_with_config(0, &stack_byte as *const u8, 1, core::ptr::null(), 0),
        0
    );
    assert_eq!(
        scrubber_new_with_config(0, core::ptr::null(), 0, &stack_byte as *const u8, 1),
        0
    );

    // Oversized engine config (> 64 KiB) rejected cleanly.
    let big = vec![b' '; 65_537];
    let (bp, bl) = write_guest(&big);
    assert_eq!(engine_compile(bp, bl), 0);
    assert!(read_last_error().contains("65536") || read_last_error().contains("exceeds"));
    dealloc(bp, bl);

    // Valid empty mask (len == 0) creates a valid handle.
    let h = scrubber_new(core::ptr::null(), 0);
    assert_ne!(h, 0);
    assert_eq!(scrubber_push(h, &stack_byte as *const u8, 1), -2);
    assert_eq!(scrubber_push(999_999, core::ptr::null(), 0), -1);

    // Finish twice rejects second finish and subsequent push.
    assert!(scrubber_finish(h) >= 0);
    assert_eq!(scrubber_finish(h), -3);
    assert_eq!(scrubber_push(h, core::ptr::null(), 0), -3);
    assert_eq!(scrubber_out_len(h), 0);
    assert_eq!(scrubber_findings_len(h), 0);
    scrubber_free(h);
    // Double free is a safe no-op.
    scrubber_free(h);

    // Wrong-length and double dealloc are safe no-ops.
    let p = alloc(16);
    assert!(!p.is_null());
    dealloc(p, 8);
    dealloc(p, 16);
    dealloc(p, 16);
}

#[test]
fn v02_engine_compile_dfa_explosion_hmac_validation_and_metrics() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // 1. DFA state explosion fails closed with handle 0 and diagnostic in last_error.
    let bad_cfg = br#"{"includeDefaults":false,"customRules":[{"name":"Explode","prefixes":["acme_"],"pattern":"acme_[ab]{1,200}a[ab]{25}","maxLen":300}]}"#;
    let (cp, cl) = write_guest(bad_cfg);
    assert_eq!(engine_compile(cp, cl), 0);
    let err = read_last_error();
    assert!(
        !err.is_empty(),
        "expected non-empty last_error on DFA explosion"
    );
    dealloc(cp, cl);

    // 2. Reject unkeyed "sha256" and short hexChars < 16.
    let probe_key: Vec<u8> = (0u8..32)
        .map(|i| i.wrapping_mul(11).wrapping_add(7))
        .collect();
    for bad_pol in [
        br#"{"mode":"sha256"}"#.as_slice(),
        br#"{"mode":"hmac-sha256","hexChars":8}"#,
        br#"{"mode":"hmac-sha256","hexChars":15}"#,
        br#"{"mode":"hmac-sha256","hexChars":65}"#,
    ] {
        let (pp, pl) = write_guest(bad_pol);
        let (kp, kl) = write_guest(&probe_key);
        assert_eq!(scrubber_new_with_config(0, pp, pl, kp, kl), 0);
        assert!(!read_last_error().is_empty());
        dealloc(pp, pl);
        dealloc(kp, kl);
    }

    // 3. Valid custom + contextual engine with keyed hmac-sha256 policy & 48-byte LE metrics.
    let cfg = br#"{"includeDefaults":true,"contextual":true,"customRules":[{"name":"AcmeTok","prefixes":["acme_tok_"],"pattern":"acme_tok_[A-Za-z0-9]{16,32}","maxLen":48}]}"#;
    let (cp, cl) = write_guest(cfg);
    let eh = engine_compile(cp, cl);
    dealloc(cp, cl);
    assert_ne!(eh, 0, "compile failed: {}", read_last_error());

    let names = String::from_utf8(read_bytes(
        engine_rule_names_ptr(eh),
        engine_rule_names_len(eh),
    ))
    .expect("utf8");
    assert!(names.contains("0=GithubCrc32Token\n"));
    assert!(names.contains("8=ContextualField\n"));
    assert!(names.contains("16=AcmeTok\n"));

    let pol = br#"{"mode":"hmac-sha256","prefix":"tag:","hexChars":20}"#;
    let (pp, pl) = write_guest(pol);
    let key_bytes: Vec<u8> = (0u8..32)
        .map(|i| i.wrapping_mul(19).wrapping_add(5))
        .collect();
    let (kp, kl) = write_guest(&key_bytes);
    let sh = scrubber_new_with_config(eh, pp, pl, kp, kl);
    dealloc(pp, pl);
    dealloc(kp, kl);
    assert_ne!(
        sh,
        0,
        "scrubber_new_with_config failed: {}",
        read_last_error()
    );

    // Freeing engine while scrubber is live must keep scrubber working safely,
    // and prevent new scrubbers from attaching to the freed engine handle.
    engine_free(eh);
    engine_free(eh); // safe double-free no-op
    assert_eq!(
        scrubber_new_with_config(eh, core::ptr::null(), 0, core::ptr::null(), 0),
        0
    );

    let synth_tok = format!(
        "acme_tok_{}",
        (0u8..20)
            .map(|i| (b'a' + (i % 26)) as char)
            .collect::<String>()
    );
    let msg = format!("tok={synth_tok} ");
    let (ip, il) = write_guest(msg.as_bytes());
    let rc = scrubber_push(sh, ip, il);
    dealloc(ip, il);
    assert!(rc >= 0, "push failed: {rc}");
    let out1 = read_bytes(scrubber_out_ptr(sh), scrubber_out_len(sh));
    let fin_rc = scrubber_finish(sh);
    assert!(fin_rc >= 0);
    let out2 = read_bytes(scrubber_out_ptr(sh), scrubber_out_len(sh));
    let full_out = [out1, out2].concat();
    let full_str = String::from_utf8(full_out).expect("utf8");
    assert!(full_str.starts_with("tok=[tag:"));
    assert!(full_str.ends_with("] "));
    assert_eq!(full_str.len(), "tok=[tag:".len() + 20 + "] ".len());

    let metrics = decode_metrics_48(&read_bytes(
        scrubber_metrics_ptr(sh),
        scrubber_metrics_len(sh),
    ));
    assert_eq!(metrics[0], msg.len() as u64); // bytes_scanned
    assert_eq!(metrics[1], 1); // findings_count
    assert_eq!(metrics[2], synth_tok.len() as u64); // bytes_redacted
    assert!(metrics[3] >= 1); // prefilter_hits
    assert!(metrics[4] > 0); // dfa_transitions
    assert!(metrics[5] <= 2048); // peak_holdback_bytes

    scrubber_free(sh);
}

#[test]
fn engine_dfa_budget_held_until_last_scrubber_freed_and_reclaimed_afterward() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // 1. MAX_ENGINES = 64 limit with tiny custom-only engines.
    let tiny_cfg = br#"{"includeDefaults":false,"customRules":[{"name":"Tiny","prefixes":["tny_"],"pattern":"tny_[a-z]{4}","maxLen":12}]}"#;
    let (tp, tl) = write_guest(tiny_cfg);
    let mut tiny_engines = Vec::new();
    for _ in 0..64 {
        let eh = engine_compile(tp, tl);
        assert_ne!(
            eh,
            0,
            "expected up to 64 tiny engines: {}",
            read_last_error()
        );
        tiny_engines.push(eh);
    }
    assert_eq!(engine_compile(tp, tl), 0, "65th engine must be rejected");
    assert!(read_last_error().contains("64"));
    for eh in tiny_engines {
        engine_free(eh);
    }
    dealloc(tp, tl);

    // 2. Global 16 MiB DFA budget (MAX_TOTAL_ENGINE_DFA_BYTES) + live-scrubber retention:
    //    Compile engines with ~400 KiB+ total DFA memory (multiple custom rules per engine),
    //    attach a live scrubber, immediately call engine_free(), and verify the 16 MiB budget
    //    is hit strictly before 64 engines AND is NOT reclaimed until scrubber_free() runs.
    let mut custom_specs = Vec::new();
    // Linear chain with 40 distinct byte classes and 100+ states: deterministic O(n)
    // compile (< 1 ms per rule) with ~40-80 KiB dense DFA table per rule => 16 rules
    // exceed ~1 MiB per engine and hit the 16 MiB global budget in < 20 engines.
    let seg = "aAbBcCdDeEfFgGhHiIjJkKlLmMnNoOpPqQrRsStTuUvVwWxXyYzZ";
    let body = format!("{seg}{seg}");
    for i in 0..16 {
        custom_specs.push(format!(
            r#"{{"name":"B{i}","prefixes":["p{:02}_"],"pattern":"p{:02}_{body}[0-9]?","maxLen":120}}"#,
            i, i
        ));
    }
    let heavy_cfg = format!(
        r#"{{"includeDefaults":false,"customRules":[{}]}}"#,
        custom_specs.join(",")
    );
    let (cp, cl) = write_guest(heavy_cfg.as_bytes());

    let mut live_scrubbers = Vec::new();
    let mut budget_error = String::new();
    for _ in 0..64 {
        let eh = engine_compile(cp, cl);
        if eh == 0 {
            budget_error = read_last_error();
            break;
        }
        let sh = scrubber_new_with_config(eh, core::ptr::null(), 0, core::ptr::null(), 0);
        assert_ne!(sh, 0);
        // Immediately free engine while scrubber remains live!
        engine_free(eh);
        live_scrubbers.push(sh);
    }
    assert!(
        budget_error.contains("budget") || budget_error.contains("16777216"),
        "expected 16 MiB DFA budget error before 64 engines (got {budget_error:?} after {} engines)",
        live_scrubbers.len()
    );
    assert!(
        live_scrubbers.len() < 64,
        "must hit 16 MiB budget strictly before MAX_ENGINES=64"
    );

    // Releasing all live scrubbers MUST reclaim the held engine records & 16 MiB DFA budget.
    for sh in live_scrubbers {
        scrubber_free(sh);
    }

    // Compiling again now succeeds!
    let eh_after = engine_compile(cp, cl);
    dealloc(cp, cl);
    assert_ne!(
        eh_after,
        0,
        "engine_compile must succeed after freeing scrubbers: {}",
        read_last_error()
    );
    engine_free(eh_after);
}

#[test]
fn prefilter_heavy_engines_respect_global_16mib_dfa_budget() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let tail_alphabet: Vec<u8> = (b'b'..=b'v').chain(b'B'..=b'W').collect();
    let make_prefix = |rule_idx: usize, slot: usize, len: usize| -> String {
        let r0 = b'a' + (rule_idx / 16) as u8;
        let r1 = b'a' + (rule_idx % 16) as u8;
        let s0 = b'a' + slot as u8;
        let mut p = Vec::with_capacity(len);
        p.extend_from_slice(&[b'q', r0, r1, b'_', s0, b'_']);
        for k in 0..(len - 6) {
            let idx = (rule_idx * 17 + slot * 31 + k * 7 + k * k) % tail_alphabet.len();
            p.push(tail_alphabet[idx]);
        }
        String::from_utf8(p).expect("ascii prefix")
    };

    let build_cfg = |num_rules: usize, pfx_len: usize| -> String {
        let tail_len = pfx_len - 6;
        let mut specs = Vec::with_capacity(num_rules);
        for r in 0..num_rules {
            let r0 = (b'a' + (r / 16) as u8) as char;
            let r1 = (b'a' + (r % 16) as u8) as char;
            let pfxs: Vec<String> = (0..16)
                .map(|s| format!("\"{}\"", make_prefix(r, s, pfx_len)))
                .collect();
            specs.push(format!(
                r#"{{"name":"Pfx{r:02}","prefixes":[{}],"pattern":"q{r0}{r1}_[a-p]_[b-vB-W]{{{tail_len}}}[0-9]{{4}}","maxLen":{}}}"#,
                pfxs.join(","),
                pfx_len + 8
            ));
        }
        format!(
            r#"{{"includeDefaults":false,"customRules":[{}]}}"#,
            specs.join(",")
        )
    };

    // 1. Maximal 64 rules x 16 distinct 32-byte prefixes fails per-engine 4 MiB budget immediately.
    let max_cfg = build_cfg(64, 32);
    let (mp, ml) = write_guest(max_cfg.as_bytes());
    assert_eq!(
        engine_compile(mp, ml),
        0,
        "maximal prefilter config must exceed per-engine 4 MiB DFA budget"
    );
    let max_err = read_last_error();
    assert!(
        max_err.contains("budget") || max_err.contains("4194304"),
        "expected per-engine DFA budget error, got {max_err:?}"
    );
    dealloc(mp, ml);

    // 2. Sub-4 MiB prefilter-heavy config (~2-3 MiB AC DFA, tiny ~40 KiB rule DFAs) compiles once,
    //    then repeated engine_compile calls MUST hit the global 16 MiB cap well before 64 engines.
    let sub_cfg = build_cfg(24, 24);
    let (sp, sl) = write_guest(sub_cfg.as_bytes());
    let mut engines = Vec::new();
    let mut cap_err = String::new();
    for _ in 0..64 {
        let eh = engine_compile(sp, sl);
        if eh == 0 {
            cap_err = read_last_error();
            break;
        }
        engines.push(eh);
    }
    assert!(
        !engines.is_empty(),
        "first sub-4 MiB prefilter-heavy engine must compile (got {cap_err:?})"
    );
    assert!(
        engines.len() < 16,
        "prefilter-heavy engines must hit global 16 MiB cap strictly below 16 engines (compiled {})",
        engines.len()
    );
    assert!(
        cap_err.contains("16777216") || cap_err.contains("budget"),
        "expected global 16 MiB DFA budget error, got {cap_err:?}"
    );

    for eh in engines {
        engine_free(eh);
    }

    // Reclaimed budget allows compiling again cleanly.
    let eh_retry = engine_compile(sp, sl);
    dealloc(sp, sl);
    assert_ne!(
        eh_retry,
        0,
        "budget must be reclaimed after engine_free: {}",
        read_last_error()
    );
    engine_free(eh_retry);
}
