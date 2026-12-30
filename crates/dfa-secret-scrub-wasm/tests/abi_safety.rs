//! Native ABI boundary safety tests for `dfa-secret-scrub-wasm`.

use dfa_secret_scrub_wasm::{
    alloc, dealloc, scrubber_findings_len, scrubber_finish, scrubber_free, scrubber_new,
    scrubber_out_len, scrubber_push,
};

#[test]
fn rejects_invalid_allocs_forged_pointers_and_bad_handles() {
    assert!(alloc(0).is_null());
    assert!(alloc(32 * 1024 * 1024).is_null());

    // Forged non-registered pointer must be rejected cleanly with 0 / negative error.
    let stack_byte = 42u8;
    assert_eq!(scrubber_new(&stack_byte as *const u8, 1), 0);
    assert_eq!(scrubber_new(core::ptr::null(), 1025), 0);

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
