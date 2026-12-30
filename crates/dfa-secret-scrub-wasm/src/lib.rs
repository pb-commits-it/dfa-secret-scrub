//! Zero-`unsafe`-block WebAssembly C-ABI wrapper around `dfa-secret-scrub`.
//!
//! Uses a validated guest allocation registry and opaque handle table so forged
//! pointers, out-of-bounds lengths, wrong-length frees, and use-after-free calls
//! return deterministic error codes instead of undefined behavior.
//! Only the `#[no_mangle]` symbol export attributes carry `#[allow(unsafe_code)]`.

#![deny(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use dfa_secret_scrub::{Engine, Finding, StreamScrubber};

const MAX_WASM_ALLOC: usize = 16 * 1024 * 1024;
const MAX_TOTAL_ALLOC_BYTES: usize = 64 * 1024 * 1024;
const MAX_PUSH_BYTES: usize = 1024 * 1024;
const MAX_MASK_BYTES: usize = 1024;
const MAX_HANDLES: usize = 1024;

const ERR_INVALID_HANDLE: i32 = -1;
const ERR_INVALID_BUFFER: i32 = -2;
const ERR_ALREADY_FINISHED: i32 = -3;
const ERR_WRITE_FAILED: i32 = -4;
const ERR_LOCK_POISONED: i32 = -5;

static ENGINE: OnceLock<Engine> = OnceLock::new();
static STATE: OnceLock<Mutex<WasmState>> = OnceLock::new();

fn engine() -> &'static Engine {
    ENGINE.get_or_init(Engine::default_ruleset)
}

fn state() -> &'static Mutex<WasmState> {
    STATE.get_or_init(|| Mutex::new(WasmState::default()))
}

struct HandleSlot {
    scrubber: Option<StreamScrubber<'static, Vec<u8>>>,
    last_out: Vec<u8>,
    last_findings: Vec<u8>,
}

#[derive(Default)]
struct WasmState {
    allocs: BTreeMap<usize, Vec<u8>>,
    total_alloc_bytes: usize,
    handles: BTreeMap<u32, HandleSlot>,
    next_handle: u32,
}

impl WasmState {
    fn read_guest_slice(&self, ptr: *const u8, len: usize) -> Option<&[u8]> {
        if len == 0 {
            return Some(&[]);
        }
        let addr = ptr as usize;
        let end = addr.checked_add(len)?;
        let (&base, buf) = self.allocs.range(..=addr).next_back()?;
        let base_end = base.checked_add(buf.len())?;
        if end > base_end {
            return None;
        }
        let offset = addr - base;
        Some(&buf[offset..offset + len])
    }

    fn alloc_handle_id(&mut self) -> Option<u32> {
        if self.handles.len() >= MAX_HANDLES {
            return None;
        }
        for _ in 0..=MAX_HANDLES {
            self.next_handle = self.next_handle.wrapping_add(1);
            if self.next_handle == 0 {
                self.next_handle = 1;
            }
            if !self.handles.contains_key(&self.next_handle) {
                return Some(self.next_handle);
            }
        }
        None
    }
}

fn encode_findings(findings: &[Finding], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(findings.len().saturating_mul(24));
    for f in findings {
        out.push(f.rule.id());
        out.push(u8::from(f.checksum_verified));
        out.extend_from_slice(&[0u8; 6]);
        out.extend_from_slice(&f.byte_range.start.to_le_bytes());
        out.extend_from_slice(&f.byte_range.end.to_le_bytes());
    }
}

/// Allocates a tracked linear-memory buffer of `len` bytes (`1..=16 MiB`), returning
/// null on invalid length or total allocation budget exhaustion.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_WASM_ALLOC {
        return core::ptr::null_mut();
    }
    let Ok(mut st) = state().lock() else {
        return core::ptr::null_mut();
    };
    let Some(new_total) = st.total_alloc_bytes.checked_add(len) else {
        return core::ptr::null_mut();
    };
    if new_total > MAX_TOTAL_ALLOC_BYTES {
        return core::ptr::null_mut();
    }
    let mut buf = vec![0u8; len];
    let ptr = buf.as_mut_ptr();
    st.total_alloc_bytes = new_total;
    st.allocs.insert(ptr as usize, buf);
    ptr
}

/// Zeroes and releases a tracked buffer previously returned by [`alloc`].
/// Ignores unknown pointers or mismatched lengths safely.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let Ok(mut st) = state().lock() else {
        return;
    };
    let addr = ptr as usize;
    if st.allocs.get(&addr).is_some_and(|b| b.len() == len) {
        if let Some(mut buf) = st.allocs.remove(&addr) {
            buf.fill(0);
            st.total_alloc_bytes = st.total_alloc_bytes.saturating_sub(len);
        }
    }
}

/// Creates a streaming scrubber using the replacement mask at `(mask_ptr, mask_len)`.
/// Returns an opaque handle `> 0`, or `0` on invalid mask or handle limit exhaustion.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn scrubber_new(mask_ptr: *const u8, mask_len: usize) -> u32 {
    if mask_len > MAX_MASK_BYTES {
        return 0;
    }
    let eng = engine();
    let Ok(mut st) = state().lock() else {
        return 0;
    };
    let mask = match st.read_guest_slice(mask_ptr, mask_len) {
        Some(slice) => slice.to_vec(),
        None => return 0,
    };
    let Some(handle) = st.alloc_handle_id() else {
        return 0;
    };
    let scrubber = eng.stream_scrubber_with_owned_mask(Vec::new(), mask);
    st.handles.insert(
        handle,
        HandleSlot {
            scrubber: Some(scrubber),
            last_out: Vec::new(),
            last_findings: Vec::new(),
        },
    );
    handle
}

/// Pushes an input chunk (`<= 1 MiB`) into `handle`, populating its output and
/// finding buffers. Returns output byte count (`>= 0`) or a negative error code.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn scrubber_push(handle: u32, in_ptr: *const u8, in_len: usize) -> i32 {
    if in_len > MAX_PUSH_BYTES {
        return ERR_INVALID_BUFFER;
    }
    let Ok(mut st) = state().lock() else {
        return ERR_LOCK_POISONED;
    };
    let mut input = match st.read_guest_slice(in_ptr, in_len) {
        Some(slice) => slice.to_vec(),
        None => return ERR_INVALID_BUFFER,
    };
    let Some(slot) = st.handles.get_mut(&handle) else {
        input.fill(0);
        return ERR_INVALID_HANDLE;
    };
    let Some(scrubber) = slot.scrubber.as_mut() else {
        input.fill(0);
        return ERR_ALREADY_FINISHED;
    };
    scrubber.writer_mut().clear();
    let write_res = scrubber.write_chunk(&input);
    input.fill(0);
    if write_res.is_err() {
        return ERR_WRITE_FAILED;
    }
    let new_findings = scrubber.drain_findings();
    slot.last_out.fill(0);
    slot.last_out.clear();
    slot.last_out.extend_from_slice(scrubber.writer_ref());
    scrubber.writer_mut().fill(0);
    scrubber.writer_mut().clear();
    encode_findings(&new_findings, &mut slot.last_findings);
    i32::try_from(slot.last_out.len()).unwrap_or(ERR_WRITE_FAILED)
}

/// Finalizes `handle`, flushing its holdback buffer into the slot's output and
/// finding buffers. Returns final output byte count (`>= 0`) or a negative error code.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn scrubber_finish(handle: u32) -> i32 {
    let Ok(mut st) = state().lock() else {
        return ERR_LOCK_POISONED;
    };
    let Some(slot) = st.handles.get_mut(&handle) else {
        return ERR_INVALID_HANDLE;
    };
    let Some(mut scrubber) = slot.scrubber.take() else {
        return ERR_ALREADY_FINISHED;
    };
    scrubber.writer_mut().clear();
    let Ok((out, findings)) = scrubber.finish() else {
        return ERR_WRITE_FAILED;
    };
    slot.last_out.fill(0);
    slot.last_out = out;
    encode_findings(&findings, &mut slot.last_findings);
    i32::try_from(slot.last_out.len()).unwrap_or(ERR_WRITE_FAILED)
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn scrubber_out_ptr(handle: u32) -> *const u8 {
    let Ok(st) = state().lock() else {
        return core::ptr::null();
    };
    st.handles
        .get(&handle)
        .map_or(core::ptr::null(), |s| s.last_out.as_ptr())
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn scrubber_out_len(handle: u32) -> usize {
    let Ok(st) = state().lock() else {
        return 0;
    };
    st.handles.get(&handle).map_or(0, |s| s.last_out.len())
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn scrubber_findings_ptr(handle: u32) -> *const u8 {
    let Ok(st) = state().lock() else {
        return core::ptr::null();
    };
    st.handles
        .get(&handle)
        .map_or(core::ptr::null(), |s| s.last_findings.as_ptr())
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn scrubber_findings_len(handle: u32) -> usize {
    let Ok(st) = state().lock() else {
        return 0;
    };
    st.handles.get(&handle).map_or(0, |s| s.last_findings.len())
}

/// Releases `handle` and zeroes its retained output buffers.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn scrubber_free(handle: u32) {
    let Ok(mut st) = state().lock() else {
        return;
    };
    if let Some(mut slot) = st.handles.remove(&handle) {
        slot.last_out.fill(0);
        slot.last_findings.fill(0);
    }
}
