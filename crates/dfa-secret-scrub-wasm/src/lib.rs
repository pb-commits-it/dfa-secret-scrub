//! Zero-`unsafe`-block WebAssembly C-ABI wrapper around `dfa-secret-scrub`.
//!
//! Uses a validated guest allocation registry, opaque handle tables, and a
//! global `16 MiB` compiled-engine DFA memory budget held until the last
//! referencing scrubber is freed so forged pointers, out-of-bounds lengths,
//! wrong-length frees, budget bypasses, and use-after-free calls return
//! deterministic error codes instead of undefined behavior.
//! Only the `#[no_mangle]` symbol export attributes carry `#[allow(unsafe_code)]`.

#![deny(unsafe_code)]

use core::hint::black_box;
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use dfa_secret_scrub::{
    BoundaryMode, ContextConfig, CustomRuleSpec, Engine, EngineBuilder, Finding, RedactionPolicy,
    RuleKind, StreamMetrics, StreamScrubber,
};

const MAX_WASM_ALLOC: usize = 16 * 1024 * 1024;
const MAX_TOTAL_ALLOC_BYTES: usize = 64 * 1024 * 1024;
const MAX_PUSH_BYTES: usize = 1024 * 1024;
const MAX_MASK_BYTES: usize = 1024;
const MAX_HANDLES: usize = 1024;
const MAX_ENGINES: usize = 64;
const MAX_CONFIG_BYTES: usize = 65_536;
const MAX_POLICY_BYTES: usize = 4096;
const MAX_TOTAL_ENGINE_DFA_BYTES: usize = 16 * 1024 * 1024;

const ERR_INVALID_HANDLE: i32 = -1;
const ERR_INVALID_BUFFER: i32 = -2;
const ERR_ALREADY_FINISHED: i32 = -3;
const ERR_WRITE_FAILED: i32 = -4;
const ERR_LOCK_POISONED: i32 = -5;

static ENGINE: OnceLock<Engine> = OnceLock::new();
static DEFAULT_RULE_NAMES: OnceLock<Vec<u8>> = OnceLock::new();
static STATE: OnceLock<Mutex<WasmState>> = OnceLock::new();

fn default_engine() -> &'static Engine {
    ENGINE.get_or_init(Engine::default_ruleset)
}

fn default_rule_names() -> &'static [u8] {
    DEFAULT_RULE_NAMES
        .get_or_init(|| build_rule_names_table(default_engine(), 0))
        .as_slice()
}

fn state() -> &'static Mutex<WasmState> {
    STATE.get_or_init(|| Mutex::new(WasmState::default()))
}

#[inline]
fn zeroize(buf: &mut [u8]) {
    buf.fill(0);
    black_box(buf);
}

struct EngineRecord {
    engine: Engine,
    dfa_bytes: usize,
    live_scrubbers: usize,
    freed: bool,
    rule_names: Vec<u8>,
}

struct HandleSlot {
    scrubber: Option<StreamScrubber<'static, Vec<u8>>>,
    engine_id: u32,
    last_out: Vec<u8>,
    last_findings: Vec<u8>,
    last_metrics: [u8; 48],
}

#[derive(Default)]
struct WasmState {
    allocs: BTreeMap<usize, Vec<u8>>,
    total_alloc_bytes: usize,
    engines: BTreeMap<u32, EngineRecord>,
    next_engine_handle: u32,
    total_engine_dfa_bytes: usize,
    handles: BTreeMap<u32, HandleSlot>,
    next_handle: u32,
    last_error: Vec<u8>,
}

impl WasmState {
    fn set_error(&mut self, msg: impl AsRef<str>) {
        self.last_error.clear();
        self.last_error.extend_from_slice(msg.as_ref().as_bytes());
    }

    fn clear_error(&mut self) {
        self.last_error.clear();
    }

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

    fn alloc_engine_id(&mut self) -> Option<u32> {
        if self.engines.len() >= MAX_ENGINES {
            return None;
        }
        for _ in 0..=MAX_ENGINES {
            self.next_engine_handle = self.next_engine_handle.wrapping_add(1);
            if self.next_engine_handle == 0 {
                self.next_engine_handle = 1;
            }
            if !self.engines.contains_key(&self.next_engine_handle) {
                return Some(self.next_engine_handle);
            }
        }
        None
    }

    fn release_engine_scrubber_ref(&mut self, engine_id: u32) {
        if engine_id == 0 {
            return;
        }
        let mut reclaim_bytes = None;
        if let Some(rec) = self.engines.get_mut(&engine_id) {
            rec.live_scrubbers = rec.live_scrubbers.saturating_sub(1);
            if rec.freed && rec.live_scrubbers == 0 {
                reclaim_bytes = Some(rec.dfa_bytes);
            }
        }
        if let Some(bytes) = reclaim_bytes {
            self.engines.remove(&engine_id);
            self.total_engine_dfa_bytes = self.total_engine_dfa_bytes.saturating_sub(bytes);
        }
    }
}

fn build_rule_names_table(engine: &Engine, custom_count: usize) -> Vec<u8> {
    let mut out = String::new();
    let builtins = [
        RuleKind::GithubCrc32Token,
        RuleKind::NpmCrc32Token,
        RuleKind::AwsAccessKeyId,
        RuleKind::StripeApiKey,
        RuleKind::SlackApiToken,
        RuleKind::PypiMacaroonToken,
        RuleKind::JwtThreeSegment,
        RuleKind::PaymentCardLuhn,
        RuleKind::ContextualField,
    ];
    for kind in builtins {
        out.push_str(&format!("{}={}\n", kind.id(), kind.as_str()));
    }
    for idx in 0..custom_count {
        let kind = RuleKind::Custom(idx as u8);
        out.push_str(&format!("{}={}\n", kind.id(), engine.rule_name(kind)));
    }
    out.into_bytes()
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

fn encode_metrics(metrics: StreamMetrics) -> [u8; 48] {
    let mut out = [0u8; 48];
    let fields = [
        metrics.bytes_scanned,
        metrics.findings_count,
        metrics.bytes_redacted,
        metrics.prefilter_hits,
        metrics.dfa_transitions,
        metrics.peak_holdback_bytes as u64,
    ];
    for (i, val) in fields.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&val.to_le_bytes());
    }
    out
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

/// Performs best-effort zeroization and releases a tracked buffer previously
/// returned by [`alloc`]. Ignores unknown pointers or mismatched lengths safely.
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
            zeroize(&mut buf);
            st.total_alloc_bytes = st.total_alloc_bytes.saturating_sub(len);
        }
    }
}

/// Compiles a custom and/or contextual ruleset from bounded JSON configuration
/// (`<= 64 KiB`), enforcing `MAX_ENGINES = 64` and global `MAX_TOTAL_ENGINE_DFA_BYTES = 16 MiB`.
/// Returns an engine handle `> 0`, or `0` on error (diagnostic stored in `last_error`).
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn engine_compile(cfg_ptr: *const u8, cfg_len: usize) -> u32 {
    let Ok(mut st) = state().lock() else {
        return 0;
    };
    st.clear_error();
    if cfg_len > MAX_CONFIG_BYTES {
        st.set_error(format!(
            "engine config length {cfg_len} exceeds maximum {MAX_CONFIG_BYTES} bytes"
        ));
        return 0;
    }
    let raw_cfg = match st.read_guest_slice(cfg_ptr, cfg_len) {
        Some(slice) => slice.to_vec(),
        None => {
            st.set_error("invalid or untracked guest pointer for engine_compile");
            return 0;
        }
    };
    if st.engines.len() >= MAX_ENGINES {
        st.set_error(format!(
            "compiled engine limit ({MAX_ENGINES}) reached; free unused engines and scrubbers"
        ));
        return 0;
    }

    let parsed = match parse_engine_config_json(&raw_cfg) {
        Ok(cfg) => cfg,
        Err(msg) => {
            st.set_error(msg);
            return 0;
        }
    };
    let custom_count = parsed.custom_rules.len();
    let mut builder = if parsed.include_defaults {
        EngineBuilder::with_defaults()
    } else {
        EngineBuilder::empty()
    };
    for spec in parsed.custom_rules {
        builder = match builder.add_custom_rule(spec) {
            Ok(b) => b,
            Err(err) => {
                st.set_error(err.to_string());
                return 0;
            }
        };
    }
    if let Some(ctx) = parsed.contextual {
        builder = builder.with_context_config(ctx);
    }

    let engine = match builder.build() {
        Ok(e) => e,
        Err(err) => {
            st.set_error(err.to_string());
            return 0;
        }
    };

    let dfa_bytes = engine.dfa_memory_bytes();
    let Some(next_total) = st.total_engine_dfa_bytes.checked_add(dfa_bytes) else {
        st.set_error("compiled engine DFA memory overflow");
        return 0;
    };
    if next_total > MAX_TOTAL_ENGINE_DFA_BYTES {
        st.set_error(format!(
            "global compiled engine DFA budget exceeded ({next_total} > {MAX_TOTAL_ENGINE_DFA_BYTES} bytes)"
        ));
        return 0;
    }

    let Some(handle) = st.alloc_engine_id() else {
        st.set_error(format!("compiled engine limit ({MAX_ENGINES}) reached"));
        return 0;
    };
    let rule_names = build_rule_names_table(&engine, custom_count);
    st.total_engine_dfa_bytes = next_total;
    st.engines.insert(
        handle,
        EngineRecord {
            engine,
            dfa_bytes,
            live_scrubbers: 0,
            freed: false,
            rule_names,
        },
    );
    handle
}

/// Releases an engine handle previously returned by [`engine_compile`].
/// Safe no-op on unknown or already-freed handles. If active scrubbers still
/// reference this engine, marks it freed (blocking new scrubbers) and retains
/// its DFA memory budget until the last referencing scrubber is freed.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn engine_free(engine_handle: u32) {
    if engine_handle == 0 {
        return;
    }
    let Ok(mut st) = state().lock() else {
        return;
    };
    let mut reclaim_bytes = None;
    if let Some(rec) = st.engines.get_mut(&engine_handle) {
        rec.freed = true;
        if rec.live_scrubbers == 0 {
            reclaim_bytes = Some(rec.dfa_bytes);
        }
    }
    if let Some(bytes) = reclaim_bytes {
        st.engines.remove(&engine_handle);
        st.total_engine_dfa_bytes = st.total_engine_dfa_bytes.saturating_sub(bytes);
    }
}

/// Returns a pointer to the newline-delimited `id=name` rule table for
/// `engine_handle` (`0` = default ruleset).
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn engine_rule_names_ptr(engine_handle: u32) -> *const u8 {
    if engine_handle == 0 {
        return default_rule_names().as_ptr();
    }
    let Ok(st) = state().lock() else {
        return core::ptr::null();
    };
    st.engines
        .get(&engine_handle)
        .filter(|r| !r.freed)
        .map_or(core::ptr::null(), |r| r.rule_names.as_ptr())
}

/// Returns the byte length of the `id=name` rule table for `engine_handle`.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn engine_rule_names_len(engine_handle: u32) -> usize {
    if engine_handle == 0 {
        return default_rule_names().len();
    }
    let Ok(st) = state().lock() else {
        return 0;
    };
    st.engines
        .get(&engine_handle)
        .filter(|r| !r.freed)
        .map_or(0, |r| r.rule_names.len())
}

/// Creates a streaming scrubber using the replacement mask at `(mask_ptr, mask_len)`.
/// Returns an opaque handle `> 0`, or `0` on invalid mask or handle limit exhaustion.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn scrubber_new(mask_ptr: *const u8, mask_len: usize) -> u32 {
    if mask_len > MAX_MASK_BYTES {
        return 0;
    }
    let eng = default_engine();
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
            engine_id: 0,
            last_out: Vec::new(),
            last_findings: Vec::new(),
            last_metrics: [0u8; 48],
        },
    );
    handle
}

/// Creates a streaming scrubber bound to `engine_handle` (`0` = default engine)
/// with JSON redaction policy at `(policy_ptr, policy_len)` and separate guest
/// HMAC key buffer at `(key_ptr, key_len)` (used only when `mode == "hmac-sha256"`).
/// Returns an opaque scrubber handle `> 0`, or `0` on error (diagnostic in `last_error`).
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn scrubber_new_with_config(
    engine_handle: u32,
    policy_ptr: *const u8,
    policy_len: usize,
    key_ptr: *const u8,
    key_len: usize,
) -> u32 {
    let Ok(mut st) = state().lock() else {
        return 0;
    };
    st.clear_error();
    if policy_len > MAX_POLICY_BYTES {
        st.set_error(format!(
            "policy JSON length {policy_len} exceeds maximum {MAX_POLICY_BYTES} bytes"
        ));
        return 0;
    }
    if key_len > 1024 {
        st.set_error(format!(
            "HMAC key length {key_len} exceeds maximum 1024 bytes"
        ));
        return 0;
    }

    let raw_policy = match st.read_guest_slice(policy_ptr, policy_len) {
        Some(slice) => slice.to_vec(),
        None => {
            st.set_error("invalid or untracked policy pointer");
            return 0;
        }
    };
    let mut raw_key = match st.read_guest_slice(key_ptr, key_len) {
        Some(slice) => slice.to_vec(),
        None => {
            st.set_error("invalid or untracked key pointer");
            return 0;
        }
    };

    let policy = match parse_policy_json(&raw_policy, &mut raw_key) {
        Ok(p) => p,
        Err(msg) => {
            zeroize(&mut raw_key);
            st.set_error(msg);
            return 0;
        }
    };
    zeroize(&mut raw_key);

    let eng = if engine_handle == 0 {
        default_engine().clone()
    } else {
        match st.engines.get(&engine_handle) {
            Some(rec) if !rec.freed => rec.engine.clone(),
            _ => {
                st.set_error(format!("invalid or freed engine handle {engine_handle}"));
                return 0;
            }
        }
    };

    let Some(handle) = st.alloc_handle_id() else {
        st.set_error(format!("scrubber handle limit ({MAX_HANDLES}) reached"));
        return 0;
    };

    if engine_handle != 0 {
        if let Some(rec) = st.engines.get_mut(&engine_handle) {
            rec.live_scrubbers += 1;
        }
    }

    let scrubber = eng.owned_stream_scrubber(Vec::new(), policy);
    st.handles.insert(
        handle,
        HandleSlot {
            scrubber: Some(scrubber),
            engine_id: engine_handle,
            last_out: Vec::new(),
            last_findings: Vec::new(),
            last_metrics: [0u8; 48],
        },
    );
    handle
}

/// Pushes an input chunk (`<= 1 MiB`) into `handle`, populating its output,
/// finding, and 48-byte metrics buffers. Returns output byte count (`>= 0`) or
/// a negative error code.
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
        zeroize(&mut input);
        return ERR_INVALID_HANDLE;
    };
    let Some(scrubber) = slot.scrubber.as_mut() else {
        zeroize(&mut input);
        return ERR_ALREADY_FINISHED;
    };
    scrubber.writer_mut().clear();
    let write_res = scrubber.write_chunk(&input);
    zeroize(&mut input);
    if write_res.is_err() {
        return ERR_WRITE_FAILED;
    }
    let new_findings = scrubber.drain_findings();
    let metrics = scrubber.metrics();
    zeroize(&mut slot.last_out);
    slot.last_out.clear();
    slot.last_out.extend_from_slice(scrubber.writer_ref());
    zeroize(scrubber.writer_mut());
    scrubber.writer_mut().clear();
    encode_findings(&new_findings, &mut slot.last_findings);
    slot.last_metrics = encode_metrics(metrics);
    i32::try_from(slot.last_out.len()).unwrap_or(ERR_WRITE_FAILED)
}

/// Finalizes `handle`, flushing its holdback buffer into the slot's output,
/// finding, and final 48-byte metrics buffers. Returns final output byte count
/// (`>= 0`) or a negative error code.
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
    let Ok((out, detailed, final_metrics)) = scrubber.finish_detailed() else {
        return ERR_WRITE_FAILED;
    };
    let findings: Vec<Finding> = detailed.into_iter().map(|d| d.finding).collect();
    zeroize(&mut slot.last_out);
    slot.last_out = out;
    encode_findings(&findings, &mut slot.last_findings);
    slot.last_metrics = encode_metrics(final_metrics);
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

/// Returns a pointer to the 48-byte little-endian `StreamMetrics` snapshot for `handle`.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn scrubber_metrics_ptr(handle: u32) -> *const u8 {
    let Ok(st) = state().lock() else {
        return core::ptr::null();
    };
    st.handles
        .get(&handle)
        .map_or(core::ptr::null(), |s| s.last_metrics.as_ptr())
}

/// Returns `48` for a valid handle or `0` for an unknown handle.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn scrubber_metrics_len(handle: u32) -> usize {
    let Ok(st) = state().lock() else {
        return 0;
    };
    if st.handles.contains_key(&handle) {
        48
    } else {
        0
    }
}

/// Returns a pointer to the UTF-8 diagnostic message from the last failed
/// `engine_compile` or `scrubber_new_with_config` call.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn last_error_ptr() -> *const u8 {
    let Ok(st) = state().lock() else {
        return core::ptr::null();
    };
    st.last_error.as_ptr()
}

/// Returns the byte length of the last diagnostic message.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn last_error_len() -> usize {
    let Ok(st) = state().lock() else {
        return 0;
    };
    st.last_error.len()
}

/// Releases `handle`, performs best-effort zeroization on its retained buffers,
/// and reclaims any freed engine's DFA memory budget once its last scrubber drops.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn scrubber_free(handle: u32) {
    let Ok(mut st) = state().lock() else {
        return;
    };
    if let Some(mut slot) = st.handles.remove(&handle) {
        let eid = slot.engine_id;
        zeroize(&mut slot.last_out);
        zeroize(&mut slot.last_findings);
        zeroize(&mut slot.last_metrics);
        drop(slot.scrubber);
        st.release_engine_scrubber_ref(eid);
    }
}

// ============================================================================
// Pure-Rust bounded RFC 8259 JSON config parsers (zero external dependencies)
// ============================================================================

struct ParsedEngineConfig {
    include_defaults: bool,
    custom_rules: Vec<CustomRuleSpec>,
    contextual: Option<ContextConfig>,
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect(&mut self, expected: u8) -> Result<(), String> {
        if self.next_byte() == Some(expected) {
            Ok(())
        } else {
            Err(format!(
                "expected '{}' at byte offset {}",
                expected as char, self.pos
            ))
        }
    }

    fn parse_bool(&mut self) -> Result<bool, String> {
        if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") {
            self.pos += 4;
            Ok(true)
        } else if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(format!("expected boolean at byte offset {}", self.pos))
        }
    }

    fn parse_usize(&mut self) -> Result<usize, String> {
        let start = self.pos;
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(format!(
                    "expected non-negative integer at byte offset {}",
                    self.pos
                ));
            }
        }
        let s = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 integer".to_string())?;
        s.parse::<usize>()
            .map_err(|_| format!("integer out of range: {s}"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        while let Some(b) = self.next_byte() {
            match b {
                b'"' => {
                    return String::from_utf8(out)
                        .map_err(|_| "invalid UTF-8 in JSON string".to_string());
                }
                b'\\' => {
                    let esc = self
                        .next_byte()
                        .ok_or_else(|| "unterminated escape".to_string())?;
                    match esc {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0C),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let mut v: u16 = 0;
                            for _ in 0..4 {
                                let hb = self
                                    .next_byte()
                                    .ok_or_else(|| "truncated \\u escape".to_string())?;
                                let d = match hb {
                                    b'0'..=b'9' => u16::from(hb - b'0'),
                                    b'a'..=b'f' => u16::from(hb - b'a' + 10),
                                    b'A'..=b'F' => u16::from(hb - b'A' + 10),
                                    _ => return Err("invalid hex digit in \\u escape".to_string()),
                                };
                                v = (v << 4) | d;
                            }
                            let ch = char::from_u32(u32::from(v))
                                .ok_or_else(|| "unsupported surrogate \\u escape".to_string())?;
                            let mut tmp = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                        }
                        _ => return Err(format!("invalid escape \\{}", esc as char)),
                    }
                }
                0x00..=0x1F => return Err("unescaped control byte in JSON string".to_string()),
                other => out.push(other),
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_string_array(&mut self) -> Result<Vec<Vec<u8>>, String> {
        self.expect(b'[')?;
        self.skip_ws();
        let mut out = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(out);
        }
        loop {
            self.skip_ws();
            out.push(self.parse_string()?.into_bytes());
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b']') => break,
                _ => return Err("expected ',' or ']' in string array".to_string()),
            }
        }
        Ok(out)
    }

    fn parse_custom_rules(&mut self) -> Result<Vec<CustomRuleSpec>, String> {
        self.expect(b'[')?;
        self.skip_ws();
        let mut out = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(out);
        }
        loop {
            self.skip_ws();
            if out.len() >= 64 {
                return Err("customRules exceeds maximum of 64 rules".to_string());
            }
            out.push(self.parse_rule_spec()?);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b']') => break,
                _ => return Err("expected ',' or ']' in customRules".to_string()),
            }
        }
        Ok(out)
    }

    fn parse_rule_spec(&mut self) -> Result<CustomRuleSpec, String> {
        self.expect(b'{')?;
        self.skip_ws();
        let mut name = None;
        let mut prefixes = None;
        let mut pattern = None;
        let mut max_len = None;
        let mut boundary = BoundaryMode::Identifier;

        if self.peek() == Some(b'}') {
            return Err("empty custom rule object".to_string());
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect(b':')?;
            self.skip_ws();
            match key.as_str() {
                "name" => name = Some(self.parse_string()?),
                "prefixes" => prefixes = Some(self.parse_string_array()?),
                "pattern" => pattern = Some(self.parse_string()?),
                "maxLen" | "max_len" => max_len = Some(self.parse_usize()?),
                "boundary" => {
                    let raw = self.parse_string()?;
                    boundary = match raw.to_ascii_lowercase().as_str() {
                        "identifier" => BoundaryMode::Identifier,
                        "base64url" | "base64_url" => BoundaryMode::Base64Url,
                        "whitespace_or_punct" | "whitespaceorpunct" => {
                            BoundaryMode::WhitespaceOrPunct
                        }
                        "none" => BoundaryMode::None,
                        _ => return Err(format!("unknown boundary mode {raw:?}")),
                    };
                }
                other => return Err(format!("unknown custom rule field {other:?}")),
            }
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err("expected ',' or '}' in custom rule".to_string()),
            }
        }

        Ok(CustomRuleSpec {
            name: name.ok_or_else(|| "missing custom rule field \"name\"".to_string())?,
            prefixes: prefixes
                .ok_or_else(|| "missing custom rule field \"prefixes\"".to_string())?,
            pattern: pattern.ok_or_else(|| "missing custom rule field \"pattern\"".to_string())?,
            max_len: max_len.ok_or_else(|| "missing custom rule field \"maxLen\"".to_string())?,
            boundary,
        })
    }

    fn parse_context_config(&mut self) -> Result<Option<ContextConfig>, String> {
        match self.peek() {
            Some(b't' | b'f') => {
                if self.parse_bool()? {
                    Ok(Some(ContextConfig::default()))
                } else {
                    Ok(None)
                }
            }
            Some(b'{') => {
                self.pos += 1;
                self.skip_ws();
                let mut cfg = ContextConfig::default();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(Some(cfg));
                }
                loop {
                    self.skip_ws();
                    let key = self.parse_string()?;
                    self.skip_ws();
                    self.expect(b':')?;
                    self.skip_ws();
                    match key.as_str() {
                        "keys" => cfg.keys = self.parse_string_array()?,
                        "minValueLen" | "min_value_len" => {
                            cfg.min_value_len = self.parse_usize()?
                        }
                        "redactJson" | "redact_json" => cfg.redact_json = self.parse_bool()?,
                        "redactKv" | "redact_kv" => cfg.redact_kv = self.parse_bool()?,
                        "redactHeaders" | "redact_headers" => {
                            cfg.redact_headers = self.parse_bool()?
                        }
                        "redactQuery" | "redact_query" => cfg.redact_query = self.parse_bool()?,
                        other => return Err(format!("unknown contextual field {other:?}")),
                    }
                    self.skip_ws();
                    match self.next_byte() {
                        Some(b',') => continue,
                        Some(b'}') => break,
                        _ => return Err("expected ',' or '}' in contextual config".to_string()),
                    }
                }
                Ok(Some(cfg))
            }
            _ => Err("contextual must be a boolean or configuration object".to_string()),
        }
    }
}

fn parse_engine_config_json(input: &[u8]) -> Result<ParsedEngineConfig, String> {
    if input.is_empty() {
        return Ok(ParsedEngineConfig {
            include_defaults: true,
            custom_rules: Vec::new(),
            contextual: None,
        });
    }
    let mut p = JsonCursor::new(input);
    p.skip_ws();
    p.expect(b'{')?;
    p.skip_ws();

    let mut include_defaults = true;
    let mut custom_rules = Vec::new();
    let mut contextual = None;

    if p.peek() == Some(b'}') {
        p.pos += 1;
    } else {
        loop {
            p.skip_ws();
            let key = p.parse_string()?;
            p.skip_ws();
            p.expect(b':')?;
            p.skip_ws();
            match key.as_str() {
                "includeDefaults" | "include_defaults" => include_defaults = p.parse_bool()?,
                "customRules" | "custom_rules" => custom_rules = p.parse_custom_rules()?,
                "contextual" => contextual = p.parse_context_config()?,
                other => return Err(format!("unknown engine config field {other:?}")),
            }
            p.skip_ws();
            match p.next_byte() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err("expected ',' or '}' in engine config".to_string()),
            }
        }
    }
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("unexpected trailing bytes after engine config JSON".to_string());
    }
    Ok(ParsedEngineConfig {
        include_defaults,
        custom_rules,
        contextual,
    })
}

fn parse_policy_json(input: &[u8], key_bytes: &mut Vec<u8>) -> Result<RedactionPolicy, String> {
    if input.is_empty() {
        if !key_bytes.is_empty() {
            return Err("HMAC key buffer provided without hmac-sha256 policy".to_string());
        }
        return RedactionPolicy::static_mask(b"[REDACTED]".to_vec()).map_err(|e| e.to_string());
    }

    let mut p = JsonCursor::new(input);
    p.skip_ws();
    p.expect(b'{')?;
    p.skip_ws();

    let mut mode: Option<String> = None;
    let mut replacement: Option<String> = None;
    let mut prefix: Option<String> = None;
    let mut hex_chars: Option<usize> = None;

    if p.peek() == Some(b'}') {
        p.pos += 1;
    } else {
        loop {
            p.skip_ws();
            let key = p.parse_string()?;
            p.skip_ws();
            p.expect(b':')?;
            p.skip_ws();
            match key.as_str() {
                "mode" => mode = Some(p.parse_string()?),
                "replacement" => replacement = Some(p.parse_string()?),
                "prefix" => prefix = Some(p.parse_string()?),
                "hexChars" | "hex_chars" => hex_chars = Some(p.parse_usize()?),
                other => return Err(format!("unknown policy field {other:?}")),
            }
            p.skip_ws();
            match p.next_byte() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err("expected ',' or '}' in policy JSON".to_string()),
            }
        }
    }
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("unexpected trailing bytes after policy JSON".to_string());
    }

    match mode.as_deref().unwrap_or("static") {
        "static" => {
            if !key_bytes.is_empty() {
                return Err("key buffer is only valid with mode \"hmac-sha256\"".to_string());
            }
            let mask = replacement.unwrap_or_else(|| "[REDACTED]".to_string());
            RedactionPolicy::static_mask(mask.into_bytes()).map_err(|e| e.to_string())
        }
        "rule" => {
            if !key_bytes.is_empty() {
                return Err("key buffer is only valid with mode \"hmac-sha256\"".to_string());
            }
            Ok(RedactionPolicy::rule_tagged())
        }
        "hmac-sha256" => {
            let pfx = prefix.unwrap_or_else(|| "REDACTED:hmac:".to_string());
            let hc = hex_chars.unwrap_or(16);
            let moved_key = core::mem::take(key_bytes);
            RedactionPolicy::hmac_sha256_with_options(moved_key, pfx.into_bytes(), hc)
                .map_err(|e| e.to_string())
        }
        "sha256" => Err(
            "unkeyed \"sha256\" mode is disallowed (vulnerable to offline dictionary reversal); use \"hmac-sha256\""
                .to_string(),
        ),
        other => Err(format!(
            "unknown redaction mode {other:?}; expected \"static\", \"rule\", or \"hmac-sha256\""
        )),
    }
}
