import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const RULE_NAMES = [
  "GithubCrc32Token",
  "NpmCrc32Token",
  "AwsAccessKeyId",
  "StripeApiKey",
  "SlackApiToken",
  "PypiMacaroonToken",
  "JwtThreeSegment",
  "PaymentCardLuhn",
];

const FINDING_RECORD_BYTES = 24;
const MAX_MASK_BYTES = 1024;
const MAX_SLICE_BYTES = 256 * 1024;
const encoder = new TextEncoder();

let cachedExports = null;
const finalizer =
  typeof FinalizationRegistry === "function"
    ? new FinalizationRegistry(({ exports, handle }) => {
        if (handle !== 0) {
          exports.scrubber_free(handle);
        }
      })
    : null;

function resolveWasmPath() {
  if (process.env.DFA_SECRET_SCRUB_WASM_PATH) {
    const explicitPath = path.resolve(process.env.DFA_SECRET_SCRUB_WASM_PATH);
    if (!fs.existsSync(explicitPath)) {
      throw new Error(
        `DFA_SECRET_SCRUB_WASM_PATH does not exist: ${explicitPath}`,
      );
    }
    return explicitPath;
  }
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [];
  if (process.env.CARGO_TARGET_DIR) {
    const targetDir = path.resolve(process.env.CARGO_TARGET_DIR);
    candidates.push(
      path.join(
        targetDir,
        "wasm32-unknown-unknown",
        "release",
        "dfa_secret_scrub_wasm.wasm",
      ),
      path.join(
        targetDir,
        "wasm32-unknown-unknown",
        "debug",
        "dfa_secret_scrub_wasm.wasm",
      ),
    );
  }
  candidates.push(
    path.resolve(here, "../wasm/dfa_secret_scrub_wasm.wasm"),
    path.resolve(
      here,
      "../../../target/wasm32-unknown-unknown/release/dfa_secret_scrub_wasm.wasm",
    ),
    path.resolve(
      here,
      "../../../target/wasm32-unknown-unknown/debug/dfa_secret_scrub_wasm.wasm",
    ),
  );
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    "dfa_secret_scrub_wasm.wasm not found; run `cargo build -p dfa-secret-scrub-wasm --target wasm32-unknown-unknown --release`",
  );
}

function getWasmExports() {
  if (cachedExports !== null) {
    return cachedExports;
  }
  const wasmBytes = fs.readFileSync(resolveWasmPath());
  const mod = new WebAssembly.Module(wasmBytes);
  const instance = new WebAssembly.Instance(mod, {});
  cachedExports = instance.exports;
  return cachedExports;
}

function withGuestBytes(exports, bytes, fn) {
  if (bytes.byteLength === 0) {
    return fn(0, 0);
  }
  const ptr = exports.alloc(bytes.byteLength);
  if (ptr === 0) {
    throw new Error(`WASM alloc failed for ${bytes.byteLength} bytes`);
  }
  try {
    new Uint8Array(exports.memory.buffer, ptr, bytes.byteLength).set(bytes);
    return fn(ptr, bytes.byteLength);
  } finally {
    exports.dealloc(ptr, bytes.byteLength);
  }
}

function readSlotResult(exports, handle) {
  const outLen = exports.scrubber_out_len(handle);
  const outPtr = exports.scrubber_out_ptr(handle);
  const output =
    outLen > 0
      ? new Uint8Array(exports.memory.buffer, outPtr, outLen).slice()
      : new Uint8Array(0);

  const findLen = exports.scrubber_findings_len(handle);
  const findPtr = exports.scrubber_findings_ptr(handle);
  const findings = [];
  if (findLen > 0 && findLen % FINDING_RECORD_BYTES === 0) {
    const view = new DataView(exports.memory.buffer, findPtr, findLen);
    for (let off = 0; off < findLen; off += FINDING_RECORD_BYTES) {
      const ruleId = view.getUint8(off);
      const rule = RULE_NAMES[ruleId];
      if (rule === undefined) {
        throw new Error(`invalid WASM finding rule id: ${ruleId}`);
      }
      const checksumVerified = view.getUint8(off + 1) !== 0;
      const startOffset = view.getBigUint64(off + 8, true);
      const endOffset = view.getBigUint64(off + 16, true);
      findings.push({
        rule,
        startOffset,
        endOffset,
        checksumVerified,
      });
    }
  }
  return { output, findings };
}

function validateOptions(options) {
  const opts = options ?? {};
  const replacement = opts.replacement ?? "[REDACTED]";
  if (typeof replacement !== "string") {
    throw new TypeError("options.replacement must be a string");
  }
  const maskBytes = encoder.encode(replacement);
  if (maskBytes.byteLength > MAX_MASK_BYTES) {
    throw new RangeError(
      `options.replacement exceeds ${MAX_MASK_BYTES} UTF-8 bytes`,
    );
  }
  const onFinding = opts.onFinding;
  if (onFinding !== undefined && typeof onFinding !== "function") {
    throw new TypeError("options.onFinding must be a function");
  }
  return { maskBytes, onFinding };
}

export function createSecretScrubTransformStream(options) {
  const { maskBytes, onFinding } = validateOptions(options);
  const exports = getWasmExports();
  let handle = withGuestBytes(exports, maskBytes, (ptr, len) =>
    exports.scrubber_new(ptr, len),
  );
  if (handle === 0) {
    throw new Error("failed to allocate WASM scrubber handle");
  }

  const token = {};
  finalizer?.register(token, { exports, handle }, token);

  function release() {
    if (handle !== 0) {
      const h = handle;
      handle = 0;
      finalizer?.unregister(token);
      exports.scrubber_free(h);
    }
  }

  return new TransformStream({
    transform(chunk, controller) {
      if (!(chunk instanceof Uint8Array)) {
        release();
        throw new TypeError("expected Uint8Array chunk");
      }
      if (chunk.byteLength === 0) {
        return;
      }
      try {
        for (let off = 0; off < chunk.byteLength; off += MAX_SLICE_BYTES) {
          const slice = chunk.subarray(
            off,
            Math.min(off + MAX_SLICE_BYTES, chunk.byteLength),
          );
          const rc = withGuestBytes(exports, slice, (ptr, len) =>
            exports.scrubber_push(handle, ptr, len),
          );
          if (rc < 0) {
            throw new Error(`WASM scrubber_push failed (${rc})`);
          }
          const { output, findings } = readSlotResult(exports, handle);
          if (output.byteLength > 0) {
            controller.enqueue(output);
          }
          if (onFinding) {
            for (const f of findings) {
              onFinding(f);
            }
          }
        }
      } catch (err) {
        release();
        throw err;
      }
    },
    flush(controller) {
      try {
        if (handle === 0) {
          return;
        }
        const rc = exports.scrubber_finish(handle);
        if (rc < 0) {
          throw new Error(`WASM scrubber_finish failed (${rc})`);
        }
        const { output, findings } = readSlotResult(exports, handle);
        if (output.byteLength > 0) {
          controller.enqueue(output);
        }
        if (onFinding) {
          for (const f of findings) {
            onFinding(f);
          }
        }
      } finally {
        release();
      }
    },
    cancel() {
      release();
    },
  });
}

export function scrubBytes(input, options) {
  if (!(input instanceof Uint8Array)) {
    throw new TypeError("input must be a Uint8Array");
  }
  const { maskBytes, onFinding } = validateOptions(options);
  const exports = getWasmExports();
  const handle = withGuestBytes(exports, maskBytes, (ptr, len) =>
    exports.scrubber_new(ptr, len),
  );
  if (handle === 0) {
    throw new Error("failed to allocate WASM scrubber handle");
  }
  const parts = [];
  const allFindings = [];
  try {
    for (let off = 0; off < input.byteLength; off += MAX_SLICE_BYTES) {
      const slice = input.subarray(
        off,
        Math.min(off + MAX_SLICE_BYTES, input.byteLength),
      );
      const rc = withGuestBytes(exports, slice, (ptr, len) =>
        exports.scrubber_push(handle, ptr, len),
      );
      if (rc < 0) {
        throw new Error(`WASM scrubber_push failed (${rc})`);
      }
      const { output, findings } = readSlotResult(exports, handle);
      if (output.byteLength > 0) parts.push(output);
      allFindings.push(...findings);
    }
    const rc = exports.scrubber_finish(handle);
    if (rc < 0) {
      throw new Error(`WASM scrubber_finish failed (${rc})`);
    }
    const { output, findings } = readSlotResult(exports, handle);
    if (output.byteLength > 0) parts.push(output);
    allFindings.push(...findings);
  } finally {
    exports.scrubber_free(handle);
  }

  if (onFinding) {
    for (const f of allFindings) {
      onFinding(f);
    }
  }
  const total = parts.reduce((acc, p) => acc + p.byteLength, 0);
  const merged = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) {
    merged.set(p, pos);
    pos += p.byteLength;
  }
  return { output: merged, findings: allFindings };
}
