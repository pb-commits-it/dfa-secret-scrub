import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_RULE_NAMES = new Map([
  [0, "GithubCrc32Token"],
  [1, "NpmCrc32Token"],
  [2, "AwsAccessKeyId"],
  [3, "StripeApiKey"],
  [4, "SlackApiToken"],
  [5, "PypiMacaroonToken"],
  [6, "JwtThreeSegment"],
  [7, "PaymentCardLuhn"],
  [8, "ContextualField"],
]);

const FINDING_RECORD_BYTES = 24;
const METRICS_BYTES = 48;
const MAX_MASK_BYTES = 1024;
const MAX_SLICE_BYTES = 256 * 1024;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

let cachedExports = null;

const scrubberFinalizer =
  typeof FinalizationRegistry === "function"
    ? new FinalizationRegistry(({ exports, handle, transientEngine }) => {
        if (handle !== 0) {
          exports.scrubber_free(handle);
        }
        if (transientEngine !== 0) {
          exports.engine_free(transientEngine);
        }
      })
    : null;

const rulesetFinalizer =
  typeof FinalizationRegistry === "function"
    ? new FinalizationRegistry(({ exports, handle }) => {
        if (handle !== 0) {
          exports.engine_free(handle);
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

function readLastError(exports) {
  const len = exports.last_error_len();
  if (len === 0) {
    return "unknown WASM error";
  }
  const ptr = exports.last_error_ptr();
  return decoder.decode(new Uint8Array(exports.memory.buffer, ptr, len));
}

function readRuleNamesMap(exports, engineHandle) {
  const len = exports.engine_rule_names_len(engineHandle);
  if (len === 0) {
    return DEFAULT_RULE_NAMES;
  }
  const ptr = exports.engine_rule_names_ptr(engineHandle);
  const text = decoder.decode(new Uint8Array(exports.memory.buffer, ptr, len));
  const map = new Map();
  for (const line of text.split("\n")) {
    if (!line) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const id = Number.parseInt(line.slice(0, eq), 10);
    map.set(id, line.slice(eq + 1));
  }
  return map;
}

function readMetrics(exports, handle) {
  const len = exports.scrubber_metrics_len(handle);
  if (len !== METRICS_BYTES) {
    return {
      bytesScanned: 0n,
      findingsCount: 0n,
      bytesRedacted: 0n,
      prefilterHits: 0n,
      dfaTransitions: 0n,
      peakHoldbackBytes: 0n,
    };
  }
  const ptr = exports.scrubber_metrics_ptr(handle);
  const view = new DataView(exports.memory.buffer, ptr, METRICS_BYTES);
  return {
    bytesScanned: view.getBigUint64(0, true),
    findingsCount: view.getBigUint64(8, true),
    bytesRedacted: view.getBigUint64(16, true),
    prefilterHits: view.getBigUint64(24, true),
    dfaTransitions: view.getBigUint64(32, true),
    peakHoldbackBytes: view.getBigUint64(40, true),
  };
}

function readSlotResult(exports, handle, ruleNames) {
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
      const rule = ruleNames.get(ruleId) ?? DEFAULT_RULE_NAMES.get(ruleId);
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
  const metrics = readMetrics(exports, handle);
  return { output, findings, metrics };
}

const RULESET_STATE = Symbol("CompiledRulesetState");

class CompiledRulesetHandle {
  constructor(exports, handle, ruleNames) {
    this[RULESET_STATE] = { exports, handle, ruleNames, disposed: false };
    this._token = {};
    rulesetFinalizer?.register(this._token, { exports, handle }, this._token);
  }

  get disposed() {
    return this[RULESET_STATE].disposed;
  }

  dispose() {
    const st = this[RULESET_STATE];
    if (!st.disposed && st.handle !== 0) {
      const h = st.handle;
      st.handle = 0;
      st.disposed = true;
      rulesetFinalizer?.unregister(this._token);
      st.exports.engine_free(h);
    }
  }

  [Symbol.dispose]() {
    this.dispose();
  }
}

function buildEngineConfigJson(options) {
  const opts = options ?? {};
  const payload = {};
  if (opts.includeDefaults !== undefined) {
    if (typeof opts.includeDefaults !== "boolean") {
      throw new TypeError("options.includeDefaults must be a boolean");
    }
    payload.includeDefaults = opts.includeDefaults;
  }
  if (opts.customRules !== undefined) {
    if (!Array.isArray(opts.customRules)) {
      throw new TypeError("options.customRules must be an array");
    }
    payload.customRules = opts.customRules;
  }
  if (opts.contextual !== undefined) {
    if (
      typeof opts.contextual !== "boolean" &&
      (typeof opts.contextual !== "object" || opts.contextual === null)
    ) {
      throw new TypeError(
        "options.contextual must be a boolean or ContextConfig object",
      );
    }
    payload.contextual = opts.contextual;
  }
  return encoder.encode(JSON.stringify(payload));
}

export function compileRuleset(options) {
  const exports = getWasmExports();
  const cfgBytes = buildEngineConfigJson(options);
  const handle = withGuestBytes(exports, cfgBytes, (ptr, len) =>
    exports.engine_compile(ptr, len),
  );
  if (handle === 0) {
    throw new Error(`compileRuleset failed: ${readLastError(exports)}`);
  }
  const ruleNames = readRuleNamesMap(exports, handle);
  return new CompiledRulesetHandle(exports, handle, ruleNames);
}

function validateAndPrepareOptions(options) {
  const opts = options ?? {};
  const onFinding = opts.onFinding;
  if (onFinding !== undefined && typeof onFinding !== "function") {
    throw new TypeError("options.onFinding must be a function");
  }
  const onMetrics = opts.onMetrics;
  if (onMetrics !== undefined && typeof onMetrics !== "function") {
    throw new TypeError("options.onMetrics must be a function");
  }

  if (
    opts.ruleset !== undefined &&
    (opts.customRules !== undefined ||
      opts.contextual !== undefined ||
      opts.includeDefaults !== undefined)
  ) {
    throw new TypeError(
      "pass either options.ruleset or inline customRules/contextual/includeDefaults, not both",
    );
  }

  let redaction = opts.redaction;
  if (redaction === undefined) {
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
    redaction = { mode: "static", replacement };
  } else {
    if (typeof redaction !== "object" || redaction === null) {
      throw new TypeError("options.redaction must be an object");
    }
    if (redaction.mode === "sha256") {
      throw new Error(
        'unkeyed "sha256" redaction mode is disallowed; use mode "hmac-sha256" with a Uint8Array key',
      );
    }
    if (redaction.mode === "static") {
      const replacement = redaction.replacement ?? "[REDACTED]";
      if (typeof replacement !== "string") {
        throw new TypeError("options.redaction.replacement must be a string");
      }
      if (encoder.encode(replacement).byteLength > MAX_MASK_BYTES) {
        throw new RangeError(
          `options.redaction.replacement exceeds ${MAX_MASK_BYTES} UTF-8 bytes`,
        );
      }
    } else if (redaction.mode === "rule") {
      // Valid rule-tagged mode.
    } else if (redaction.mode === "hmac-sha256") {
      if (!(redaction.key instanceof Uint8Array)) {
        throw new TypeError(
          'options.redaction.key must be a Uint8Array for mode "hmac-sha256"',
        );
      }
      if (redaction.key.byteLength < 16 || redaction.key.byteLength > 1024) {
        throw new RangeError(
          "options.redaction.key length must be within 16..=1024 bytes",
        );
      }
      if (redaction.hexChars !== undefined) {
        if (
          !Number.isInteger(redaction.hexChars) ||
          redaction.hexChars < 16 ||
          redaction.hexChars > 64
        ) {
          throw new RangeError(
            "options.redaction.hexChars must be an integer in 16..=64",
          );
        }
      }
      if (
        redaction.prefix !== undefined &&
        typeof redaction.prefix !== "string"
      ) {
        throw new TypeError("options.redaction.prefix must be a string");
      }
    } else {
      throw new TypeError(
        `unsupported redaction mode: ${String(redaction.mode)}`,
      );
    }
  }

  return {
    opts,
    redaction,
    onFinding,
    onMetrics,
  };
}

function openScrubberSession(options) {
  const { opts, redaction, onFinding, onMetrics } =
    validateAndPrepareOptions(options);
  const exports = getWasmExports();

  let engineHandle = 0;
  let transientEngine = 0;
  let ruleNames = DEFAULT_RULE_NAMES;

  if (opts.ruleset !== undefined) {
    const st = opts.ruleset?.[RULESET_STATE];
    if (!st) {
      throw new TypeError("options.ruleset must be a CompiledRulesetHandle");
    }
    if (st.disposed || st.handle === 0) {
      throw new Error("options.ruleset has already been disposed");
    }
    engineHandle = st.handle;
    ruleNames = st.ruleNames;
  } else if (
    opts.customRules !== undefined ||
    opts.contextual !== undefined ||
    opts.includeDefaults !== undefined
  ) {
    const cfgBytes = buildEngineConfigJson(opts);
    transientEngine = withGuestBytes(exports, cfgBytes, (ptr, len) =>
      exports.engine_compile(ptr, len),
    );
    if (transientEngine === 0) {
      throw new Error(`engine_compile failed: ${readLastError(exports)}`);
    }
    engineHandle = transientEngine;
    ruleNames = readRuleNamesMap(exports, transientEngine);
  }

  let policyObj;
  let keyBytes = new Uint8Array(0);
  if (redaction.mode === "static") {
    policyObj = {
      mode: "static",
      replacement: redaction.replacement ?? "[REDACTED]",
    };
  } else if (redaction.mode === "rule") {
    policyObj = { mode: "rule" };
  } else {
    policyObj = {
      mode: "hmac-sha256",
      prefix: redaction.prefix ?? "REDACTED:hmac:",
      hexChars: redaction.hexChars ?? 16,
    };
    keyBytes = redaction.key;
  }
  const policyBytes = encoder.encode(JSON.stringify(policyObj));

  let handle = 0;
  try {
    handle = withGuestBytes(exports, policyBytes, (polPtr, polLen) =>
      withGuestBytes(exports, keyBytes, (keyPtr, keyLen) =>
        exports.scrubber_new_with_config(
          engineHandle,
          polPtr,
          polLen,
          keyPtr,
          keyLen,
        ),
      ),
    );
  } catch (err) {
    if (transientEngine !== 0) {
      exports.engine_free(transientEngine);
    }
    throw err;
  }

  if (handle === 0) {
    const errMsg = readLastError(exports);
    if (transientEngine !== 0) {
      exports.engine_free(transientEngine);
    }
    throw new Error(`failed to allocate WASM scrubber handle: ${errMsg}`);
  }

  return {
    exports,
    handle,
    transientEngine,
    ruleNames,
    onFinding,
    onMetrics,
  };
}

export function createSecretScrubTransformStream(options) {
  const session = openScrubberSession(options);
  const { exports, ruleNames, onFinding, onMetrics } = session;
  let handle = session.handle;
  let transientEngine = session.transientEngine;

  const token = {};
  scrubberFinalizer?.register(
    token,
    { exports, handle, transientEngine },
    token,
  );

  function release() {
    if (handle !== 0 || transientEngine !== 0) {
      const h = handle;
      const te = transientEngine;
      handle = 0;
      transientEngine = 0;
      scrubberFinalizer?.unregister(token);
      if (h !== 0) {
        exports.scrubber_free(h);
      }
      if (te !== 0) {
        exports.engine_free(te);
      }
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
          const { output, findings, metrics } = readSlotResult(
            exports,
            handle,
            ruleNames,
          );
          if (output.byteLength > 0) {
            controller.enqueue(output);
          }
          if (onFinding) {
            for (const f of findings) {
              onFinding(f);
            }
          }
          if (onMetrics) {
            onMetrics(metrics);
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
        const { output, findings, metrics } = readSlotResult(
          exports,
          handle,
          ruleNames,
        );
        if (output.byteLength > 0) {
          controller.enqueue(output);
        }
        if (onFinding) {
          for (const f of findings) {
            onFinding(f);
          }
        }
        if (onMetrics) {
          onMetrics(metrics);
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
  const { exports, handle, transientEngine, ruleNames, onFinding, onMetrics } =
    openScrubberSession(options);
  const parts = [];
  const allFindings = [];
  let lastMetrics = {
    bytesScanned: 0n,
    findingsCount: 0n,
    bytesRedacted: 0n,
    prefilterHits: 0n,
    dfaTransitions: 0n,
    peakHoldbackBytes: 0n,
  };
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
      const { output, findings, metrics } = readSlotResult(
        exports,
        handle,
        ruleNames,
      );
      if (output.byteLength > 0) parts.push(output);
      allFindings.push(...findings);
      lastMetrics = metrics;
    }
    const rc = exports.scrubber_finish(handle);
    if (rc < 0) {
      throw new Error(`WASM scrubber_finish failed (${rc})`);
    }
    const { output, findings, metrics } = readSlotResult(
      exports,
      handle,
      ruleNames,
    );
    if (output.byteLength > 0) parts.push(output);
    allFindings.push(...findings);
    lastMetrics = metrics;
  } finally {
    exports.scrubber_free(handle);
    if (transientEngine !== 0) {
      exports.engine_free(transientEngine);
    }
  }

  if (onFinding) {
    for (const f of allFindings) {
      onFinding(f);
    }
  }
  if (onMetrics) {
    onMetrics(lastMetrics);
  }
  const total = parts.reduce((acc, p) => acc + p.byteLength, 0);
  const merged = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) {
    merged.set(p, pos);
    pos += p.byteLength;
  }
  return { output: merged, findings: allFindings, metrics: lastMetrics };
}
