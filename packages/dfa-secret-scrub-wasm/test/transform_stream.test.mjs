import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  compileRuleset,
  createSecretScrubTransformStream,
  scrubBytes,
} from "../src/index.mjs";

const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const enc = new TextEncoder();
const dec = new TextDecoder();

function crc32Ieee(bytes) {
  let crc = 0xffffffff;
  for (const b of bytes) {
    crc ^= b;
    for (let i = 0; i < 8; i++) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
  }
  return (~crc) >>> 0;
}

function base62U32Be6(v) {
  const out = new Array(6).fill("0");
  let n = v >>> 0;
  for (let i = 5; i >= 0; i--) {
    out[i] = BASE62[n % 62];
    n = Math.floor(n / 62);
  }
  return out.join("");
}

function b64url(bytes) {
  return Buffer.from(bytes)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function synthCrc32Token(prefixBytes, seed) {
  const prefix = String.fromCharCode(...prefixBytes);
  let body = "SYNTHETICFIXTURE";
  let x = (Math.imul(seed, 2654435761) + 17) >>> 0;
  while (body.length < 30) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    body += BASE62[(x >>> 16) % 62];
  }
  const crc = base62U32Be6(crc32Ieee(enc.encode(body)));
  return prefix + body + crc;
}

function flipLastChar(token) {
  const last = token.at(-1) === "0" ? "1" : "0";
  return token.slice(0, -1) + last;
}

function synthLuhnCard(iin, totalDigits, sep = "") {
  const digits = Array.from(iin, (c) => c.charCodeAt(0) - 48);
  let i = 1;
  while (digits.length + 1 < totalDigits) {
    digits.push((i * 3 + 2) % 10);
    i++;
  }
  let sum = 0;
  for (let idx = 0; idx < digits.length; idx++) {
    let val = digits[digits.length - 1 - idx];
    if (idx % 2 === 0) {
      val *= 2;
      if (val > 9) val -= 9;
    }
    sum += val;
  }
  digits.push((10 - (sum % 10)) % 10);
  const raw = digits.join("");
  if (sep && totalDigits === 16) {
    return `${raw.slice(0, 4)}${sep}${raw.slice(4, 8)}${sep}${raw.slice(8, 12)}${sep}${raw.slice(12, 16)}`;
  }
  return raw;
}

function synthJwt(headerObj, payloadObj) {
  const h = b64url(enc.encode(JSON.stringify(headerObj)));
  const p = b64url(enc.encode(JSON.stringify(payloadObj)));
  const sig = new Uint8Array(32).map((_, i) => (i * 29 + 7) & 0xff);
  return `${h}.${p}.${b64url(sig)}`;
}

async function pipeChunked(text, chunkSize, options) {
  const raw = enc.encode(text);
  const findings = [];
  const stream = createSecretScrubTransformStream({
    ...options,
    onFinding: (f) => {
      findings.push(f);
      options?.onFinding?.(f);
    },
  });

  const readable = new ReadableStream({
    start(controller) {
      for (let i = 0; i < raw.length; i += chunkSize) {
        controller.enqueue(raw.subarray(i, Math.min(i + chunkSize, raw.length)));
      }
      controller.close();
    },
  });

  const chunks = [];
  const reader = readable.pipeThrough(stream).getReader();
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
  }
  const total = chunks.reduce((acc, c) => acc + c.byteLength, 0);
  const merged = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    merged.set(c, off);
    off += c.byteLength;
  }
  return { text: dec.decode(merged), findings };
}

test("chunked SSE stream scrubs valid CRC32/JWT/Luhn tokens across 1-byte and 7-byte splits", async () => {
  const gh = synthCrc32Token([103, 104, 112, 95], 11);
  const ghDecoy = flipLastChar(gh);
  const card = synthLuhnCard("453914", 16, "-");
  const jwt = synthJwt({ alg: "HS256", typ: "JWT" }, { sub: "sse-user" });

  const sse =
    `event: log\ndata: {"tok":"${gh}","decoy":"${ghDecoy}"}\n\n` +
    `event: auth\ndata: {"jwt":"${jwt}","card":"${card}"}\n\n`;
  const expected =
    `event: log\ndata: {"tok":"[REDACTED]","decoy":"${ghDecoy}"}\n\n` +
    `event: auth\ndata: {"jwt":"[REDACTED]","card":"[REDACTED]"}\n\n`;

  for (const chunkSize of [1, 3, 7, 31, 512, 4096]) {
    const { text, findings } = await pipeChunked(sse, chunkSize);
    assert.equal(text, expected, `SSE mismatch at chunk size ${chunkSize}`);
    assert.equal(findings.length, 3);
    assert.equal(findings[0].rule, "GithubCrc32Token");
    assert.equal(findings[0].checksumVerified, true);
    assert.equal(typeof findings[0].startOffset, "bigint");
    assert.equal(typeof findings[0].endOffset, "bigint");
    assert.equal(findings[0].endOffset - findings[0].startOffset, 40n);
    assert.equal(findings[1].rule, "JwtThreeSegment");
    assert.equal(findings[2].rule, "PaymentCardLuhn");
  }
});

test("aborted JWT prefix containing embedded valid token never leaks across 1-byte chunks", async () => {
  const gh = synthCrc32Token([103, 104, 112, 95], 404);
  const hdr = b64url(enc.encode(JSON.stringify({ alg: "HS256" })));
  const payload = `pre:${hdr}.${gh}!:post`;
  const expected = `pre:${hdr}.[MASK]!:post`;

  const { text, findings } = await pipeChunked(payload, 1, { replacement: "[MASK]" });
  assert.equal(text, expected);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].rule, "GithubCrc32Token");
  assert.equal(findings[0].startOffset, BigInt(`pre:${hdr}.`.length));
  assert.equal(findings[0].endOffset, BigInt(`pre:${hdr}.`.length + gh.length));
});

test("scrubBytes helper and option validation enforce bounds cleanly", () => {
  const npm = synthCrc32Token([110, 112, 109, 95], 77);
  const res = scrubBytes(enc.encode(`k=${npm};`), { replacement: "***" });
  assert.equal(dec.decode(res.output), "k=***;");
  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0].rule, "NpmCrc32Token");

  assert.throws(
    () => createSecretScrubTransformStream({ replacement: "x".repeat(2048) }),
    RangeError,
  );
  assert.throws(
    () => createSecretScrubTransformStream({ onFinding: "not-a-fn" }),
    TypeError,
  );
});

test("large >300 KiB chunks, concurrent streams, and cancellation clean up handles", async () => {
  const gh = synthCrc32Token([103, 104, 112, 95], 909);
  const pad = " ".repeat(160_000);
  const large = `${pad}${gh}${pad}`;
  const expected = `${pad}[REDACTED]${pad}`;

  const [r1, r2] = await Promise.all([
    pipeChunked(large, 320_000),
    pipeChunked(large, 65_536),
  ]);
  assert.equal(r1.text, expected);
  assert.equal(r2.text, expected);
  assert.equal(r1.findings.length, 1);
  assert.equal(r2.findings.length, 1);
  assert.equal(r1.findings[0].startOffset, 160_000n);
  assert.equal(r2.findings[0].startOffset, 160_000n);

  // Cancel stream early to confirm cancel() releases WASM handle without hanging.
  const cancelled = createSecretScrubTransformStream();
  const writer = cancelled.writable.getWriter();
  const pendingWrite = writer.write(enc.encode("partial eyJ"));
  await cancelled.readable.cancel("client abort");
  await pendingWrite.catch(() => {});
  writer.releaseLock();
});

function findBuiltWasmArtifact() {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [];
  if (process.env.DFA_SECRET_SCRUB_WASM_PATH) {
    candidates.push(path.resolve(process.env.DFA_SECRET_SCRUB_WASM_PATH));
  }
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
  throw new Error("built dfa_secret_scrub_wasm.wasm artifact not found");
}

function runIsolatedScrub(moduleFilePath, envOverrides) {
  const env = { ...process.env };
  delete env.DFA_SECRET_SCRUB_WASM_PATH;
  delete env.CARGO_TARGET_DIR;
  for (const [k, v] of Object.entries(envOverrides)) {
    if (v === undefined) {
      delete env[k];
    } else {
      env[k] = v;
    }
  }
  const moduleUrl = pathToFileURL(moduleFilePath).href;
  const script = `
    import { scrubBytes } from ${JSON.stringify(moduleUrl)};
    const res = scrubBytes(new TextEncoder().encode("clean-probe"));
    process.stdout.write(new TextDecoder().decode(res.output));
  `;
  return spawnSync(process.execPath, ["--input-type=module", "-e", script], {
    env,
    encoding: "utf8",
  });
}

test("resolveWasmPath honors DFA_SECRET_SCRUB_WASM_PATH and CARGO_TARGET_DIR over repo target/", () => {
  const realWasm = findBuiltWasmArtifact();
  const srcDir = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    "../src",
  );
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "dss-wasm-prec-"));
  const corruptBytes = Buffer.from("corrupt-stale-wasm-binary");

  try {
    const pkgSrc = path.join(tmpRoot, "packages", "dfa-secret-scrub-wasm", "src");
    const pkgWasmDir = path.join(
      tmpRoot,
      "packages",
      "dfa-secret-scrub-wasm",
      "wasm",
    );
    const repoReleaseDir = path.join(
      tmpRoot,
      "target",
      "wasm32-unknown-unknown",
      "release",
    );
    const customReleaseTarget = path.join(tmpRoot, "custom-target-release");
    const customReleaseDir = path.join(
      customReleaseTarget,
      "wasm32-unknown-unknown",
      "release",
    );
    const customReleaseDebugDir = path.join(
      customReleaseTarget,
      "wasm32-unknown-unknown",
      "debug",
    );
    const customDebugTarget = path.join(tmpRoot, "custom-target-debug");
    const customDebugDir = path.join(
      customDebugTarget,
      "wasm32-unknown-unknown",
      "debug",
    );
    const corruptTarget = path.join(tmpRoot, "custom-target-corrupt");
    const corruptTargetDir = path.join(
      corruptTarget,
      "wasm32-unknown-unknown",
      "release",
    );

    for (const dir of [
      pkgSrc,
      pkgWasmDir,
      repoReleaseDir,
      customReleaseDir,
      customReleaseDebugDir,
      customDebugDir,
      corruptTargetDir,
    ]) {
      fs.mkdirSync(dir, { recursive: true });
    }

    fs.copyFileSync(path.join(srcDir, "index.mjs"), path.join(pkgSrc, "index.mjs"));
    fs.copyFileSync(
      path.join(srcDir, "stream.mjs"),
      path.join(pkgSrc, "stream.mjs"),
    );

    const tmpIndex = path.join(pkgSrc, "index.mjs");
    const pkgWasmFile = path.join(pkgWasmDir, "dfa_secret_scrub_wasm.wasm");
    const repoReleaseFile = path.join(
      repoReleaseDir,
      "dfa_secret_scrub_wasm.wasm",
    );
    const explicitFile = path.join(tmpRoot, "explicit.wasm");

    fs.writeFileSync(pkgWasmFile, corruptBytes);
    fs.writeFileSync(repoReleaseFile, corruptBytes);
    fs.writeFileSync(
      path.join(corruptTargetDir, "dfa_secret_scrub_wasm.wasm"),
      corruptBytes,
    );
    fs.writeFileSync(
      path.join(customReleaseDebugDir, "dfa_secret_scrub_wasm.wasm"),
      corruptBytes,
    );
    fs.copyFileSync(realWasm, explicitFile);
    fs.copyFileSync(
      realWasm,
      path.join(customReleaseDir, "dfa_secret_scrub_wasm.wasm"),
    );
    fs.copyFileSync(
      realWasm,
      path.join(customDebugDir, "dfa_secret_scrub_wasm.wasm"),
    );

    // 1. DFA_SECRET_SCRUB_WASM_PATH overrides ../wasm/, CARGO_TARGET_DIR, and ../../../target/.
    const rExplicit = runIsolatedScrub(tmpIndex, {
      DFA_SECRET_SCRUB_WASM_PATH: explicitFile,
      CARGO_TARGET_DIR: corruptTarget,
    });
    assert.equal(
      rExplicit.status,
      0,
      `DFA_SECRET_SCRUB_WASM_PATH should take highest precedence: ${rExplicit.stderr}`,
    );
    assert.equal(rExplicit.stdout, "clean-probe");

    // 2. CARGO_TARGET_DIR release overrides corrupt debug in the same target dir, ../wasm/, and ../../../target/.
    const rTargetRelease = runIsolatedScrub(tmpIndex, {
      CARGO_TARGET_DIR: customReleaseTarget,
    });
    assert.equal(
      rTargetRelease.status,
      0,
      `CARGO_TARGET_DIR release should take precedence over debug, ../wasm/, and repo target/: ${rTargetRelease.stderr}`,
    );
    assert.equal(rTargetRelease.stdout, "clean-probe");

    // 3. CARGO_TARGET_DIR debug fallback overrides ../wasm/ and ../../../target/.
    const rTargetDebug = runIsolatedScrub(tmpIndex, {
      CARGO_TARGET_DIR: customDebugTarget,
    });
    assert.equal(
      rTargetDebug.status,
      0,
      `CARGO_TARGET_DIR debug fallback should take precedence over ../wasm/ and repo target/: ${rTargetDebug.stderr}`,
    );
    assert.equal(rTargetDebug.stdout, "clean-probe");

    // 4. Explicit DFA_SECRET_SCRUB_WASM_PATH to missing file fails closed even when
    //    CARGO_TARGET_DIR, ../wasm/, and ../../../target/ all contain valid binaries.
    fs.copyFileSync(realWasm, pkgWasmFile);
    fs.copyFileSync(realWasm, repoReleaseFile);
    const rMissingExplicit = runIsolatedScrub(tmpIndex, {
      DFA_SECRET_SCRUB_WASM_PATH: path.join(tmpRoot, "does-not-exist.wasm"),
      CARGO_TARGET_DIR: customReleaseTarget,
    });
    assert.notEqual(
      rMissingExplicit.status,
      0,
      "missing explicit DFA_SECRET_SCRUB_WASM_PATH must fail closed",
    );
    assert.match(
      rMissingExplicit.stderr,
      /DFA_SECRET_SCRUB_WASM_PATH does not exist/,
      `expected explicit missing-path error, got: ${rMissingExplicit.stderr}`,
    );

    // 5. With env vars unset, ../wasm/ takes precedence over ../../../target/.
    fs.copyFileSync(realWasm, pkgWasmFile);
    fs.writeFileSync(repoReleaseFile, corruptBytes);
    const rPkgWasm = runIsolatedScrub(tmpIndex, {});
    assert.equal(
      rPkgWasm.status,
      0,
      `../wasm/ should take precedence over ../../../target/: ${rPkgWasm.stderr}`,
    );
    assert.equal(rPkgWasm.stdout, "clean-probe");

    // 6. With env vars unset and ../wasm/ absent, falls back to ../../../target/release/.
    fs.rmSync(pkgWasmFile);
    fs.copyFileSync(realWasm, repoReleaseFile);
    const rRepoTarget = runIsolatedScrub(tmpIndex, {});
    assert.equal(
      rRepoTarget.status,
      0,
      `../../../target/ release fallback should succeed when env vars and ../wasm/ are absent: ${rRepoTarget.stderr}`,
    );
    assert.equal(rRepoTarget.stdout, "clean-probe");
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

function synthPem28(label, sep) {
  const d = "-".repeat(5);
  const b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const lines = [`${d}BEGIN ${label}${d}`];
  for (let r = 0; r < 26; r++) {
    let row = "";
    for (let c = 0; c < 64; c++) {
      row += b64[(r * 31 + c * 17 + 9) % b64.length];
    }
    lines.push(row);
  }
  lines.push(`${d}END ${label}${d}`);
  return lines.join(sep);
}

test("v0.2 custom DFA rules, contextual JSON/Header/PEM, keyed hmac-sha256, and live StreamMetrics", async () => {
  const ruleset = compileRuleset({
    includeDefaults: true,
    contextual: true,
    customRules: [
      {
        name: "AcmeNodeTok",
        prefixes: ["acme_nd_"],
        pattern: "acme_nd_[A-Za-z0-9]{16,32}",
        maxLen: 48,
        boundary: "identifier",
      },
    ],
  });

  try {
    const key = new Uint8Array(32).map((_, i) => (i * 23 + 7) & 0xff);
    const pem = synthPem28(["RSA", "PRIVATE", "KEY"].join(" "), "\n");
    assert.ok(pem.length >= 1704);
    const customTok =
      "acme_nd_" +
      Array.from({ length: 20 }, (_, i) => BASE62[(i * 13 + 7) % BASE62.length]).join("");
    const secretVal = Array.from(
      { length: 16 },
      (_, i) => BASE62[(i * 19 + 3) % BASE62.length],
    ).join("");
    const sse =
      `data: {"password":"${secretVal}","tok":"${customTok}"}\n` +
      `Authorization: Basic ${secretVal}\n` +
      `private_key=${pem}\n` +
      `tail=ok\n`;

    const sliceRes = scrubBytes(enc.encode(sse), {
      ruleset,
      redaction: { mode: "hmac-sha256", key, prefix: "REDACTED:hmac:", hexChars: 20 },
    });
    const expectedText = dec.decode(sliceRes.output);
    assert.equal(sliceRes.findings.length, 4);
    assert.equal(sliceRes.findings[0].rule, "ContextualField");
    assert.equal(sliceRes.findings[1].rule, "AcmeNodeTok");
    assert.equal(sliceRes.findings[2].rule, "ContextualField");
    assert.equal(sliceRes.findings[3].rule, "ContextualField");
    assert.equal(sliceRes.metrics.bytesScanned, BigInt(enc.encode(sse).byteLength));
    assert.equal(sliceRes.metrics.findingsCount, 4n);
    assert.ok(sliceRes.metrics.peakHoldbackBytes <= 2048n);
    assert.ok(!expectedText.includes(secretVal));
    assert.ok(!expectedText.includes(customTok));
    assert.ok(!expectedText.includes(pem.slice(40, 80)));
    assert.ok(expectedText.endsWith("tail=ok\n"));

    for (const chunkSize of [1, 7]) {
      const seenMetrics = [];
      const { text, findings } = await pipeChunked(sse, chunkSize, {
        ruleset,
        redaction: { mode: "hmac-sha256", key, prefix: "REDACTED:hmac:", hexChars: 20 },
        onMetrics: (m) => seenMetrics.push(m),
      });
      assert.equal(text, expectedText, `chunk ${chunkSize} mismatch`);
      assert.deepEqual(findings, sliceRes.findings);
      assert.ok(seenMetrics.length >= 1);
      const last = seenMetrics.at(-1);
      assert.equal(last.bytesScanned, BigInt(enc.encode(sse).byteLength));
      assert.equal(last.findingsCount, 4n);
      assert.ok(last.peakHoldbackBytes <= 2048n);
    }

    // Rule-tagged redaction mode resolves custom rule names cleanly.
    const ruleRes = scrubBytes(enc.encode(`a=${customTok}`), {
      ruleset,
      redaction: { mode: "rule" },
    });
    assert.equal(dec.decode(ruleRes.output), "a=[REDACTED:AcmeNodeTok]");
  } finally {
    ruleset.dispose();
    ruleset.dispose(); // safe double-dispose
  }

  // Using a disposed ruleset throws cleanly.
  assert.throws(() => scrubBytes(enc.encode("ok"), { ruleset }), Error);
});

test("v0.2 rejects unkeyed sha256, short hexChars, and DFA explosion without poisoning WASM", () => {
  const key = new Uint8Array(32).fill(7);
  assert.throws(
    () =>
      createSecretScrubTransformStream({
        redaction: { mode: "sha256" },
      }),
    Error,
  );
  assert.throws(
    () =>
      createSecretScrubTransformStream({
        redaction: { mode: "hmac-sha256", key, hexChars: 8 },
      }),
    RangeError,
  );
  assert.throws(
    () =>
      compileRuleset({
        includeDefaults: false,
        customRules: [
          {
            name: "Boom",
            prefixes: ["acme_"],
            pattern: "acme_[ab]{1,200}a[ab]{25}",
            maxLen: 300,
          },
        ],
      }),
    Error,
  );

  // Subsequent normal scrub still succeeds cleanly (WASM not poisoned).
  const ok = scrubBytes(enc.encode("still-healthy"));
  assert.equal(dec.decode(ok.output), "still-healthy");
  assert.equal(ok.metrics.bytesScanned, 13n);
});

test("index.d.ts exports match index.mjs runtime exports", () => {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const dts = fs.readFileSync(path.resolve(here, "../src/index.d.ts"), "utf8");
  const mjs = fs.readFileSync(path.resolve(here, "../src/index.mjs"), "utf8");
  for (const sym of [
    "compileRuleset",
    "createSecretScrubTransformStream",
    "scrubBytes",
  ]) {
    assert.ok(mjs.includes(sym), `index.mjs missing export ${sym}`);
    assert.ok(
      dts.includes(`export function ${sym}`),
      `index.d.ts missing declaration for ${sym}`,
    );
  }
  assert.ok(dts.includes("StreamMetrics"));
  assert.ok(dts.includes("CompiledRulesetHandle"));
  assert.ok(dts.includes("ContextualField"));
  assert.ok(!dts.includes('"sha256"'));
});

test("v0.2.1 residual logfmt-glued and unterminated JSON-keyword contextual shapes redact across 1-byte WASM streams and all policies", async () => {
  const ruleset = compileRuleset({
    includeDefaults: true,
    contextual: true,
  });

  try {
    const pw = ["pass", "word"].join("");
    const pwTitle = ["Pass", "word"].join("");
    const ak = ["api", "_key"].join("");
    const sec = ["sec", "ret"].join("");
    const auth = "Authorization";
    const pad80 = " ".repeat(80);

    const secretA1 =
      "s" +
      Array.from({ length: 16 }, (_, i) => BASE62[(i * 17 + 5) % BASE62.length]).join("");
    const secretA2 =
      "t" +
      Array.from({ length: 16 }, (_, i) => BASE62[(i * 23 + 11) % BASE62.length]).join("");
    const digitsB1 = Array.from({ length: 12 }, (_, i) => String((i * 7 + 2) % 10)).join("");
    const digitsB2 = Array.from({ length: 12 }, (_, i) => String((i * 9 + 4) % 10)).join("");

    const payload = [
      `msg="Enter ${pw}:" level=info user="alice"`,
      `${pw}=" ${secretA1} tag="v1"`,
      `${ak}:${pad80}" env=${secretA2} tag="v1" next=ok`,
      `{"msg":"${sec}=' ${secretA1} tag='v1'"}`,
      `{"${pwTitle}:": {"nested": 42}}`,
      `${pw}=",${digitsB1},true]`,
      `${ak}=":${digitsB2},true]`,
      `${sec}=":[true]`,
      `${auth}: Bearer ",${digitsB1},false]`,
      `["${pwTitle}:", [123, true]]`,
      "",
    ].join("\n");

    const key = new Uint8Array(32).map((_, i) => (i * 29 + 13) & 0xff);
    const policies = [
      { mode: "static", replacement: "[REDACTED]" },
      { mode: "rule" },
      { mode: "hmac-sha256", key, prefix: "REDACTED:hmac:", hexChars: 16 },
    ];

    for (const redaction of policies) {
      const sliceRes = scrubBytes(enc.encode(payload), { ruleset, redaction });
      const expectedText = dec.decode(sliceRes.output);

      assert.equal(sliceRes.findings.length, 7, `expected 7 findings for ${redaction.mode}`);
      assert.ok(sliceRes.metrics.peakHoldbackBytes <= 2048n);

      for (const secretNeedle of [secretA1, secretA2, digitsB1, digitsB2]) {
        assert.ok(
          !expectedText.includes(secretNeedle),
          `secret ${secretNeedle} leaked under policy ${redaction.mode}`,
        );
      }

      assert.ok(expectedText.includes('level=info user="alice"'));
      assert.ok(expectedText.includes('{"nested": 42}'));
      assert.ok(expectedText.includes("[123, true]"));

      for (const chunkSize of [1, 7]) {
        const seenMetrics = [];
        const { text, findings } = await pipeChunked(payload, chunkSize, {
          ruleset,
          redaction,
          onMetrics: (m) => seenMetrics.push(m),
        });
        assert.equal(
          text,
          expectedText,
          `WASM chunk ${chunkSize} mismatch under policy ${redaction.mode}`,
        );
        assert.deepEqual(findings, sliceRes.findings);
        assert.ok(seenMetrics.length >= 1);
        assert.ok(seenMetrics.at(-1).peakHoldbackBytes <= 2048n);
      }
    }
  } finally {
    ruleset.dispose();
  }
});

test("v0.2.1 monotonicity: open-quote JSON tails redacted by v0.2.0 stay redacted across WASM streams and all policies", async () => {
  const ruleset = compileRuleset({
    includeDefaults: true,
    contextual: true,
  });

  try {
    const pw = ["pass", "word"].join("");
    const pwTitle = ["Pass", "word"].join("");
    const ak = ["api", "_key"].join("");
    const sec = ["sec", "ret"].join("");

    const makeDigits = (offset) =>
      Array.from({ length: 12 }, (_, i) => String((i * 7 + offset) % 10)).join("");
    const d1 = makeDigits(1);
    const d2 = makeDigits(2);
    const d3 = makeDigits(3);
    const d4 = makeDigits(4);
    const d5 = makeDigits(5);
    const d6 = makeDigits(6);
    const d7 = makeDigits(7);

    const payload = [
      `err="truncated; ${pw}=",${d1},[]]`,
      `err="truncated; ${ak}=",${d2},{}]`,
      `err="truncated; ${sec}=",[[${d3},true]]]`,
      `err="truncated; ${pw}=",[true,${d4}]]`,
      `err='truncated; ${ak}=',[true,${d5}]]`,
      `err="truncated; ${sec}=",[null,${d6}]]`,
      `err="truncated; ${pw}=":[true],${d7},false]`,
      `["${pwTitle}:", [true, 123]]`,
      `["${pwTitle}:", [123, true]]`,
      `{"${pwTitle}:": true}`,
      `{"${pwTitle}:": {"nested": 42}}`,
      `{"${pwTitle}:": []}`,
      `msg="Enter ${pw}:" user="alice" role="admin"`,
      `msg="Enter ${pw}:" level=info user="alice"`,
      "",
    ].join("\n");

    const expectedStatic = [
      `err="truncated; ${pw}="[REDACTED]`,
      `err="truncated; ${ak}="[REDACTED]`,
      `err="truncated; ${sec}="[REDACTED]`,
      `err="truncated; ${pw}="[REDACTED]`,
      `err='truncated; ${ak}='[REDACTED]`,
      `err="truncated; ${sec}="[REDACTED]`,
      `err="truncated; ${pw}="[REDACTED]`,
      `["${pwTitle}:"[REDACTED]`,
      `["${pwTitle}:", [123, true]]`,
      `{"${pwTitle}:": true}`,
      `{"${pwTitle}:": {"nested": 42}}`,
      `{"${pwTitle}:": []}`,
      `msg="Enter ${pw}:" user="alice" role="admin"`,
      `msg="Enter ${pw}:" level=info user="alice"`,
      "",
    ].join("\n");

    const key = new Uint8Array(32).map((_, i) => (i * 31 + 17) & 0xff);
    const policies = [
      { mode: "static", replacement: "[REDACTED]" },
      { mode: "rule" },
      { mode: "hmac-sha256", key, prefix: "REDACTED:hmac:", hexChars: 16 },
    ];

    for (const redaction of policies) {
      const sliceRes = scrubBytes(enc.encode(payload), { ruleset, redaction });
      const expectedText = dec.decode(sliceRes.output);

      assert.equal(sliceRes.findings.length, 8, `expected 8 findings for ${redaction.mode}`);
      assert.ok(sliceRes.metrics.peakHoldbackBytes <= 2048n);
      if (redaction.mode === "static") {
        assert.equal(expectedText, expectedStatic);
      }

      for (const needle of [d1, d2, d3, d4, d5, d6, d7]) {
        assert.ok(
          !expectedText.includes(needle),
          `numeric payload ${needle} leaked under policy ${redaction.mode}`,
        );
      }

      assert.ok(expectedText.includes("[123, true]"));
      assert.ok(expectedText.includes('{"nested": 42}'));
      assert.ok(expectedText.includes('level=info user="alice"'));

      for (const chunkSize of [1, 7]) {
        const seenMetrics = [];
        const { text, findings } = await pipeChunked(payload, chunkSize, {
          ruleset,
          redaction,
          onMetrics: (m) => seenMetrics.push(m),
        });
        assert.equal(
          text,
          expectedText,
          `WASM chunk ${chunkSize} mismatch under policy ${redaction.mode}`,
        );
        assert.deepEqual(findings, sliceRes.findings);
        assert.ok(seenMetrics.length >= 1);
        assert.ok(seenMetrics.at(-1).peakHoldbackBytes <= 2048n);
      }
    }
  } finally {
    ruleset.dispose();
  }
});
