#!/usr/bin/env bash
set -euo pipefail

CALLER_PWD="$(pwd -P)"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"

export PATH="$ROOT/.toolchain/bin:$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
export RUSTUP_AUTO_INSTALL=0

normalize_path() {
  local raw="$1"
  local abs
  case "$raw" in
    /*) abs="$raw" ;;
    *) abs="$CALLER_PWD/$raw" ;;
  esac
  if command -v node >/dev/null 2>&1; then
    node -e '
      const fs = require("node:fs");
      const path = require("node:path");
      const target = path.resolve(process.argv[1]);
      const parts = [];
      let cur = target;
      while (!fs.existsSync(cur)) {
        const parent = path.dirname(cur);
        if (parent === cur) break;
        parts.unshift(path.basename(cur));
        cur = parent;
      }
      const base = fs.existsSync(cur) ? fs.realpathSync(cur) : cur;
      console.log(path.join(base, ...parts));
    ' "$abs"
  else
    printf '%s\n' "$abs"
  fi
}

if [ -n "${CARGO_TARGET_DIR:-}" ]; then
  CARGO_TARGET_DIR="$(normalize_path "$CARGO_TARGET_DIR")"
  export CARGO_TARGET_DIR
fi

cd "$ROOT"

if [ -e "$ROOT/.github" ] || [ -L "$ROOT/.github" ]; then
  echo "FAIL: .github/ directory is forbidden in this repository" >&2
  exit 1
fi

RESOLVED_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
case "$RESOLVED_TARGET_DIR" in
  "$ROOT")
    echo "FAIL: CARGO_TARGET_DIR must not equal the repository root ($ROOT)" >&2
    exit 1
    ;;
  "$ROOT/target"|"$ROOT/target/"*)
    ;;
  "$ROOT/"*)
    echo "FAIL: CARGO_TARGET_DIR ($RESOLVED_TARGET_DIR) is inside the repository outside $ROOT/target; move it outside $ROOT or use $ROOT/target" >&2
    exit 1
    ;;
esac

if command -v rustup >/dev/null 2>&1; then
  TOOLCHAINS="$(rustup toolchain list)"
else
  echo "FAIL: rustup is required for MSRV 1.85.0 verification" >&2
  exit 1
fi
FOUND_MSRV=0
while IFS= read -r tc_line; do
  case "$tc_line" in
    1.85.0*) FOUND_MSRV=1 ;;
  esac
done <<EOF_TC
$TOOLCHAINS
EOF_TC
if [ "$FOUND_MSRV" -ne 1 ]; then
  echo "FAIL: required MSRV toolchain 1.85.0 is not installed" >&2
  exit 1
fi
CARGO_CMD=(cargo +1.85.0)

echo "==> fmt (${CARGO_CMD[*]})"
"${CARGO_CMD[@]}" fmt --all -- --check

echo "==> clippy (${CARGO_CMD[*]})"
"${CARGO_CMD[@]}" clippy --workspace --all-targets --locked -- -D warnings

echo "==> test debug (${CARGO_CMD[*]})"
"${CARGO_CMD[@]}" test --workspace --locked

echo "==> test release (${CARGO_CMD[*]})"
"${CARGO_CMD[@]}" test --workspace --locked --release

echo "==> CLI neutral smoke (${CARGO_CMD[*]})"
"${CARGO_CMD[@]}" build --locked -p dfa-secret-scrub --bin dfa-secret-scrub --release
CLI_BIN="$RESOLVED_TARGET_DIR/release/dfa-secret-scrub"
if [ ! -x "$CLI_BIN" ]; then
  echo "FAIL: expected CLI binary not found at $CLI_BIN" >&2
  exit 1
fi
"$CLI_BIN" --version
printf 'hello world\n' | "$CLI_BIN" scan -

echo "==> wasm32-unknown-unknown build (${CARGO_CMD[*]})"
"${CARGO_CMD[@]}" build -p dfa-secret-scrub-wasm --target wasm32-unknown-unknown --locked --release

WASM_BIN="$RESOLVED_TARGET_DIR/wasm32-unknown-unknown/release/dfa_secret_scrub_wasm.wasm"
if [ ! -f "$WASM_BIN" ]; then
  echo "FAIL: expected WASM artifact not found at $WASM_BIN" >&2
  exit 1
fi

echo "==> node --test (zero-dep WASM TransformStream)"
DFA_SECRET_SCRUB_WASM_PATH="$WASM_BIN" node --test packages/dfa-secret-scrub-wasm/test/*.test.mjs

if command -v python3 >/dev/null 2>&1; then
  echo "==> SVG XML 1.0 well-formedness check"
  python3 -c '
import sys, xml.etree.ElementTree as ET
for p in sys.argv[1:]:
    ET.parse(p)
' docs/assets/architecture-benchmark-light.svg docs/assets/architecture-benchmark-dark.svg
fi

echo "==> bench smoke (${CARGO_CMD[*]})"
"${CARGO_CMD[@]}" bench --locked -p dfa-secret-scrub --benches -- --quick

VERIFY_REQUIRE_SECURITY="${VERIFY_REQUIRE_SECURITY:-0}"
IS_OFFLINE=0
case "${CARGO_NET_OFFLINE:-}" in
  true|TRUE|1|yes|YES) IS_OFFLINE=1 ;;
esac

require_or_warn_missing() {
  local tool="$1"
  if [ "$VERIFY_REQUIRE_SECURITY" != "0" ]; then
    echo "FAIL: $tool not found in PATH (VERIFY_REQUIRE_SECURITY=$VERIFY_REQUIRE_SECURITY)" >&2
    exit 1
  fi
  echo "WARN: $tool not found in PATH; skipping (set VERIFY_REQUIRE_SECURITY=1 to fail closed)" >&2
}

if command -v gitleaks >/dev/null 2>&1; then
  echo "==> gitleaks dir"
  gitleaks dir --redact --exit-code 1 --no-banner .
  if GIT_TOPLEVEL="$(git -C "$ROOT" rev-parse --show-toplevel 2>/dev/null)"; then
    :
  else
    GIT_TOPLEVEL=""
  fi
  if [ -n "$GIT_TOPLEVEL" ]; then
    GIT_TOPLEVEL="$(cd "$GIT_TOPLEVEL" && pwd -P)"
  fi
  if [ "$GIT_TOPLEVEL" = "$ROOT" ] && git -C "$ROOT" rev-parse --verify HEAD >/dev/null 2>&1; then
    echo "==> gitleaks git"
    gitleaks git --redact --exit-code 1 --no-banner .
  else
    echo "INFO: not a git checkout rooted at $ROOT; skipping gitleaks git (gitleaks dir already passed)"
  fi
else
  require_or_warn_missing "gitleaks"
fi

if command -v cargo-audit >/dev/null 2>&1; then
  echo "==> cargo-audit"
  AUDIT_ARGS=()
  if [ "$IS_OFFLINE" -eq 1 ]; then
    AUDIT_ARGS+=(--no-fetch)
  fi
  if [ -n "${CARGO_AUDIT_DB:-}" ]; then
    AUDIT_ARGS+=(--db "$CARGO_AUDIT_DB")
  fi
  cargo-audit audit ${AUDIT_ARGS[@]+"${AUDIT_ARGS[@]}"}
else
  require_or_warn_missing "cargo-audit"
fi

if [ ! -f "$ROOT/deny.toml" ]; then
  if [ "$VERIFY_REQUIRE_SECURITY" != "0" ]; then
    echo "FAIL: $ROOT/deny.toml is missing (VERIFY_REQUIRE_SECURITY=$VERIFY_REQUIRE_SECURITY)" >&2
    exit 1
  fi
  echo "WARN: $ROOT/deny.toml not found; skipping cargo-deny (set VERIFY_REQUIRE_SECURITY=1 to fail closed)" >&2
elif command -v cargo-deny >/dev/null 2>&1; then
  echo "==> cargo-deny"
  DENY_ARGS=()
  if [ "$IS_OFFLINE" -eq 1 ]; then
    DENY_ARGS+=(--offline)
  fi
  cargo deny ${DENY_ARGS[@]+"${DENY_ARGS[@]}"} check advisories licenses bans sources
else
  require_or_warn_missing "cargo-deny"
fi

echo "==> verify.sh PASS"
