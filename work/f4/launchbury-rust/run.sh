#!/usr/bin/env bash
# Every check on the Rust F4, in order:
#   1. tests: the ported SL-CRY properties and the ABI checks (cargo test)
#   2. the six integrity traces of the corpus
#   3. a C program linked against the static library through pqt_integrity.h
#   4. Clippy, with warnings as errors
#   5. the tests again under Miri (undefined behavior in the unsafe C layer), few cases each
#   6. SAW: src/logic.rs proved equal to the Cryptol model (saw/run.sh)
# Exits nonzero on any failure.  README.md, "Running", lists the tools each step needs.
# PQT_CORPUS: the trace corpus; PQT_INCLUDE: the C API headers (both default to this repo's).
# SKIP_C=1, SKIP_CLIPPY=1, SKIP_MIRI=1, SKIP_SAW=1 skip a step.  MIRI_TOOLCHAIN (default
# nightly-2026-03-21) is the toolchain with the miri component.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; cd "$here"
export PQT_CORPUS="${PQT_CORPUS:-$here/../../../pq-tftp/traces/corpus}"
inc="${PQT_INCLUDE:-$here/../../../pq-tftp/icd/c-api/include}"
tmp=$(mktemp -d)
echo "== properties and ABI (cargo test --lib properties::)"
cargo test --quiet --lib properties:: >"$tmp/p.log" 2>&1 || { tail -40 "$tmp/p.log"; echo "FAIL: properties"; exit 1; }
grep -E "^test result" "$tmp/p.log" | head -1
echo "== traces (cargo test --lib traces::)"
cargo test --quiet --lib traces:: -- --nocapture >"$tmp/t.log" 2>&1 || { tail -40 "$tmp/t.log"; echo "FAIL: traces"; exit 1; }
grep -E "^PQT-TR|^test result" "$tmp/t.log"
if [ "${SKIP_C:-0}" != 1 ]; then
  echo "== C smoke test (libpqt_integrity.a through pqt_integrity.h)"
  cargo build --quiet --release
  libs=""; [ "$(uname)" = Linux ] && libs="-lpthread -ldl -lm"
  target="${CARGO_TARGET_DIR:-$here/target}"
  ${CC:-cc} -std=c11 -Wall -Wextra -Werror -I "$inc" c/smoke.c "$target/release/libpqt_integrity.a" $libs -o "$tmp/smoke"
  "$tmp/smoke"
fi
if [ "${SKIP_CLIPPY:-0}" != 1 ]; then
  echo "== Clippy (warnings are errors)"
  cargo clippy --quiet --all-targets -- -D warnings >"$tmp/c.log" 2>&1 || { tail -40 "$tmp/c.log"; echo "FAIL: clippy"; exit 1; }
  echo "ok   no Clippy warnings"
fi
if [ "${SKIP_MIRI:-0}" != 1 ]; then
  echo "== Miri (every test, 4 random cases each; the traces read files, so isolation is off)"
  PROPTEST_CASES=4 PROPTEST_DISABLE_FAILURE_PERSISTENCE=1 MIRIFLAGS="-Zmiri-disable-isolation" \
    cargo "+${MIRI_TOOLCHAIN:-nightly-2026-03-21}" miri test --lib >"$tmp/m.log" 2>&1 \
    || { grep -E "Undefined|error|-->" "$tmp/m.log" | head -20; echo "FAIL: miri"; exit 1; }
  echo "ok   Miri: $(grep -E '^test result' "$tmp/m.log" | head -1)"
fi
if [ "${SKIP_SAW:-0}" != 1 ]; then
  echo "== SAW: src/logic.rs equals the Cryptol model"
  bash saw/run.sh
fi
