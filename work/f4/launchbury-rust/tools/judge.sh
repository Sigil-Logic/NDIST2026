#!/usr/bin/env bash
# The mutant judge: every test (ported properties, ABI checks, traces).  Prints one
# "failed: <test>" line per failing test; exits nonzero if any fails or the build breaks.
set -uo pipefail
cd "$(dirname "$0")/.."
cargo test --quiet --lib -- --test-threads 4 > judge.log 2>&1; rc=$?
grep -E "^    (properties|traces)::" judge.log | sed 's/^ */failed: /' | sort -u
[ $rc -ne 0 ] && ! grep -q "^    properties::\|^    traces::" judge.log && grep -E "^error" judge.log | head -3
exit $rc
