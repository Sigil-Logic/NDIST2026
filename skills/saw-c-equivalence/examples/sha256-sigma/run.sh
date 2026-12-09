#!/usr/bin/env bash
# Runs the whole example from a clean checkout, under a time bound per stage (BOUND seconds, default 600):
# the C on the FIPS 180-4 example, the Cryptol spec's validation, and SAW at -O0 and -O1.
# Needs saw, cryptol and a clang on PATH; CC picks the compiler (default clang-19 if present, else clang).
set -euo pipefail
cd "$(dirname "$0")"
CC="${CC:-$(command -v clang-19 || command -v clang)}"
BOUND="${BOUND:-600}"

echo "== versions"
saw --version | head -1; cryptol --version | head -1; "$CC" --version | head -1

echo; echo "== 1. C: the real functions compute SHA-256(\"abc\") and its first round as in the FIPS 180-4 example"
"$CC" -O1 -Wall -Wextra sha256_sigma.c fips_test.c -o fips_test.out
./fips_test.out
rm -f fips_test.out

echo; echo "== 2. Cryptol: SL-SAW-P001 to P012, all by :prove"
props="fips_abc_digest fips_abc_round0 ch_select ch_ones ch_zero maj_majority maj_symmetric maj_idem bsig0_alt bsig1_alt sigma_linear sigma_unit"
timeout "$BOUND" cryptol -b <(printf ':l SHA256Sigma.cry\n'; for p in $props; do printf ':prove %s\n' "$p"; done) \
  | grep -E 'Q.E.D|Counterexample|FAILED'

for opt in -O0 -O1; do
  echo; echo "== 3. SAW ($opt): SL-SAW-V001 to V008"
  "$CC" -c -emit-llvm "$opt" -g sha256_sigma.c -o sha256_sigma.bc
  timeout "$BOUND" saw sha256_sigma.saw > saw.log 2>&1 || { cat saw.log; exit 1; }
  if grep -E 'WARNING: (admitting|using quickcheck)' saw.log; then echo "a goal was not proved"; exit 1; fi
  grep -E 'Proof succeeded|Applied override|match ' saw.log
done
rm -f sha256_sigma.bc saw.log
