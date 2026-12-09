#!/usr/bin/env bash
# Runs the mutant list (SL-SAW-Mnnn): each C mutant must be rejected by SAW, each spec mutant by the
# Cryptol validation, and each mutant marked EQUIV must survive (it is proved equivalent by the property named).
# Exits nonzero if any outcome differs from the expected one.  BOUND seconds per mutant (default 300).
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; mut="$here/../../scripts/mutate.sh"
export CC="${CC:-$(command -v clang-19 || command -v clang)}"
B="${BOUND:-300}"
saw_at() { echo "\"\$CC\" -c -emit-llvm $1 -g sha256_sigma.c -o sha256_sigma.bc && saw sha256_sigma.saw"; }
props="fips_abc_digest fips_abc_round0 ch_select ch_ones ch_zero maj_majority maj_symmetric maj_idem bsig0_alt bsig1_alt sigma_linear sigma_unit"
cry="cryptol -b <(printf ':l SHA256Sigma.cry\n'; for p in $props; do printf ':prove %s\n' \$p; done) | grep -q Counterexample && exit 1 || exit 0"
bad=0
m() {  # m ID EXPECT FILE SED COMMAND
  out=$("$mut" "$here" "$3" "$4" "$B" bash -c "$5" 2>&1 | tail -n +1)
  got=$(echo "$out" | grep -oE '^(REJECTED|SURVIVED|NO ANSWER|SED DID NOTHING)' | head -1)
  want=$2; [ "$want" = EQUIV ] && want=SURVIVED
  if [ "$got" = "$want" ]; then echo "ok   $1 $2"; else echo "FAIL $1 expected $2, got ${got:-nothing}"; echo "$out" | sed 's/^/     /'; bad=1; fi
}
C=sha256_sigma.c; S=SHA256Sigma.cry
# Control: the unmutated example must pass both commands, or every REJECTED below means nothing.
# It runs in a fresh copy under $TMPDIR, left for the system to clean up.
ctl=$(mktemp -d); cp -R "$here/." "$ctl/"
for c in "$(saw_at -O0)" "$(saw_at -O1)" "$cry"; do
  (cd "$ctl" && timeout "$B" bash -c "$c" >/dev/null 2>&1) || { echo "FAIL control: the unmutated example fails: $c"; exit 1; }
done
echo "ok   control: unmutated example passes the SAW and Cryptol commands"
m SL-SAW-M001 REJECTED $C 's/rotr(x, 13)/rotr(x, 12)/'                 "$(saw_at -O1)"
m SL-SAW-M002 REJECTED $C 's/rotr(x, 25)/rotr(x, 26)/'                 "$(saw_at -O1)"
m SL-SAW-M003 REJECTED $C 's/(x >> 3)/rotr(x, 3)/'                     "$(saw_at -O1)"
m SL-SAW-M004 REJECTED $C 's/(x >> 10)/(x >> 11)/'                     "$(saw_at -O1)"
m SL-SAW-M005 REJECTED $C 's/(~x \& z)/(~x \& y)/'                     "$(saw_at -O1)"
m SL-SAW-M006 REJECTED $C 's/ ^ (y \& z); }/; }/'                      "$(saw_at -O1)"
m SL-SAW-M007 REJECTED $C 's/(32 - n)/(31 - n)/'                       "$(saw_at -O1)"
m SL-SAW-M008 REJECTED $C 's/+ k + w/^ k + w/'                         "$(saw_at -O1)"
m SL-SAW-M009 REJECTED $C 's/sha256_ch(e, f, g)/sha256_ch(e, g, f)/'   "$(saw_at -O1)"
m SL-SAW-M010 REJECTED $C 's/return sha256_bsig0(a)/return sha256_bsig1(a)/' "$(saw_at -O1)"
m SL-SAW-M011 REJECTED $C 's/rotr(x, 2)/rotr(x, 0)/'                   "$(saw_at -O0)"   # UB: x << 32
m SL-SAW-M012 EQUIV    $C 's/return (x \& y) ^ (x \& z) ^ (y \& z)/return (x \& y) | (x \& z) | (y \& z)/' "$(saw_at -O1)"  # maj_majority
m SL-SAW-M013 EQUIV    $C 's/sha256_maj(a, b, c)/sha256_maj(a, c, b)/' "$(saw_at -O1)"  # maj_symmetric
m SL-SAW-M101 REJECTED $S 's/ROTR 2 x ^ ROTR 13 x/ROTR 2 x ^ ROTR 12 x/' "$cry"
m SL-SAW-M102 REJECTED $S 's/ROTR 18 x ^ SHR 3 x/ROTR 18 x ^ ROTR 3 x/'  "$cry"
m SL-SAW-M103 REJECTED $S 's/ROTR 17 x ^ ROTR 19 x/ROTR 17 x ^ ROTR 18 x/' "$cry"
m SL-SAW-M104 REJECTED $S 's/Maj x y z = (x \&\& y) ^ (x \&\& z) ^ (y \&\& z)/Maj x y z = (x \&\& y) ^ (x \&\& z)/' "$cry"
m SL-SAW-M105 REJECTED $S 's/Ch x y z = (x \&\& y) ^ (~x \&\& z)/Ch x y z = (x \&\& y) ^ (~x \&\& y)/' "$cry"
m SL-SAW-M106 REJECTED $S 's/Ch e f g + k + w/Ch e f g ^ k + w/'       "$cry"
exit $bad
