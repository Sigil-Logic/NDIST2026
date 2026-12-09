#!/usr/bin/env bash
# Proves the F4 properties with payloads of each size in SIZES (the model cannot read a payload, so
# size 1 already covers every size: README.md, "Why the payload size does not matter"), then judges the integrity traces with the
# model at the protocol's size (65464).  Exits nonzero on any failure.
# SIZES: payload ceilings to prove at (default "1 2 16 512"); BOUND: seconds per size;
# CORPUS: the trace corpus (default the repo's); SKIP_TRACES=1 runs the proofs only.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; cd "$here"
tmp=$(mktemp -d)
export CRYPTOLPATH="$here:$here/inst"
# 1. The model as written must typecheck against the abstract interface (F4Params.cry): this is
#    what shows it never reads a payload.
cryptol -b <(printf ':l F4Props.cry\n') >"$tmp/tc.log" 2>&1 && ! grep -q "error" "$tmp/tc.log" \
  || { cat "$tmp/tc.log"; echo "FAIL: the model does not typecheck with Payload abstract"; exit 1; }
echo "ok   model typechecks with Payload and mac abstract (F4Params.cry)"
# 2. SAW proves a monomorphic copy of the same text: the interface import is replaced by a concrete
#    Payload of n octets and a placeholder mac defined in the module, so `mac` is one named constant
#    that w4_unint can leave uninterpreted.  (SAW 1.6 splits a functor's value parameter into two
#    constants, so it cannot prove the functor instantiation itself; README.md, "Solver".)
for n in ${SIZES:-1 2 16 512}; do
  d="$tmp/mono$n"; mkdir -p "$d"
  printf 'type Payload = [%s][8]\nmac : [32][8] -> [16] -> [16] -> Payload -> [32][8]\nmac k b len p = split (zext (b # len))  // placeholder; proofs leave it uninterpreted (U001)\n' "$n" >"$d/params"
  sed -e "/^import interface F4Params\$/r $d/params" -e '/^import interface F4Params$/d' F4.cry >"$d/F4.cry"
  sed -e 's/^import interface F4Params$/import F4/' -e '/^import F4 { interface F4Params }$/d' F4Props.cry >"$d/F4Props.cry"
  printf 'import "%s/F4Props.cry";\ninclude "%s/proofs.saw";\n' "$d" "$here" >"$d/p.saw"
  start=$SECONDS
  (cd "$d" && CRYPTOLPATH="$d" timeout "${BOUND:-600}" saw p.saw) >"$d/p.log" 2>&1 || { grep -v '^\[' "$d/p.log" | grep -v '^ *0,$' | tail -30; echo "FAIL: proofs at payload $n, at: $(grep -E '^SL-CRY' "$d/p.log" | tail -1)"; exit 1; }
  if grep -qiE "admit|quickcheck" "$d/p.log"; then echo "FAIL: proof log mentions admit/quickcheck"; exit 1; fi
  if grep -q "^Unsat" "$d/p.log"; then echo "FAIL: an R check is unsatisfiable at payload $n"; exit 1; fi
  np=$(grep -c "^SL-CRY-P" "$d/p.log"); nr=$(grep -c "^Sat" "$d/p.log")
  echo "ok   payload $n octets: U001 counterexample; $np properties proved; $nr R checks satisfiable; $((SECONDS-start)) s"
done
[ "${SKIP_TRACES:-0}" = 1 ] && exit 0
echo "== traces (payload 65,464 octets, stand-in MAC)"
python3 -I tools/traces2cry.py "${CORPUS:-$here/../../../pq-tftp/traces/corpus}" traces/Traces.cry --run
