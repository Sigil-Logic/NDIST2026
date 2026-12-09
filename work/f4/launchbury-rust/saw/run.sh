#!/usr/bin/env bash
# Proves the Rust F4 logic (src/logic.rs) equal to the Cryptol model with SAW, at each payload size
# in SIZES (default "1 2 16 512"), with the MAC uninterpreted.  Needs SAW 1.6 and mir-json
# (saw-rustc) with SAW_RUST_LIBRARY_PATH set; README.md, "Proof".  Exits nonzero on any failure.
# model/ holds F4.cry and F4Params.cry copied from work/f4/launchbury-cryptol (branch
# work/f4-cryptol); MODEL=<that folder> checks the copy is current.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; cd "$here"
if [ -n "${MODEL:-}" ]; then
  for f in F4.cry F4Params.cry; do cmp -s "model/$f" "$MODEL/$f" || { echo "FAIL: model/$f differs from $MODEL/$f"; exit 1; }; done
  echo "ok   model/ matches $MODEL"
fi
tmp=$(mktemp -d)
# saw-rustc writes its outputs to the current folder; move them out so stale ones cannot be used.
rm -f f4_saw.linked-mir.json libf4_saw.mir libf4_saw.rlib
saw-rustc f4_saw.rs --crate-type lib >"$tmp/rustc.log" 2>&1 || { cat "$tmp/rustc.log"; echo "FAIL: saw-rustc"; exit 1; }
mv f4_saw.linked-mir.json libf4_saw.mir libf4_saw.rlib "$tmp/"
json="$tmp/f4_saw.linked-mir.json"
echo "ok   compiled src/logic.rs with saw-rustc"
for n in ${SIZES:-1 2 16 512}; do
  d="$tmp/n$n"; mkdir -p "$d"
  printf 'type Payload = [%s][8]\nmac : [32][8] -> [16] -> [16] -> Payload -> [32][8]\nmac k b len p = split (zext (b # len))  // placeholder; the proofs leave it uninterpreted\n' "$n" >"$d/params"
  sed -e "/^import interface F4Params\$/r $d/params" -e '/^import interface F4Params$/d' model/F4.cry >"$d/F4.cry"
  cp F4Saw.cry "$d/"
  cp "$json" "$d/f4_saw.linked-mir.json"
  printf 'import "F4.cry";\nimport "F4Saw.cry";\nlet N = %s;\nlet MIR = "%s";\ninclude "%s/f4.saw";\n' "$n" "$d/f4_saw.linked-mir.json" "$here" >"$d/p.saw"
  start=$SECONDS
  (cd "$d" && CRYPTOLPATH="$d" timeout "${BOUND:-600}" saw p.saw) >"$d/p.log" 2>&1 || { grep -v '^\[' "$d/p.log" | tail -30; echo "FAIL: proof failed at payload $n, in $(grep -oE "Verifying [^ ]+" "$d/p.log" | tail -1 | cut -d" " -f2)"; exit 1; }
  if grep -qiE "admit|quickcheck" "$d/p.log"; then echo "FAIL: proof log mentions admit/quickcheck"; exit 1; fi
  np=$(grep -c "^SL-RS-E.* proved" "$d/p.log")
  echo "ok   payload $n octets: $np functions proved equal to the model; $((SECONDS-start)) s"
done
