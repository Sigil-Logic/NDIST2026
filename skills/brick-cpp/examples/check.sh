#!/usr/bin/env bash
# Acceptance check for the brick-cpp examples.
#
#   check.sh <BRiCk workspace root> [<NDIST2026 checkout root>]
#
# Copies this directory into the workspace as fmdeps/brick-cpp-examples, runs
# cpp2v on spike.cpp, builds the theory under a time bound, and fails if a
# proof file contains an escape hatch.  Exit status 0 means: every file
# compiled, both proofs ended in Qed, and no escape hatch is present.
# It also compares the axioms each proof depends on with the saved lists and
# reports any difference (a difference is information, not a failure: the
# lists move with BRiCk's commit).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
ws=${1:?usage: check.sh <BRiCk workspace root> [<NDIST2026 checkout root>]}
ndist=${2:-$(cd "$here/../../.." && pwd)}
inc=$ndist/pq-tftp/icd/c-api/include
bound=${BRICK_CHECK_SECONDS:-900}
dst=$ws/fmdeps/brick-cpp-examples

if grep -nE '\b(Admitted|admit|Axiom|Parameter|Abort|give_up)\b' "$here"/*.v; then
  echo "FAIL: escape hatch in a proof file" >&2; exit 1
fi

rm -rf "$dst"; mkdir -p "$dst"
cp "$here"/dune "$here"/dune-project "$here"/*.v "$here"/spike.cpp "$dst"/
# A run id in each proof file makes the build system check it again instead of
# restoring a cached result, so Print Assumptions output is always produced.
for f in manual.v loop.v; do printf '\n(* check run %s *)\n' "$(date +%s)-$$" >> "$dst/$f"; done

cd "$ws"
export PATH=$ws/_build/install/default/bin:$PATH
export OCAMLPATH=$ws/_build/install/default/lib${OCAMLPATH:+:$OCAMLPATH}
to=$(command -v timeout || command -v gtimeout || true)
[ -n "$to" ] || { echo "FAIL: need timeout (coreutils) for the time bound" >&2; exit 1; }

sys=(-resource-dir "$(clang -print-resource-dir)")
[ "$(uname)" = Darwin ] && sys+=(-isysroot "$(xcrun --show-sdk-path)")
cpp2v -o "$dst/spike_cpp.v" "$dst/spike.cpp" -- -std=c++20 -fno-exceptions -fno-rtti \
  -fno-strict-aliasing "${sys[@]}" -I"$inc"

log=$(mktemp)
if ! "$to" "$bound" dune build @fmdeps/brick-cpp-examples/all >"$log" 2>&1; then
  grep -vE 'notation-overridden|rewrite-rw' "$log" | tail -40 >&2
  echo "FAIL: build failed or exceeded ${bound}s (log: $log)" >&2; exit 1
fi

status=0
for pair in id_ok:id_ok.axioms.txt sum_ok:sum_ok.axioms.txt; do
  thm=${pair%%:*}; saved=$here/${pair##*:}
  got=$(mktemp)
  awk -v want="$thm" '
    /^AXIOMS-OF / { on = ($2 == want); ax = 0; next }
    /^Axioms:/ { ax = 1; next }
    on && ax && /^[A-Za-z_][A-Za-z0-9_.'"'"']*( *:| is assumed|$)/ { sub(/ .*/, ""); print }
  ' "$log" | grep -vE '^(Axioms:|File|Warning:?)$' | sort -u > "$got"
  if [ ! -s "$got" ]; then echo "FAIL: no Print Assumptions output for $thm" >&2; status=1; continue; fi
  if diff -q "$saved" "$got" >/dev/null; then
    echo "ok: $thm depends on the saved $(wc -l < "$got" | tr -d ' ') assumptions"
  else
    echo "note: assumptions of $thm differ from $(basename "$saved"):"; diff "$saved" "$got" || true
  fi
done
[ $status -eq 0 ] && echo "PASS: examples built with Qed under ${bound}s, no escape hatches"
exit $status
