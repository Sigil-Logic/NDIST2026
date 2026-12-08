#!/usr/bin/env bash
# check.sh: every check behind this F2 specification, with its expected
# result, run on the NDIST server.
#
#   bash work/f2/kiniry-everparse/check.sh [corpus directory] > RESULTS.md
#
# It verifies Tftp.3d with EverParse and extracts its C validators, builds
# decide.c against them, and runs the 102 decode steps of the F2 traces
# through it.  Then it does the same for a mutant, which differs from
# Tftp.3d in one line: option pairs past max_options are accepted, the
# fail-open reading PQT-REQ-109 forbids.  The mutant must disagree with the
# traces, and only on the steps about that limit.
#
# Each check is judged by what the tools print, never by their exit status
# alone, and runs under a time bound (BOUND seconds, default 900) and a
# memory bound (MEM_MB, default 6144).  The two EverParse runs take about
# 3.5 minutes each and run side by side.  Prints a Markdown record and
# exits 1 if any check does not give its expected result.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
corpus=${1:-$here/../../../pq-tftp/traces/corpus}
BOUND=${BOUND:-900}
MEM_MB=${MEM_MB:-6144}
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
fail=0
rows=()
row() {   # row <check> <expected> <observed> <PASS|FAIL>
  rows+=("| $1 | $2 | $3 | $4 |")
  [ "$4" = PASS ] || fail=1
}

# The mutant: the counting action's refusal becomes acceptance.
[ "$(grep -c 'return false;' "$here/Tftp.3d")" = 1 ] || { echo "check.sh: Tftp.3d no longer has exactly one 'return false;'" >&2; exit 2; }
sed 's/return false;/return true;   \/\/ MUTANT: pairs past max_options are accepted/' "$here/Tftp.3d" > "$w/TftpMutant.3d"
cp "$here/Tftp.3d" "$w/Tftp.3d"

# verify <module>: EverParse on <module>.3d in its own directory.
verify() {
  local m=$1 d=$w/$1
  mkdir -p "$d"
  mv "$w/$m.3d" "$d/"
  ( cd "$d" && ulimit -v $((MEM_MB * 1024)) \
      && /usr/bin/time -f 'elapsed %e s, peak %M KB' timeout "$BOUND" everparse.sh --complete_wrappers "$m.3d" ) \
    > "$d/everparse.log" 2>&1
}
start=$(date +%s)
verify Tftp & verify TftpMutant & wait
elapsed=$(( $(date +%s) - start ))

python3 -I "$here/traces.py" steps "$corpus" > "$w/steps.txt"
nsteps=$(wc -l < "$w/steps.txt" | tr -d ' ')

# run <module>: build decide against the module, and run the trace steps.
run() {
  local m=$1 d=$w/$1
  if ! grep -q '^EverParse succeeded!' "$d/everparse.log"; then
    row "$m.3d verifies and extracts to C" '`EverParse succeeded!`' "$(grep -m1 -E 'Error|error|exit' "$d/everparse.log" || echo 'no success line')" FAIL
    return 1
  fi
  row "$m.3d verifies and extracts to C" '`EverParse succeeded!`' "\`EverParse succeeded!\` ($(grep -o 'elapsed.*' "$d/everparse.log"))" PASS
  if ! ( cd "$d" && gcc -std=c11 -O1 -Wall -Wextra -Werror -DMODULE="$m" -I. -o decide \
           "$here/decide.c" "$m.c" "${m}Wrapper.c" ) > "$d/gcc.log" 2>&1; then
    row "decide.c builds against $m" 'no diagnostics' "$(head -1 "$d/gcc.log")" FAIL
    return 1
  fi
  row "decide.c builds against $m" 'no diagnostics, `-Wall -Wextra -Werror`' 'no diagnostics' PASS
  "$d/decide" < "$w/steps.txt" > "$d/decisions.txt"
  # compare exits 1 on any disagreement, which the mutant must have; the
  # rows below judge its table, so its exit status is not the verdict.
  python3 -I "$here/traces.py" compare "$corpus" "$d/decisions.txt" > "$d/table.md" || true
}

run Tftp && {
  s=$(grep '^Decode steps:' "$w/Tftp/table.md")
  if grep -q ' 0 disagree;' <<<"$s"; then r=PASS; else r=FAIL; fi
  row "the $nsteps F2 decode steps, on Tftp" 'no step disagrees; duplicate-name steps are gaps' "${s#Decode steps: }" "$r"
}
run TftpMutant && {
  s=$(grep '^Decode steps:' "$w/TftpMutant/table.md")
  # Every disagreement must be a step about the option limit: a
  # TOO_MANY_OPTIONS step, or the reject trace PQT-TR-F2-012.
  off=$(grep '| DISAGREE |' "$w/TftpMutant/table.md" | grep -v -e '| TOO_MANY_OPTIONS |' -e '^| PQT-TR-F2-012#' || true)
  n=$(grep -c '| DISAGREE |' "$w/TftpMutant/table.md" || true)
  if [ "$n" -gt 0 ] && [ -z "$off" ]; then r=PASS; else r=FAIL; fi
  row "the $nsteps F2 decode steps, on the mutant" 'disagreements, all on the option limit (PQT-SC-109.2)' "$n disagree, $([ -z "$off" ] && echo 'all on the option limit' || echo 'some elsewhere')" "$r"
}

echo "# Results"
echo
echo "Run of \`check.sh\` on $(hostname -s) as \`$(id -un)\`, $(date -u +%Y-%m-%dT%H:%MZ)."
echo "$(everparse.sh --version 2>&1 | grep -m1 -i 'everparse'); $(gcc --version | head -1); the two EverParse runs took ${elapsed} s side by side."
echo
echo "| Check | Expected | Observed | Result |"
echo "|---|---|---|---|"
printf '%s\n' "${rows[@]}"
echo
echo "## The F2 traces, on Tftp.3d"
echo
[ -f "$w/Tftp/table.md" ] && cat "$w/Tftp/table.md"
echo
echo "## The disagreements of the mutant"
echo
echo "| Step | Expected error | ICD says | Validator | Result |"
echo "|---|---|---|---|---|"
[ -f "$w/TftpMutant/table.md" ] && grep '| DISAGREE |' "$w/TftpMutant/table.md"
echo
if [ "$fail" = 0 ]; then echo "Every check gave its expected result."; else echo "**At least one check did not give its expected result.**"; fi
exit "$fail"
