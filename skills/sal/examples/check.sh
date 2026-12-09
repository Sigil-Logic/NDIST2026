#!/usr/bin/env bash
# Checks tftp_lockstep.sal and compares every verdict with the one expected.
#
#   ./check.sh                 run every check, print a Markdown table
#   ./check.sh > RESULTS.md    and record it, which is how RESULTS.md was made
#
# SAL exits 0 whether it proves a property or refutes it, so the verdict is
# read from what each checker prints, never from its exit status.  The script
# exits 1 if any verdict differs from the one expected.
#
# Bounds, both overridable: BOUND seconds of wall-clock time per check, and
# MEM_MB megabytes of virtual memory per check.

set -uo pipefail
cd "$(dirname "$0")"
CTX=tftp_lockstep
BOUND=${BOUND:-300}
MEM_MB=${MEM_MB:-4096}
status=0

# What a checker's output says, as one word.  Order matters: under -ice an
# induction failure prints "Counterexample:" too, for the induction step,
# from a state that may be unreachable.
classify() {
  local out=$1 rc=$2 v
  if   [ "$rc" -eq 124 ];                                   then v=timeout
  elif grep -q 'k-induction rule failed' <<<"$out";         then v=induction-failed
  elif grep -q '^proved\.' <<<"$out";                       then v=proved
  elif grep -q '^Counterexample:' <<<"$out";                then v=counterexample
  elif grep -q '^no counterexample between depths' <<<"$out"; then v=bounded-only
  elif grep -q '^Ok\.' <<<"$out";                           then v=well-formed
  elif grep -q 'does NOT contain deadlock states' <<<"$out"; then v=deadlock-free
  elif grep -q 'Total number of deadlock states' <<<"$out"; then v=deadlock
  else v=error; fi
  # sal-smc warns on every proved liveness property; this file has none.
  grep -q '^WARNING' <<<"$out" && v="$v+warning"
  printf '%s' "$v"
}

# check <expected> <what> <command...>
check() {
  local want=$1 what=$2 out rc got t0 t1; shift 2
  t0=$(date +%s)
  out=$( (ulimit -v $((MEM_MB * 1024)); timeout "$BOUND" "$@") 2>&1 ); rc=$?
  t1=$(date +%s)
  got=$(classify "$out" "$rc")
  if [ "$got" = "$want" ]; then mark=PASS; else mark=FAIL; status=1; fi
  printf '| %s | `%s` | %s | %s | %ss | %s |\n' "$what" "$*" "$want" "$got" "$((t1 - t0))" "$mark"
  [ "$mark" = PASS ] || printf '\n```\n%s\n```\n\n' "$(head -30 <<<"$out")"
}

printf '# Results: %s.sal\n\n' "$CTX"
printf -- '- Date: %s\n' "$(date -u +%Y-%m-%dT%H:%MZ)"
printf -- '- Host: %s\n' "$(uname -srm)"
printf -- '- SAL: %s; Yices 2: %s\n' "$(sal-smc --version 2>&1 | head -1)" \
  "$( (yices2 --version || "$(dirname "$(readlink -f "$(command -v sal-smc)")")/yices2" --version) 2>/dev/null | head -1)"
printf -- '- Model: %s.sal, sha256 %s\n' "$CTX" "$(sha256sum "$CTX.sal" | cut -c1-16)"
printf -- '- Bounds: %ss and %s MB per check\n\n' "$BOUND" "$MEM_MB"
printf '| Check | Command | Expected | Got | Time | |\n|---|---|---|---|---|---|\n'

# 1. The file parses and type-checks.
check well-formed     "well-formed"            sal-wfc $CTX
# 2. Neither module can deadlock.  Every other verdict depends on this one.
check deadlock-free   "system deadlock-free"   sal-deadlock-checker $CTX system
check deadlock-free   "mutant deadlock-free"   sal-deadlock-checker $CTX mutant
# 3. The witnesses: each behavior a property constrains can happen.
check counterexample  "W001 witness"           sal-smc $CTX w001_duplicate_ack
check counterexample  "W002 witness"           sal-smc $CTX w002_completes
# 4. The properties, over every reachable state (BDDs; complete for this model).
check proved          "L001 lemma"             sal-smc $CTX l001_sender_counters
check proved          "P001 PQT-SC-206.2"      sal-smc $CTX p001_no_apprentice
check proved          "P002 PQT-SC-210.1"      sal-smc $CTX p002_one_outstanding
check proved          "P003 PQT-SC-211.1"      sal-smc $CTX p003_no_wrap
# 5. The mutant: P001 catches the defect it is about.
check counterexample  "M001 mutant caught"     sal-smc $CTX m001_apprentice_caught
# 6. A second engine: k-induction through Yices 2.  P002 needs L001.
check proved          "L001 by induction"      sal-bmc -s yices2 -i -d 1 $CTX l001_sender_counters
check proved          "P001 by induction"      sal-bmc -s yices2 -i -d 1 $CTX p001_no_apprentice
check induction-failed "P002 alone is not inductive" sal-bmc -s yices2 -i -d 4 $CTX p002_one_outstanding
check proved          "P002 by induction, with L001" sal-bmc -s yices2 -i -d 1 -l l001_sender_counters $CTX p002_one_outstanding
check proved          "P003 by induction"      sal-bmc -s yices2 -i -d 1 $CTX p003_no_wrap

printf '\nAbstractions A1 to A4, in the header of %s.sal, limit every verdict above.\n' "$CTX"
exit $status
