#!/usr/bin/env bash
# Checks the F1 model in f1_transfer.sal and the F1 trace checks in traces/,
# and compares every verdict with the one expected.
#
#   ./check.sh                 run every check, print a Markdown table
#   ./check.sh > RESULTS.md    and record it, which is how RESULTS.md was made
#   ONLY=model ./check.sh      only the model's checks
#   ONLY=traces ./check.sh     only the translator and the trace checks
#
# SAL exits 0 whether it proves a property or refutes it, so the verdict is
# read from what each checker prints, never from its exit status.  The script
# exits 1 if any verdict differs from the one expected.
#
# Bounds, all overridable: BOUND seconds of wall-clock time per check, and
# MEM_MB megabytes of virtual memory per check.  CORPUS is the trace corpus
# the translator reads; the default is this repository's.

set -uo pipefail
cd "$(dirname "$0")"
CTX=f1_transfer
BOUND=${BOUND:-900}
MEM_MB=${MEM_MB:-4096}
ONLY=${ONLY:-all}
CORPUS=${CORPUS:-../../../pq-tftp/traces/corpus}
# The generic instance (A1).  Its parameters, in order: BMAX, LMAX, SMAX,
# GMAX, RMAXB, BSDEF, BSMIN, BSOPT, TOMAX, OPTMAX.
G='f1_transfer{3,3,7,15,2,2,1,3,2,3}'
# The trace contexts import f1_transfer from this directory.
export SALCONTEXTPATH=".:$(pwd):$(pwd)/traces${SALCONTEXTPATH:+:$SALCONTEXTPATH}"
status=0
n_proved=0; n_cex=0; n_other=0
t_perm=0; t_forb=0; t_out=0; t_fail=0

# What a checker's output says, as one word.  Order matters: under -i an
# induction failure prints "Counterexample:" too, for the induction step,
# from a state that may be unreachable.
classify() {
  local out=$1 rc=$2 v
  if   [ "$rc" -eq 124 ];                                     then v=timeout
  elif grep -q 'k-induction rule failed' <<<"$out";           then v=induction-failed
  elif grep -q '^proved\.' <<<"$out";                         then v=proved
  elif grep -q '^Counterexample:' <<<"$out";                  then v=counterexample
  elif grep -q '^no counterexample between depths' <<<"$out"; then v=bounded-only
  elif grep -q '^Ok\.' <<<"$out";                             then v=well-formed
  elif grep -q 'does NOT contain deadlock states' <<<"$out";  then v=deadlock-free
  elif grep -q 'Total number of deadlock states' <<<"$out";   then v=deadlock
  else v=error; fi
  printf '%s' "$v"
}

# run <command...>: sets OUT, GOT, and SECS.
run() {
  local rc t0 t1
  t0=$(date +%s)
  OUT=$( (ulimit -v $((MEM_MB * 1024)); timeout "$BOUND" "$@") 2>&1 ); rc=$?
  t1=$(date +%s)
  GOT=$(classify "$OUT" "$rc")
  SECS=$((t1 - t0))
  case $GOT in
    proved) n_proved=$((n_proved + 1)) ;;
    counterexample) n_cex=$((n_cex + 1)) ;;
    *) n_other=$((n_other + 1)) ;;
  esac
}

# check <expected> <what> <command...>: one row of the model's table.
check() {
  local want=$1 what=$2 mark; shift 2
  run "$@"
  if [ "$GOT" = "$want" ]; then mark=PASS; else mark=FAIL; status=1; fi
  printf '| %s | `%s` | %s | %s | %ss | %s |\n' "$what" "${*//"$G!"/G!}" "$want" "$GOT" "$SECS" "$mark"
  [ "$mark" = PASS ] || printf '\n```\n%s\n```\n\n' "$(head -30 <<<"$OUT")"
}

# Dynamic BDD reordering: without it the reachable set of the generic
# instance grows past a million nodes in five steps and no check finishes.
DR=--enable-dynamic-reorder
smc() { check "$1" "$2" sal-smc $DR --assertion="$G!$3"; }
ind() { check "$1" "$2" sal-bmc -s yices2 -i -d "$3" "${@:5}" --assertion="$G!$4"; }

header() {
  printf '# Results: %s.sal and the F1 traces\n\n' "$CTX"
  printf -- '- Date: %s\n' "$(date -u +%Y-%m-%dT%H:%MZ)"
  printf -- '- Run by: %s on %s\n' "$(id -un)" "$(hostname -f 2>/dev/null || hostname)"
  printf -- '- Host: %s\n' "$(uname -srm)"
  printf -- '- SAL: %s; Yices 2: %s\n' "$(sal-smc --version 2>&1 | head -1)" \
    "$( (yices2 --version || "$(dirname "$(readlink -f "$(command -v sal-smc)")")/yices2" --version) 2>/dev/null | head -1)"
  printf -- '- Model: %s.sal, sha256 %s; translator: gen_traces.py, sha256 %s\n' \
    "$CTX" "$(sha256sum "$CTX.sal" | cut -c1-16)" "$(sha256sum gen_traces.py | cut -c1-16)"
  printf -- '- Bounds: %ss and %s MB per check\n\n' "$BOUND" "$MEM_MB"
}

model() {
  printf '## The model, generic instance `%s`\n\n' "$G"
  printf 'In the Command column, `G` stands for that instance.\n\n'
  printf '| Check | Command | Expected | Got | Time | |\n|---|---|---|---|---|---|\n'
  # 1. The file parses and type-checks.
  check well-formed    "well-formed"                sal-wfc $CTX
  # 2. No module can deadlock.  Every other verdict depends on this one.
  check deadlock-free  "system deadlock-free"       sal-deadlock-checker $DR --module="$G!system"
  # 3. The witnesses: each behavior a property constrains can happen.
  smc counterexample "W001 duplicate ACK"          w001_dup_ack
  smc counterexample "W002 sender completes"       w002_sender_completes
  smc counterexample "W003 sender at the ceiling"  w003_sender_ceiling
  smc counterexample "W004 receiver at the ceiling" w004_receiver_ceiling
  smc counterexample "W005 exhaustion"             w005_exhausted
  smc counterexample "W006 ERROR while dallying"   w006_error_in_dally
  smc counterexample "W007 foreign datagram"       w007_foreign
  smc counterexample "W008 duplicate DATA"         w008_dup_data
  smc counterexample "W009 dally timer"            w009_dally_timer
  smc counterexample "W010 negotiated final block" w010_nondefault_final
  smc counterexample "W011 OACK accepted"          w011_oack_accepted
  smc counterexample "W012 OACK refused"           w012_oack_refused
  smc counterexample "W013 responder OACK"         w013_responder_oack
  smc counterexample "W014 size ceiling"           w014_size_ceiling
  # 4. The lemmas and properties, over every reachable state (BDDs).
  smc proved "L001 generations"                    l001_gen_below_bound
  smc proved "L002 armed phases"                   l002_armed_phases
  smc proved "P001 PQT-SC-204.2, every event has a row" p001_every_event_has_a_row
  smc proved "P002 PQT-SC-206.1"                   p002_dup_ack_does_nothing
  smc proved "P003 PQT-SC-206.2"                   p003_resend_only_on_timer
  smc proved "P004 PQT-SC-210.1"                   p004_lockstep
  smc proved "P005 PQT-SC-211.1"                   p005_no_wrap
  smc proved "P006 PQT-REQ-211, D-F1-8"            p006_block_ceiling
  smc proved "P007 PQT-SC-212.1"                   p007_done_once
  smc proved "P008 PQT-SC-208.2, PQT-SC-212.2"     p008_abandoned_iff_exhausted
  smc proved "P009 PQT-REQ-208"                    p009_bounded_retransmission
  smc proved "P010 PQT-SC-204.1"                   p010_error_ends
  smc proved "P011 PQT-REQ-204"                    p011_error_not_resent
  smc proved "P012 PQT-SC-202.1, PQT-SC-202.2"     p012_foreign_tid
  smc proved "P013 PQT-SC-207.1"                   p013_dup_data
  smc proved "P014 PQT-SC-209.1, PQT-SC-209.2"     p014_dally
  smc proved "P015 PQT-SC-205.1, 205.2, 232.3"     p015_final_by_agreed_blksize
  smc proved "P017 PQT-SC-201.1"                   p017_bind_first_reply
  smc proved "P018 PQT-SC-203.1, PQT-SC-236.2"     p018_oack_iff_accepted
  smc proved "P019 PQT-SC-237.1, 237.2, 309.1, 309.2" p019_oack_refusal
  smc proved "P020 PQT-SC-234.2"                   p020_size_ceiling
  smc proved "P021 PQT-SC-203.2"                   p021_ack_is_previous
  # P016 is about `twin`, two copies of the machine, whose reachable states
  # sal-smc did not finish in 900 s.  k-induction at depth 1 proves it: from
  # any state where the copies agree, every step keeps them equal.
  ind proved "P016 PQT-REQ-903, PQT-REQ-901, by k-induction" 1 p016_deterministic
  # 5. The mutants: a property catches each defect.
  smc counterexample "M001 apprentice, by P003"    m001_apprentice_caught
  smc counterexample "M002 no dally, by P015"      m002_no_dally_caught
  smc counterexample "M003 constant blksize, by P015" m003_const_bs_caught
  smc counterexample "M004 ERROR 5 to the peer, by P012" m004_foreign_to_peer_caught
  smc counterexample "M005 foreign aborts, by P012" m005_foreign_abort_caught
  smc counterexample "M006 exhaustion aborted, by P008" m006_exhaust_aborted_caught
  smc counterexample "M007 block wraps, by P005"   m007_wrap_caught
  printf '\n'
}

# trace <id> <verdict> <steps> <context> <mutant>: one row of the traces' table.
# The trace instance's sizes reach 2^32 - 1, above the largest subrange the
# finite engines accept (2^31 - 1), so the traces run under sal-inf-bmc.
trace() {
  local id=$1 verdict=$2 N=$3 ctx=$4 mutant=$5 n3 got mark want secs=0
  n3=${id: -3}
  if [ "$verdict" = accept ]; then
    want="matches proved; end reached"
    run sal-inf-bmc -s yices2 -i -d $((N + 2)) "$ctx" "t${n3}_matches"; local g1=$GOT; secs=$((secs + SECS))
    run sal-inf-bmc -s yices2 -d $((N + 1)) "$ctx" "t${n3}_reaches_end"; local g2=$GOT; secs=$((secs + SECS))
    got="matches $g1; end $( [ "$g2" = counterexample ] && echo reached || echo "$g2")"
    if [ "$g1" = proved ] && [ "$g2" = counterexample ]; then t_perm=$((t_perm + 1)); mark=PASS; else mark=FAIL; fi
  else
    want="matches refuted at the last step"
    run sal-inf-bmc -s yices2 -d $((N + 1)) "$ctx" "t${n3}_matches"; local g1=$GOT; secs=$((secs + SECS))
    run sal-inf-bmc -s yices2 -i -d $((N + 2)) "$ctx" "t${n3}_agrees_before_last"; local g2=$GOT; secs=$((secs + SECS))
    got="matches $( [ "$g1" = counterexample ] && echo refuted || echo "$g1")"
    got="$got $( [ "$g2" = proved ] && echo "at the last step" || echo "(before last: $g2)")"
    if [ "$g1" = counterexample ] && [ "$g2" = proved ]; then t_forb=$((t_forb + 1)); mark=PASS; else mark=FAIL; fi
    if [ "$mutant" != - ]; then
      want="$want; $mutant permits it"
      run sal-inf-bmc -s yices2 -i -d $((N + 2)) "$ctx" "t${n3}_mutant_matches"; secs=$((secs + SECS))
      got="$got; $mutant $( [ "$GOT" = proved ] && echo permits it || echo "$GOT")"
      [ "$GOT" = proved ] || mark=FAIL
    fi
  fi
  [ "$mark" = PASS ] || { status=1; t_fail=$((t_fail + 1)); }
  printf '| %s | %s | %s | %s | %s | %ss | %s |\n' "$id" "$verdict" "$N" "$want" "$got" "$secs" "$mark"
}

traces() {
  printf '## The F1 traces, trace instance\n\n'
  # The committed trace checks are what the translator makes of the corpus.
  if command -v python3 >/dev/null && [ -d "$CORPUS" ]; then
    local tmp; tmp=$(mktemp -d)
    python3 gen_traces.py "$CORPUS" "$tmp/traces"
    if diff -r -q traces "$tmp/traces" >/dev/null; then
      printf 'gen_traces.py, run on `%s`, reproduces `traces/` exactly.\n\n' "$CORPUS"
    else
      printf 'FAIL: gen_traces.py, run on `%s`, does not reproduce `traces/`:\n\n```\n%s\n```\n\n' \
        "$CORPUS" "$(diff -r -q traces "$tmp/traces" | head -20)"
      status=1
    fi
    rm -rf "$tmp"
  else
    printf 'The translator was not rerun: no python3, or no corpus at `%s`.\n\n' "$CORPUS"
  fi
  printf '| Trace | Label | Steps | Expected | Got | Time | |\n|---|---|---|---|---|---|---|\n'
  local id verdict subject steps ctx scope mutant note
  while IFS=$'\t' read -r id verdict subject steps ctx scope mutant note; do
    [ "$id" = id ] && continue
    if [ "$scope" != in ]; then
      t_out=$((t_out + 1))
      printf '| %s | %s | %s | out of scope | %s | | |\n' "$id" "$verdict" "$steps" "$note"
      continue
    fi
    trace "$id" "$verdict" "$steps" "$ctx" "$mutant"
  done < traces/manifest.tsv
  printf '\n'
}

header
case $ONLY in
  model)  model ;;
  traces) traces ;;
  *)      model; traces ;;
esac
printf '## Summary\n\n'
printf -- '- Verdicts: %d proved, %d counterexamples, %d other (each row says which it expected).\n' \
  "$n_proved" "$n_cex" "$n_other"
if [ "$ONLY" != model ]; then
  printf -- '- Traces: %d accept traces permitted, %d reject traces forbidden, %d out of scope, %d not as labeled.\n' \
    "$t_perm" "$t_forb" "$t_out" "$t_fail"
fi
printf -- '- Overall: %s\n\n' "$( [ $status -eq 0 ] && echo 'every verdict as expected' || echo 'at least one verdict NOT as expected')"
printf 'Abstractions A1 to A13, in the header of %s.sal and in README.md, limit every verdict above.\n' "$CTX"
exit $status
