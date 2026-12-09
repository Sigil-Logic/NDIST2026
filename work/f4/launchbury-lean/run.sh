#!/usr/bin/env bash
# Builds the Lean model and its payload proofs, checks that every theorem rests only on Lean's
# standard axioms, and judges the six integrity traces.  Exits nonzero on any failure.
# CORPUS overrides the trace corpus.  Mutants: python3 -I mutants.py.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; cd "$here"
lake build 2>&1 | tail -1
if grep -nE '\b(sorry|admit|axiom|native_decide|implemented_by|unsafe)\b' F4.lean F4Props.lean TraceInst.lean; then
  echo "FAIL: a forbidden keyword appears above"; exit 1; fi
out=$(lake env lean Axioms.lean)
echo "$out"
if echo "$out" | grep -vE "depends on axioms: \[(propext|Quot.sound|Classical.choice)(, (propext|Quot.sound|Classical.choice))*\]|does not depend on any axioms" | grep -q .; then
  echo "FAIL: a theorem rests on a non-standard axiom"; exit 1; fi
echo "ok   $(echo "$out" | wc -l | tr -d ' ') theorems, standard axioms only"
python3 -I tools/traces2lean.py "${CORPUS:-$here/../../../pq-tftp/traces/corpus}" traces/Traces.lean --run | head -8
