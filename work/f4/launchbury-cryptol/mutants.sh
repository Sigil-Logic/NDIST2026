#!/usr/bin/env bash
# Mutants of the model (SL-CRY-Mnnn in README.md, "Mutants"): each is a plausible mistake in F4.cry
# that the properties, the traces, or both must reject.  Uses the saw-c-equivalence skill's
# mutate.sh.  A control run first checks that the unmutated model passes the same commands.
# Exits nonzero if any mutant survives or any outcome is not the expected one.
# BOUND seconds per mutant (default 600); MUTATE is the path to mutate.sh.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
corpus="$(cd "$here/../../../pq-tftp/traces/corpus" && pwd)"
MUTATE="${MUTATE:-$here/tools/mutate.sh}"
B="${BOUND:-600}"

# What a mutant is judged by: the proofs (saw), the traces, or both, run in the mutant's copy.
proofs="SIZES='2 16' SKIP_TRACES=1 ./run.sh"      # the proofs at two small payload sizes
traces="python3 -I tools/traces2cry.py $corpus traces/Traces.cry --run"

ctl=$(mktemp -d); cp -R "$here/." "$ctl/"
for c in "$proofs" "$traces"; do
  (cd "$ctl" && timeout "$B" bash -c "$c" >/dev/null 2>&1) || { echo "FAIL control: the unmutated model fails: $c"; exit 1; }
done
echo "ok   control: the unmutated model passes the proofs and the traces"

bad=0
m() {  # m ID EXPECT JUDGE 'SED' DESCRIPTION   (EXPECT: REJECTED, or SURVIVED for a known gap)
  out=$("$MUTATE" "$here" F4.cry "$4" "$B" bash -c "${!3}" 2>&1)
  got=$(echo "$out" | grep -oE '^(REJECTED|SURVIVED|NO ANSWER|SED DID NOTHING)' | head -1)
  if [ "$got" = "$2" ]; then echo "ok   $1 $3: $got  ($5)"
  else echo "FAIL $1 $3: expected $2, got ${got:-nothing}  ($5)"; echo "$out" | sed 's/^/     /'; bad=1; fi
}
# Each mutant against the proofs and, separately, the traces, so the README can say which kind of
# evidence catches it.  A mutant the traces miss is a gap in what the corpus witnesses.
M101='s/tag = mac s.kack p.block 0 zero }/tag = mac s.kdata p.block 0 zero }/'
M102='s/then pass { p | op = OP_DATA, tag = zero }/then pass { p | op = OP_DATA, tag = zero } else if p.tag == mac s.kack p.block p.plen p.payload then pass { p | op = OP_DATA, tag = zero }/'
M103='s/aborted = f == s.maxf }/aborted = f > s.maxf }/; s/verdict = if f == s.maxf then V_ABORT/verdict = if f > s.maxf then V_ABORT/'
M104='s/  where pass q = { st = s,/  where pass q = { st = { s | fails = 0 },/'
M105='s/  else pass p$/  else if p.op == OP_ERROR then failure s else pass p/'
M106='s/mac s.kdata p.block p.plen p.payload/mac s.kdata 0 p.plen p.payload/g'
M107='s/  else if p.op == OP_DATA \\\/ p.op == OP_ACK then failure s/  else if p.op == OP_ACK then failure s/'
M108='s/then pass { p | op = OP_DATA, tag = zero }/then pass p/'
M110='s/  else if p.op == OP_DATA \\\/ p.op == OP_ACK then failure s/  else if p.op == OP_DATA \\\/ p.op == OP_ACK \\\/ p.payload @ 0 == 0xff then failure s/'
M111='s/then pass { p | op = OP_DATA, tag = zero } else failure s)/then pass { p | op = OP_DATA, tag = zero } else refused s)/'
M112='s/then pass { p | op = OP_ACK, tag = zero } else failure s)/then pass { p | op = OP_ACK, tag = zero } else refused s)/'
M113='s/{ kdata = zero, kack = zero, maxf = 0, fails = 0, aborted = False, wiped = True }/{ kdata = kd, kack = ka, maxf = 0, fails = 0, aborted = False, wiped = True }/'
M114='s/if m == 0 \\\/ m > PQT_PAR_07 then/if m == 0 then/'
M109='s/wipe s = { s | kdata = zero, kack = zero, wiped = True }/wipe s = { s | kdata = zero, wiped = True }/'
for J in proofs traces; do
  m SL-CRY-M101 REJECTED $J "$M101" "wrap tags ACKs under the data key"
  m SL-CRY-M102 REJECTED $J "$M102" "an ADATA tagged under the ACK key also passes"
  m SL-CRY-M103 REJECTED $J "$M103" "ABORT one failure late"
  m SL-CRY-M104 REJECTED $J "$M104" "a PASS resets the count"
  m SL-CRY-M105 REJECTED $J "$M105" "ERROR counts as a failure"
  m SL-CRY-M106 REJECTED $J "$M106" "the data tag does not cover the block number"
  m SL-CRY-M107 REJECTED $J "$M107" "a plain DATA passes"
  m SL-CRY-M108 REJECTED $J "$M108" "F1 is given the ADATA itself"
done
m SL-CRY-M109 REJECTED proofs "$M109" "wipe leaves the ACK key"
m SL-CRY-M109 SURVIVED traces "$M109" "wipe leaves the ACK key: no integrity trace calls wipe"
m SL-CRY-M111 REJECTED proofs "$M111" "a bad-tag ADATA is refused (E_STATE), not counted"
m SL-CRY-M111 REJECTED traces "$M111" "a bad-tag ADATA is refused (E_STATE), not counted"
m SL-CRY-M112 REJECTED proofs "$M112" "a bad-tag AACK is refused (E_STATE), not counted"
m SL-CRY-M112 REJECTED traces "$M112" "a bad-tag AACK is refused (E_STATE), not counted"
m SL-CRY-M113 REJECTED proofs "$M113" "a refused init keeps both keys"
m SL-CRY-M113 SURVIVED traces "$M113" "a refused init keeps both keys: no integrity trace has auth_failure_max 0"
m SL-CRY-M114 REJECTED proofs "$M114" "init accepts auth_failure_max above PQT-PAR-07"
m SL-CRY-M114 REJECTED traces "$M114" "init accepts auth_failure_max above PQT-PAR-07: PQT-TR-F4-003 sets 10"
m SL-CRY-M110 REJECTED proofs "$M110" "the model reads a payload octet: the abstract-type typecheck must refuse it"
exit $bad
