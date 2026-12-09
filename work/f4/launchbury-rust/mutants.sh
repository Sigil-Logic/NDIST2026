#!/usr/bin/env bash
# Mutation check of the Rust F4 against two judges:
#   tests  tools/judge.sh: the ported SL-CRY properties, the ABI checks, and the six integrity traces
#   saw    saw/run.sh at payload sizes 2 and 16: src/logic.rs proved equal to the Cryptol model
# Each mutant is the Rust counterpart of a Cryptol mutant (SL-CRY-M1nn -> SL-RS-M1nn) where one
# exists.  A control run comes first: the unmutated copy must pass both judges, or a rejection means
# nothing.  Each mutant states its expected outcome per judge (R rejected, S survives, - not run);
# the script fails if any outcome differs.  SAW sees only src/logic.rs, so mutants of the C layer
# (src/lib.rs) are judged by the tests alone, and two logic mutants survive SAW by design: they
# change behavior the model does not have (wrong-length tags, provider errors).
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; cd "$here"
export PQT_CORPUS="${PQT_CORPUS:-$(cd "$here/../../../pq-tftp/traces/corpus" && pwd)}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${TMPDIR:-/tmp}/f4-rust-mutants-target}"
M="$here/tools/mutate.sh"; T=600
JT=(bash tools/judge.sh)
JS=(env SIZES="2 16" bash saw/run.sh)
fail=0
ctl='s/^\/\/! The F4 logic/\/\/! F4 logic (control)/'
for j in tests saw; do
  if [ $j = tests ]; then out=$("$M" . src/logic.rs "$ctl" $T "${JT[@]}"); else out=$("$M" . src/logic.rs "$ctl" $T "${JS[@]}"); fi
  if echo "$out" | grep -q SURVIVED; then echo "ok   control ($j): the unmutated code passes"; else echo "FAIL control ($j):"; echo "$out"; exit 1; fi
done
judge() {  # judge-name, expected R/S/-, id, description, file, sed
  [ "$2" = - ] && return
  if [ "$1" = tests ]; then out=$("$M" . "$5" "$6" $T "${JT[@]}"); else out=$("$M" . "$5" "$6" $T "${JS[@]}"); fi
  if echo "$out" | grep -q REJECTED; then got=R; elif echo "$out" | grep -q SURVIVED; then got=S; else got=?; fi
  word=$([ $got = R ] && echo REJECTED || echo SURVIVED)
  if [ "$got" = "$2" ]; then echo "ok   $3 $1: $word  ($4)"; else fail=1; echo "FAIL $3 $1: $word, expected $2  ($4)"; echo "$out" | sed 's/^/       /'; fi
  [ $got = R ] && echo "$out" | grep -E "failed:|Subgoal failed|FAIL: proof" | head -3 | sed 's/^ */       /'
  return 0
}
m() {  # id, description, file, expected-tests, expected-saw, sed
  judge tests "$4" "$1" "$2" "$3" "$6"
  judge saw "$5" "$1" "$2" "$3" "$6"
}
L=src/logic.rs; S=src/lib.rs
m SL-RS-M101 "wrap tags ACKs under the data key" $L R R 's/pr.mac_ack(&s.kack,/pr.mac_ack(\&s.kdata,/'
m SL-RS-M102 "unwrap checks ADATA under the ACK key" $L R R 's/pr.verify_data(&s.kdata,/pr.verify_data(\&s.kack,/'
m SL-RS-M103 "ABORT one failure late" $L R R 's/f == s.maxf/f == s.maxf.wrapping_add(1)/g'
m SL-RS-M104 "a PASS resets the count" $L R R 's/1 => pass(OP_DATA),/1 => { s.fails = 0; pass(OP_DATA) }/'
m SL-RS-M105 "ERROR counts as a failure" $L R R 's/} else if op == OP_DATA || op == OP_ACK {/} else if op == 5 || op == OP_DATA || op == OP_ACK {/'
m SL-RS-M106 "the tags do not cover the block number (C layer)" $S R - 's/bytes(&be)/bytes(\&be[..0])/'
m SL-RS-M107 "a plain DATA passes" $L R R 's/} else if op == OP_DATA || op == OP_ACK {/} else if op == OP_ACK {/'
m SL-RS-M108 "F1 is given the ADATA itself" $L R R 's/1 => pass(OP_DATA),/1 => out(ST_OK, V_PASS, A_SAME, 0, [0; 32]),/'
m SL-RS-M109 "wipe leaves the ACK key" $L R R '/pr.wipe(&mut s.kack);/d'
m SL-RS-M110 "wrap ignores aborted and wiped" $L R R '/^pub fn wrap/,/if !live(s) {/s/if !live(s) {/if false {/'
m SL-RS-M111 "a bad tag is refused (E_STATE), not counted" $L R R 's/0 => failure(s),/0 => refused(),/'
m SL-RS-M112 "init accepts auth_failure_max 0" $L R R 's/if m == 0 || m > PQT_PAR_07 {/if m > PQT_PAR_07 {/'
m SL-RS-M113 "refused init writes a key into the caller memory (C layer)" $S R - 's/if status != logic::ST_OK {/if status != logic::ST_OK { unsafe { ptr::write(mem as *mut [u8; 32], k.data_key) };/'
m SL-RS-M114 "a tag of the wrong length is checked by its first 32 octets" $L R S 's/if tag.len() != 32 {/if tag.len() < 8 {/'
m SL-RS-M115 "a provider error in verify counts as a failure" $L R S 's/_ => crypto_error(),/_ => failure(s),/'
m SL-RS-M116 "init accepts auth_failure_max above PQT-PAR-07" $L R R 's/if m == 0 || m > PQT_PAR_07 {/if m == 0 {/'
exit $fail
