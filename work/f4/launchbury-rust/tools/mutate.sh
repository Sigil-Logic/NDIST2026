#!/usr/bin/env bash
# Mutation check: copy an example, apply one sed edit to one file, run its run.sh with a time limit.
# usage: mutate.sh EXAMPLE_DIR FILE 'SED_EXPR' [SECONDS [COMMAND...]]
#   COMMAND defaults to ./run.sh. To test one tool alone (so the C test vectors don't catch the mutant
#   before SAW sees it), give that stage, e.g.
#   mutate.sh examples/sha256-sigma sha256_sigma.c 's/rotr(x, 13)/rotr(x, 12)/' 300 \
#     sh -c 'clang -c -emit-llvm -O1 -g sha256_sigma.c -o sha256_sigma.bc && saw sha256_sigma.saw'
# Prints one line: REJECTED (good), SURVIVED (a finding, or an equivalent mutant to prove so), or NO ANSWER.
# The example itself is never touched; the copy and its log stay in $TMPDIR/mutants/.
set -uo pipefail
src=$(cd "$1" && pwd); file=$2; expr=$3; secs=${4:-300}; shift $(( $# < 4 ? $# : 4 )); cmd=("$@"); [ ${#cmd[@]} -eq 0 ] && cmd=(./run.sh)
name="$(basename "$src")-$(echo "$file $expr" | shasum | cut -c1-8)"
work="${TMPDIR:-/tmp}"; work="${work%/}/mutants/$name"
rm -rf "$work"; mkdir -p "$work"; cp -R "$src/." "$work/"; cd "$work"

if sed --version >/dev/null 2>&1; then sed -i -e "$expr" "$file"; else sed -i '' -e "$expr" "$file"; fi  # GNU or BSD sed
if cmp -s "$file" "$src/$file"; then echo "SED DID NOTHING: $file '$expr'"; exit 2; fi
echo "mutant diff:"; diff "$src/$file" "$file" | sed 's/^/  /'

timeout "$secs" "${cmd[@]}" > run.log 2>&1; rc=$?
case $rc in
  0)   echo "SURVIVED (${cmd[*]} passed). Log: $work/run.log" ;;
  124) echo "NO ANSWER (timed out after ${secs}s; try another solver). Log: $work/run.log" ;;
  *)   echo "REJECTED (exit $rc) $(grep -E '^== ' run.log | tail -1 | sed 's/^/at: /')"
       grep -iE 'counterexample|failed|error|poison|uninitiali' run.log | head -3 | sed 's/^/  /' ;;
esac
