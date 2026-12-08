#!/usr/bin/env bash
# check.sh: every command of the Alloy domain model, with its expected
# result, run on the NDIST server.
#
#   bash work/domain/kiniry-alloy/check.sh > RESULTS.md
#
# It runs every run and check command of the five modules with Alloy's
# command line, and judges each against the `expect` its source states:
# 1 for a run that must find an instance, or a check that must find a
# counterexample; 0 for a check that must find none.  A command's name
# says which kind it is, and the name and the expectation must agree:
# Show_, Finding_, and Needed_ expect 1, Claim_ expects 0.
#
# The result of each command comes from the receipt.json Alloy writes,
# never from Alloy's exit status.  The expectation comes from the .als
# source: the receipt leaves out an expectation of 0.  Each module runs
# under a time bound (BOUND seconds, default 900).  Set ALLOY_JAR to run a
# local Alloy jar instead of the server's `alloy`.  Prints a Markdown
# record and exits 1 if any command does not give its expected result.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
BOUND=${BOUND:-900}
read -r -a MODULES <<< "${MODULES:-transfer progress pq firmware composition}"
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT

alloy_cmd() {
  if [ -n "${ALLOY_JAR:-}" ]; then java -jar "$ALLOY_JAR" "$@"; else alloy "$@"; fi
}

version=$(alloy_cmd version 2>&1 | grep -m1 -i -E 'version|[0-9]+\.[0-9]+' | tr -s ' ')
java_version=$(java -version 2>&1 | head -1)

for m in "${MODULES[@]}"; do
  start=$(date +%s)
  ( cd "$here" && timeout "$BOUND" bash -c "$(declare -f alloy_cmd); alloy_cmd exec -f -t none -c '*' -o '$w/$m' '$m.als'" ) \
    > "$w/$m.log" 2>&1
  echo $(( $(date +%s) - start )) > "$w/$m.seconds"
done

python3 -I - "$here" "$w" "$version" "$java_version" "${MODULES[@]}" <<'PY'
import json, os, re, sys, socket, datetime

here, w, version, java_version = sys.argv[1:5]
modules = sys.argv[5:]
KIND_EXPECT = {"Show": 1, "Finding": 1, "Needed": 1, "Claim": 0}
CMD = re.compile(r"^(run|check)\s+(\w+)\b((?:(?!^(?:run|check)\s).)*?)\bexpect\s+([01])\b", re.S | re.M)

rows, fail, counts = [], False, {}
for m in modules:
    src = open(os.path.join(here, m + ".als")).read()
    expected = {name: (kind, int(e)) for kind, name, _, e in CMD.findall(src)}
    declared = re.findall(r"^(?:run|check)\s+(\w+)", src, re.M)
    receipt_path = os.path.join(w, m, "receipt.json")
    seconds = open(os.path.join(w, m + ".seconds")).read().strip()
    if not os.path.exists(receipt_path):
        log = open(os.path.join(w, m + ".log")).read().strip().splitlines()
        why = next((l for l in log if "rror" in l), log[-1] if log else "no output")
        rows.append(f"| {m} | (all) | | | no receipt: `{why[:120]}` | FAIL |")
        fail = True
        continue
    commands = json.load(open(receipt_path))["commands"]
    for name in declared:
        kind = name.split("_", 1)[0]
        cmdtype, exp = expected.get(name, ("?", None))
        verdict, note = "PASS", ""
        if exp is None:
            verdict, note = "FAIL", "no expect in the source"
        elif KIND_EXPECT.get(kind) != exp:
            verdict, note = "FAIL", f"a {kind}_ command must expect {KIND_EXPECT.get(kind)}"
        entry = commands.get(name)
        if entry is None:
            observed = "not run"
            verdict = "FAIL"
        else:
            found = "solution" in entry
            if cmdtype == "run":
                observed = "instance" if found else "no instance"
            else:
                observed = "counterexample" if found else "no counterexample"
            if exp is not None and int(found) != exp:
                verdict = "FAIL"
        want = {("run", 1): "instance", ("check", 1): "counterexample",
                ("check", 0): "no counterexample", ("run", 0): "no instance"}.get((cmdtype, exp), "?")
        counts[(kind, verdict)] = counts.get((kind, verdict), 0) + 1
        fail |= verdict != "PASS"
        rows.append(f"| {m}.als | `{name}` | {want} | {observed} | {note} | {verdict} |")
    rows.append(f"| {m}.als | | | | {len(declared)} commands in {seconds} s | |")

print("# Results: the PQ-TFTP domain model in Alloy\n")
print(f"Run by `check.sh` on {socket.gethostname()} as {os.environ.get('USER', '?')}, "
      f"{datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%MZ')}.  "
      f"Alloy: {version}.  Java: {java_version}.\n")
print("| Module | Command | Expected | Observed | Note | Verdict |")
print("|---|---|---|---|---|---|")
print("\n".join(rows))
print()
for kind in ("Show", "Claim", "Finding", "Needed"):
    p, f = counts.get((kind, "PASS"), 0), counts.get((kind, "FAIL"), 0)
    print(f"- {kind}_: {p} PASS, {f} FAIL")
print()
print("Every command gave its expected result." if not fail else "**Some command did not give its expected result.**")
sys.exit(1 if fail else 0)
PY
