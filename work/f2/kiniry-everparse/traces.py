"""traces.py: the F2 decode traces as input for decide, and the verdicts back.

    python3 -I traces.py steps   <corpus dir>             > steps.txt
    python3 -I traces.py compare <corpus dir> <decisions> > table.md

`steps` writes one line per decode step of every pqt-tr-f2-*.json trace, in
the input format of decide.c.  `compare` reads decide's output and judges
each step at the only level a validator answers, accept or reject:

  - in an accept trace, a step must be accepted exactly when its expected
    error is OK;
  - in a reject trace, the step shows a plausible mistake, so the validator
    agrees with the ICD when its answer differs from the one the step shows.

A step whose expected error is DUPLICATE_OPTION and which the validator
accepts is a GAP, not a disagreement: Tftp.3d does not capture duplicate
option names (PQT-SC-109.1), and the caller must check them.  Encode traces
are listed as out of scope, since 3d generates no encoder.

compare exits 1 if any step disagrees.
"""
import collections
import glob
import json
import os
import sys

GAP_ERRORS = {"DUPLICATE_OPTION": "PQT-SC-109.1, duplicate names are the caller's check"}


def traces(corpus):
    for path in sorted(glob.glob(os.path.join(corpus, "pqt-tr-f2-*.json"))):
        with open(path, encoding="utf-8") as f:
            yield json.load(f)


def decode_steps(trace):
    for k, step in enumerate(trace["steps"], 1):
        if "datagram" in step.get("in", {}):
            yield k, step


def steps(corpus):
    for t in traces(corpus):
        if t["subject"] != "decode":
            continue
        for k, step in decode_steps(t):
            dg = step["in"]["datagram"]
            assert dg.startswith("hex:"), dg
            hexs = dg[4:] or "-"
            lim = step["in"]["limits"]
            print("%s#%d %s %d %d %d" % (t["id"], k, hexs, lim["max_payload"],
                                         lim["max_options"], lim["pq_enabled"]))


def compare(corpus, decisions):
    got = {}
    with open(decisions, encoding="utf-8") as f:
        for line in f:
            label, verdict, *where = line.rstrip("\n").split(" ", 2)
            got[label] = (verdict == "ACCEPT", where[0] if where else "")
    rows, detail = [], []
    totals = collections.Counter()
    for t in traces(corpus):
        if t["subject"] != "decode":
            rows.append((t["id"], t["verdict"], len(t["steps"]), "", "", "",
                         "out of scope: an encode trace, and 3d generates no encoder"))
            totals["out of scope"] += len(t["steps"])
            continue
        agree = gap = disagree = 0
        for k, step in decode_steps(t):
            label = "%s#%d" % (t["id"], k)
            accepted, where = got[label]
            err = step["out"]["error"]
            shown_accept = err == "OK"
            if t["verdict"] == "accept":
                want_accept = shown_accept
            else:
                want_accept = not shown_accept
            if accepted == want_accept:
                agree += 1
                result = "agree"
            elif accepted and err in GAP_ERRORS:
                gap += 1
                result = "GAP (%s)" % GAP_ERRORS[err]
            else:
                disagree += 1
                result = "DISAGREE"
            detail.append((label, err, "accept" if want_accept else "reject",
                           "accept" if accepted else "reject: " + where, result))
        totals["agree"] += agree
        totals["gap"] += gap
        totals["disagree"] += disagree
        rows.append((t["id"], t["verdict"], agree + gap + disagree, agree, gap, disagree, t["title"]))
    print("| Trace | Verdict | Steps | Agree | Gap | Disagree | Title |")
    print("|---|---|---:|---:|---:|---:|---|")
    for r in rows:
        print("| %s | %s | %s | %s | %s | %s | %s |" % r)
    print()
    print("Decode steps: %d agree, %d gap, %d disagree; %d encode steps out of scope."
          % (totals["agree"], totals["gap"], totals["disagree"], totals["out of scope"]))
    print()
    print("| Step | Expected error | ICD says | Validator | Result |")
    print("|---|---|---|---|---|")
    for d in detail:
        print("| %s | %s | %s | %s | %s |" % d)
    return 1 if totals["disagree"] else 0


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "steps":
        steps(sys.argv[2])
    elif len(sys.argv) == 4 and sys.argv[1] == "compare":
        sys.exit(compare(sys.argv[2], sys.argv[3]))
    else:
        sys.exit(__doc__)
