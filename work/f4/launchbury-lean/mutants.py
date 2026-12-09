#!/usr/bin/env python3
"""Mutants of the Lean model, ported from the Cryptol model's (work/f4/launchbury-cryptol/mutants.sh).

Each mutant is one edit to F4.lean, applied to a copy of this folder.  Two judges run on the copy:
  proofs  `lake build F4Props`: the payload properties (README.md, "What is proved")
  traces  tools/traces2lean.py --run: the six integrity traces
A control run on an unchanged copy comes first and must pass both.  Each mutant has an expected
outcome per judge: REJECTED, or SURVIVED where the behavior lies outside what that judge covers.
Exits 1 if any outcome differs from the expected one.

Usage: python3 -I mutants.py            (CORPUS overrides the trace corpus)
"""
import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.environ.get("CORPUS", os.path.normpath(os.path.join(HERE, "../../../pq-tftp/traces/corpus")))

R, S = "REJECTED", "SURVIVED"
# id, change, old text, new text, expected (proofs, traces), and for a proof rejection the property
MUTANTS = [
    ("M101", "wrap tags ACKs under the data key",
     "tag := mac s.kack p.block 0 Zero.zero }\n    else p", "tag := mac s.kdata p.block 0 Zero.zero }\n    else p",
     (R, R), "P011"),
    ("M102", "an ADATA tagged under the ACK key also passes",
     "then pass { p with op := OP_DATA, tag := Zero.zero } else failure s)",
     "then pass { p with op := OP_DATA, tag := Zero.zero }\n"
     "       else if p.tag = mac s.kack p.block p.plen p.payload then pass { p with op := OP_DATA, tag := Zero.zero }\n"
     "       else failure s)",
     (R, R), "P020"),
    ("M103", "ABORT one failure late",
     "aborted := decide (f = s.maxf) }, status := ST_OK,\n    verdict := if f = s.maxf then",
     "aborted := decide (f > s.maxf) }, status := ST_OK,\n    verdict := if f > s.maxf then",
     (S, R), "not in the Lean set (P003, P030)"),
    ("M104", "a PASS resets the count",
     "let pass := fun (q : Packet α T) => ({ st := s,",
     "let pass := fun (q : Packet α T) => ({ st := { s with fails := 0 },",
     (S, R), "not in the Lean set (P025, P026)"),
    ("M105", "ERROR counts as a failure",
     "  else pass p\n", "  else if p.op = OP_ERROR then failure s else pass p\n",
     (S, R), "not in the Lean set (P025)"),
    ("M106", "the data tag does not cover the block number",
     "mac s.kdata p.block p.plen p.payload", "mac s.kdata 0 p.plen p.payload",
     (R, R), "P010"),
    ("M107", "a plain DATA passes",
     "else if p.op = OP_DATA ∨ p.op = OP_ACK then failure s", "else if p.op = OP_ACK then failure s",
     (S, R), "not in the Lean set (P023)"),
    ("M108", "F1 is given the ADATA itself",
     "then pass { p with op := OP_DATA, tag := Zero.zero } else failure s)", "then pass p else failure s)",
     (R, R), "P022"),
    ("M109", "wipe leaves the ACK key",
     "{ s with kdata := Zero.zero, kack := Zero.zero, wiped := true }", "{ s with kdata := Zero.zero, wiped := true }",
     (S, S), "not in the Lean set (P040); no trace wipes"),
    ("M110", "the model reads a payload octet",
     "else if p.op = OP_DATA ∨ p.op = OP_ACK then failure s",
     "else if p.op = OP_DATA ∨ p.op = OP_ACK ∨ (p.payload : List UInt8).head? = some 0xff then failure s",
     (R, R), "does not typecheck: α is abstract"),
    ("M111", "a bad-tag ADATA is refused (E_STATE), not counted",
     "then pass { p with op := OP_DATA, tag := Zero.zero } else failure s)",
     "then pass { p with op := OP_DATA, tag := Zero.zero } else refused s)",
     (R, R), "P020"),
    ("M112", "a bad-tag AACK is refused (E_STATE), not counted",
     "then pass { p with op := OP_ACK, tag := Zero.zero } else failure s)",
     "then pass { p with op := OP_ACK, tag := Zero.zero } else refused s)",
     (R, R), "P021"),
    ("M113", "a refused init keeps both keys",
     "{ kdata := Zero.zero, kack := Zero.zero, maxf := 0,", "{ kdata := kd, kack := ka, maxf := 0,",
     (S, S), "not in the Lean set (P002); no trace has auth_failure_max 0"),
    ("M114", "init accepts auth_failure_max above PQT-PAR-07",
     "if m = 0 ∨ m > PQT_PAR_07 then", "if m = 0 then",
     (S, R), "not in the Lean set (P002); PQT-TR-F4-003 sets 10"),
]


def judge(d):
    """(proofs, traces) for the folder d: True if the judge passes."""
    pr = subprocess.run(["lake", "build", "F4Props"], cwd=d, capture_output=True, text=True)
    first = next((l for l in pr.stdout.splitlines() if "error:" in l), "")
    tb = subprocess.run(["lake", "build", "TraceInst"], cwd=d, capture_output=True, text=True)
    tr = subprocess.run([sys.executable, "-I", "tools/traces2lean.py", CORPUS, "traces/Traces.lean", "--run"],
                        cwd=d, capture_output=True, text=True)
    return pr.returncode == 0, tb.returncode == 0 and tr.returncode == 0, first


def copy():
    d = tempfile.mkdtemp(prefix="f4lean-")
    shutil.copytree(HERE, d, dirs_exist_ok=True, ignore=shutil.ignore_patterns(".lake"))
    return d


def main():
    d = copy()
    p, t, _ = judge(d)
    if not (p and t):
        sys.exit(f"FAIL control: the unmutated model fails (proofs {p}, traces {t})")
    print("ok   control: the unmutated model passes the proofs and the traces")
    bad = 0
    for mid, what, old, new, (ep, et), why in MUTANTS:
        d = copy()
        f = os.path.join(d, "F4.lean")
        src = open(f).read()
        if old not in src:
            print(f"FAIL SL-LEAN-{mid}: edit did nothing ({what})"); bad = 1; continue
        open(f, "w").write(src.replace(old, new))
        p, t, first = judge(d)
        gp, gt = (S if p else R), (S if t else R)
        ok = (gp, gt) == (ep, et)
        bad |= not ok
        at = f"  [{first.split('error: ')[-1][:90]}]" if not p else ""
        print(f"{'ok  ' if ok else 'FAIL'} SL-LEAN-{mid} proofs {gp:8} traces {gt:8} ({what}; {why}){at}")
        shutil.rmtree(d, ignore_errors=True)
    sys.exit(bad)


if __name__ == "__main__":
    main()
