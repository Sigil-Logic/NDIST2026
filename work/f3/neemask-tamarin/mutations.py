#!/usr/bin/env python3
"""Calibrate pqtftp.spthy: break the design on purpose and check that the
lemmas that should fail do fail.

Each mutation rewrites the model, runs Tamarin on the named lemmas, and
compares each result with the expected one.  Exit status 0 means every
mutation behaved as expected.

    python3 mutations.py            # all mutations
    python3 mutations.py NAME ...   # some

Needs tamarin-prover and maude on PATH.
"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = open(os.path.join(HERE, "pqtftp.spthy")).read()

SRV_B = """    let B     = <'RRQ', f, ro, $a, sid, X>
        Kx    = kdf(Ks, 'PQT-v1 transfer', h(B))"""
DEV_B = """    let B     = <'RRQ', f, ro, a, sid, X>
        Kx    = kdf(Ks, 'PQT-v1 transfer', h(B))"""
SRV_TH = "h(<'PQT-v1 transcript', h(pk(~skS)), N, ct>)"
DEV_TH = "h(<'PQT-v1 transcript', h(pkS), N, ct>)"
REUSE = [
    ("""    [ !Anchor($S, pkS), Fr(~D), Fr(~N), Fr(~ss) ]""",
     """    [ !Anchor($S, pkS), Fr(~D), Fr(~N), !Entropy($S, ~ss) ]"""),
    ("rule Device_KemInit:",
     "rule Bad_Entropy:\n    [ Fr(~ss) ] --[ OnlyOnce(<'entropy', $S>) ]-> [ !Entropy($S, ~ss) ]\n\n"
     "rule Device_KemInit:"),
]
NO_N = [(SRV_TH, SRV_TH.replace(" N,", "")), (DEV_TH, DEV_TH.replace(" N,", ""))]

# name: (what the mutation breaks, rewrites, {lemma: expected})
MUTATIONS = {
    "no_confirm_check": (
        "the device skips key confirmation (PQT-REQ-304)",
        [("In(<'KEMREPLY', sid, mac(Kc, sid)>)", "In(<'KEMREPLY', sid, anyconfirm>)")],
        {"server_authentication": "falsified", "block_integrity_and_binding": "verified"},
    ),
    "no_nonce_in_keys": (
        "the transfer nonce X is left out of the key derivation (PQT-SC-308.2)",
        [(SRV_B, SRV_B.replace("h(B)", "h(<'RRQ', f, ro, $a, sid>)")),
         (DEV_B, DEV_B.replace("h(B)", "h(<'RRQ', f, ro, a, sid>)"))],
        {"block_integrity_and_binding": "falsified", "request_agreement": "falsified",
         "ack_integrity": "falsified"},
    ),
    "oack_unbound": (
        "the agreed values are left out of the key derivation (PQT-SC-308.1)",
        [(SRV_B, SRV_B.replace("h(B)", "h(<'RRQ', f, ro, sid, X>)")),
         (DEV_B, DEV_B.replace("h(B)", "h(<'RRQ', f, ro, sid, X>)"))],
        {"block_integrity_and_binding": "falsified", "request_agreement": "falsified"},
    ),
    "request_unbound": (
        "the filename and options are left out of the key derivation (PQT-SC-308.1)",
        [(SRV_B, SRV_B.replace("h(B)", "h(<$a, sid, X>)")),
         (DEV_B, DEV_B.replace("h(B)", "h(<a, sid, X>)"))],
        {"block_integrity_and_binding": "falsified", "request_agreement": "falsified"},
    ),
    "no_nonce_in_transcript": (
        "the device nonce N is left out of the transcript, with fresh KEM entropy",
        NO_N,
        {"session_id_unique": "verified", "server_authentication": "verified"},
    ),
    "entropy_reused_with_N": (
        "the KEM entropy repeats (A-02 broken); N is in the transcript",
        REUSE,
        {"session_id_unique": "verified", "server_authentication": "verified",
         "block_integrity_and_binding": "verified"},
    ),
    "entropy_reused_without_N": (
        "the KEM entropy repeats (A-02 broken), and N is left out",
        REUSE + NO_N,
        {"session_id_unique": "falsified"},
    ),
}


def run(name):
    what, rewrites, expected = MUTATIONS[name]
    s = SRC
    for a, b in rewrites:
        if a not in s:
            return False, f"rewrite target not found: {a[:60]!r}"
        s = s.replace(a, b)
    with tempfile.NamedTemporaryFile("w", suffix=".spthy", delete=False) as f:
        f.write(s)
        path = f.name
    args = ["tamarin-prover"] + [f"--prove={l}" for l in expected] + [path]
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=900).stdout
    except subprocess.TimeoutExpired:
        return False, "timed out"
    finally:
        os.unlink(path)
    ok, lines = True, []
    for lemma, want in expected.items():
        m = re.search(rf"^\s*{lemma} \(all-traces\): (verified|falsified)", out, re.M)
        got = m.group(1) if m else "incomplete"
        good = got == want
        ok &= good
        lines.append(f"    {'ok ' if good else 'BAD'} {lemma}: {got} (expected {want})")
    return ok, f"{what}\n" + "\n".join(lines)


def main():
    names = sys.argv[1:] or list(MUTATIONS)
    all_ok = True
    for n in names:
        ok, report = run(n)
        all_ok &= ok
        print(f"{'PASS' if ok else 'FAIL'} {n}: {report}")
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
