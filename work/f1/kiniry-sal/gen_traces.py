#!/usr/bin/env python3
"""Turn the F1 traces of pq-tftp/traces/corpus into SAL trace checks.

    python3 gen_traces.py <corpus-dir> <out-dir>

For each trace the model can judge, writes <out-dir>/t_f1_NNN.sal: a context
that instantiates f1_transfer.sal with the ICD's own numbers, a driver module
that feeds the trace's inputs one step at a time and compares the outputs of
each step with the trace's, and two assertions:

    tNNN_matches: G(ok)          every step's outputs match the trace's
    tNNN_reaches_end: G(pc <= N) false exactly when all N steps were taken

For an accept trace, check.sh expects `tNNN_matches` proved (k-induction,
which here reduces to its base case, a search of every path from the start
to the depth where the driver stops) and `tNNN_reaches_end` refuted, which
shows the run is not cut short.  For a reject trace it expects
`tNNN_matches` refuted, and `tNNN_agrees_before_last` proved: the outputs
differ from the trace's at its last step, and at no step before it.  For a
reject trace in MUTANT_OF it also expects `tNNN_mutant_matches` proved: the
mutant carrying the trace's defect permits the trace.

Writes <out-dir>/manifest.tsv: one line per F1 trace, with its scope and,
for a trace out of scope, the reason.

The translator computes the lexical facts the model takes in place of
strings (README.md, "Lexical facts").  It does nothing else: every decision
about what a step emits is made by the SAL model.
"""

import json
import os
import re
import sys

# The trace instance's parameters: the ICD's numbers.  Order as in
# f1_transfer{BMAX, LMAX, SMAX, GMAX, RMAXB, BSDEF, BSMIN, BSOPT, TOMAX, OPTMAX}.
BMAX, LMAX, SMAX, GMAX, RMAXB = 65535, 65535, 4294967295, 255, 255
BSDEF, BSMIN, BSOPT, TOMAX, OPTMAX = 512, 8, 65464, 255, 16
INSTANCE = "f1_transfer{%d, %d, %d, %d, %d, %d, %d, %d, %d, %d}" % (
    BMAX, LMAX, SMAX, GMAX, RMAXB, BSDEF, BSMIN, BSOPT, TOMAX, OPTMAX)

FIVE = ("blksize", "timeout", "tsize", "pqsid", "pqnonce")
ENDPOINTS = ("device", "server", "server_tid", "server_tid2", "device2", "intruder")
SERVER_HOST = ("server", "server_tid", "server_tid2")
ORDER = ("BIND_PEER", "NEGOTIATED", "DELIVER", "SEND", "SET_TIMER",
         "CANCEL_TIMER", "REQUEST_DATA", "DONE")

# Traces outside the model, and why.  Every other F1 trace is translated.
OUT_OF_SCOPE = {}

# Reject traces whose defect one of the model's mutants carries.  For each,
# the context also runs the trace against that mutant, which must permit it:
# the property that catches the mutant is then the reason the trace is
# forbidden.
MUTANT_OF = {
    "PQT-TR-F1-003": "m_apprentice",
    "PQT-TR-F1-008": "m_const_bs",
    "PQT-TR-F1-011": "m_foreign_to_peer",
    "PQT-TR-F1-012": "m_foreign_abort",
    "PQT-TR-F1-025": "m_no_dally",
}


class OutOfScope(Exception):
    pass


# ---------------------------------------------------------------- lexical facts

def is_decimal(s):
    """D-F1-7: 1 to 10 ASCII digits whose value is below 2^32."""
    return isinstance(s, str) and re.fullmatch(r"[0-9]{1,10}", s) is not None \
        and int(s) < 2 ** 32


def leading_zero(s):
    return isinstance(s, str) and len(s) > 1 and s[0] == "0"


def canonical(s):
    return is_decimal(s) and not leading_zero(s)


def hexform(s, n):
    """D-F1-7: n lowercase hexadecimal digits."""
    return isinstance(s, str) and re.fullmatch(r"[0-9a-f]{%d}" % n, s) is not None


def cap(v, top):
    return v if v <= top else top


def num(s, top):
    return cap(int(s), top) if is_decimal(s) else 0


def size(v):
    """A size: a file size, free space, tsize_max, or a tsize value."""
    if v > SMAX:
        raise OutOfScope("a size above 2^32 - 1")
    return v


def size_opt(s):
    return size(int(s)) if is_decimal(s) else 0


def options(p):
    """[(lowercased name, value, original name)], in wire order."""
    out = []
    for name, value in p.get("options", []):
        if not isinstance(value, str):
            raise OutOfScope("an option value is a symbol")
        out.append((name.lower(), value, name))
    return out


def first(opts, name):
    for n, v, _ in opts:
        if n == name:
            return v
    return None


def encodable(p):
    """D-F2-4, for an RRQ or WRQ: what pqt_encode accepts."""
    opts = options(p)
    names = [n for n, _, _ in opts]
    strings = [p["filename"], p["mode"]] + [o for _, _, o in opts] + [v for _, v, _ in opts]
    length = 2 + len(p["filename"]) + 1 + len(p["mode"]) + 1 + sum(
        len(o) + 1 + len(v) + 1 for _, v, o in opts)
    return (p["filename"] != "" and all("\x00" not in s for s in strings)
            and all(n != "" for n in names) and len(set(names)) == len(names)
            and len(opts) <= 16 and length <= 512)


def b(x):
    return "TRUE" if x else "FALSE"


def rq_facts(p):
    """Rq: the initiator's request (START)."""
    opts = options(p)
    bs, to, ts = first(opts, "blksize"), first(opts, "timeout"), first(opts, "tsize")
    sid, nonce = first(opts, "pqsid"), first(opts, "pqnonce")
    f = dict(
        wrq=p["op"] == "WRQ", enc=encodable(p), octet=p["mode"].lower() == "octet",
        unknown=any(n not in FIVE for n, _, _ in opts), nopts=min(len(opts), OPTMAX + 1),
        bs_n=bs is not None, bs_c=canonical(bs), bs=num(bs, LMAX),
        to_n=to is not None, to_c=canonical(to), tov=num(to, TOMAX + 1),
        ts_n=ts is not None, ts_c=canonical(ts), ts=size_opt(ts),
        sid_n=sid is not None, nonce_n=nonce is not None,
        pq_forms=hexform(sid, 16) and hexform(nonce, 32))
    return rec(f)


def rd_facts(p, facts):
    """Rd: a request at port 69 and the driver's facts (REQUEST, request_decide)."""
    if p["op"] not in ("RRQ", "WRQ"):
        f = dict(is_req=False, wrq=False, octet=False, fexists=False, permitted=False,
                 prot=False, session=False, fsize=0, space=0, bs_n=False, bs_d=False,
                 bs=0, to_n=False, to_d=False, to_lz=False, tov=0, ts_n=False,
                 ts_d=False, ts_lz=False, ts=0, pq_ok=False)
        return rec(f)
    opts = options(p)
    bs, to, ts = first(opts, "blksize"), first(opts, "timeout"), first(opts, "tsize")
    sid, nonce = first(opts, "pqsid"), first(opts, "pqnonce")
    f = dict(
        is_req=True, wrq=p["op"] == "WRQ", octet=p["mode"].lower() == "octet",
        fexists=facts.get("file_exists", 0) == 1, permitted=facts.get("file_permitted", 0) == 1,
        prot=facts.get("resource_protected", 0) == 1, session=facts.get("session_valid", 0) == 1,
        fsize=size(facts.get("file_size", 0)), space=size(facts.get("space_available", 0)),
        bs_n=bs is not None, bs_d=is_decimal(bs), bs=num(bs, LMAX),
        to_n=to is not None, to_d=is_decimal(to), to_lz=leading_zero(to), tov=num(to, TOMAX + 1),
        ts_n=ts is not None, ts_d=is_decimal(ts), ts_lz=leading_zero(ts), ts=size_opt(ts),
        pq_ok=hexform(sid, 16) and hexform(nonce, 32))
    return rec(f)


def oa_facts(request, oack):
    """Oa: an OACK, and how it compares with the request it answers."""
    ro, oo = options(request), options(oack)
    def same(name):
        r, o = first(ro, name), first(oo, name)
        return r is not None and o is not None and r == o
    bs, to, ts = first(oo, "blksize"), first(oo, "timeout"), first(oo, "tsize")
    f = dict(
        bs_n=bs is not None, bs_d=is_decimal(bs), bs=num(bs, LMAX),
        to_n=to is not None, to_same=same("timeout"), tov=num(to, TOMAX + 1),
        ts_n=ts is not None, ts_d=is_decimal(ts), ts_same=same("tsize"), ts=size_opt(ts),
        sid_n=first(oo, "pqsid") is not None, sid_same=same("pqsid"),
        nonce_n=first(oo, "pqnonce") is not None, nonce_same=same("pqnonce"),
        other_n=any(n not in FIVE for n, _, _ in oo))
    return rec(f)


def rec(f):
    items = []
    for k, v in f.items():
        items.append("%s := %s" % (k, b(v) if isinstance(v, bool) else str(v)))
    return "(# " + ", ".join(items) + " #)"


# ---------------------------------------------------------------- setup

FEATURES = {"BLKSIZE": "f_bs", "TSIZE": "f_ts", "TIMEOUT": "f_to", "PQ": "f_pq",
            "PQ_REQUIRED": "f_pqreq", "WRITE": "f_wr"}


def cfg_rec(c):
    if c.get("retransmit_max", 0) > RMAXB:
        raise OutOfScope("retransmit_max above the instance's bound")
    return rec(dict(role="F!initiator" if c["role"] == "INITIATOR" else "F!responder",
                    dir="F!rd" if c["direction"] == "READ" else "F!wr",
                    pqreq=c.get("pq_required", 0) == 1, rmax=c.get("retransmit_max", 0),
                    bsmax=cap(c.get("blksize_max", 0), LMAX), tsmax=size(c.get("tsize_max", 0))))


def bld_rec(bd):
    feats = bd.get("features", [])
    f = {v: (k in feats) for k, v in FEATURES.items()}
    f.update(maxopt=min(bd.get("max_options", 0), OPTMAX + 1),
             bsmax=cap(bd.get("blksize_max", 0), LMAX), tsmax=size(bd.get("tsize_max", 0)),
             tmin=cap(bd.get("timeout_min_s", 0), TOMAX + 1),
             tmax=cap(bd.get("timeout_max_s", 0), TOMAX + 1))
    return rec(f)


def check_endpoints(t):
    eps = t.get("endpoints", {})
    for name in eps:
        if name not in ENDPOINTS:
            raise OutOfScope("endpoint %s is not one of the model's names" % name)
    host = {k: v.rsplit(":", 1)[0] for k, v in eps.items()}
    srv = host.get("server")
    for k, h in host.items():
        if (k in SERVER_HOST) != (h == srv):
            raise OutOfScope("endpoint %s does not follow A4's host layout" % k)


# ---------------------------------------------------------------- values

def length(v):
    if isinstance(v, dict) and "len" in v:
        return v["len"]
    if isinstance(v, str) and v.startswith("hex:"):
        return (len(v) - 4) // 2
    raise OutOfScope("a payload whose length is not given")


def ep(name):
    if name not in ENDPOINTS:
        raise OutOfScope("endpoint %s" % name)
    return "F!" + name


OPS = {"RRQ": "F!rrq", "WRQ": "F!wrq", "DATA": "F!data", "ACK": "F!ack",
       "ERROR": "F!error", "OACK": "F!oack"}


def op(name):
    return OPS.get(name, "F!other")


def code(c):
    return c if c <= 8 else 9


# ---------------------------------------------------------------- events

def event(t, e, request):
    """The SAL Ev literal for one step's input.  `request` is the request the
    START step sent, for the facts of a later OACK."""
    k = e["event"]
    f = dict(kind="F!e_none", src="F!nobody", op="F!other", blk=0, len=0, code=0,
             tgen=0, rq="F!RQ_NONE", rd="F!RD_NONE", oa="F!OA_NONE")
    if k == "START":
        if e.get("server") != "server":
            raise OutOfScope("START names a server other than `server`")
        f.update(kind="F!e_start", rq=rq_facts(e["request"]))
    elif k == "REQUEST":
        f.update(kind="F!e_request", src=ep(e["source"]),
                 rd=rd_facts(e["packet"], e.get("facts", {})))
    elif k == "PACKET":
        p = e["packet"]
        f.update(kind="F!e_packet", src=ep(e["source"]), op=op(p["op"]))
        if p["op"] == "DATA":
            if p["block"] > BMAX:
                raise OutOfScope("a block number above 65535")
            f.update(blk=p["block"], len=length(p["payload"]))
        elif p["op"] == "ACK":
            f.update(blk=p["block"])
        elif p["op"] == "ERROR":
            f.update(code=code(p["code"]))
        elif p["op"] == "OACK":
            if request is None:
                raise OutOfScope("an OACK with no request before it")
            f.update(oa=oa_facts(request, p))
    elif k == "MALFORMED":
        f.update(kind="F!e_malformed", src=ep(e["source"]))
    elif k == "TIMER":
        if e["generation"] > GMAX:
            raise OutOfScope("a generation above the instance's bound")
        f.update(kind="F!e_timer", tgen=e["generation"])
    elif k == "DATA_READY":
        f.update(kind="F!e_data_ready", blk=e["block"], len=cap(length(e["data"]), LMAX))
    elif k in ("SOURCE_ERROR", "SINK_ERROR", "CANCEL"):
        f.update(kind="F!e_" + k.lower(), code=code(e["error_code"]))
    else:
        raise OutOfScope("event %s" % k)
    return rec(f)


# ---------------------------------------------------------------- outputs

def agreed_match(a, var):
    acc = set(a.get("accepted", []))
    terms = ["%s.bs = %d" % (var, a["blksize"]),
             "%s.tos = %d" % (var, a["timeout_s"]),
             "%s.tsk = %s" % (var, b(a["tsize_known"] == 1)),
             "%s.ts = %d" % (var, a["tsize"]),
             "%s.pq = %s" % (var, b(a["pq"] == 1)),
             "%s.a_bs = %s" % (var, b("blksize" in acc)),
             "%s.a_to = %s" % (var, b("timeout" in acc)),
             "%s.a_ts = %s" % (var, b("tsize" in acc)),
             "%s.a_pq = %s" % (var, b("pq" in acc))]
    return terms


def oack_match(p, var):
    """An OACK the machine sends is built from `agreed` alone (D-F1-7): the
    accepted options in table order, with their agreed values."""
    opts = options(p)
    names = [n for n, _, _ in opts]
    want = [n for n in ("blksize", "timeout", "tsize", "pqsid", "pqnonce") if n in names]
    if names != want:
        return ["FALSE"]   # not in table order: no step of the model sends it
    t = ["%s.a_bs = %s" % (var, b("blksize" in names)),
         "%s.a_to = %s" % (var, b("timeout" in names)),
         "%s.a_ts = %s" % (var, b("tsize" in names)),
         "%s.a_pq = %s" % (var, b("pqsid" in names and "pqnonce" in names))]
    for n, v, _ in opts:
        if n == "blksize":
            t.append("%s.bs = %d" % (var, int(v)))
        elif n == "timeout":
            t.append("%s.tos = %d" % (var, int(v)))
        elif n == "tsize":
            t.append("%s.ts = %d" % (var, int(v)))
    return t


def outputs(step, request, dally_ms=None):
    """The SAL predicate over `out` (and `ag`) that one step's expected
    output satisfies.  Fields the trace omits are unconstrained.  SET_TIMER's
    ms is not compared (A2), except that a timer whose ms is not the
    configuration's dally_ms is not the dally timer (D-F1-3: "The dally timer
    is SET_TIMER(dally_ms)")."""
    status = step.get("status", "OK")
    acts = step["out"]
    if status != "OK":
        if acts:
            raise OutOfScope("actions with a status other than OK")
        return ["out = F!A_ESTATE" if status == "E_STATE" else "out = F!A_EINVAL"]
    kinds = [a["action"] for a in acts]
    if len(set(kinds)) != len(kinds) or kinds != [k for k in ORDER if k in kinds]:
        return ["FALSE"]   # every row of D-F1-1 emits each kind once, in ORDER
    t = ["out.st = F!st_ok"]
    by = {a["action"]: a for a in acts}
    a = by.get("BIND_PEER")
    t.append("out.bind = %s" % b(a is not None))
    if a is not None:
        t.append("out.bind_to = %s" % ep(a["dest"]))
    a = by.get("NEGOTIATED")
    t.append("out.neg = %s" % b(a is not None))
    if a is not None:
        t += agreed_match(a["agreed"], "ag")
    a = by.get("DELIVER")
    t.append("out.dlv = %s" % b(a is not None))
    if a is not None:
        t.append("out.dlv_blk = %d" % a["block"])
        if "data" in a:
            t.append("out.dlv_len = %d" % length(a["data"]))
    a = by.get("SEND")
    t.append("out.snd.on = %s" % b(a is not None))
    if a is not None:
        p = a["packet"]
        t.append("out.snd.dst = %s" % ep(a["dest"]))
        t.append("out.snd.op = %s" % op(p["op"]))
        if p["op"] == "DATA":
            t.append("out.snd.blk = %d" % p["block"])
            if "payload" in p:
                t.append("out.snd.len = %d" % length(p["payload"]))
        elif p["op"] == "ACK":
            t.append("out.snd.blk = %d" % p["block"])
        elif p["op"] == "ERROR":
            if "code" in p:
                t.append("out.snd.code = %d" % code(p["code"]))
        elif p["op"] == "OACK":
            t += oack_match(p, "ag")
        elif p["op"] in ("RRQ", "WRQ"):
            if request is None or p != request:
                return ["FALSE"]   # the machine sends the request it was given
        else:
            raise OutOfScope("SEND of %s" % p["op"])
    a = by.get("SET_TIMER")
    t.append("out.tmr.on = %s" % b(a is not None))
    if a is not None and "generation" in a:
        t.append("out.tmr.gen = %d" % a["generation"])
    if a is not None and dally_ms is not None and a.get("ms") != dally_ms:
        t.append("out.tmr.kind = F!t_rto")
    t.append("out.cxl = %s" % b("CANCEL_TIMER" in by))
    a = by.get("REQUEST_DATA")
    t.append("out.rqd = %s" % b(a is not None))
    if a is not None:
        t.append("out.rqd_blk = %d" % a["block"])
    a = by.get("DONE")
    t.append("out.done.on = %s" % b(a is not None))
    if a is not None:
        t.append("out.done.outcome = F!%s" % a["outcome"].lower())
        t.append("out.done.code = %d" % code(a["error_code"]))
    return t


# ---------------------------------------------------------------- function subjects

def decide_match(k, out):
    d = "d%d" % k
    if out is None:
        return ["%s.st = F!st_e_invalid" % d]
    if out["verdict"] == "REFUSE":
        return ["%s.st = F!st_ok" % d, "NOT %s.proceed" % d,
                "%s.code = %d" % (d, out["error_code"])]
    return (["%s.st = F!st_ok" % d, "%s.proceed" % d,
             "%s.oack = %s" % (d, b(out["send_oack"] == 1))]
            + agreed_match(out["agreed"], "%s.ag" % d))


def oack_check_match(k, out):
    if out["verdict"] == "REJECT":
        return ["NOT v%d" % k]
    return ["v%d" % k] + agreed_match(out["agreed"], "a%d" % k)


# Criteria a trace witnesses that its check cannot speak to, and why.
NOT_COVERED = {
    "PQT-SC-208.1": "SET_TIMER's ms is not compared (A2)",
    "PQT-SC-105.3": "ERROR message text is not in the model, so it cannot matter (A3)",
    "PQT-SC-104.1": "a property of representations; the trace instance's Block is 16 bits",
}


# ---------------------------------------------------------------- one trace

def translate(t):
    tid = t["id"].lower().replace("pqt-tr-", "t_").replace("-", "_")
    n3 = t["id"][-3:]
    subject = t["subject"]
    steps = t["steps"]
    N = len(steps)
    setup = t.get("setup", {})
    consts, matches = [], []
    if subject == "endpoint":
        check_endpoints(t)
        cfg = cfg_rec(setup["config"])
        bld = bld_rec(setup.get("build", {}))
        request = None
        for k, s in enumerate(steps):
            e = s["in"]
            consts.append("  e%d: F!Ev = %s;" % (k, event(t, e, request)))
            sent = e["request"] if e["event"] == "START" else request
            matches.append(outputs(s, sent, setup["config"].get("dally_ms")))
            if e["event"] == "START" and s.get("status", "OK") == "OK":
                request = e["request"]
        module = "run: MODULE = driver || F!endpoint[F!m_none];"
        inputs = "INPUT out: F!Out, ag: F!Agr"
        evs = ["e%d" % k for k in range(N)]
    elif subject == "request_decide":
        cfg = ("(# role := F!responder, dir := F!rd, pqreq := FALSE, rmax := 0, "
               "bsmax := 0, tsmax := 0 #)")
        bld = bld_rec(setup.get("build", {}))
        for k, s in enumerate(steps):
            e = s["in"]
            out = None if s.get("status", "OK") != "OK" else s["out"]
            consts.append("  rd%d: F!Rd = %s;" % (k, rd_facts(e["packet"], e.get("facts", {}))))
            consts.append("  d%d: F!Dec = F!decide(BLD, rd%d);" % (k, k))
            matches.append(decide_match(k, out))
        module, inputs = "run: MODULE = driver;", None
        evs = ["F!NOEV"] * N
    elif subject == "oack_check":
        cfg = cfg_rec(setup["config"])
        bld = bld_rec({})
        for k, s in enumerate(steps):
            e = s["in"]
            if s.get("status", "OK") != "OK":
                raise OutOfScope("an oack_check step with a status other than OK")
            consts.append("  rq%d: F!Rq = %s;" % (k, rq_facts(e["request"])))
            consts.append("  oa%d: F!Oa = %s;" % (k, oa_facts(e["request"], e["oack"])))
            consts.append("  v%d: BOOLEAN = F!oack_check(CFG, rq%d, oa%d);" % (k, k, k))
            consts.append("  a%d: F!Agr = F!oack_ag(oa%d);" % (k, k))
            matches.append(oack_check_match(k, s["out"]))
        module, inputs = "run: MODULE = driver;", None
        evs = ["F!NOEV"] * N
    else:
        raise OutOfScope("subject %s" % subject)

    L = []
    L.append("%% Generated by gen_traces.py from pq-tftp/traces/corpus/%s.json.  Do not edit." % t["id"].lower())
    L.append("%% %s (%s, %s): %s" % (t["id"], t["verdict"], subject, t["title"]))
    L.append("%% Witnesses: %s" % ", ".join(t["witnesses"]))
    L.append("%s: CONTEXT =" % tid)
    L.append("BEGIN")
    L.append("  F: CONTEXT = %s;" % INSTANCE)
    L.append("")
    L.append("  CFG: F!Cfg = %s;" % cfg)
    L.append("  BLD: F!Bld = %s;" % bld)
    L.append("")
    L.append("  % The input of each step, as the model reads it.")
    L += consts
    L.append("")
    L.append("  driver: MODULE =")
    L.append("  BEGIN")
    if inputs:
        L.append("    " + inputs)
    L.append("    OUTPUT ev: F!Ev, cfg: F!Cfg, bld: F!Bld, pc: [0..%d], ok: BOOLEAN" % (N + 1))
    L.append("    % In the state where pc = k, ev is step k's input (A13).  The actions")
    L.append("    % of step k are in the next state, where pc = k + 1 and ok compares them.")
    L.append("    DEFINITION ok =")
    for i, m in enumerate(matches):
        L.append("      %s pc = %d THEN %% step %d" % ("IF" if i == 0 else "ELSIF", i + 1, i))
        L.append("        " + "\n        AND ".join(m))
    L.append("      ELSE TRUE ENDIF")
    L.append("    INITIALIZATION pc = 0; ev = %s; cfg = CFG; bld = BLD" % evs[0])
    L.append("    TRANSITION")
    L.append("    [")
    L.append("      next_step: pc <= %d --> pc' = pc + 1;" % N)
    later = evs[1:]
    if later:
        L.append("        ev' = " + " ".join("%s pc = %d THEN %s" % ("IF" if i == 0 else "ELSIF", i, e)
                                         for i, e in enumerate(later)) + " ELSE F!NOEV ENDIF")
    else:
        L.append("        ev' = F!NOEV")
    L.append("      []")
    L.append("      ELSE -->")
    L.append("    ]")
    L.append("  END;")
    L.append("")
    L.append("  " + module)
    L.append("  t%s_matches: THEOREM run |- G(ok);" % n3)
    L.append("  t%s_reaches_end: THEOREM run |- G(pc <= %d);" % (n3, N))
    if t["verdict"] == "reject":
        L.append("  % Every step before the last is as the trace says.")
        L.append("  t%s_agrees_before_last: THEOREM run |- G(pc < %d => ok);" % (n3, N))
    if t["id"] in MUTANT_OF:
        L.append("  run_mutant: MODULE = driver || F!endpoint[F!%s];" % MUTANT_OF[t["id"]])
        L.append("  t%s_mutant_matches: THEOREM run_mutant |- G(ok);" % n3)
    L.append("END")
    notes = "; ".join("%s: %s" % (w, NOT_COVERED[w]) for w in t["witnesses"] if w in NOT_COVERED)
    return tid, N, "\n".join(L) + "\n", notes


def main():
    corpus, outdir = sys.argv[1], sys.argv[2]
    os.makedirs(outdir, exist_ok=True)
    rows = []
    for name in sorted(os.listdir(corpus)):
        if not name.startswith("pqt-tr-f1-") or not name.endswith(".json"):
            continue
        with open(os.path.join(corpus, name)) as fh:
            t = json.load(fh)
        n3 = t["id"][-3:]
        if t["id"] in OUT_OF_SCOPE:
            rows.append((t["id"], t["verdict"], t["subject"], len(t["steps"]), "-", "out", "-",
                         OUT_OF_SCOPE[t["id"]]))
            continue
        try:
            tid, N, text, notes = translate(t)
        except OutOfScope as e:
            rows.append((t["id"], t["verdict"], t["subject"], len(t["steps"]), "-", "out", "-", str(e)))
            continue
        with open(os.path.join(outdir, tid + ".sal"), "w") as fh:
            fh.write(text)
        rows.append((t["id"], t["verdict"], t["subject"], N, tid, "in",
                     MUTANT_OF.get(t["id"], "-"), notes))
    with open(os.path.join(outdir, "manifest.tsv"), "w") as fh:
        fh.write("id\tverdict\tsubject\tsteps\tcontext\tscope\tmutant\tnote\n")
        for r in rows:
            fh.write("\t".join(str(x) for x in r) + "\n")


if __name__ == "__main__":
    main()
