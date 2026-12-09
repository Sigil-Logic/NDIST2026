#!/usr/bin/env python3
"""Run the PQ-TFTP trace corpus against the Python reference model.

Every trace in pq-tftp/traces/corpus is driven through the subject it names
(traces/README.md), and each step's outputs are compared with the step's
`out` under the corpus's matching rules.  An `accept` trace conforms when
every step matches; a `reject` trace conforms when some step does not.

Symbolic values (keys, nonces, tags, signatures) are evaluated to concrete
octets with the same crypto provider the parts use, so a term and the value a
part computes are equal exactly when the Dolev-Yao reading says they are, up
to the collisions the primitives are assumed not to have (ASSUMPTIONS.md A-01).

Usage:  run_traces.py [-v] [--corpus DIR] [ID-or-glob ...]
"""

import argparse
import fnmatch
import glob
import hashlib
import json
import os
import re
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from pqtftp import acceptance as f5, codec as f2, handshake as f3, integrity as f4  # noqa: E402
from pqtftp import transfer as f1, update as f6  # noqa: E402
from pqtftp.common import (FEATURE_BITS, OUTCOME_NAMES, STATUS_NAMES, BuildParams,  # noqa: E402
                           PqtError)
from pqtftp.crypto import KEM_SK_LEN, RefCrypto, lp  # noqa: E402
from pqtftp.endpoint import PqEndpoint  # noqa: E402

DEFAULT_CORPUS = os.path.normpath(os.path.join(HERE, "..", "..", "..", "..",
                                               "pq-tftp", "traces", "corpus"))
CRYPTO = RefCrypto()


class Mismatch(Exception):
    pass


class Blank:
    """n octets whose content the trace leaves free, without allocating them:
    the update agent passes data through by length, and a trace may give it
    a chunk of 2^32 - 2 octets."""

    def __init__(self, n, key=None):
        self.n, self.key = n, key    # key: the fresh symbol it stands for

    def __len__(self):
        return self.n

    def __bool__(self):
        return self.n > 0


LAZY_LEN = 1 << 20


# --- Terms and values -----------------------------------------------------

TOKEN = re.compile(r'\s*(?:(?P<str>"(?:[^"\\]|\\.)*")|(?P<num>0x[0-9a-fA-F]+|[0-9]+)'
                   r'|(?P<id>[A-Za-z_][A-Za-z0-9_]*)|(?P<p>[(),]))')


def parse_term(s):
    toks, pos = [], 0
    s = s.strip()
    while pos < len(s):
        m = TOKEN.match(s, pos)
        if not m or m.end() == pos:
            raise ValueError(f"bad term {s!r} at {pos}")
        pos = m.end()
        for kind in ("str", "num", "id", "p"):
            if m.group(kind) is not None:
                toks.append((kind, m.group(kind)))
    i = 0

    def expr():
        nonlocal i
        kind, v = toks[i]
        i += 1
        if kind == "str":
            return ("str", json.loads(v))
        if kind == "num":
            return ("num", int(v, 0))
        if kind == "id":
            if i < len(toks) and toks[i] == ("p", "("):
                i += 1
                args = []
                if toks[i] != ("p", ")"):
                    while True:
                        args.append(expr())
                        if toks[i] == ("p", ","):
                            i += 1
                            continue
                        break
                assert toks[i] == ("p", ")"), s
                i += 1
                return ("call", v, args)
            return ("sym", v)
        raise ValueError(f"bad term {s!r}")
    t = expr()
    assert i == len(toks), s
    return t


class Env:
    """The symbols of one trace, evaluated to octets."""

    def __init__(self, trace):
        self.tid = trace["id"]
        self.defs = trace.get("symbols", {})
        self.step_syms = {}       # HEADER, PAYLOAD within an acceptance step
        self.cache = {}

    def for_step(self, **syms):
        self.step_syms = {k: v for k, v in syms.items()}
        self.cache = {}           # terms over HEADER/PAYLOAD are evaluated afresh

    def sym(self, name):
        if name in self.step_syms:
            return self.step_syms[name]
        if name in self.cache:
            return self.cache[name]
        d = self.defs[name]
        if "fresh" in d and d["len"] > LAZY_LEN:
            v = Blank(d["len"], key=name)      # equal to itself only
        elif "fresh" in d:
            seed = f"{self.tid}/{name}".encode()
            out, k = b"", 0
            while len(out) < d["len"]:
                out += hashlib.sha256(seed + k.to_bytes(4, "big")).digest()
                k += 1
            v = out[:d["len"]]
        else:
            v = self.term(parse_term(d["term"]), want_len=d.get("len"))
        if "len" in d:
            assert len(v) == d["len"], (name, len(v), d["len"])
        self.cache[name] = v
        return v

    def term(self, t, want_len=None):
        kind = t[0]
        if kind == "str":
            return t[1].encode("latin-1")
        if kind == "num":
            return t[1]
        if kind == "sym":
            return self.sym(t[1])
        f, args = t[1], t[2]
        ev = [self.term(a) for a in args]
        cat = lambda xs: b"".join(xs)
        if f == "be16":
            return ev[0].to_bytes(2, "big")
        if f == "be32":
            return ev[0].to_bytes(4, "big")
        if f == "u8":
            return ev[0].to_bytes(1, "big")
        if f == "CAT":
            return cat(ev)
        if f == "LP":
            return lp(ev[0])
        if f == "TRUNC":
            return ev[1][:ev[0]]
        if f == "HEX":
            return ev[0].hex().encode()
        if f == "H":
            return CRYPTO.hash(cat(ev))
        if f == "KDF":
            return CRYPTO.kdf(ev[0], ev[1], cat(ev[2:]))
        if f == "MAC":
            return CRYPTO.mac(ev[0], cat(ev[1:]))
        if f == "PK":
            kem = (want_len == 1184) if want_len else len(ev[0]) == KEM_SK_LEN
            return RefCrypto.kem_public_key(ev[0]) if kem else RefCrypto.sig_public_key(ev[0])
        if f == "KEM_CT":
            return CRYPTO.kem_encaps(ev[0], ev[1])[0]
        if f == "KEM_SS":
            return CRYPTO.kem_encaps(ev[0], ev[1])[1]
        if f == "KEM_DEC":
            return RefCrypto.kem_decaps_with(ev[0], ev[1])
        if f == "SIG":
            return RefCrypto.sign(ev[0], cat(ev[1:]))
        if f == "FWHEADER":
            return f5.make_header(ev[0], ev[1], ev[2], ev[3], ev[4])
        raise ValueError(f"unknown term function {f}")

    def value(self, v):
        """An input octet string."""
        if isinstance(v, str):
            if v.startswith("hex:"):
                return bytes.fromhex(v[4:])
            return v.encode("latin-1")
        if "sym" in v:
            return self.sym(v["sym"])
        if "len" in v:
            return Blank(v["len"]) if v["len"] > LAZY_LEN else bytes(v["len"])
        raise ValueError(f"bad value {v}")


# --- Inputs ---------------------------------------------------------------


def ep_map(trace):
    m = {}
    for name, s in trace.get("endpoints", {}).items():
        addr, port = s.rsplit(":", 1)
        m[name] = (addr, int(port))
    return m


def packet_in(env, p):
    op = f2.OP_BY_NAME[p["op"]]
    pk = f2.Packet(op)
    if "filename" in p:
        pk.filename = p["filename"].encode("latin-1")
    if "mode" in p:
        pk.mode = p["mode"].encode("latin-1")
    if "options" in p:
        pk.options = [(n.encode("latin-1"), env.value(v)) for n, v in p["options"]]
    pk.block = p.get("block", 0)
    if "payload" in p:
        pk.payload = env.value(p["payload"])
    if "tag" in p:
        pk.tag = env.value(p["tag"])
    if "confirm" in p:
        pk.tag = env.value(p["confirm"])
    pk.error_code = p.get("code", 0)
    if "message" in p:
        pk.error_message = p["message"].encode("latin-1")
    pk.hs_version = p.get("version", 0)
    pk.hs_suite = p.get("suite", 0)
    if "nonce" in p:
        pk.hs_nonce = env.value(p["nonce"])
    if "ct" in p:
        pk.kem_ciphertext = env.value(p["ct"])
    if "sid" in p:
        pk.session_id = env.value(p["sid"])
    return pk


def build_in(b):
    b = dict(b or {})
    feats = 0
    for f in b.pop("features", []):
        feats |= FEATURE_BITS[f]
    fields = {k: b.get(k, 0) for k in ("blksize_max", "max_options", "tsize_max",
                                       "timeout_min_s", "timeout_max_s", "retransmit_max",
                                       "auth_failure_max", "session_table_max")}
    return BuildParams(features=feats, **fields)


def xfer_config_in(c):
    c = dict(c or {})
    role = {"INITIATOR": f1.INITIATOR, "RESPONDER": f1.RESPONDER}.get(c.get("role"), 0)
    direction = {"READ": f1.READ, "WRITE": f1.WRITE}.get(c.get("direction"), 0)
    return f1.XferConfig(role=role, direction=direction,
                         **{k: c.get(k, 0) for k in (
                             "pq_required", "retransmit_max", "blksize_max", "tsize_max",
                             "rto_initial_ms", "rto_min_ms", "rto_max_ms", "dally_ms")})


def facts_in(f):
    f = f or {}
    return f1.RequestFacts(**{k: f.get(k, 0) for k in (
        "file_exists", "file_permitted", "resource_protected", "session_valid",
        "file_size", "space_available")})


def agreed_in(env, a):
    a = a or {}
    acc = 0
    for bit, name in f1.ACCEPTED_NAMES:
        if name in a.get("accepted", []):
            acc |= bit
    return f1.Agreed(blksize=a.get("blksize", 0), timeout_s=a.get("timeout_s", 0),
                     tsize_known=a.get("tsize_known", 0), tsize=a.get("tsize", 0),
                     pq=a.get("pq", 0), accepted=acc,
                     session_id=env.value(a["session_id"]) if "session_id" in a else bytes(8),
                     xfer_nonce=env.value(a["xfer_nonce"]) if "xfer_nonce" in a else bytes(16))


def slot_in(v):
    return f6.SLOT_NONE if v == "NONE" else v


def record_in(r):
    return f6.Bcr(seq=r.get("seq", 0), active_slot=r.get("active_slot", 0),
                  pending_slot=slot_in(r.get("pending_slot", 0)),
                  trials_left=r.get("trials_left", 0),
                  slot_version=list(r.get("slot_version", [0, 0])),
                  slot_epoch=list(r.get("slot_epoch", [0, 0])),
                  slot_valid=list(r.get("slot_valid", [0, 0])),
                  rollback_floor=r.get("rollback_floor", 0))


def copy_in(c):
    if isinstance(c, str):
        return bytes.fromhex(c[4:])
    b = f6.bcr_encode(record_in(c["record"]))
    if c.get("corrupt"):
        b = b[:32] + bytes(x ^ 0xFF for x in b[32:])
    return b


def anchors_in(env, a):
    a = a or {}
    t = f3.TrustAnchors()
    if "server_kem_pk" in a:
        t.server_kem_pk = env.value(a["server_kem_pk"])
    if "vendor_sig_vk" in a:
        t.vendor_sig_vk = env.value(a["vendor_sig_vk"])
    return t


# --- Outputs, as JSON-shaped values with octets left as bytes -------------


def packet_out(p):
    o = {"op": f2.OP_NAMES[p.opcode]}
    op = p.opcode
    if op in (f2.RRQ, f2.WRQ):
        o.update(filename=p.filename, mode=p.mode)
    if op in (f2.RRQ, f2.WRQ, f2.OACK):
        o["options"] = [[k, v] for k, v in p.options]
    if op in (f2.DATA, f2.ACK, f2.ADATA, f2.AACK):
        o["block"] = p.block
    if op in (f2.DATA, f2.ADATA):
        o["payload"] = p.payload
    if op in (f2.ADATA, f2.AACK):
        o["tag"] = p.tag
    if op == f2.ERROR:
        o.update(code=p.error_code, message=p.error_message)
    if op in (f2.KEMINIT, f2.KEMREPLY):
        o.update(version=p.hs_version, suite=p.hs_suite)
    if op == f2.KEMINIT:
        o.update(nonce=p.hs_nonce, ct=p.kem_ciphertext)
    if op == f2.KEMREPLY:
        o.update(sid=p.session_id, confirm=p.tag)
    return o


def agreed_out(a):
    return {"blksize": a.blksize, "timeout_s": a.timeout_s, "tsize_known": a.tsize_known,
            "tsize": a.tsize, "pq": a.pq,
            "accepted": [n for bit, n in f1.ACCEPTED_NAMES if a.accepted & bit],
            "session_id": a.session_id, "xfer_nonce": a.xfer_nonce}


def record_out(r):
    return {"seq": r.seq, "active_slot": r.active_slot,
            "pending_slot": "NONE" if r.pending_slot == f6.SLOT_NONE else r.pending_slot,
            "trials_left": r.trials_left, "slot_version": list(r.slot_version),
            "slot_epoch": list(r.slot_epoch), "slot_valid": list(r.slot_valid),
            "rollback_floor": r.rollback_floor}


def header_out(h):
    return {"format": h.format, "suite": h.sig_suite,
            "device_class": h.device_class.rstrip(b"\0"), "version": h.version,
            "security_epoch": h.security_epoch, "payload_len": h.payload_len,
            "digest": h.payload_digest}


# --- Matching -------------------------------------------------------------


def match(env, exp, act, path="out"):
    """Raise Mismatch unless act satisfies exp (fields exp omits are free)."""
    def fail(why):
        raise Mismatch(f"{path}: {why}: expected {short(exp)}, got {short(act)}")
    if isinstance(exp, dict) and ("sym" in exp or "len" in exp) and not isinstance(act, dict):
        if not isinstance(act, (bytes, bytearray, Blank)):
            fail("not octets")
        if "len" in exp and len(act) != exp["len"]:
            fail("length")
        want = env.sym(exp["sym"]) if "sym" in exp else None
        if isinstance(want, Blank) or isinstance(act, Blank):
            if "sym" in exp and not (isinstance(want, Blank) and isinstance(act, Blank)
                                     and want.key == act.key and len(want) == len(act)):
                fail("value")
        elif "sym" in exp and bytes(act) != want:
            fail("value")
        return
    if isinstance(exp, dict):
        if not isinstance(act, dict):
            fail("not an object")
        for k, v in exp.items():
            if k not in act:
                fail(f"no field {k}")
            if k == "accepted":
                if set(v) != set(act[k]):
                    fail("accepted set")
                continue
            match(env, v, act[k], f"{path}.{k}")
        return
    if isinstance(exp, list):
        if not isinstance(act, list) or len(act) != len(exp):
            fail("list length")
        for i, (e, a) in enumerate(zip(exp, act)):
            match(env, e, a, f"{path}[{i}]")
        return
    if isinstance(exp, str) and isinstance(act, (bytes, bytearray)):
        want = bytes.fromhex(exp[4:]) if exp.startswith("hex:") else exp.encode("latin-1")
        if bytes(act) != want:
            fail("octets")
        return
    if type(exp) != type(act) or exp != act:
        fail("value")


def short(x, n=160):
    if isinstance(x, (bytes, bytearray)):
        s = "hex:" + bytes(x).hex()
        return s if len(s) <= n else f"<{len(x)} octets {s[4:20]}...>"
    s = repr(x)
    return s if len(s) <= n else s[:n] + "..."


# --- Subjects -------------------------------------------------------------
# Each subject is a class with __init__(trace, env) and step(input) -> output.
# A PqtError from step becomes the step's status, with an empty output.


class EndpointSubject:
    empty = []

    def __init__(self, t, env, pq=False):
        self.env, self.eps = env, ep_map(t)
        self.names = {v: k for k, v in self.eps.items()}
        s = t.get("setup", {})
        keys = None
        if pq:
            k = s["keys"]
            keys = f3.XferKeys(env.value(k["data_key"]), env.value(k["ack_key"]))
        self.ep = PqEndpoint(xfer_config_in(s.get("config")), build_in(s.get("build")),
                             ops=CRYPTO, keys=keys,
                             auth_failure_max=s.get("auth_failure_max", 0))

    def step(self, i):
        e, now, env = i["event"], i["now_ms"], self.env
        ep = self.ep
        if e == "START":
            acts = ep.start_initiator(self.eps[i["server"]], packet_in(env, i["request"]), now)
        elif e == "REQUEST":
            acts = ep.handle_request(self.eps[i["source"]], packet_in(env, i["packet"]),
                                     facts_in(i.get("facts")), now)
        elif e == "PACKET":
            acts = ep.datagram(now, self.eps[i["source"]], packet_in(env, i["packet"]))
        elif e == "MALFORMED":
            acts = ep.datagram(now, self.eps[i["source"]], None,
                               f2.DEC_NAMES.index(i.get("decode_error", "EMPTY")))
        else:
            ev = f1.Event(e, now_ms=now, generation=i.get("generation", 0),
                          block=i.get("block", 0), error_code=i.get("error_code", 0),
                          data=env.value(i["data"]) if "data" in i else b"")
            acts = ep.step(ev)
        return [self.action_out(a) for a in acts]

    def action_out(self, a):
        o = {"action": a.kind}
        if a.kind in ("SEND", "BIND_PEER"):
            o["dest"] = self.names.get(a.dest, f"{a.dest[0]}:{a.dest[1]}")
        if a.kind == "SEND":
            o["packet"] = packet_out(a.packet)
        if a.kind == "SET_TIMER":
            o.update(ms=a.ms, generation=a.generation)
        if a.kind == "NEGOTIATED":
            o["agreed"] = agreed_out(a.agreed)
        if a.kind in ("REQUEST_DATA", "DELIVER"):
            o["block"] = a.block
        if a.kind == "DELIVER":
            o["data"] = a.data
        if a.kind == "DONE":
            o.update(outcome=OUTCOME_NAMES[a.outcome], error_code=a.error_code)
        return o


class PqEndpointSubject(EndpointSubject):
    def __init__(self, t, env):
        super().__init__(t, env, pq=True)


class DecodeSubject:
    empty = {}

    def __init__(self, t, env):
        self.env = env

    def step(self, i):
        lim = i.get("limits", {})
        err, pkt = f2.decode(self.env.value(i["datagram"]),
                             f2.Limits(lim.get("max_payload", 0), lim.get("max_options", 0),
                                       lim.get("pq_enabled", 0)))
        o = {"error": f2.DEC_NAMES[err]}
        if pkt is not None:
            o["packet"] = packet_out(pkt)
        return o


class EncodeSubject:
    empty = {}

    def __init__(self, t, env):
        self.env = env

    def step(self, i):
        return {"datagram": f2.encode(packet_in(self.env, i["packet"]))}


class RequestDecideSubject:
    empty = {}

    def __init__(self, t, env):
        self.env, self.build = env, build_in(t.get("setup", {}).get("build"))

    def step(self, i):
        d = f1.request_decide(packet_in(self.env, i["packet"]), self.build,
                              facts_in(i.get("facts")))
        if d.verdict == f1.PROCEED:
            return {"verdict": "PROCEED", "send_oack": d.send_oack,
                    "agreed": agreed_out(d.agreed)}
        return {"verdict": "REFUSE", "error_code": d.error_code}


class OackCheckSubject:
    empty = {}

    def __init__(self, t, env):
        self.env, self.cfg = env, xfer_config_in(t.get("setup", {}).get("config"))

    def step(self, i):
        v, a = f1.oack_check(packet_in(self.env, i["request"]), packet_in(self.env, i["oack"]),
                             self.cfg)
        if v == f1.OACK_ACCEPT:
            return {"verdict": "ACCEPT", "agreed": agreed_out(a)}
        return {"verdict": "REJECT"}


class HsInitiatorSubject:
    empty = []

    def __init__(self, t, env):
        s = t.get("setup", {})
        c = s.get("config", {})
        self.env, self.eps = env, ep_map(t)
        self.names = {v: k for k, v in self.eps.items()}
        self.cfg = f3.HsConfig(**{k: c.get(k, 0) for k in (
            "retransmit_max", "auth_failure_max", "rto_initial_ms", "rto_max_ms")})
        self.anchors = anchors_in(env, s.get("anchors"))
        self.hs = None

    def step(self, i):
        env = self.env
        if i.get("op") == "keys":
            if self.hs is None:
                raise PqtError(3, "not started")
            k = self.hs.transfer_keys(packet_in(env, i["request"]), agreed_in(env, i["agreed"]))
            return {"data_key": k.data_key, "ack_key": k.ack_key}
        e, now = i["event"], i["now_ms"]
        if e == "START":
            self.hs, acts = f3.HsInitiator.start(self.cfg, CRYPTO, self.anchors,
                                                 self.eps[i["server"]],
                                                 env.value(i["kem_entropy"]),
                                                 env.value(i["nonce"]), now)
        else:
            if self.hs is None:
                raise PqtError(3, "not started")
            ev = f1.Event(e, now_ms=now, generation=i.get("generation", 0),
                          error_code=i.get("error_code", 0))
            if "source" in i:
                ev.source = self.eps[i["source"]]
            if "packet" in i:
                ev.packet = packet_in(env, i["packet"])
            acts = self.hs.step(ev)
        out = []
        for a in acts:
            o = {"action": a.kind}
            if a.kind == "SEND":
                o.update(dest=self.names.get(a.dest), packet=packet_out(a.packet))
            if a.kind == "SET_TIMER":
                o.update(ms=a.ms, generation=a.generation)
            if a.kind == "ESTABLISHED":
                o["session_id"] = a.session_id
            if a.kind == "FAILED":
                o.update(outcome=OUTCOME_NAMES[a.outcome], error_code=a.error_code)
            out.append(o)
        return out


class HsResponderSubject:
    empty = {}

    def __init__(self, t, env):
        s = t.get("setup", {})
        c = s.get("config", {})
        self.env, self.eps = env, ep_map(t)
        self.names = {v: k for k, v in self.eps.items()}
        sk = env.value(s["server_sk"])
        self.init_error = None
        try:
            self.r = f3.HsResponder(
                f3.HsRespConfig(table_max=c.get("table_max", 0),
                                refuse_when_full=c.get("refuse_when_full", 0),
                                session_lifetime_ms=c.get("session_lifetime_ms", 0)),
                RefCrypto(kem_sk=sk), env.value(s["server_pk"]), build_in(s.get("build")))
        except PqtError as e:
            self.init_error = e

    def step(self, i):
        if self.init_error:
            raise self.init_error
        env, op, now = self.env, i["op"], i.get("now_ms", 0)
        if op == "handle":
            a = self.r.handle(now, self.eps[i["source"]], packet_in(env, i["packet"]))
            if a.kind == "NONE":
                return {"refused": True}
            return {"dest": self.names.get(a.dest), "packet": packet_out(a.packet)}
        if op == "lookup":
            return {"live": int(self.r.lookup(now, env.value(i["sid"])))}
        if op == "expire":
            return {"wiped": self.r.expire(now)}
        if op == "keys":
            k = self.r.transfer_keys(now, env.value(i["sid"]), packet_in(env, i["request"]),
                                     agreed_in(env, i["agreed"]))
            return {"data_key": k.data_key, "ack_key": k.ack_key}
        raise ValueError(op)


class IntegritySubject:
    empty = {}

    def __init__(self, t, env):
        s = t["setup"]
        self.env = env
        self.g = f4.Integ(CRYPTO, f3.XferKeys(env.value(s["keys"]["data_key"]),
                                              env.value(s["keys"]["ack_key"])),
                          s.get("auth_failure_max", 0))

    def step(self, i):
        op = i["op"]
        if op == "wrap":
            return {"packet": packet_out(self.g.wrap(packet_in(self.env, i["packet"])))}
        if op == "unwrap":
            v, plain = self.g.unwrap(packet_in(self.env, i["packet"]))
            o = {"verdict": f4.VERDICT_NAMES[v]}
            if plain is not None:
                o["packet"] = packet_out(plain)
            return o
        return {"verdict": f4.VERDICT_NAMES[self.g.note_malformed()]}


class AcceptanceSubject:
    empty = {}

    def __init__(self, t, env):
        s = t.get("setup", {})
        d = s.get("device", {})
        self.env = env
        self.anchors = anchors_in(env, s.get("anchors"))
        self.device = f5.DeviceState(device_class=d.get("device_class", "").encode("latin-1"),
                                     active_version=d.get("active_version", 0),
                                     rollback_floor=d.get("rollback_floor", 0),
                                     image_max=d.get("image_max", 0))

    def image(self, im):
        env = self.env
        env.for_step()
        payload = env.value(im["payload"])
        env.for_step(PAYLOAD=payload)
        h = im["header"]
        header = (h.get("magic", "").encode("latin-1") + bytes([h.get("format", 0),
                                                              h.get("suite", 0)])
                  + h.get("reserved", 0).to_bytes(2, "big")
                  + h.get("device_class", "").encode("latin-1").ljust(16, b"\0")
                  + h.get("version", 0).to_bytes(4, "big")
                  + h.get("security_epoch", 0).to_bytes(4, "big")
                  + h.get("payload_len", 0).to_bytes(4, "big")
                  + env.value(h["digest"]))
        env.for_step(PAYLOAD=payload, HEADER=header)
        img = header + payload + env.value(im["signature"])
        if "extra" in im:
            img += env.value(im["extra"])
        if "truncate" in im:
            img = img[:im["truncate"]]
        return img

    def step(self, i):
        img = self.image(i["image"])
        split = i.get("split", "whole")
        if split == "whole":
            chunks = [img]
        elif split == "octets":
            chunks = [img[k:k + 1] for k in range(len(img))]
        else:
            assert sum(split) == len(img), (sum(split), len(img))
            chunks, pos = [], 0
            for n in split:
                chunks.append(img[pos:pos + n])
                pos += n
        r = f5.judge(CRYPTO, self.anchors, self.device, chunks, i.get("transfer_completed", 0))
        o = {"verdict": f5.VERDICTS[r.verdict], "header_valid": r.header_valid}
        if r.header_valid:
            o["header"] = header_out(r.header)
        return o


class BcrSubject:
    empty = {}

    def __init__(self, t, env):
        self.env = env

    def step(self, i):
        if i["op"] == "encode":
            return {"octets": f6.bcr_encode(record_in(i["record"]))}
        rec, valid = f6.bcr_decode(self.env.value(i["octets"]))
        return {"valid": valid, "record": record_out(rec)}


class BootSelectSubject:
    empty = {}

    def __init__(self, t, env):
        pass

    def step(self, i):
        d = f6.boot_select(copy_in(i["copy0"]), copy_in(i["copy1"]))
        o = {"boot_slot": "NONE" if d.boot_slot == f6.SLOT_NONE else d.boot_slot,
             "write_first": d.write_first}
        if d.write_first:
            o["write_copy"] = d.write_copy
            o["record"] = record_out(f6.bcr_decode(d.record)[0])
        return o


class UpdateAgentSubject:
    empty = []

    def __init__(self, t, env):
        c = t.get("setup", {}).get("config", {})
        self.env = env
        self.u = f6.UpdateAgent(f6.UpdateConfig(c.get("slot_capacity", 0),
                                                c.get("trial_boots", 0)))

    def step(self, i):
        e, env = i["event"], self.env
        ev = f6.UpdateEvent(e, booted_slot=i.get("booted_slot", 0),
                            storage_ok=i.get("storage_ok", 0),
                            image_len=i.get("image_len", 0), offset=i.get("offset", 0))
        if "copy0" in i:
            ev.copy0, ev.copy1 = copy_in(i["copy0"]), copy_in(i["copy1"])
        if "data" in i:
            ev.data = env.value(i["data"])
        if "outcome" in i:
            ev.outcome = {v: k for k, v in OUTCOME_NAMES.items()}[i["outcome"]]
        if "verdict" in i:
            h = i.get("header", {})
            ev.verdict = f5.AcceptResult(f5.VERDICTS.index(i["verdict"]), 1,
                                         f5.FwHeader(version=h.get("version", 0),
                                                     security_epoch=h.get("security_epoch", 0)))
        out = []
        for a in self.u.step(ev):
            o = {"action": a.kind}
            if a.kind == "WRITE_BCR":
                o.update(write_copy=a.write_copy, record=record_out(a.record))
            if a.kind in ("ERASE_SLOT", "WRITE_SLOT", "READBACK"):
                o["slot"] = a.slot
            if a.kind == "WRITE_SLOT":
                o.update(offset=a.offset, data=a.data)
            if a.kind == "READBACK":
                o["length"] = a.length
            if a.kind == "REPORT":
                o["status"] = f6.UST_NAMES[a.status]
                if a.status == f6.UST_REJECTED:
                    o["reason"] = f5.VERDICTS[a.reason]
            out.append(o)
        return out


SUBJECTS = {
    "endpoint": EndpointSubject, "pq_endpoint": PqEndpointSubject,
    "decode": DecodeSubject, "encode": EncodeSubject,
    "request_decide": RequestDecideSubject, "oack_check": OackCheckSubject,
    "hs_initiator": HsInitiatorSubject, "hs_responder": HsResponderSubject,
    "integrity": IntegritySubject, "acceptance": AcceptanceSubject,
    "bcr": BcrSubject, "boot_select": BootSelectSubject, "update_agent": UpdateAgentSubject,
}


# --- Running --------------------------------------------------------------


def run_trace(t):
    """(conforms, detail): detail says where the first mismatch was."""
    env = Env(t)
    subj = SUBJECTS[t["subject"]](t, env)
    for n, step in enumerate(t["steps"], 1):
        try:
            out, status = subj.step(step["in"]), "OK"
        except PqtError as e:
            out, status = type(step["out"])(), STATUS_NAMES[e.status]
        try:
            want = step.get("status", "OK")
            if status != want:
                raise Mismatch(f"status: expected {want}, got {status}")
            match(env, step["out"], out)
        except Mismatch as m:
            detail = f"step {n}: {m}"
            return (t["verdict"] == "reject"), detail
    return (t["verdict"] == "accept"), "every step matches"


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="say, for every trace, where it diverged")
    ap.add_argument("--corpus", default=DEFAULT_CORPUS)
    ap.add_argument("ids", nargs="*", help="trace ids or globs, e.g. PQT-TR-F1-004 or '*f3*'")
    a = ap.parse_args(argv)
    files = sorted(glob.glob(os.path.join(a.corpus, "*.json")))
    if a.ids:
        pats = [p.lower() for p in a.ids]
        files = [f for f in files
                 if any(fnmatch.fnmatch(os.path.basename(f)[:-5], p if any(c in p for c in "*?[")
                                        else p) for p in pats)]
    per_part, failures = {}, []
    for f in files:
        t = json.load(open(f))
        try:
            ok, detail = run_trace(t)
        except Exception:
            ok, detail = False, "CRASH\n" + traceback.format_exc()
        p = per_part.setdefault(t["part"], [0, 0])
        p[0 if ok else 1] += 1
        if not ok:
            failures.append((t["id"], t["verdict"], t["title"], detail))
        if a.verbose or not ok:
            mark = "ok  " if ok else "FAIL"
            print(f"{mark} {t['id']} [{t['verdict']}] {t['title']}")
            if a.verbose or not ok:
                print(f"       {detail}")
    print()
    total_ok = sum(p[0] for p in per_part.values())
    total = sum(sum(p) for p in per_part.values())
    for part in sorted(per_part):
        ok, bad = per_part[part]
        print(f"  {part}: {ok}/{ok + bad} conform")
    print(f"  all: {total_ok}/{total} conform")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
