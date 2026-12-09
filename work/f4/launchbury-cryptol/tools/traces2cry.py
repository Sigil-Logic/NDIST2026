#!/usr/bin/env python3
"""Judge the F4 model (F4.cry) against the trace corpus's `integrity` traces.

For each trace pqt-tr-f4-*.json whose subject is `integrity`, generate a Cryptol definition that
runs the model over the trace's steps and compares each output with the trace's, by the
corpus's matching rules (traces/README.md, "Matching"): an output field the trace omits is
unconstrained; status defaults to OK.  An `accept` trace holds when every step matches; a
`reject` trace holds when at least one step differs.

Symbols (traces/README.md, "Symbolic values").  A `fresh` symbol becomes distinct pseudo-random
octets (SHA-256 of the trace id and the symbol's name).  A term built with CAT, u8, be16, be32,
or a quoted string is evaluated to octets here.  A MAC term becomes a Cryptol call of the model's
`mac`, so its value is computed by the stand-in MAC in inst/Octets65464.cry.  Because a stand-in collision could
make a trace pass for the wrong reason, the generated file also checks, per trace, that MAC terms
with different keys or messages have different stand-in values (the Dolev-Yao reading the corpus
uses).  Packets other than DATA, ACK, ADATA, and AACK become one opaque 64-bit `body`, because F4
passes them on unchanged and reads none of their fields.

Usage:  traces2cry.py CORPUS_DIR OUT.cry          generate only
        traces2cry.py CORPUS_DIR OUT.cry --run    generate, run Cryptol, print a table, and exit 1
                                                  if any trace is judged wrongly
"""
import glob, hashlib, json, os, re, subprocess, sys

MAXP = 65464
OPS = {"RRQ": 1, "WRQ": 2, "DATA": 3, "ACK": 4, "ERROR": 5, "OACK": 6, "ADATA": 0x4144, "AACK": 0x4141}
STATUS = {"OK": "ST_OK", "E_STATE": "ST_E_STATE", "E_INVALID_ARGUMENT": "ST_E_INVALID_ARGUMENT"}
VERDICT = {"PASS": "V_PASS", "DROP": "V_DROP", "ABORT": "V_ABORT"}


PAR_07 = 8   # PQT-PAR-07, the auth_failure_max ceiling


class Unsupported(Exception):
    pass


def split_args(s):
    """Split a term's argument list at top-level commas."""
    out, depth, cur, q = [], 0, "", False
    for ch in s:
        if ch == '"':
            q = not q
        if not q and ch == "(":
            depth += 1
        if not q and ch == ")":
            depth -= 1
        if not q and depth == 0 and ch == ",":
            out.append(cur.strip()); cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


class Trace:
    def __init__(self, t):
        self.t = t
        self.id = t["id"]
        self.syms = t.get("symbols", {})
        self.cache = {}
        self.macs = {}            # normalized (key name, message octets) -> Cryptol name

    # -- values ---------------------------------------------------------------------------------
    def fresh(self, name, n):
        out, i = b"", 0
        while len(out) < n:
            out += hashlib.sha256(f"{self.id}/{name}/{i}".encode()).digest(); i += 1
        return out[:n]

    def octets(self, term):
        """Evaluate a term that is not a MAC to octets."""
        term = term.strip()
        if term in self.syms:
            return self.sym_octets(term)
        if term.startswith('"') and term.endswith('"'):
            return term[1:-1].encode("ascii")
        m = re.fullmatch(r"(\w+)\((.*)\)", term, re.S)
        if not m:
            raise Unsupported(f"term {term!r}")
        f, args = m.group(1), split_args(m.group(2))
        if f == "CAT":
            return b"".join(self.octets(a) for a in args)
        if f in ("u8", "be16", "be32"):
            return int(args[0], 0).to_bytes({"u8": 1, "be16": 2, "be32": 4}[f], "big")
        raise Unsupported(f"{f} in {term!r}")

    def sym_octets(self, name):
        if name not in self.cache:
            d = self.syms[name]
            if "fresh" in d:
                self.cache[name] = self.fresh(name, d["len"])
            elif "term" in d and not d["term"].lstrip().startswith("MAC("):
                self.cache[name] = self.octets(d["term"])
            else:
                raise Unsupported(f"{name} is not octets")
        return self.cache[name]

    def tag_expr(self, name):
        """A tag symbol: a MAC term, as a call of the model's mac."""
        d = self.syms[name]
        m = re.fullmatch(r"MAC\((.*)\)", d.get("term", "").strip(), re.S)
        if not m:
            raise Unsupported(f"tag {name} is not a MAC term")
        args = split_args(m.group(1))
        key, msg = args[0], b"".join(self.octets(a) for a in args[1:])
        if len(msg) < 2 or len(msg) - 2 > MAXP:
            raise Unsupported(f"MAC message of {len(msg)} octets")
        expr = f"mac {self.key_expr(key)} {int.from_bytes(msg[:2], 'big')} {len(msg) - 2} {buf(msg[2:])}"
        self.macs.setdefault((key, msg), f"tag_{len(self.macs)}")
        return expr, (key, msg)

    def key_expr(self, name):
        k = self.sym_octets(name)
        if len(k) != 32:
            raise Unsupported(f"key {name} of {len(k)} octets")
        return lit(k)

    # -- packets --------------------------------------------------------------------------------
    def packet(self, p):
        """A trace packet as a Cryptol Packet expression."""
        op = p["op"]
        if op not in OPS:
            raise Unsupported(f"opcode {op}")
        fields = {"op": str(OPS[op]), "block": "0", "plen": "0", "payload": "zero", "tag": "zero", "body": "0"}
        if op in ("DATA", "ADATA", "ACK", "AACK"):
            fields["block"] = str(p["block"])
        if op in ("DATA", "ADATA"):
            data = self.payload(p["payload"])
            fields["plen"], fields["payload"] = str(len(data)), buf(data)
        if op in ("ADATA", "AACK"):
            fields["tag"] = self.tag_expr(p["tag"]["sym"])[0]
        if op not in ("DATA", "ADATA", "ACK", "AACK"):
            fields["body"] = body(p)
        return "{ " + ", ".join(f"{k} = {v}" for k, v in fields.items()) + " } : Packet"

    def payload(self, v):
        if isinstance(v, dict) and "sym" in v:
            data = self.sym_octets(v["sym"])
            if "len" in v and v["len"] != len(data):
                raise Unsupported(f"payload {v['sym']} stated as {v['len']} octets, is {len(data)}")
            return data
        raise Unsupported(f"payload {v!r}")

    def match(self, r, out, status):
        """A Cryptol predicate: result r matches the trace's expected output."""
        conds = [f"{r}.status == {STATUS[status]}"]
        if "verdict" in out:
            conds.append(f"{r}.verdict == {VERDICT[out['verdict']]}")
        if "packet" in out:
            p, q = out["packet"], f"{r}.pkt"
            conds.append(f"{q}.op == {OPS[p['op']]}")
            if "block" in p:
                conds.append(f"{q}.block == {p['block']}")
            if "payload" in p:
                data = self.payload(p["payload"])
                conds.append(f"{q}.plen == {len(data)} /\\ {q}.payload == {buf(data)}")
            if "tag" in p:
                conds.append(f"{q}.tag == {self.tag_expr(p['tag']['sym'])[0]}")
            if p["op"] not in ("DATA", "ADATA", "ACK", "AACK"):
                conds.append(f"{q}.body == {body(p)}")
        return " /\\ ".join(conds)

    # -- the whole trace ------------------------------------------------------------------------
    def cryptol(self):
        name = "trace_" + self.id.lower().replace("-", "_")
        setup = self.t["setup"]
        kd = self.key_expr(setup["keys"]["data_key"]["sym"])
        ka = self.key_expr(setup["keys"]["ack_key"]["sym"])
        lines = [f"// {self.id} [{self.t['verdict']}] {self.t['title']}",
                 f"{name} : [{len(self.t['steps']) + 1}]Bit",
                 f"{name} = [{', '.join(f'c{i}' for i in range(0, len(self.t['steps']) + 1))}]",
                 "  // c0: init succeeds; c1..: each step matches the trace's output",
                 "  where"]
        m = setup["auth_failure_max"]
        if m > PAR_07:
            # The trace's setup is above the PQT-PAR-07 ceiling, which init refuses (SL-CRY-M002).
            # c0 checks the refusal; the steps run from init at the ceiling.
            lines += [f"    (st0, _) = init {kd} {ka} {m}",
                      "    c0 = st0 == ST_E_INVALID_ARGUMENT",
                      f"    (_, s0) = init {kd} {ka} {PAR_07}"]
        else:
            lines += [f"    (st0, s0) = init {kd} {ka} {m}",
                      "    c0 = st0 == ST_OK"]
        prev = "s0"
        for i, step in enumerate(self.t["steps"], 1):
            inp, op = step["in"], step["in"]["op"]
            if op == "wrap":
                call = f"wrap {prev} ({self.packet(inp['packet'])})"
            elif op == "unwrap":
                call = f"unwrap {prev} ({self.packet(inp['packet'])})"
            elif op == "malformed":
                call = f"noteMalformed {prev}"
            else:
                raise Unsupported(f"step op {op}")
            lines.append(f"    r{i} = {call}")
            lines.append(f"    c{i} = {self.match(f'r{i}', step['out'], step.get('status', 'OK'))}")
            prev = f"r{i}.st"
        # stand-in check: MAC terms with different (key, message) have different values
        exprs = {}
        for nm, d in self.syms.items():
            if d.get("term", "").lstrip().startswith("MAC("):
                e, norm = self.tag_expr(nm)
                exprs.setdefault(norm, e)
        es = list(exprs.values())
        pairs = [f"({a}) != ({b})" for i, a in enumerate(es) for b in es[i + 1:]]
        lines.append(f"{name}_standin : Bit")
        lines.append(f"{name}_standin = " + (" /\\ ".join(pairs) if pairs else "True"))
        return name, "\n".join(lines)


def lit(bs):
    return "[" + ", ".join(f"0x{b:02x}" for b in bs) + "]"


def buf(bs):
    return f"({lit(bs)} # zero : [{MAXP}][8])" if bs else "zero"


def body(p):
    return "0x" + hashlib.sha256(json.dumps(p, sort_keys=True).encode()).hexdigest()[:16]


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    corpus, out = sys.argv[1], sys.argv[2]
    run = "--run" in sys.argv[3:]
    defs, judged, skipped, over = [], [], [], {}
    for f in sorted(glob.glob(os.path.join(corpus, "pqt-tr-f4-*.json"))):
        t = json.load(open(f))
        if t["subject"] != "integrity":
            skipped.append((t["id"], t["subject"]))
            continue
        name, text = Trace(t).cryptol()
        defs.append(text)
        judged.append((t["id"], t["verdict"], name, len(t["steps"])))
        if t["setup"]["auth_failure_max"] > PAR_07:
            over[t["id"]] = t["setup"]["auth_failure_max"]
    header = ("// Generated by tools/traces2cry.py from the trace corpus.  Do not edit.\n"
              "module Traces where\n\nimport Octets65464\nimport F4_65464\n\n")
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)   # traces/ is not in git
    with open(out, "w") as fh:
        fh.write(header + "\n\n".join(defs) + "\n")
    print(f"generated {out}: {len(judged)} integrity traces; {len(skipped)} other F4 traces not judged here "
          f"({', '.join(sorted(set(s for _, s in skipped)))}: they need an F1 model)")
    if not run:
        return
    cmds = [f":l {os.path.basename(out)}"] + [c for _, _, n, _ in judged for c in (n, n + "_standin")]
    model_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # where F4.cry is
    env = dict(os.environ, CRYPTOLPATH=model_dir + os.pathsep + os.path.join(model_dir, "inst"))
    res = subprocess.run(["cryptol", "-b", "/dev/stdin"], input="\n".join(cmds) + "\n", text=True,
                         capture_output=True, cwd=os.path.dirname(os.path.abspath(out)), env=env)
    vals = [l.strip() for l in res.stdout.splitlines() if re.fullmatch(r"(0x[0-9a-f]+|0b[01]+|True|False)", l.strip())]
    if res.returncode != 0 or len(vals) != 2 * len(judged):
        print(res.stdout[-3000:], res.stderr[-2000:]); sys.exit(2)
    bad = 0
    print(f"{'trace':16} {'verdict':8} {'init+steps (1 = matches)':26} {'judged':8} stand-in")
    for i, (tid, verdict, _, n) in enumerate(judged):
        v, standin = vals[2 * i], vals[2 * i + 1] == "True"
        bits = format(int(v, 0), "b").zfill(n + 1) if v.startswith("0") else ("1" if v == "True" else "0")
        allm = set(bits[1:]) == {"1"} and bits[0] == "1"
        ok = (allm if verdict == "accept" else not allm) and standin
        bad |= not ok
        print(f"{tid:16} {verdict:8} {bits:26} {'right' if ok else 'WRONG':8} {'distinct' if standin else 'COLLISION'}")
        if over.get(tid):
            print(f"{'':16} setup auth_failure_max {over[tid]} is above PQT-PAR-07: init refuses it (bit 0); steps run at {PAR_07}")
    for tid, subj in skipped:
        print(f"{tid:16} not judged: subject {subj} needs F1")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
