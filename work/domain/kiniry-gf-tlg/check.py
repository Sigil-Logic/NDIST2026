#!/usr/bin/env python3
"""check.py: read the domain model's corpus with both grammars, compare
their readings, and check the resulting theory with Alloy.

    python3 check.py > RESULTS.md

1. gen.py makes the GF lexicon and the Alloy vocabulary from lexicon.tsv.
2. GF parses every sentence of corpus.tsv with DomainEng, typechecks the
   trees against the sorts, and linearizes each tree back to English.
   This script gives each tree its meaning (`interpret`, below).
3. The type-logical grammar (tlg/, in Lean) reads every sentence on its
   own, from the words up, in the controlled language's surface-scope
   mode and in English's wider one.
4. For each sentence: GF's formulas and the type-logical grammar's
   surface-scope formulas must be the same set, of the size the corpus
   expects; the English count must be as expected; a sentence with no
   reading must still be covered by both grammars, so that its rejection
   comes from the sorts; and every GF tree must linearize back to the
   sentence.
5. The Def sentences' formulas are the domain theory.  Alloy checks that
   it has an instance in which every kind of thing exists; that each
   Finding contradicts it while the theory alone does not; and, for each
   reading English adds by wide scope, whether the theory implies it.

Prints a Markdown record and exits 1 if anything is not as expected.
Environment: GF (the gf command, default `gf`), ALLOY (a command, default
`alloy`) or ALLOY_JAR (a jar to run with java), LAKE (default `lake`).
"""

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

import gen

HERE = os.path.dirname(os.path.abspath(__file__))
GF = os.environ.get("GF", "gf")
LAKE = os.environ.get("LAKE", "lake")

# ----------------------------------------------------------------------
# The logic: formulas, rendered as Alloy.  The same definitions as
# tlg/Tlg/Logic.lean, written again so that GF's readings do not depend
# on the type-logical grammar's code.


def tm(s, srt, err=None):
    return (s, srt, err)


TT = ("tt",)


def bad(why):
    return ("bad", why)


def f_and(a, b):
    if a == TT:
        return b
    if b == TT:
        return a
    return ("conj", a, b)


def f_implies(a, b):
    return b if a == TT else ("imp", a, b)


def render(f):
    k = f[0]
    if k == "tt":
        return "(no none)"
    if k == "atom":
        return f[1]
    if k == "bad":
        return f"BAD[{f[1]}]"
    if k == "neg":
        return f"(not {render(f[1])})"
    if k == "conj":
        return f"({render(f[1])} and {render(f[2])})"
    if k == "imp":
        return f"({render(f[1])} implies {render(f[2])})"
    if k == "quant":
        return f"({f[1]} {f[2]}: {f[3]} | {render(f[4])})"
    if k == "card":
        return "(#{" + f"{f[1]}: {f[2]} | {render(f[3])}" + "} = " + str(f[4]) + ")"
    raise ValueError(f)


def alloy_sort(s):
    return "Int" if s == "Num" else s


def need(what, srt, t):
    return None if t[1] == srt else f"{what} wants {srt}, not {t[1]}"


def atom_of(errs, s):
    for e in errs:
        if e:
            return bad(e)
    return ("atom", s)


def join(t, r):
    return tm(f"{t[0]}.{r['name']}", r["cod"], t[2] or need(r["name"], r["dom"], t))


def rel_atom(r, x, y):
    s = f"{y[0]} -> {x[0]} in {r['name']}" if r["rev"] else f"{x[0]} -> {y[0]} in {r['name']}"
    return atom_of([x[2], y[2], need(r["name"], r["dom"], x), need(r["name"], r["cod"], y)], s)


def in_set(srt, sset, x):
    return atom_of([x[2], need(sset, srt, x)], f"{x[0]} in {sset}")


def sort_is(srt, x):
    e = x[2] or need(srt, srt, x)
    return bad(e) if e else TT


def member_atom(x, t, r):
    return atom_of([x[2], t[2], need(r["name"], r["dom"], t), need(r["name"], r["cod"], x)],
                   f"{x[0]} in {t[0]}.{r['name']}")


def has_atom(d, x, r):
    e = f"{x[0]}.{r['name']}"
    s = {"some": f"some {e}", "no": f"no {e}", "one": f"one {e}", "lone": f"lone {e}",
         "two": f"#{e} = 2"}[d]
    return atom_of([x[2], need(r["name"], r["dom"], x)], s)


def gq(d, srt, restr, scope):
    def at(k):
        x = tm(f"x{k}", srt)
        r = restr(x)(k + 1)
        b = scope(x)(k + 1)
        a = alloy_sort(srt)
        if d == "every":
            return ("quant", "all", x[0], a, f_implies(r, b))
        if d == "two":
            return ("card", x[0], a, f_and(r, b), 2)
        return ("quant", {"some": "some", "no": "no", "one": "one", "lone": "lone"}[d],
                x[0], a, f_and(r, b))
    return at


DETS = {"every_Det": "every", "a_Det": "some", "no_Det": "no", "exactly_one_Det": "one",
        "at_most_one_Det": "lone", "at_least_one_Det": "some", "exactly_two_Det": "two",
        "a_RDet": "some", "no_RDet": "no", "exactly_one_RDet": "one",
        "at_most_one_RDet": "lone", "at_least_one_RDet": "some", "exactly_two_RDet": "two"}
CMPS = {"at_least_Cmp": ">=", "at_most_Cmp": "<=", "greater_Cmp": ">", "less_Cmp": "<"}

# ----------------------------------------------------------------------
# GF trees and their meanings.


def parse_tree(text):
    toks = re.findall(r"\(|\)|[^\s()]+", text)
    pos = 0

    def node():
        nonlocal pos
        t = toks[pos]
        pos += 1
        if t == "(":
            head = toks[pos]
            pos += 1
            args = []
            while toks[pos] != ")":
                args.append(node())
            pos += 1
            return (head, args)
        return (t, [])

    head = toks[pos]
    pos += 1
    args = []
    while pos < len(toks):
        args.append(node())
    return (head, args)


def lexical_meanings(rows):
    m = {}
    for r in rows:
        if r.kind == "sort":
            continue
        name = gen.fun_name(r)
        if r.kind in ("v2", "rn", "rnf"):
            m[name] = {"name": r.sem.lstrip("~"), "dom": r.sort, "cod": r.arg,
                       "rev": r.sem.startswith("~")}
        elif r.kind == "noun":
            if r.sem == "-":
                m[name] = (r.sort, (lambda s: lambda x: lambda k: sort_is(s, x))(r.sort))
            else:
                m[name] = (r.sort, (lambda s, e: lambda x: lambda k: in_set(s, e, x))(r.sort, r.sem))
        elif r.kind in ("adj", "v1"):
            m[name] = (r.sort, r.sem)
        elif r.kind == "name":
            m[name] = tm(r.sem, r.sort)
        elif r.kind == "num":
            m[name] = tm(r.sem, "Num")
        elif r.kind == "var":
            m[name] = (r.form, r.sort)
    return m


def interpret(tree, lex):
    """The meaning of a GF tree, by its constructor: the controlled
    language's semantics, construction by construction."""
    h, a = tree
    I = lambda t: interpret(t, lex)  # noqa: E731
    if h in lex:
        return lex[h]
    if h in DETS:
        return DETS[h]
    if h in CMPS:
        return CMPS[h]
    if h == "UseCl":
        return I(a[0])
    if h == "ForEvery":
        srt, restr = I(a[1])
        v, vs = I(a[2])
        body = I(a[3])
        x = tm(v, vs)
        return lambda k: ("quant", "all", v, alloy_sort(srt),
                          f_implies(f_and(sort_is(srt, x), restr(x)(k)), body(k)))
    if h == "PredCl":
        return I(a[1])(I(a[2]))
    if h == "NegCl":
        vp = I(a[2])
        return I(a[1])(lambda x: lambda k: ("neg", vp(x)(k)))
    if h == "OnlyIf":
        p, q = I(a[0]), I(a[1])
        return lambda k: ("imp", p(k), q(k))
    if h == "DetCN":
        d = I(a[1])
        srt, restr = I(a[2])
        return lambda scope: gq(d, srt, restr, scope)
    if h == "DetRN":
        d, r, t = I(a[2]), I(a[3]), I(a[4])
        return lambda scope: gq(d, r["cod"], lambda x: lambda k: member_atom(x, t, r), scope)
    if h == "TheRN":
        r, t = I(a[2]), I(a[3])
        pre = atom_of([t[2], need(r["name"], r["dom"], t)], f"one {t[0]}.{r['name']}")
        return lambda scope: lambda k: f_and(pre, scope(join(t, r))(k))
    if h == "TermNP":
        t = I(a[1])
        return lambda scope: scope(t)
    if h == "TheFRN":
        return join(I(a[3]), I(a[2]))
    if h == "VarTerm":
        v, vs = I(a[1])
        return tm(v, vs)
    if h == "V2NP":
        r, np = I(a[2]), I(a[3])
        return lambda x: np(lambda y: lambda k: rel_atom(r, x, y))
    if h == "UseV1":
        srt, sset = I(a[1])
        return lambda x: lambda k: in_set(srt, sset, x)
    if h in ("HasRN", "HasFRN"):
        d, r = I(a[2]), I(a[3])
        return lambda x: lambda k: has_atom(d, x, r)
    if h == "IsCN":
        return I(a[1])[1]
    if h == "IsAdj":
        srt, sset = I(a[1])
        return lambda x: lambda k: in_set(srt, sset, x)
    if h == "IsTerm":
        t = I(a[1])
        return lambda x: lambda k: atom_of([x[2], t[2], need("=", x[1], t)], f"{x[0]} = {t[0]}")
    if h == "IsRNOf":
        r, t = I(a[2]), I(a[3])
        return lambda x: lambda k: member_atom(x, t, r)
    if h == "IsCmp":
        op, t = I(a[0]), I(a[1])
        return lambda x: lambda k: atom_of([x[2], t[2], need(op, "Num", x), need(op, "Num", t)],
                                           f"{x[0]} {op} {t[0]}")
    if h == "AndVP":
        p, q = I(a[1]), I(a[2])
        return lambda x: lambda k: f_and(p(x)(k), q(x)(k))
    if h == "AdjCN":
        (asrt, aset), (srt, restr) = I(a[1]), I(a[2])
        return (srt, lambda x: lambda k: f_and(in_set(asrt, aset, x), restr(x)(k)))
    if h == "RelVP":
        (srt, restr), vp = I(a[1]), I(a[2])
        return (srt, lambda x: lambda k: f_and(restr(x)(k), vp(x)(k)))
    if h == "RelSlash":
        (srt, restr), np, r = I(a[2]), I(a[3]), I(a[4])
        return (srt, lambda y: lambda k: f_and(restr(y)(k),
                                               np(lambda x: lambda k2: rel_atom(r, x, y))(k)))
    raise ValueError(f"no meaning for {h}")


# ----------------------------------------------------------------------
# The corpus and the two grammars.


def read_corpus():
    out = []
    with open(os.path.join(HERE, "corpus.tsv"), encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            c = line.split("\t")
            if len(c) == 6:
                c.append("")
            if len(c) != 7:
                sys.exit(f"corpus.tsv:{n}: expected 6 or 7 columns, found {len(c)}")
            out.append({"id": c[0], "dom": c[1], "kind": c[2], "readings": int(c[3]),
                        "english": int(c[4]), "sentence": c[5], "note": c[6]})
    return out


def glossary_entries():
    """The entry ids of the glossary this model formalizes."""
    path = os.path.join(HERE, "..", "..", "..", "pq-tftp", "icd", "02-domain.md")
    with open(path, encoding="utf-8") as f:
        return sorted(set(re.findall(r"^\| (PQT-DOM-\d{3}) \|", f.read(), re.M)))


def gf_tokens(sentence):
    s = sentence[:-1] if sentence.endswith(".") else sentence
    return " ".join(s.replace(",", " ,").split())


def run_gf(corpus):
    """Parse every sentence; return, per id, the trees, their
    linearizations, and whether a parse failed only in typechecking."""
    gfdir = os.path.join(HERE, "gf")
    script = []
    for c in corpus:
        toks = gf_tokens(c["sentence"])
        # A parse piped into a linearization prints no type errors, so
        # each sentence is parsed twice: once for its diagnostics, once
        # for its trees and their linearizations.
        script.append(f'ps "@@ {c["id"]}"')
        script.append(f'p -lang=DomainEng "{toks}"')
        script.append(f'ps "@@@ {c["id"]}"')
        script.append(f'p -lang=DomainEng "{toks}" | l -lang=DomainEng -treebank')
    p = subprocess.run([GF, "--run", "DomainEng.gf"], cwd=gfdir, input="\n".join(script) + "\n",
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=1800)
    if p.returncode != 0:
        sys.exit(f"gf failed:\n{p.stdout}")
    res, cur, section = {}, None, None
    for line in p.stdout.splitlines():
        if line.startswith("@@@ "):
            cur, section = line[4:].strip(), "trees"
        elif line.startswith("@@ "):
            cur, section = line[3:].strip(), "diag"
            res[cur] = {"trees": [], "lins": [], "typefail": False, "msgs": []}
        elif cur is None:
            continue
        elif section == "trees":
            if line.startswith("Domain: "):
                res[cur]["trees"].append(line[len("Domain: "):].strip())
            elif line.startswith("DomainEng: "):
                res[cur]["lins"].append(line[len("DomainEng: "):].strip())
        elif "type checking failed" in line:
            res[cur]["typefail"] = True
        elif line.strip().startswith("Couldn't match"):
            res[cur]["msgs"].append(" ".join(line.split()))
        elif line.strip().startswith("against inferred type") and res[cur]["msgs"]:
            res[cur]["msgs"][-1] += " " + " ".join(line.split())
    return res


def run_tlg():
    tdir = os.path.join(HERE, "tlg")
    b = subprocess.run([LAKE, "build"], cwd=tdir, capture_output=True, text=True, timeout=3600)
    if b.returncode != 0:
        sys.exit(f"lake build failed:\n{b.stdout}\n{b.stderr}")
    t0 = time.time()
    p = subprocess.run([os.path.join(tdir, ".lake", "build", "bin", "tlg"),
                        os.path.join(HERE, "lexicon.tsv"), os.path.join(HERE, "corpus.tsv")],
                       capture_output=True, text=True, timeout=7200)
    if p.returncode != 0:
        sys.exit(f"tlg failed:\n{p.stderr}")
    res = {}
    for line in p.stdout.splitlines():
        c = line.split("\t")
        key = (c[1], c[2])
        r = res.setdefault(key, {"good": [], "ill": [], "n": 0, "all": 0})
        if c[0] == "S":
            r["n"], r["all"] = int(c[3]), int(c[4])
        elif c[0] == "R":
            r["good"].append(c[3])
        elif c[0] == "X":
            r["ill"].append(c[3])
    return res, time.time() - t0


# ----------------------------------------------------------------------
# Alloy.

CONSISTENT_WITNESSES = ["Read", "Write", "Authenticated", "Handshake", "KeyConfirmation",
                        "Encapsulation", "Image", "TrialBoot", "Commit", "Recovery", "Data", "Ack",
                        "Adata", "Aack", "Oack", "Error", "Malformed", "Dally"]

FINDINGS = {
    "F026.2": ("some t: Transfer | t.outcome in Abandoned",
               "an abandoned transfer exists"),
    "F033.1": ("some Handshake", "a handshake exists"),
}


# Sentences whose wide reading follows from the theory.  Each has a
# subject with "no" or "at most one" and an indefinite object; under such
# a subject the wide reading is the weaker one, and it follows from the
# surface reading as soon as one thing of the object's sort exists.
WIDE_FOLLOWS = {
    "D017.1": "pqsid is an option",
    "D047.1": "the device has two slots (D047.2)",
    "D055.1": "the device has two slots (D047.2)",
}


def pred_name(cid):
    return "s" + cid.replace(".", "_")


def write_theory(path, corpus, formulas, wide):
    defs = [c for c in corpus if c["kind"] == "Def" and c["id"] in formulas]
    with open(path, "w", encoding="utf-8") as f:
        f.write("-- Generated by check.py: the corpus's readings, one predicate per sentence.\n")
        f.write("module theory\nopen vocabulary\n\n")
        for c in corpus:
            if c["id"] in formulas:
                f.write(f"-- {c['id']} ({c['dom']}, {c['kind']}): {c['sentence']}\n")
                f.write(f"pred {pred_name(c['id'])} {{ {formulas[c['id']]} }}\n\n")
        f.write("-- The domain theory: every Def sentence.\n")
        f.write("pred theory {\n")
        for c in defs:
            f.write(f"  {pred_name(c['id'])}\n")
        f.write("}\n\n")
        wit = " and ".join(f"some {w}" for w in CONSISTENT_WITNESSES)
        f.write("-- The theory has an instance in which every kind of thing exists.\n")
        f.write(f"run Consistent {{ theory and {wit} }} for 4 but 5 Int expect 1\n\n")
        for fid, (cond, _) in FINDINGS.items():
            p = pred_name(fid)
            f.write(f"-- {fid}: the theory allows it ...\n")
            f.write(f"run Control_{p} {{ theory and {cond} }} for 4 but 5 Int expect 1\n")
            f.write(f"-- ... and the ICD's literal wording rules it out.\n")
            f.write(f"run Finding_{p} {{ theory and {p} and {cond} }} for 4 but 5 Int expect 0\n\n")
        f.write("-- A reading English adds by wide object scope: the theory has an\n")
        f.write("-- instance in which it is false, unless it follows from the theory.\n")
        for cid, fs in wide.items():
            for i, w in enumerate(fs):
                suffix = "" if len(fs) == 1 else f"_{i + 1}"
                e = 0 if cid in WIDE_FOLLOWS else 1
                if e == 0:
                    f.write(f"-- {cid}: follows, since {WIDE_FOLLOWS[cid]}.\n")
                f.write(f"run Wide_{pred_name(cid)}{suffix} {{ theory and not {w} }} for 4 but 5 Int expect {e}\n")


def run_alloy(adir):
    out = tempfile.mkdtemp()
    if os.environ.get("ALLOY_JAR"):
        cmd = ["java", "-jar", os.environ["ALLOY_JAR"]]
    else:
        cmd = shlex.split(os.environ.get("ALLOY", "alloy"))
    t0 = time.time()
    p = subprocess.run(cmd + ["exec", "-f", "-t", "none", "-c", "*", "-o", out, "theory.als"],
                       cwd=adir, capture_output=True, text=True, timeout=3600)
    secs = time.time() - t0
    receipt = os.path.join(out, "receipt.json")
    if not os.path.exists(receipt):
        shutil.rmtree(out, ignore_errors=True)
        return None, secs, p.stdout + p.stderr
    with open(receipt, encoding="utf-8") as f:
        data = json.load(f)
    shutil.rmtree(out, ignore_errors=True)
    return data, secs, ""


def alloy_expectations(path):
    exp = {}
    for line in open(path, encoding="utf-8"):
        m = re.match(r"run (\w+) .* expect (\d)", line)
        if m:
            exp[m.group(1)] = int(m.group(2))
    return exp


# ----------------------------------------------------------------------


def main():
    rows = gen.read_lexicon()
    gen.main()
    corpus = read_corpus()
    lex = lexical_meanings(rows)
    failures = []

    entries = glossary_entries()
    for e in entries:
        if not any(r.dom == e for r in rows):
            failures.append((e, ["no sense in lexicon.tsv"]))
        if not any(c["dom"] == e for c in corpus):
            failures.append((e, ["no sentence in corpus.tsv"]))

    t0 = time.time()
    gfr = run_gf(corpus)
    gf_secs = time.time() - t0
    tlg, tlg_secs = run_tlg()

    table = []
    formulas = {}
    for c in corpus:
        cid, toks = c["id"], gf_tokens(c["sentence"])
        g = gfr.get(cid, {"trees": [], "lins": [], "typefail": False, "msgs": []})
        gf_forms = []
        for t in g["trees"]:
            f = interpret(parse_tree(t), lex)(0)
            gf_forms.append(render(f))
        gf_set = sorted(set(gf_forms))
        cnl = tlg.get((cid, "cnl"), {"good": [], "ill": [], "n": 0, "all": 0})
        eng = tlg.get((cid, "english"), {"good": [], "ill": [], "n": 0, "all": 0})
        tlg_set = sorted(set(cnl["good"]))
        probs = []
        if any("BAD[" in f for f in gf_forms):
            probs.append("a GF tree that typechecks has an ill-sorted meaning")
        if gf_set != tlg_set:
            probs.append("GF and the type-logical grammar disagree")
        if len(gf_set) != c["readings"]:
            probs.append(f"{len(gf_set)} readings, expected {c['readings']}")
        if eng["n"] != c["english"]:
            probs.append(f"{eng['n']} English readings, expected {c['english']}")
        if not set(tlg_set) <= set(eng["good"]):
            probs.append("a surface reading is missing from the English ones")
        if cnl["all"] == 0:
            probs.append("not covered by the type-logical grammar")
        if not g["trees"] and not g["typefail"]:
            probs.append("not covered by GF")
        if any(l != toks for l in g["lins"]):
            probs.append("a GF tree does not linearize back to the sentence")
        if probs:
            failures.append((cid, probs))
        if len(gf_set) == 1:
            formulas[cid] = gf_set[0]
        table.append((c, gf_set, cnl, eng, g, probs))

    adir = os.path.join(HERE, "alloy")
    theory = os.path.join(adir, "theory.als")
    wide = {}
    for c, gf_set, cnl, eng, g, probs in table:
        extra = sorted(set(eng["good"]) - set(cnl["good"]))
        if extra and c["kind"] == "Def":
            wide[c["id"]] = extra
    write_theory(theory, corpus, formulas, wide)
    receipt, alloy_secs, alloy_err = run_alloy(adir)
    expect = alloy_expectations(theory)
    alloy_rows = []
    if receipt is None:
        failures.append(("Alloy", [f"no receipt: {alloy_err.strip()[:400]}"]))
    else:
        cmds = receipt.get("commands", receipt)
        got = {}
        items = cmds.items() if isinstance(cmds, dict) else [(c.get("name"), c) for c in cmds]
        for name, v in items:
            got[name] = 1 if (isinstance(v, dict) and "solution" in v) else 0
        for name, e in expect.items():
            r = got.get(name)
            ok = r == e
            alloy_rows.append((name, e, r, ok))
            if not ok:
                failures.append(("Alloy", [f"{name}: {'SAT' if r else 'UNSAT' if r == 0 else 'missing'}, expected {'SAT' if e else 'UNSAT'}"]))

    # ------------------------------------------------------------------
    gfv = subprocess.run([GF, "--version"], capture_output=True, text=True).stdout.splitlines()[:1]
    leanv = subprocess.run(["lean", "--version"], cwd=os.path.join(HERE, "tlg"),
                           capture_output=True, text=True).stdout.strip()
    kinds = {}
    for c in corpus:
        kinds[c["kind"]] = kinds.get(c["kind"], 0) + 1
    p = print
    p("# Results: the domain model in GF and a type-logical grammar\n")
    p(f"Run with `python3 check.py` on {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}, "
      f"as `{os.environ.get('USER', '?')}` on `{os.uname().nodename}`.  "
      f"{(gfv[0] if gfv else 'GF ?').strip()}; {leanv}.\n")
    p(f"**{'All checks pass' if not failures else str(len(failures)) + ' failures'}.**  "
      f"{len(entries)} glossary entries, each with a sense in the lexicon and a sentence in the corpus; "
      f"{len(corpus)} sentences ({', '.join(f'{v} {k}' for k, v in sorted(kinds.items()))}); "
      f"GF parsed them in {gf_secs:.0f} s, the type-logical grammar read them in both modes "
      f"in {tlg_secs:.0f} s, and Alloy ran its {len(alloy_rows)} commands in {alloy_secs:.0f} s.\n")
    if failures:
        p("## Failures\n")
        for cid, probs in failures:
            p(f"- **{cid}**: {'; '.join(probs)}")
        p()
    p("## Alloy\n")
    p("| Command | Expected | Result | |")
    p("|---|---|---|---|")
    for name, e, r, ok in alloy_rows:
        res = "instance" if r == 1 else "no instance" if r == 0 else "missing"
        p(f"| `{name}` | {'instance' if e else 'no instance'} | {res} | {'ok' if ok else '**FAIL**'} |")
    p()
    p("## Sentences\n")
    p("GF: typechecked trees.  TLG: the type-logical grammar's well-sorted readings, "
      "and in brackets all its derivations' distinct readings, well sorted or not.  "
      "English: its well-sorted readings with wide object scope allowed.\n")
    p("| Id | Kind | Sentence | GF | TLG | English | Reading | |")
    p("|---|---|---|---|---|---|---|---|")
    for c, gf_set, cnl, eng, g, probs in table:
        reading = f"`{gf_set[0]}`" if len(gf_set) == 1 else (
            "; ".join(f"`{x}`" for x in gf_set) if gf_set else
            ("TLG: " + "; ".join(sorted({re.sub(r'.*BAD\[([^]]*)\].*', r'\1', x) for x in cnl['ill']}))
             + ".  GF: " + "; ".join(sorted(set(g["msgs"]))) + "."))
        reading = reading.replace("|", "\\|")
        p(f"| {c['id']} | {c['kind']} | {c['sentence']} | {len(gf_set)} | {cnl['n']} ({cnl['all']}) | "
          f"{eng['n']} | {reading} | {'ok' if not probs else '**FAIL**'} |")
    p()
    p("## English readings beyond the surface one\n")
    for c, gf_set, cnl, eng, g, probs in table:
        extra = sorted(set(eng["good"]) - set(cnl["good"]))
        for x in extra:
            p(f"- {c['id']}: `{x}`")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
