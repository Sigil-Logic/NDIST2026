---
name: brick-cpp
description: BRiCk is a separation logic for C++ in Rocq (cpp2v turns a translation unit into a Rocq AST); a finished proof shows, for all inputs, that a C++ function meets its spec, under BRiCk's axiomatic semantics, a trusted compiler, and partial correctness. Load when specifying or proving C++ with BRiCk's open-source parts, for files using `cpp.prog`, `func_ok`, `SFunction`, `primR` or `arrayR`, when running cpp2v, when writing a PQ-TFTP part in C++ behind the ICD's C headers, or when judging whether a C++ construct is inside BRiCk's supported subset. Not for plain C translation units, for Rocq proofs unrelated to C++, or for installing the proprietary SkyLabs automation.
---

# BRiCk: proving C++ functions against specs, with the open-source logic

BRiCk (`github.com/SkyLabsAI/BRiCk`) embeds a separation logic for C++ in
Rocq, on Iris.  `cpp2v` turns a C++ translation unit into a Rocq AST, a spec
is a pre- and postcondition over representation predicates, and a proof
shows the function body's weakest precondition follows from the spec.  A
proof that ends in `Qed` holds for all inputs.  Its limit is what it rests
on: about 450 axioms that state the C++ proof rules (there is no operational
semantics behind them), Clang's front end, cpp2v, the compiler, and partial
correctness only.  `limits-and-tcb.md` has the list and the wording a claim
needs.

One fact shapes every session.  The proof automation that BRiCk's tutorial
uses (`cpp.spec`, `verify[...]`, `go`, `wp_while`) lives in a separate
repository under a commercial or academic licence, and is not part of the
open-source release.  With only the open parts, a proof is manual Iris proof
mode over the `wp_*` rules, and the public repositories contain no
whole-function example of one.  An agent working from the tutorial writes
tactics that do not parse; an agent working from memory invents rule names.
This skill carries two complete manual proofs that were checked against a
real install, and the procedure that found each line of them.

The PQ-TFTP exercise fits this tool because `pq-tftp/icd/07-c-api.md` lets
a part be written in any language that keeps C layout and the C calling
convention.  A C++ part behind the ICD's header, proved with BRiCk, links
with every other part.

## Invocation

Everything runs inside BRiCk's workspace checkout.  `setup.md` has the
install (a long build of third-party code, about 5 GB) and the macOS deviations.

```bash
git -C ~/dev/workspace/fmdeps/BRiCk rev-parse --short HEAD   # record this; there are no releases
ls ~/dev/workspace/fmdeps/auto 2>/dev/null || echo "open parts only"
source ~/dev/env.sh                                          # workspace environment (setup.md)
cpp2v -o f_cpp.v f.cpp -- <the real build's flags>           # C++ to Rocq AST
dune build @fmdeps/<theory-dir>/all                          # check a theory; run from the workspace root
skills/brick-cpp/examples/check.sh ~/dev/workspace           # this skill's own acceptance check
```

| Command | Does |
|---|---|
| `cpp2v -o f_cpp.v f.cpp -- <flags>` | writes the AST as the Rocq value `f_cpp.source` |
| `cpp.prog name flags "…" prog cpp:{{ … }}.` | the same, for source embedded in a `.v` file |
| `dune build @fmdeps/<dir>/all` | checks every `.v` file in the theory; exit 0 means all of them compiled |
| `Print Assumptions thm.` | lists every axiom the theorem depends on |
| `Show.` before `Abort.` | prints the current goal in the build output |

Run one `dune` at a time, always from the workspace root, never with
`--root`.  If `fmdeps/auto` exists the automation is installed and the
tutorial's style applies (`specs-and-proofs.md` section 4); everything below
assumes it is not.

## Syntax

A spec, in the open notations.  `cpp_spec` is required: `SFunction` alone
fails with "Cannot infer … WithArg".

```coq
Require Import skylabs.lang.cpp.cpp.
Require Import skylabs.iris.extra.proofmode.proofmode.
#[local] Open Scope Z_scope.

Section with_Sigma.
  Context `{Sigma : cpp_logic} {CU : genv}.

  (* extern "C" unsigned spike_sum(const unsigned char *p, unsigned long n) *)
  Definition sum_spec : function_spec :=
    SFunction (cc:=CC_C) Tuint [Tptr (Qconst Tuchar); Tulong] $   (* CC_C for extern "C" *)
    cpp_spec Tuint [Tptr (Qconst Tuchar); Tulong] $
    \with (p : ptr) (q : cQp.t) (bs : list Z)                     (* logical variables *)
    \arg "p" (Vptr p)
    \arg "n" (Vint (Z.of_nat (length bs)))
    \prepost p |-> arrayR Tuchar (fun b => ucharR q b) bs          (* borrowed, returned unchanged *)
    \post[Vint (trim 32 (sum_list bs))] emp.                      (* return value; unsigned wraps *)

  (* The statement to prove, with only the open parts: *)
  Lemma sum_ok : |-- func_ok sumsrc sum_func sum_spec.
End with_Sigma.
```

Other clauses: `\require P` (pure), `\pre P`, `\post Q`,
`\post{x}[r] Q` (existential, last).  `specs-and-proofs.md` has the
vocabulary, the representation predicates, and both proofs explained.

## Procedure

1. Locate the sources: the header the function implements
   (`pq-tftp/icd/c-api/include/pqtftp/`), the ICD requirement it carries
   (`pq-tftp/icd/03-requirements.md`), and the build's exact compile flags.
   Record the BRiCk commit.
2. Write the C++ inside the supported subset (Strategy, and
   `limits-and-tcb.md`).  Wrap the header: `extern "C" { #include "pqtftp/….h" }`.
   Build with `-fno-exceptions -fno-rtti -fno-strict-aliasing`.
3. Generate the AST with cpp2v, using the build's flags and target.  An AST
   from other flags describes another program.  Look the function up and
   print it; the printed body is the list of things to prove:
   `Eval vm_compute in (src.(symbols) !! (Nglobal (Nid "name")))`.
4. Write the model as a pure Gallina function, then the spec against it,
   each with its traceability comment (below).
5. Check the spec is not vacuous before proving anything (Prohibitions).
6. Prove `func_ok`, leaf functions first.  Work one AST node at a time: put
   `Show.` before `Abort.`, build, read the head of the goal, find that
   node's rule in `rocq-skylabs-brick/theories/lang/cpp/logic/` (`stmt.v`,
   `expr.v`, `initializers.v`, `func.v`, `destroy.v`), apply it, repeat.
   Start from `examples/manual.v` or `examples/loop.v`, whichever is nearer.
7. On a stuck goal, use the Failures table.  If the construct has no rule,
   stop and report it; do not work around it in the proof.
8. Close with `Qed`, add `Print Assumptions`, save its output beside the
   proof, and write the claim in the wording `limits-and-tcb.md` gives.

## Acceptance

The work is done when:

- [ ] `timeout 900 dune build @fmdeps/<dir>/all` exits 0 from the workspace
      root, and every theorem claimed ends in `Qed`.
- [ ] `grep -nE '\b(Admitted|admit|Axiom|Parameter|Abort|give_up)\b' *.v`
      over the proof files prints nothing, or every hit is a model
      `Parameter` listed in the claim.
- [ ] `Print Assumptions <theorem>` shows only BRiCk's and Rocq's own
      axioms; its output is saved beside the proof and diffs clean against
      the last saved copy, or the difference is explained.
- [ ] The AST was generated by the build's own flags (one definition of the
      flags feeds both the compile and cpp2v).
- [ ] Every spec carries its traceability comment.

For this skill's own examples, `examples/check.sh <workspace>` decides the
first three: it exits 0 and prints `PASS` only if the build succeeded under
the bound and no proof file contains an escape hatch.

## Prohibitions

Never:

- end a proof with `Admitted`, or leave `admit`, `give_up` or an `Abort`ed
  lemma in a file that is reported as proved;
- add an `Axiom` or `Parameter` to discharge a goal.  BRiCk's own rules are
  axioms already, and one more is invisible in a summary line;
- weaken the spec to get through: dropping a `\post` conjunct, replacing
  the model's result by an existential, or adding a `\require` no caller
  can meet;
- put `False`, or facts that contradict each other, in `\require` or
  `\pre`.  Two full-fraction ownerships of the same location (`p |-> intR 1$m x`
  twice) are contradictory, so a spec that asks for both is proved by
  anything.  Rocq will not flag this.  For each spec, check that no
  location is owned twice with fractions summing above 1, exhibit values
  for the `\with` variables that meet every `\require` (`Goal ∃ …` and
  prove it), and where a caller exists, prove the caller: a precondition
  no caller can establish shows up there;
- state a loop invariant that the loop entry cannot establish and call the
  body "proved";
- change the C++ to something easier after cpp2v ran without regenerating
  the AST, or generate the AST with flags the build does not use;
- use `verify?[...]`, `ignore_errors` or `ignore_missing` (automation
  only): they drop callee obligations silently;
- write "verified C++" without the qualifiers in `limits-and-tcb.md`, or
  describe a function as proved when only its spec type-checks.

If a goal will not discharge, say so and stop.  A stuck `wp` on an
unsupported construct is a finding about the tool, and an honest failure is
a result.

## Traceability

```coq
(* SL-BRK-S003 satisfies PQT-REQ-<n>
   PQT-REQ-<n>: "<the requirement's sentence, quoted from 03-requirements.md>"
   Header: pqt_codec.h, pqt_decode.  07-c-api.md S<k>: "<the rule of the
   C API this spec also encodes, quoted>".
   Model: Model.decode (SL-BRK-M002). *)
Definition pqt_decode_spec : function_spec := …
```

Identifiers are `SL-BRK-MNNN` for a model definition, `SL-BRK-SNNN` for a
spec and `SL-BRK-TNNN` for a theorem, allocated in sequence and never
reused.  A theorem's comment names the spec it proves and the BRiCk commit.
Requirement identifiers are the ICD's own (`PQT-REQ-…`, `PQT-SC-…`).  Write
the comment when writing the definition.

## Failures

| Rocq says | It means | Do this |
|---|---|---|
| `Cannot infer … WithArg` on a spec | `SFunction` given clauses without `cpp_spec` | Write `SFunction ret tys $ cpp_spec ret tys $ …` |
| `Syntax error` at `cpp.spec`, `verify[`, or `The reference go was not found` | The file uses the proprietary automation | Rewrite in the open style (`func_ok`); do not look for a substitute tactic |
| `iApply: cannot apply (…)` on a `wp_*` rule | The head AST node is not the one the rule is for, or a cast wraps it | `Show.`; read the head node; casts (`Cl2r`, `Cintegral`) have their own rules and come first |
| `iApply: cannot apply (interp … (?a >*> ?b) …)` | The temporaries to free are nested differently | Peel in the shape shown: `interp_intro_seq` for `>*>`, `interp_intro_id` for `1` |
| `‗pattern_value‗ is used in conclusion` on `rewrite` | The rewrite reaches under the postcondition's binder | Rewrite in one hypothesis: `iEval (rewrite …) in "H"` |
| A read needs `initializedR` and the context has `tptsto_fuzzyR` | A by-value parameter not yet turned into `primR` | `iEval (rewrite tptsto_fuzzyR_Vxxx_primR //) in "H"` at function entry |
| `lia` fails on a goal mentioning `lengthZ` | `lengthZ` is a notation `lia` does not see through | State lengths as `Z.of_nat (length xs)` |
| `Illegal application (Non-functional construction)` at `S`, or a scope error at `I` | A local name shadows `S` (successor) or `I` (proof of `True`) | Do not name anything `S` or `I` |
| Goal is `nd_seq …` | Operands of a binary operator, in unspecified order | Prove the continuation once as a wand, then both orders (`examples/loop.v`) |
| Goal contains `UNSUPPORTED "…"` or `errors.Errors.ERROR`, or no rule matches a node | The construct has no semantics in BRiCk | Not the agent's to fix in the proof.  Check `limits-and-tcb.md`; rewrite the C++ plainly (and regenerate the AST), or report it |
| A pure side goal such as `x + y = trim 32 (x + y)` that is false for some inputs | The spec promises a result the code overflows on | The spec or the code is wrong.  Report it; do not add a `\require` to hide it unless the header's contract states that bound |
| `open(….theory.d): No such file or directory` from dune | Build state damaged by deleting files under `_build` | Recreate the directory, `dune build _build/default/fmdeps/<dir>/.<theory>.theory.d`, then rebuild (worked once; otherwise re-copy the theory under a new directory name) |

## Strategy

- First settle which situation holds: automation installed or not.  Say
  which in the first report.
- Choose plain C++ before writing a proof.  The ICD's rules already keep a
  part inside most of BRiCk's subset (no allocation, no exceptions, flat
  records, fixed-width integers).  The ones that still bite: assigning a
  struct that contains an array lowers to `__builtin_memcpy`, where the
  semantics is stuck, so copy such fields in a loop; `reinterpret_cast` has
  no semantics; `switch` mixed with other control flow is partial; plain C
  translation units are not supported, so compile everything as C++;
  `volatile` is ignored, so a proved wipe says nothing about the compiler
  keeping the writes.
- Try each new shape on a function of a few lines before meeting it inside
  a real part.  Proved so far: reading a parameter, returning, local
  declarations, a `for` loop, an array read, `+=`, `i++`.  Not yet tried
  manually: calls (direct and through a function-pointer table such as
  `pqt_crypto_ops`), struct fields, writes through a pointer, and
  `static_cast<T*>(void*)` on caller-provided state.
- Budget honestly.  `return x` took about 20 tactic lines and a three-line
  loop about 180, so roughly 60 lines of proof per line of C++.  The lines
  repeat, so collect derived tactics as you go (`read_prim` in
  `examples/loop.v` is the first) and reuse them.
- A loop invariant holds every resource the rest of the function needs,
  including the postcondition's continuation, because nothing outside it
  survives the loop rule.
- When a large goal is stuck, look for a small side condition before
  changing the invariant: a pure bound, a `reference_to` or validity fact, a
  missing `structR`.
- Stop when a node has no rule, or when the same goal has resisted three
  different approaches.  Report the goal as printed.  A proof that is not
  finished licenses no claim about the function.

## Additional resources

- `PRELUDE.md` holds the domain knowledge behind this skill.
- `setup.md` holds the install, the environment, cpp2v's flags and the dune
  files.  Load it when anything about the toolchain fails or needs running.
- `specs-and-proofs.md` holds the vocabulary, representation predicates,
  spec clauses, and both manual proofs explained step by step.  Load it
  before writing a spec or a proof.
- `limits-and-tcb.md` holds the unsupported C++, what a theorem assumes, the
  audit, and the wording of a claim.  Load it before choosing a C++
  construct and before reporting a result.
- `examples/` holds a theory that compiles: `manual.v` (a one-line
  function), `loop.v` (a loop summing a byte buffer), `spec.v` and
  `spike.cpp` (a spec against a cpp2v AST of code that includes an ICD
  header), the saved `Print Assumptions` output, and `check.sh`.
- Upstream, in order of authority: the BRiCk repository
  (`doc/sphinx/features.rst`, `CHANGES.md`, the rule files named above),
  then `skylabsai.github.io/BRiCk`.

## Examples

**Triggers this skill:** "Implement `pqt_decode` from `pqt_codec.h` in C++
and prove with BRiCk that it meets a spec for the wire format."

**Does not trigger this skill:** "Prove this Rocq lemma about list
reversal," or "Verify this C file against its specification."

Written for NDIST 2026 from notes kept while installing BRiCk's open-source
workspace (BRiCk `25a220935`, 2026-12-08, Apple silicon) and proving the two
examples by hand.  The tutorial's automation-style code was left out because
that automation is not open source.  The parts marked "not yet tried" and
the spec shapes in `specs-and-proofs.md` section 6 are judgment, not results.
