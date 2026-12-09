# Supported C++, the trusted base, auditing and claims

From upstream `features.rst` (which describes BRiCk "as of October 2026"), `compile.v`, `pointers.rst`
and `CHANGES.md`, read 2026-12-08. Re-read `features.rst` in the checked-out workspace before relying on
a borderline entry.

## Unsupported or partial C++

| Status | Constructs |
|---|---|
| Rejected by cpp2v | coroutines, computed goto, MSVC inline asm, SEH |
| Declarations unsupported | virtual inheritance (so `std::basic_ostream`), some packed or under-aligned records, "C records" (plain C translation units), flexible array members |
| Opaque | any record with a bit-field |
| No semantics (proof gets stuck) | exceptions, VLAs, `long double`, `reinterpret_cast`, member-pointer operators, lifetime-extended temporaries, first use of a function-local `static`, GNU statement expressions, defining variadic functions |
| Partial | `dynamic_cast`/`typeid`, changing a union's active member, zero-initialisation, `switch` mixed with other control flow, implicit copy assignment of byte arrays (stuck at `__builtin_memcpy`) |
| Modelled loosely | `volatile` ignored; atomics sequentially consistent only; templates only as instantiated; global initialisation not covered; member functions modelled as functions |

No C++ standard version is stated as "the" supported one.

## What a BRiCk theorem assumes

1. **The logic is axiomatic.** About 450 `Axiom`s in `rocq-skylabs-brick/theories` state the proof rules;
   there is no operational semantics they are proved against. Eight lemmas in the models are `Admitted`.
   Axioms are still being added (three on 2026-12-02). Open soundness bugs carry the `soundness` label in
   the BRiCk issue tracker; check it before a claim goes out.
2. **The link to machine code is assumed**: `code_at_ok`, `method_at_ok`, `ctor_at_ok`, `dtor_at_ok`.
   The compiler is trusted entirely.
3. **Clang's front end and cpp2v are trusted**, and the AST must come from the build's exact flags and
   target. Keep the cpp2v rule and the real compile command identical; derive both from one place.
4. **Calls do not throw.** True here only because the part is built with `-fno-exceptions`.
5. **Pointer model**: PNVI-ae-udi provenance, no pointer zapping, `-fno-strict-aliasing` assumed. Build
   the part with `-fno-strict-aliasing` so the binary matches the assumption.
6. **Partial correctness**: termination is not proved.
7. **The Gallina model** is trusted to say what the ICD says. Run it over the trace corpus
   (`pq-tftp/traces/`) so that trust has some evidence behind it.
8. **Crypto**: provider operations are abstract functions (`pq-tftp/ASSUMPTIONS.md`).

Not covered at all: timing (PQT-REQ-406), whether a wipe survives optimisation, the driver.

## Auditing a finished proof

Upstream documents no procedure; this is standard Rocq practice. `examples/check.sh` does the first two
steps for the examples.

```coq
Print Assumptions pqt_decode_ok.
```

Expect BRiCk's own axioms and nothing of ours. For scale: `Print Assumptions` lists 103 entries for the one-line `spike_id` proof
(`examples/id_ok.axioms.txt`) and 135 for the loop proof (`examples/sum_ok.axioms.txt`), including Rocq's
primitive integer and string axioms and four BRiCk comparison functions whose termination Rocq assumes.
The loop proof also picks up `Classical_Prop.classic`, functional extensionality and the classical-reals
axioms through BRiCk's arithmetic rules, so a BRiCk proof is classical. Save the output next to the proof so a later run can be
diffed against it; a new axiom after a BRiCk update is worth knowing about. Then, over the proof
directory:

```bash
grep -rnE '\b(Admitted|admit|Axiom|Parameter|Abort|give_up)\b|verify\?\[|ignore_errors|ignore_missing' <proof dir> --include='*.v'
```

Every hit is either removed or listed in the claim. `verify?[` and the `ignore_*` attributes silently
drop callee obligations. A `Parameter` in the model for a crypto primitive is expected; one anywhere else
is not. Also check: the spec is for the function the header exports (the `Nid "pqt_…"` name), every
exported function of the part has a theorem, and the build that produced the library used the flags in
the cpp2v rule.

## Wording a claim

State, every time: the BRiCk commit; with or without the proprietary automation; which functions are
proved and against which model; how that model was tested; items 1 to 6 above in one sentence
("under BRiCk's axiomatic C++ semantics and a trusted compiler, for partial correctness"); and what is
not covered. Do not write "verified C++" without those qualifiers, and do not describe the result as
equal in strength to a proof made with another tool without saying how the trusted bases differ.
