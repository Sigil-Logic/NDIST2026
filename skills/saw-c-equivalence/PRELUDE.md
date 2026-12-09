---
name: saw-c-equivalence-prelude
description: Domain knowledge for proving C code equal to Cryptol specifications with SAW. Loaded alongside the saw-c-equivalence skill.
---

# SAW prelude

What you would tell a new student on their first day proving C against a
Cryptol specification.

## Vocabulary

A *specification* in SAW is not the Cryptol model.  It is the `llvm_verify`
setup block: what memory exists before the call, which inputs are symbolic,
what must hold afterward.  The Cryptol model is only the right-hand side of
its postconditions.  A proof can be wrong in the setup block with a perfect
Cryptol model.

An *override* is a proved specification reused in place of a callee's body.
It is a lemma.  An *assumed* override (`llvm_unsafe_assume_spec`) is an
axiom, and the output does not distinguish them later.

*Symbolic* means "for every value".  `llvm_fresh_var` makes one.  A value
written as a constant in the setup block is one case, not all of them.

*The program* is the bitcode SAW loaded: one compiler, one version, one set
of flags.  The C source is not what was proved.

## Conventions

One folder per verified component: the C, the `.cry`, the `.saw`, a
`run.sh` that rebuilds everything from source under a time bound, and a
README with a table from each proof, assumption, and validation property to
the source text it traces to.

Helpers that are proved separately are `noinline` in the C, and proved with
fresh symbolic arguments so that one proof serves every call site.

The specification is written from the standard, not from the code.  A
reviewer should be able to check it against the standard by eye, so it
follows the standard's notation and step order even where that is slower to
evaluate.

Mutants are part of the deliverable.  The README lists each one and what
rejected it.

## Traps

The mistakes that look like success:

- **The missing postcondition.**  A function that writes an output buffer is
  proved, but the setup block never says what the buffer must contain after
  the call.  `Proof succeeded!`, and nothing was claimed about the output.
- **The vacuous precondition.**  `llvm_precond` constraints that no input
  satisfies.  Everything after them proves.  Check each with `sat_print`.
- **The tactic that does not prove.**  `admit` and `quickcheck` both end in
  `Proof succeeded!` and exit 0.  Only a `WARNING:` line differs.
- **The assumed callee.**  An override assumed during development and never
  replaced by a proof.  The final output looks the same as with a proved one.
- **UB the optimizer removed.**  C with undefined behavior, compiled at
  `-O1`, can become well-defined bitcode: clang turned a rotate-by-zero that
  shifts by 32 into an `llvm.fshl` intrinsic, and SAW saw no UB.  At `-O0`
  SAW reported it.  Prove at both.
- **The validated-by-itself specification.**  Properties written by looking
  at the Cryptol model confirm that the model does what it does.  Validation
  must come from outside the model: the standard's test vectors, an
  independent formulation, laws the standard implies.
- **The surviving equivalent mutant**, read as a gap.  Replacing `^` with `|`
  in SHA-256's Maj changes nothing, because majority is the OR of the
  pairwise ANDs.  Prove the equivalence in Cryptol before calling a
  survivor a finding, and before dismissing it.

## Costs

Scalar functions on 32-bit words: seconds.  A ChaCha20 block function,
composed from proved quarter rounds: tens of seconds.  Without overrides
the same proof re-simulates every callee at every call and grows with the
call tree.

What does not finish: unbounded loops, symbolic sizes, multiplication of
wide symbolic values, and some solvers on some false goals.  The last is
the dangerous one, because mutation testing depends on false goals being
refuted.  Set a bound on every run, and keep a second solver ready.

`:check` in Cryptol is seconds and samples; `:prove` is the evidence and
can take far longer on properties over wide sums.  When only `:check` is
feasible, say so in the result.

## Judging a result

A SAW result is worth having when:

- the proof names the function, the input widths, the compiler and flags,
  the solver, and the SAW version;
- every precondition and every assumed override is listed, traced, and
  checked satisfiable;
- every output the function produces is constrained by a postcondition;
- the specification is validated from outside itself, and the README says
  which validation is proof and which is sampling;
- mutants of the code are rejected by the proof, and mutants of the
  specification by the validation;
- `run.sh` reproduces all of it from a clean checkout.

A result is hollow when any of those is missing.  The ones most often
missing are the mutants and the postcondition on the output buffer.  Ask
for those first.
