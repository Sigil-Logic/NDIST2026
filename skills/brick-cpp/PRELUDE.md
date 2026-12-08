---
name: brick-cpp-prelude
description: Domain knowledge for BRiCk. Loaded alongside the brick-cpp skill.
---

# BRiCk prelude

What you would tell a new PhD student on their first day with this tool.

## Vocabulary

- **`mpred`** is a separation-logic proposition: it describes ownership of
  memory, not only truth.  **`Rep`** is a predicate waiting for a location;
  `p |-> R` applies it to the pointer `p`.
- **`ptr`** is an abstract pointer with provenance, not an integer.  Two
  pointers with the same address can differ.
- **`primR ty q v`** owns an initialised object of type `ty` holding `v`
  with fraction `q`, and implies `v` is in range for `ty`.  `anyR` also
  admits uninitialised contents.  `tptsto_fuzzyR` is the raw form in which
  a callee first receives a by-value parameter.
- **Fractions** are `cQp.t`: `1$m` is full mutable ownership, `1$c` full
  const.  Full ownership permits writes; any fraction permits reads.
- **`wp`** is the weakest precondition of a statement or expression.  There
  is one per syntactic category (`wp_operand`, `wp_lval`, `wp_init`, …) and
  the rules are named after AST nodes.
- **`func_ok tu f spec`** is the theorem about one function: its spec implies
  the `wp` of its body.  `verify[tu] spec` is the automation's name for the
  same idea.
- **`trim n z`** is `z mod 2^n`: the result of unsigned arithmetic.
- **`interp tu free Q`** runs the destructors of temporaries before `Q`.
- **"Open parts" and "the automation"**: the logic and cpp2v are open
  source; the tactics that make proofs short are not.  Upstream's tutorial
  assumes the second.

## Conventions

- One translation unit gives one AST value (`source`).  Specs and proofs go
  in separate files that import it; the AST file is generated, never edited.
- A spec talks about a pure Gallina model, not about C++ values directly:
  the postcondition says the memory now represents `Model.f` of what it
  represented before.
- Ownership the function only reads goes in `\prepost` with a universally
  quantified fraction.  Ownership it writes goes in `\pre` and `\post` at
  `1$m`.
- An `extern "C"` function is named `Nglobal (Nid "f")` and has calling
  convention `CC_C`; a C++ function's name carries its parameter types.
- A struct's predicate is the product of its fields' predicates and
  `structR`, which owns the padding and the object's identity.
- Name hypotheses in proof mode after the variable they own (`"Hs"` for
  `s`), because a loop proof re-establishes the same six resources many
  times.

## Traps

- **The tutorial's tactics do not exist in the open release.**  `go`,
  `verify_spec` and `cpp.spec` fail to parse.  This is a missing licence,
  not a broken install.
- **A contradictory precondition proves anything.**  Owning the same
  location twice at full fraction, or two arrays that must overlap, is
  `False` in separation logic without the word appearing.  A spec with such
  a precondition has a short proof and no callers.
- **A spec can be true and say nothing.**  `\post{v}[Vint v] emp` is met by
  every function returning an integer.  Read the postcondition and ask
  which wrong implementation it rules out.
- **The AST is the program that was proved.**  Different flags, a different
  target, or source edited after cpp2v ran, and the theorem is about
  something else.  Nothing in Rocq notices.
- **`Qed` rests on axioms.**  BRiCk's rules are axioms, so
  `Print Assumptions` is long for every proof and a new entry is easy to
  miss.  Diff it against a saved copy.
- **Exceptions.**  BRiCk has no exception semantics and assumes calls do not
  throw.  That is true of the binary only if it was built with
  `-fno-exceptions`.
- **`volatile` and wipes.**  A proof that a buffer is zero on return does
  not show the compiler kept the stores.
- **Partial correctness.**  A proved loop may not terminate.
- **Unsigned overflow is defined, signed is not.**  A spec for signed
  arithmetic needs the no-overflow fact as a precondition, and that
  precondition must be one the header's contract actually grants.

## Costs

- Installing: a long build of third-party code and about 5 GB, once.
- Checking: seconds.  The loop example checks in about 15 s; a rebuild after
  a one-line change takes 2 to 5 s.  There is no solver and no search, so
  nothing fails to terminate; bound the build anyway (`timeout 900`) so a
  runaway `vm_compute` or `lia` cannot hang a session.
- Writing: expensive.  Without the automation, about 60 lines of proof per
  line of C++ in the examples.  Each new kind of AST node costs a search
  through the rule files the first time and a line or two afterwards.
- cpp2v on a file that includes `<stdint.h>` produces a few thousand lines
  of typedefs.  They compile in seconds and do not matter.

## Judging a result

A real result is a `Qed` on `func_ok` for the function the header exports,
against a spec whose postcondition is the model's answer, with an AST from
the build's flags and a `Print Assumptions` that lists only BRiCk and Rocq.
Check, in this order:

1. Is the theorem about the exported symbol, or about a helper?
2. Does the spec's precondition hold for a call the ICD permits?  Write
   that call down.
3. Does the postcondition distinguish the right answer from a wrong one?
4. Is every loop invariant established at entry, not only preserved?
5. Are there `Admitted`, `admit`, `Axiom` or `Parameter` in the files?
6. Does the claim say "under BRiCk's axiomatic C++ semantics and a trusted
   compiler, for partial correctness"?  Without that sentence it claims
   more than was shown.

A spec that type-checks is not a result.  A proof of a model property is a
result about the model.  Only `func_ok` connects the C++ to either.
