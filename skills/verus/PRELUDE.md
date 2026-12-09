---
name: verus-prelude
description: Domain knowledge for Verus, the SMT-based verifier for Rust. Loaded alongside the verus skill.
---

# Verus prelude

What you would tell a new student on their first day with Verus.  Written by
someone who was that student recently, so it leans toward the mistakes a
newcomer makes rather than the ones an expert does.

## Vocabulary

*Modes.*  Every function is `exec` (default: real Rust, compiled and run),
`spec` (a mathematical definition, never runs, no side effects), or `proof`
(a lemma: checked, then erased).  `spec` and `proof` code can use `int` and
`nat`, which are unbounded; `exec` code cannot.

*`requires` / `ensures`.*  A precondition is an assumption the function gets
for free and every caller must prove.  A postcondition is what the function
must prove and callers get for free.  A `requires` is not a check: nothing at
run time enforces it.  In unverified callers it is just a comment.

*View, `@`.*  The mathematical value of a runtime object: `v@` turns a
`Vec<u8>` or `&[u8]` into a `Seq<u8>`.  Specs talk about views.

*`old(x)` / `final(x)`.*  For a `&mut` parameter, its value before and after
the call.  The Verus in use here (0.2026.11) requires `final`; tutorials
written earlier use a bare `x`.

*Trigger.*  The term pattern that tells Z3 when to instantiate a `forall`.
A quantifier with no usable trigger is rejected; one with a bad trigger is
accepted but never used, so the fact is silently unavailable.

*Trusted.*  Anything Verus believes without proof: `assume`, `admit`,
`external_body` functions, `assume_specification` for `std` or crate
functions, and every item outside `verus!`.  A result is a proof relative to
the trusted set, and the trusted set must be listed.

## Conventions

- One `verus! { }` block per file, wrapping everything under proof.
- Specs are written against requirements first, then the body is proved.
- Named return values: `fn f(..) -> (r: T)`, so `ensures` can mention `r`.
- Wire-format meaning lives in small `pub open spec fn`s (`be16_spec`),
  used by both the encoder's and decoder's specs, so the round trip is
  stated once.
- Lemmas are named `lemma_<what>` and are `proof fn`s with no body
  statements when Z3 can do it alone.
- Witness functions (`witness_<property>`) stay in the file permanently.
  They are the regression test against vacuity.

## Traps

The mistakes that look like success:

- **Unsatisfiable `requires`.**  `fn f(b: u16) requires b > 70000` verifies
  anything, and `--no-cheating` does not object.  The summary line is
  identical to a real proof.  Only a witness call or an `assert(false)`
  probe reveals it.
- **Code outside `verus!`.**  Not examined at all, with no warning.  A
  function with an obvious out-of-bounds index and overflow, placed just
  after the closing brace, leaves the result at `0 errors`.
- **`external_body`.**  Its body is never checked, and it is quietly omitted
  from the "N verified" count rather than flagged.  Its `ensures` is
  believed by every caller.
- **The `requires` that does the work.**  A decoder with
  `requires d.len() == 4` is proved panic-free only on the inputs where it
  could not have panicked anyway.  For a parser, the whole input space is
  the point (PQT-REQ-106); look for `requires` on the input and ask whether
  the requirement allowed it.
- **The spec that restates the code.**  `ensures r == if d.len() != 4 {..}`
  copied from the body proves the body equals itself.  Write the spec from
  the requirement's words, and seed mutants: if a bug the requirement
  forbids still verifies, the spec does not say what the requirement says.
- **The port that is not the code.**  Proving a hand-ported copy says
  nothing about the original unless the port is faithful.  Keep the port
  structurally identical and record the commit it was ported from.  Better,
  prove the code in place.
- **Overflow in specs is not overflow.**  `x + 1` in an `ensures` is `int`
  arithmetic and never wraps, while `x + 1` in the body is `u32` and can.
  A spec `r == x + 1` with a `u32` body that wraps fails, which is correct,
  but the reverse confusion, assuming spec arithmetic wraps, produces specs
  that say something other than intended.

## Costs

The ACK example (13 functions, 4 mutants) runs in about 4 seconds in total.
Startup dominates small files, around half a second.

Cheap: linear integer arithmetic, sequence indexing, small loops with
explicit invariants, `bit_vector` on one 16- or 32-bit fact.

Expensive or failing: nonlinear arithmetic (products of variables), which Z3
does not even attempt without `by (nonlinear_arith)` and which will report a
**true** identity as `postcondition not satisfied`; `bit_vector` on 64-bit
values with many operations; quantifiers over sequences with loose triggers,
which can make every later query in the function slow.

Set `--rlimit 30` (roughly seconds per query) and a wall-clock `timeout 300`
on the whole run before starting.  If a single function needs more, split it
before raising the bound, and record any raise.

## Judging a result

A Verus result is real when all of these hold:

1. It ran with `--no-cheating`, and the command, version, and bounds are
   recorded.
2. Everything on the path under proof is inside `verus!`, and the trusted
   set (external crates, `std` specs, code outside `verus!`) is written
   down.  For pq-tftp that includes every crypto crate call.
3. Every `requires` has a witness.
4. Every `ensures` traces to a quoted requirement, and was not edited to
   pass.
5. Seeded bugs that the requirement forbids are rejected.
6. The thing proved is the thing shipped: the original code, or a port whose
   fidelity is argued.

It is hollow when any is missing.  Ask first for the witnesses and the
mutants: they are the two checks that turn `0 errors` from a claim about
the solver into a claim about the code.
