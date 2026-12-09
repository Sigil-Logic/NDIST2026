---
name: saw-c-equivalence
description: SAW (the Software Analysis Workbench) proves that a C function, compiled to LLVM bitcode, computes what a Cryptol specification says for all inputs of the stated widths, through SMT or SAT solvers; the proof covers that one compilation and nothing about whether the specification itself is right. Load when proving C code equal to a Cryptol model with `llvm_verify` in a `.saw` script, composing such proofs with overrides, or checking that a SAW proof can fail (mutants, vacuity). Not for writing or validating a Cryptol protocol model on its own (use `cryptol-protocol-properties`), Rust or Java code (SAW's MIR and JVM front ends), or timing and side-channel properties.
---

# SAW: C code proved equal to a Cryptol specification

SAW symbolically executes LLVM bitcode and asks a solver whether the result
equals a Cryptol term for every input.  `Proof succeeded!` is a proof over
all inputs of the stated widths, for the bitcode loaded, under the
preconditions and overrides the script states.  Each of those qualifiers is
a place a proof can mean less than it seems: a different compiler flag is a
different program, a precondition can be unsatisfiable, an override can be
assumed rather than proved, a postcondition can be missing.  And the proof
says nothing about whether the Cryptol is right; a wrong specification
proved equal to wrong code is still a success.

Done by hand, the usual failures are a proof reported without evidence that
the specification matches its standard, a proof that could not have failed,
and a timeout read as a verdict.  This skill makes the agent produce all
three kinds of evidence: the proof, the specification's validation, and
mutants the proof rejects.

It assumes the Cryptol specification exists or is written alongside.  For
how to model a protocol in Cryptol and trace its properties to an RFC, see
`cryptol-protocol-properties`.

## Invocation

```bash
saw --version                 # record it; it goes in the result
cryptol --version
clang --version               # the compiler is part of what is proved; on the NDIST server, clang-19
clang -c -emit-llvm -O1 -g f.c -o f.bc       # -g keeps source locations in SAW's messages
timeout 600 saw proof.saw                    # exits 0 on success, nonzero on any failed proof
timeout 600 cryptol -b <(printf ':l Spec.cry\n:prove p1\n')   # exits 1 if a :prove fails
```

| Command | Does |
|---|---|
| `llvm_load_module "f.bc"` | Load the bitcode to verify |
| `llvm_verify m "fn" [ovs] true spec z3` | Prove `fn` meets `spec`, using proved specs `ovs` for its callees |
| `llvm_fresh_var "x" (llvm_int 32)` | A symbolic input: the proof covers every value |
| `llvm_alloc`, `llvm_alloc_readonly` | Allocate memory a pointer argument points to |
| `llvm_points_to p v` | Before `llvm_execute_func`: memory holds `v`.  After: it must hold `v` |
| `llvm_precond {{ ... }}` | Restrict the inputs.  An assumption; trace it (see Traceability) |
| `llvm_return v` | The return value must equal `v` |
| `sat_print z3 {{ \x -> ... }}` | Check a precondition can be satisfied: prints `Sat: [ x = ... ]` or `Unsat` |

Solvers: `z3`, `yices`, `cvc5`, `abc`, `boolector`, `bitwuzla`.  Fix one per
proof and name it in the result.

## Syntax

```
import "Spec.cry";                                  // Cryptol names usable inside {{ }}
m <- llvm_load_module "f.bc";

// A scalar function: fresh inputs, result equals the spec.
let unary_spec f = do {
  x <- llvm_fresh_var "x" (llvm_int 32);
  llvm_execute_func [llvm_term x];
  llvm_return (llvm_term {{ f x }});
};
bsig0 <- llvm_verify m "sha256_bsig0" [] true (unary_spec {{ BSIG0 }}) z3;

// An in-place array update: state before, call, state after.
let qr_spec = do {
  p <- llvm_alloc (llvm_array 16 (llvm_int 32));
  s <- llvm_fresh_var "s" (llvm_array 16 (llvm_int 32));
  llvm_points_to p (llvm_term s);
  llvm_execute_func [p];
  llvm_points_to p (llvm_term {{ update_spec s }});   // omit this and nothing is claimed about s
};

// Composition: bsig0's proof replaces its body when sha256_t2 calls it.
llvm_verify m "sha256_t2" [bsig0, maj] true t2_spec z3;
```

Callees to be used as overrides must survive compilation as calls: mark
them `__attribute__((noinline))`, or the optimizer inlines them and the
override never applies.  A spec whose arguments are fresh variables matches
every call site; one with concrete arguments matches only calls with those
values.

## Procedure

1. **Locate the sources.**  The standard the specification answers to (RFC,
   FIPS, ICD), its section numbers, and its published test vectors.  Record
   the SAW, Cryptol, and compiler versions.
2. **Validate the specification before proving anything against it.**
   - Published test vectors, as Cryptol properties, `:prove`d.  A component
     with no vectors of its own is validated through the enclosing
     algorithm built from it (SHA-256's sigma functions through the "abc"
     digest), plus any published intermediate values.
   - Laws that pin the specification down: an independently written
     inverse, characterizing properties, a second formulation.
   - Constants computed or checked against the standard's table, never
     typed from memory.
   - The real C run on the same vectors, so code, specification, and
     standard agree at those points independently of SAW.
3. **Compile** with the flags that ship, and also with `-O0`.  Undefined
   behavior visible at `-O0` can be folded away at `-O1`; proving both
   catches it.
4. **Prove bottom-up.**  The smallest callees first, with fresh symbolic
   arguments; then their callers, passing the callees' proofs as overrides.
   Check the output for `Applied override!` where you expect one.
5. **Check every precondition is satisfiable** with `sat_print`, and record
   the witness.  An unsatisfiable precondition proves anything.
6. **Run mutants** (`scripts/mutate.sh`): small wrong versions of the C, each
   of which the proof must reject, and of the specification, each of which
   the validation must reject.  A mutant that survives is a finding unless
   you prove it equivalent in Cryptol and record it so.
7. **Record the result in files**, not the session: a `run.sh` that rebuilds
   and reruns everything under a time bound, a README with the traceability
   table, the versions, the mutants and their outcomes, and what is out of
   scope.

## Acceptance

The work is done when:

- [ ] `timeout <bound> ./run.sh` exits 0 from a clean checkout, at every optimization level it names
- [ ] its output contains `Proof succeeded!` for every `llvm_verify` and no `WARNING: admitting goal` or `WARNING: using quickcheck`
- [ ] every specification-validation property gives `Q.E.D.` under `:prove`, or is labeled in the README as `:check` (sampling)
- [ ] `sat_print` prints `Sat:` with a witness for every `llvm_precond`
- [ ] every C mutant in the mutant list is rejected by the proof, and every specification mutant by the validation, each under a time bound; any survivor is proved equivalent
- [ ] every `llvm_verify`, `llvm_precond`, override, and validation property carries a traceability identifier, and the README's table maps each to its source

The tool decides each box.  A timeout decides none of them.

## Prohibitions

Never:

- use `admit` or `quickcheck` as a proof tactic.  Both make `llvm_verify`
  print `Proof succeeded!` and exit 0, on a wrong specification as readily
  as a right one; only a `WARNING:` line differs
- use `llvm_unsafe_assume_spec` for a callee without listing it as an
  assumption with an identifier, and without saying why it is not proved
- add an `llvm_precond` to make a proof go through without tracing it to a
  precondition the source states, and checking it with `sat_print`
- leave out a postcondition: an output buffer with no `llvm_points_to`
  after the call, or a field never constrained, is a claim not made, and
  the proof succeeds without it
- weaken the Cryptol specification, narrow a width, or edit the C to match
  a counterexample without deciding first which of the three is wrong
- report a proof at one optimization level, compiler, or flag set as a
  proof of the source code
- report a timeout or `unknown` as success or as failure

If a proof will not go through, say so and stop.  An honest failure is a
result.

## Traceability

Every claim names where it comes from.  In SAWScript and Cryptol comments:

```
// SL-SAW-V003 verifies sha256_bsig0 against BSIG0 (all 32-bit x), clang -O0 and -O1
// BSIG0 traces to FIPS 180-4 §4.1.2 eq. (4.4)
bsig0 <- llvm_verify m "sha256_bsig0" [] true (unary_spec {{ BSIG0 }}) z3;

// SL-SAW-A001 assumes n < 32 (llvm_precond); source: RFC 8439 §2.1 rotates by 7, 8, 12, 16 only
// SL-SAW-P002 validates the spec: FIPS 180-4 example digest of "abc"
```

| Prefix | Kind |
|---|---|
| `SL-SAW-Vnnn` | an `llvm_verify` proof |
| `SL-SAW-Annn` | an assumption: an `llvm_precond`, an assumed override, a compiler setting the proof depends on |
| `SL-SAW-Pnnn` | a specification-validation property |
| `SL-SAW-Mnnn` | a mutant, with its expected outcome |

Allocate in sequence; never reuse a retired identifier.  Each Cryptol
definition the proofs use cites its clause.  An assumption with no
identifier is a hidden one.

## Failures

Quoted from SAW 1.6.  Wording may differ in other versions.

| The tool says | It means | Do this |
|---|---|---|
| `Subgoal failed: fn ...` then `----------Counterexample----------` and `Proof failed.` | Code and spec differ on the inputs shown | Evaluate both on the counterexample.  Decide whether the C, the spec, or the requirement is wrong before changing any of them, and record which |
| `Undefined behavior encountered` ... `Poison value created` ... `The second operand of \`shl\` was equal to or greater than the number of bits in the first operand` | The C has UB on the inputs shown | Fix the C (mask the shift amount), or add a precondition the source justifies.  Never a precondition chosen only to exclude the counterexample |
| `Memory store failed` ... `The region wasn't allocated, wasn't large enough, or was marked as readonly` | The spec did not give the function the memory it writes | Allocate it with `llvm_alloc` at the size the source requires; if the C writes past that size, it is a bug |
| `Symbolic execution failed.` ... `Error during memory load` | A read of memory never written or allocated | An uninitialized read in the C, or an input the spec forgot to set with `llvm_points_to` |
| `Type mismatch in argument 0 when verifying "fn"` | The spec's argument width differs from the bitcode's | Check the signature in the `.ll` (`clang -S -emit-llvm`); clang may have changed it |
| `Missing return value specification for function with non-void return type` | No `llvm_return` | Add it; a missing return claim is a missing postcondition |
| `Could not find definition for function named \`fn\`` | Name mangled, `static`, or inlined away | Check `--sim-verbose=3`; mark it `noinline`, or verify its caller instead |
| `Proof succeeded!` with `WARNING: admitting goal` or `WARNING: using quickcheck` | Nothing was proved | Remove the tactic; see Prohibitions |
| `Proof succeeded!` on a spec you expected to fail | Often a vacuous precondition | `sat_print` each `llvm_precond`.  `Unsat` means it proves anything |
| `Invalid:` with a counterexample to a property you believe, on a Cryptol functor instantiation with a function in `w4_unint` | SAW 1.6 splits a functor's value parameter into two constants; one stays interpreted | Typecheck the functor in Cryptol; prove a monomorphic copy with the function defined in the module (Strategy, "Abstract types") |
| No output for minutes, and no solver started (no `Calling ... to check sat` with Yices) | Term building on a very large value, e.g. a 65,464-octet buffer compared for equality | Make the buffer abstract and prove at a small size (Strategy, "Large buffers") |
| No answer before the bound | The solver has said nothing | Try another solver (Bitwuzla and ABC often refute false bitvector goals Z3 stalls on).  Report no verdict |

## Strategy

- **Vacuity first.**  Before trusting a proof, make it fail: one mutant of
  the C it must reject.  If no mutant is rejected, the proof is not
  checking what you think.
- **Bottom-up with overrides.**  Prove each callee once with fresh
  arguments and reuse it; the caller's proof then never re-simulates the
  callee.  Proof time stays proportional to the code, not to its call tree.
- **When a solver stalls**, change solver before changing the problem.  A
  solver that hangs on a false goal makes mutant runs unreliable: in one
  ChaCha20 proof Z3 ran over ten minutes on a nine-round mutant that
  Bitwuzla, ABC, Boolector, and cvc5 each refuted in seconds.
- **Loops** unroll only when their bounds are concrete.  A loop bounded by a
  symbolic input needs a precondition bounding it, traced as an assumption.
- **Stop at the bound.**  A timeout licenses no claim.
- **Abstract types: typecheck abstractly, prove a concrete copy.**  Cryptol
  can show what a specification never looks at: declare the type in an
  interface module (`type Payload : *` with only `Eq`, `Zero`), with any
  function on it as a parameter (`mac`), and write the specification against
  it.  Any definition that reads, slices, or measures a `Payload` is then a
  type error ("Inferred type is not sufficiently polymorphic").  SAW 1.6
  cannot prove the parameterized module itself: it turns a functor's value
  parameter into two constants, so `w4_unint` leaves one of them interpreted
  and correct properties fail.  So `run.sh` first loads the abstract
  specification in Cryptol, then `sed`s a copy that replaces
  `import interface` with a concrete type (`type Payload = [n][8]`) and a
  placeholder definition of the function, and SAW proves that copy with the
  function uninterpreted.  Require a counterexample to a statement true only
  of the placeholder (`mac k 1 zero != mac k 2 zero`), or the function was
  not uninterpreted.
- **Large buffers.**  A property comparing a 65,464-octet buffer can stall
  SAW in term building, before any solver runs.  With the buffer abstract as
  above, prove at a size of one octet and carry the result to every size by
  the small-model property of equality with uninterpreted functions: when
  buffers occur only under `==` and uninterpreted functions, a counterexample
  needs no more distinct values than the formula has buffer terms.  Count
  them per property, state the argument as an assumption unless a proof
  assistant checks it, and corroborate at two or three other small sizes.
  The small size has a floor: at least as many values as the largest count
  of buffer terms in any property, constants such as `zero` included.  With
  three terms, one bit (two values) is too small and can prove a false
  property; two bits (four values) is enough; one octet is a safe default.
  Only the function parameter needs the monomorphic copy: SAW instantiates
  type parameters correctly.

## Additional resources

- `PRELUDE.md` holds the domain knowledge behind this skill: what a SAW
  proof covers, and the ways it looks like more than it is.
- `scripts/mutate.sh` copies an example, applies one `sed` edit, runs a
  command under a time bound, and prints `REJECTED`, `SURVIVED`, or
  `NO ANSWER`.  Use it for step 6.
- `examples/sha256-sigma/` is a complete worked example: FIPS 180-4's six
  logical functions and the round temporaries, proved at `-O0` and `-O1`,
  composed with overrides, the specification validated through the "abc"
  digest, and its mutant list run by `mutants.sh`.  Open it before writing a
  first `run.sh`.
- The SAW manual: https://saw.galois.com.

## Examples

**Triggers this skill:** "Prove that our C implementation of the ChaCha20
quarter round matches the Cryptol spec for all inputs, using SAW."

**Does not trigger this skill:** "Write a Cryptol model of the TFTP
transfer state machine and prove its properties from RFC 1350."

Adapted for NDIST 2026 from a personal skill built and tested on SWAR
popcount, ChaCha20 (RFC 8439), and the SHA-256 logical functions (FIPS
180-4), with SAW 1.6 and Cryptol 3.6.0.  Removed: local install paths and
personal workflow; added: the template's Traceability and Acceptance
sections.
