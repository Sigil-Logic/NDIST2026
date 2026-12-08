---
name: verus
description: Verus proves that Rust functions inside a `verus!` block meet their `requires`/`ensures` specifications for all inputs, with no bound, by SMT; it also proves the absence of panics and arithmetic overflow, and is sound only relative to whatever is trusted (`assume`, `external_body`, `assume_specification`, unsatisfiable preconditions, and every line outside `verus!`). Load when writing or checking Verus specifications, proofs, loop invariants, or lemmas in `.rs` files that `use vstd::prelude::*`, or when porting Rust code into Verus to prove a requirement about it. Not for bounded model checking of unmodified Rust (Kani), for other Rust verifiers (Creusot, Prusti, Aeneas, hax), or for ordinary Rust work with no proof obligation.
---

# Verus: proving Rust functions against their specifications

Verus checks Rust code written inside a `verus! { ... }` macro.  Each
function carries a `requires` clause (what callers must ensure) and an
`ensures` clause (what it guarantees), and Verus proves, through Z3, that
the body establishes the `ensures` for **every** input satisfying the
`requires`.  It also proves every index is in bounds and every machine
arithmetic operation is free of overflow.  The result is unbounded, unlike
Kani's.

The limit: the proof is only as good as the specification and the trusted
base.  Verus reports `N verified, 0 errors` for a function whose `requires`
can never hold, for a function whose body is `external_body`, and it never
looks at code outside `verus!`.  None of those are visible in the summary
line.  An agent working unaided will also tend to weaken an `ensures` until
it verifies, which makes the error go away and leaves a weaker claim.  This
skill exists to stop both.

## Invocation

```bash
verus --version                                   # record the Version line in the result
timeout 300 verus --no-cheating --rlimit 30 file.rs        # one file; the form for acceptance
timeout 300 verus --no-cheating --rlimit 30 --expand-errors file.rs   # localize a failing conjunct
cargo verus verify -- --no-cheating --rlimit 30   # a crate; flags after `--` go to verus
```

| Flag | Does |
|---|---|
| `--no-cheating` | Rejects `assume`, `admit`, `external_body`, `assume_specification`, and options that weaken checks.  Always on for acceptance. |
| `--rlimit N` | Per-query solver budget, roughly seconds (default 10).  State it in the result. |
| `--expand-errors` | Splits a failed conjunction to show which part failed. |
| `--multiple-errors N` | Reports more than the first few failures per function. |
| `--verify-function NAME` | Checks only one function, for fast iteration.  Never for acceptance. |
| `--triggers` | Shows the triggers Verus chose for each quantifier. |
| `--time` | Timing breakdown; find the slow function. |

Success prints `verification results:: N verified, 0 errors` and exits 0.
N counts functions (including `main` and `spec`/`proof` functions), not
properties, and **excludes** `external_body` functions.

## Syntax

```rust
use vstd::prelude::*;
verus! {

// spec fn: mathematical, never runs.  Arithmetic here is over `int`,
// so `u8 * 256` is an `int`, not a u16; return `int`.
pub open spec fn be16_spec(hi: u8, lo: u8) -> int { (hi as int) * 256 + (lo as int) }

// exec fn: real Rust.  Name the return value to mention it in `ensures`.
fn find0(d: &[u8], from: usize) -> (r: Option<usize>)
    ensures
        match r {
            Some(z) => from <= z < d.len() && d[z as int] == 0
                       && forall|i: int| from <= i < z ==> d[i] != 0,
            None => forall|i: int| from <= i < d.len() ==> d[i] != 0,
        },
{
    let mut i = from;
    while i < d.len()
        invariant                     // the ONLY facts known inside the loop
            from <= i,
            forall|k: int| from <= k < i ==> d[k] != 0,
        decreases d.len() - i,        // required on every loop
    {
        if d[i] == 0 { return Some(i); }
        i += 1;
    }
    None
}

// &mut parameters: old(x) is the pre-state, final(x) the post-state.
// (This Verus requires final(); older docs write a bare `x`.)
fn push_be16(out: &mut Vec<u8>, x: u16)
    ensures final(out)@.len() == old(out)@.len() + 2,
{
    // `@` is the spec view: Vec<u8> -> Seq<u8>.  Seq::len() is `nat`;
    // index with `int` (`s[k as int]`).
    let hi = (x >> 8) as u8;
    out.push(hi);
    out.push((x & 0xff) as u8);
}

// proof fn: a lemma, erased at compile time.  Call it inside `proof { }`.
proof fn lemma_be16_injective(a: u8, b: u8, c: u8, e: u8)
    requires be16_spec(a, b) == be16_spec(c, e),
    ensures a == c && b == e,
{}

}
```

Proof helpers used in the body:

| Form | Use |
|---|---|
| `assert(P);` | Check P and keep it as a fact |
| `assert(P) by (bit_vector);` | Shifts, masks, `|`, `&`: proved in isolation, with no other facts available |
| `assert(P) by (nonlinear_arith);` | Products of variables; Z3 does not try these by default |
| `proof { lemma(x, y); }` | Bring a lemma's `ensures` into scope |
| `assert(s1 =~= s2);` | Sequence extensionality: equal length and equal elements |
| `r is Ok`, `r->Ok_0` | Enum variant test and field, in specs |

## Procedure

1. **Locate the sources.**  The requirement text (for pq-tftp:
   `pq-tftp/icd/03-requirements.md` and the design clauses in
   `06-design.md`) and the Rust code under proof.  Record the IDs of the
   requirements you intend to cover before writing a specification.
2. **Port or wrap the code inside `verus!`.**  Iterator chains, closures,
   and many `std` methods are unsupported or unspecified.  Rewrite them as
   `while` loops over indices.  Keep the ported function's behavior
   identical to the original; the point is to prove *that* code.
3. **Run once with no specifications.**  Verus reports every possible
   out-of-bounds index and overflow.  Each one is a panic in the original
   unless a `requires` rules it out.  That list is a result on its own.
4. **Write `ensures` from the requirement, not from the code.**  Each clause
   gets a traceability comment (below).  Write it before the body is proved,
   so the specification cannot drift toward whatever the body does.
5. **Verify, then read every error** against the Failures table.  Add loop
   invariants, `decreases`, `bit_vector`/`nonlinear_arith` assertions, and
   lemmas.  Never weaken an `ensures` to pass.  If you conclude the
   requirement is false of the code, say so and stop.
6. **Probe for vacuity.**  For every function with a `requires`, write a
   witness function that calls it with concrete arguments (proves the
   precondition satisfiable), or temporarily insert `assert(false);` at the
   top of the body: it must **fail**.  Remove the probe afterward; keep the
   witness.
7. **Seed bugs.**  Mutate the body in ways the requirement forbids (drop a
   length check, swap byte order, change an error code) and confirm each
   mutant fails.  A surviving mutant is a hole in the specification.
8. **Record** in a committed script (see `examples/check.sh`): the Verus
   version, the exact command and bounds, the result line, the mutant
   results, and the list of trusted items.

## Acceptance

The work is done when:

- [ ] `timeout 300 verus --no-cheating --rlimit 30 <file>` (or `cargo verus verify -- --no-cheating --rlimit 30`) exits 0 and prints `N verified, 0 errors`
- [ ] every function with a `requires` has a committed witness call that verifies, or a recorded failing `assert(false)` probe
- [ ] every seeded mutant in the check script is rejected
- [ ] every `ensures` clause names a requirement ID, and that requirement quotes its source
- [ ] every function on the path under proof is inside `verus!`; anything outside it, and every external crate call, is listed as trusted in the result
- [ ] the check script is committed and reproduces the result

State these so that the tool decides, not the agent.

## Prohibitions

Never:

- use `assume`, `admit`, `#[verifier::external_body]`, `assume_specification`, or `#[verifier::exec_allows_no_decreases_clause]` in code reported as verified.  `--no-cheating` catches most of these; run it.
- add a `requires` that the caller cannot establish, or that rules out the inputs the requirement is about.  A `requires` is an assumption about every caller.
- weaken, drop, or split off an `ensures` clause to make an error disappear.  Report the error.
- leave the function under proof, or anything it calls, outside `verus!` and describe it as verified.  Verus does not look there.
- treat `postcondition not satisfied` as proof the claim is false, or a timeout as proof it is true.  Both are only "not proved".
- cite `--verify-function` or `--rlimit` raised past the stated bound as the acceptance run.
- report "N verified" as "N properties proved": N counts functions, including `main`, spec functions, and lemmas.

If a goal will not discharge, say so and stop.  An honest failure is a result.

## Traceability

```rust
// SL-VER-P004 satisfies PQT-REQ-107: "Encoding the decoding of a datagram
// that decodes shall yield the same datagram."  (pq-tftp/icd/03-requirements.md)
fn round_trip_decode_encode(d: &[u8]) requires ... { ... }

// SL-VER-R001: witness that SL-VER-P004's precondition is satisfiable.
fn witness_p004() { ... }
```

`SL-VER-PNNN` for a property (a function whose `ensures` or body assertions
carry the claim), `SL-VER-RNNN` for a reachability witness.  Allocate in
sequence; never reuse a retired number.  The comment goes on the function
when you write it, not in a pass at the end.

## Failures

Quoted from Verus 0.2026.11.02.

| The tool says | It means | Do this |
|---|---|---|
| `precondition not met: index in bounds for this access` | The index can be out of range: the original Rust panics here | Add the `requires` that callers really guarantee, or a check in the body.  If no caller can guarantee it, it is a bug: report it. |
| `possible arithmetic underflow/overflow` | A machine-integer operation can wrap or panic | Bound the operands in `requires` or an invariant, or use a wider type, or a checked operation.  Do not cast to hide it. |
| `postcondition not satisfied` … `at this exit` / `at the end of the function body` | The solver could not prove `ensures` on that path | Decide first: is the spec too strong, the proof missing a step, or the code wrong?  Try `--expand-errors`, add intermediate `assert`s, add the missing invariant.  Record which you concluded. |
| `postcondition not satisfied` on arithmetic you know is true | Nonlinear arithmetic, or bit operations, which Z3 does not attempt by default | `assert(...) by (nonlinear_arith)` or `by (bit_vector)` on the exact fact |
| `assertion failed` | That `assert` was not proved | Same as postcondition.  If it is your `assert(false)` vacuity probe, this is the result you want. |
| `invariant not satisfied` (before or at end of loop) | The invariant is false at entry, or not preserved by one iteration | Check entry first (initial values), then the body.  Strengthen; do not delete. |
| `loop must have a \`decreases\` clause` | Termination is required | Give a measure that drops each iteration, e.g. `decreases d.len() - i` |
| `could not automatically infer triggers for this quantifier` | A `forall`/`exists` has no term Verus can instantiate on | Mark one with `#[trigger]`, or replace the quantifier with a `proof fn` lemma and call it |
| `` `…` is not supported (note: you may be able to add a Verus specification to this function with `assume_specification`) `` | A `std` method has no Verus model | Rewrite with supported operations (loops, indexing, `push`).  `assume_specification` is a trusted assumption; prohibited for acceptance. |
| `precondition not satisfied` pointing into `std_specs/…` | A `std` call's own precondition (often iterators, closures) | Rewrite as an explicit loop |
| `mismatched types` … `expected \`u16\`, found \`int\`` | Spec arithmetic produced `int` | Make the spec function return `int`, or compare against `x as int` |
| `expected \`int\`, found \`nat\`` | `Seq::len()` is `nat`; indexing wants `int` | Cast: `s[s.len() as int + 1]` |
| `to dereference a mutable reference parameter in a postcondition, disambiguate by wrapping it in either \`old\` or \`final\`` | This version's `&mut` syntax | `final(x)@` for after, `old(x)@` for before |
| `` `assume`/`admit` not allowed with `--no-cheating` `` | An escape hatch is present | Remove it and prove the fact, or report the gap |
| The solver exceeds `--rlimit` | No verdict | Not a proof and not a refutation.  Split the function, add lemmas, or report undecided.  Raising the limit is allowed only if recorded. |
| `N verified, 0 errors` on something you expected to fail | Often vacuity | Run the `assert(false)` probe and check for `external_body` and code outside `verus!` |

## Strategy

- **Run unspecified first.**  The bounds and overflow obligations on the
  bare port are cheap and are often the most useful result.
- **Vacuity before strength.**  Write the witness for each `requires` as
  soon as you write the `requires`.
- **Small `spec fn`s for wire formats.**  A `be16_spec` used everywhere
  keeps byte-level facts in one place and makes lemmas reusable.
- **Isolate bit and nonlinear facts** into single `assert ... by (...)`
  lines or tiny lemmas.  Those modes see nothing else, so give them only
  what they need.
- **When stuck in a loop proof**, write down what is true at the top of an
  arbitrary iteration, in full: that is the invariant.  Bounds on the index
  are the most commonly forgotten part.
- **Stop** when a goal fails after the spec, invariant, and arithmetic modes
  have been checked.  Report the goal, the clause, and your diagnosis.

## Additional resources

- `PRELUDE.md` holds the domain knowledge behind this skill: what Verus's
  modes mean, what is trusted, and how to judge a result.
- `examples/ack_codec.rs` is a worked example: the pq-tftp ACK codec, proved
  total and round-tripping against PQT-REQ-106/107 and D-F2-3, with
  witnesses.  `examples/check.sh` is its acceptance script, with four
  seeded-bug mutants.  Open both before writing a first Verus proof.
- Verus guide: https://verus-lang.github.io/verus/guide/

## Examples

**Triggers this skill:** "Prove in Verus that the pq-tftp ACK decoder never
reads outside the datagram and round-trips with the encoder."

**Does not trigger this skill:** "Write a Kani harness checking that `decode`
never panics on inputs up to 64 bytes."

Written for NDIST 2026 by a newcomer to Verus, from one session porting part
of `work/sys/jakebeal-rust/src/codec.rs`.  Every error string in the Failures
table was observed in that session except the `invariant not satisfied` and
rlimit rows, whose wording was not captured; check them against your
version.
