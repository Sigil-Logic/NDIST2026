---
name: sal-model-checking
description: SAL, SRI's Symbolic Analysis Laboratory, model-checks transition systems written as `.sal` contexts. `sal-smc` proves LTL and CTL properties over every reachable state of a finite model; `sal-bmc` and `sal-inf-bmc` only search to a depth unless `-i` (k-induction) proves the property. Load when modeling a protocol or state machine in SAL, or running sal-wfc, sal-smc, sal-bmc, sal-inf-bmc, or sal-deadlock-checker. Not for PVS proofs, for checking source code, or for properties of unbounded data structures.
---

# SAL: model checking a protocol against its requirements

SAL describes a system as modules of guarded transitions over typed state,
composed asynchronously (`[]`) or synchronously (`||`), and checks temporal
assertions about them.  Its engines return three different kinds of result.
`sal-smc` explores every reachable state of a finite model with BDDs, so its
`proved.` is a proof about that model.  `sal-bmc` (SAT, finite types) and
`sal-inf-bmc` (SMT, with `INTEGER` and `REAL`) search for a counterexample up
to a depth, and finding none is not a proof; with `-i` they attempt a proof
by k-induction, and then `proved.` is one.

Every verdict is about the model, at the bounds the model fixes.  Two SAL
behaviors make a wrong model look proved, and neither is an error: a
reachable state with no successor, and an update that leaves its variable's
type.  And every SAL checker exits 0 whether it proves the property or
refutes it.  An agent that trusts the exit status, or skips the deadlock
check, will report proofs of false properties.  This skill exists to stop
that.

## Invocation

```bash
sal-smc --version                                  # record it; the NDIST server has 3.3
sal-wfc ctx                                        # parse and type-check ctx.sal
sal-deadlock-checker ctx system                    # before any other verdict counts
sal-smc ctx p001                                   # BDD model checking; finite models
sal-bmc -s yices2 -d 20 ctx p001                   # look for a counterexample to depth 20
sal-bmc -s yices2 -i -d 2 ctx p001                 # prove by k-induction
sal-bmc -s yices2 -i -d 1 -l l001 ctx p001         # the same, assuming lemma l001
sal-inf-bmc -s yices2 -i -d 2 ctx p001             # k-induction with INTEGER or REAL state
timeout 300 sal-smc ctx p001                       # the form to use: every check bounded
```

| Command | Does | Its success line | What that line establishes |
|---|---|---|---|
| `sal-wfc ctx` | Parses and type-checks the whole context | `Ok.` | The file is well formed |
| `sal-deadlock-checker ctx m` | Looks for reachable states of `m` with no successor | `ok (module does NOT contain deadlock states).` | Every other verdict on `m` can be trusted; finite types only |
| `sal-smc ctx a` | Checks assertion `a` over all reachable states | `proved.` | A proof, for this model |
| `sal-bmc -s yices2 -d k ctx a` | Searches paths of up to `k` steps | `no counterexample between depths: [0, k].` | Nothing beyond the search; never a proof |
| `sal-bmc -s yices2 -i -d k ctx a` | k-induction | `proved.` | A proof, for this model |
| `sal-inf-bmc -s yices2 ...` | As `sal-bmc`, over infinite types | as `sal-bmc` | as `sal-bmc` |

A refutation prints `Counterexample:` and a trace from an initial state.
Errors print `Error:` and exit 255.  Proofs and refutations both exit 0, so
read the output.

The context name is the file name without `.sal`; run from the file's
directory, or put it on `SALCONTEXTPATH`.  On the NDIST server, always pass
`-s yices2` to `sal-bmc` and `sal-inf-bmc`.  Without it they run `yices`
with Yices 1 options, and the `yices` there is Yices 2.

## Syntax

```sal
ctx: CONTEXT =
BEGIN
  MAXB: NATURAL = 3;                     % a constant: say what it abstracts
  Block: TYPE = [0..MAXB];               % a subrange, finite, so sal-smc can use it
  Phase: TYPE = {sending, finished};     % an enumeration

  sender[buggy: BOOLEAN]: MODULE =       % a parameterized module
  BEGIN
    INPUT  last: [1..MAXB]               % read here, written by another module
    OUTPUT s_blk: [1..MAXB]              % written here, read by others
    GLOBAL d_full: BOOLEAN               % written by several modules
    LOCAL  n: [0..2]                     % private
    INITIALIZATION s_blk = 1; d_full = TRUE; n = 0
    TRANSITION
    [
      advance:                           % a label; counterexamples name it
        d_full AND s_blk < last --> s_blk' = s_blk + 1
      []
      lose: d_full --> d_full' IN {FALSE, TRUE}   % a nondeterministic choice
      []
      ELSE -->                           % when nothing else is enabled, stutter
    ]
  END;

  system: MODULE = file [] sender[FALSE] [] network;   % [] interleaves, || is lock-step
  p001: THEOREM system |- G(s_blk <= last);            % LTL: G F X U; CTL: AG AF EF EX
  l001: LEMMA   system |- G(n <= 1);
END
```

A variable a transition does not assign keeps its value.  An `INPUT` that no
module in the composition writes is unconstrained at every step.  A variable
with no `INITIALIZATION` starts at any value of its type.  Comments start
with `%`.

## Procedure

1. Locate the normative sources.  For PQ-TFTP that is the ICD's requirements
   layer, `pq-tftp/icd/03-requirements.md`, and the RFCs it cites under
   `pq-tftp/standards/rfc/`.  Record each requirement's identifier, its
   criterion identifiers, and the source text they quote.
2. Write down the abstractions before the model: every constant that stands
   for a larger one, every field left out, every assumption about the
   network and the timers, each with what it removes from the claim.  They
   go in the context's header comment, numbered.
3. Model one module per actor, and the environment (network, file, clock) as
   modules of their own with nondeterministic transitions.  Label every
   transition.  End every `TRANSITION` with `ELSE -->`.  Guard every
   arithmetic update so that its result stays inside its variable's type.
4. `sal-wfc ctx` until it prints `Ok.`.
5. `sal-deadlock-checker ctx m` for every module an assertion names, until
   it prints `ok (module does NOT contain deadlock states).`.  It cannot
   read `INTEGER` or `REAL`; for those modules the `ELSE -->` in every
   module is the check.
6. For every property, write a witness: an assertion that the behavior the
   property constrains never happens.  Each witness must yield a
   counterexample.  A property whose witness is proved is vacuous.
7. Check each property: `sal-smc` for a finite model; `sal-bmc -i` or
   `sal-inf-bmc -i` when the state space is too large or infinite.  When
   induction fails, follow Strategy below.
8. For the most important properties, write a mutant: the same system with
   the defect the requirement forbids, as a module parameter.  Each mutant
   must yield a counterexample.
9. Put every check and its expected verdict in a script that reads the
   output, runs each check under `timeout` and a memory limit, and fails on
   any surprise.  Commit the script, and commit its output as the record
   of the run.  `examples/check.sh` is one.

## Acceptance

The work is done when the committed script reports, under its stated time
and memory bounds:

- [ ] `Ok.` from `sal-wfc`
- [ ] `ok (module does NOT contain deadlock states).` for every module an assertion names, or, where the module has infinite types, an `ELSE -->` in every module it composes
- [ ] `Counterexample:` for every witness
- [ ] `proved.` for every property, from `sal-smc` or from a checker run with `-i`; `no counterexample between depths` never counts
- [ ] `proved.` for every lemma passed with `-l`, in the same run
- [ ] `Counterexample:` for every mutant
- [ ] the verdicts in its output, never the exit status, as the basis of its own result

and, in the model file:

- [ ] every property, witness, lemma, and mutant carries its identifier, and every property its requirement, criterion, and quoted source
- [ ] every abstraction is listed, with what it removes from the claim

## Prohibitions

Never:

- accept any verdict about a module that has a deadlock state.  SAL's
  temporal logic ranges over infinite paths, and a deadlock ends a path.
  On a module that deadlocks, `sal-smc` proves liveness properties that are
  false, and `sal-bmc -i` proved a false invariant in our tests.
- read a checker's exit status as its verdict.  It is 0 for `proved.` and
  for `Counterexample:` alike.
- report `no counterexample between depths: [0, k].` as a proof, at any
  `k`.  On a module that deadlocks it missed a violation at depth 2 when
  asked to search to depth 10.
- let an update leave its variable's type.  At the top of `[0..3]`,
  `x' = x + 1` wraps to 0 under `sal-smc` and `sal-bmc`, and has no successor
  under `sal-inf-bmc`.  Neither is reported, and `sal-deadlock-checker`
  sees neither.  Write the wrap or the refusal you mean, explicitly.
- pass `-l` a lemma that is not itself proved in the same run.  A lemma
  passed with `-l` is assumed.
- shrink a constant or narrow a type to make a check finish without adding
  it to the abstractions, and saying what the result no longer covers.
- delete or guard away an environment transition (loss, duplication, a
  timeout) to make a property hold.  That removes the behavior the
  requirement is about.
- claim a liveness property without stating the fairness it assumes.  SAL
  has no fairness declarations, and `ELSE -->` lets any module stutter
  forever; fairness goes into the formula, as an antecedent.
- report success on the strength of reading the model.  The checker
  decides.

If a property will not prove, say so, with the checker's last output.  An
honest failure is a result.

## Traceability

```sal
% SL-SAL-P001 satisfies PQT-SC-206.2 (PQT-REQ-206)
% RFC 1123 S4.2.3.1: "an implementation MUST NOT resend the current DATA
% packet in response to a duplicate ACK".
p001_no_apprentice: THEOREM system |- G(ack_sends <= 1);
```

Identifiers are `SL-SAL-PNNN` for a property, `SL-SAL-WNNN` for a witness,
`SL-SAL-LNNN` for a lemma, and `SL-SAL-MNNN` for a mutant, allocated in
sequence and never reused once retired.  Each assertion's name starts with
its identifier in lower case, so that every line of checker output, and of
the script's record, names it.  An assertion without this comment is not
finished.

## Failures

| SAL prints | It means | Do this |
|---|---|---|
| `Error: [f.sal, line(25), column(27)] Unexpected token "INITIALIZATION".` | A parse error at that position | Fix the syntax there.  The error stops every check in the context |
| `Error: Source file for the context "x" was not found.` | No `x.sal` in this directory or on `SALCONTEXTPATH` | Run from the file's directory |
| `Invalid context name "other". The context declared name and the file name must be the same.` | The file and its `CONTEXT` are named differently | Rename one |
| `Unknown variable "y".` or `Type mismatch in arithmetical operator.` | A name or type error, possibly in another assertion | Fix it: SAL type-checks the whole context before any check, so one bad assertion blocks all of them.  `--verbose=1` shows the types |
| `yices: invalid option: --evidence` then `Error: Error executing YICES.` | `sal-bmc` or `sal-inf-bmc` without `-s yices2` | Add `-s yices2`.  Not a model problem |
| `Finite type representation cannot be generated, type is not finite.` | `INTEGER` state, or another unbounded type, given to `sal-smc`, `sal-bmc`, or `sal-deadlock-checker` | Use `sal-inf-bmc`, or bound the type and add the bound to the abstractions |
| `Total number of deadlock states: N` | N reachable states have no successor | Find the state in the listing.  Usually every guard is false there, or an update leaves its type.  Add the missing transition; `ELSE -->` if stuttering is right |
| `Counterexample:` and a trace | The assertion is false of the model.  The trace starts at an initial state, and its transition labels say which transition fired at each step | Decide which is wrong before changing anything: the model, the property, or the requirement.  Record which, and why |
| `k-induction rule failed, please try to increase the depth.` | The property is not k-inductive at this depth.  It may be true or false | Look for a real counterexample with `sal-smc` or a deep `sal-bmc` first.  If there is none, see Strategy |
| `Counterexample:` after `k-induction rule failed` | With `-ice`, a counterexample to the induction step.  Its first state may be unreachable | Not a refutation.  Read it for the invariant it violates, and prove that as a lemma |
| `no counterexample between depths: [0, k].` | The search found nothing within k steps | Not a proof.  Use `-i`, or `sal-smc` |
| `proved.` then `WARNING: Your property is only true if it is deadlock free.` | `sal-smc` prints this after a proved liveness property, whether or not the module deadlocks | Accept it only with the deadlock check passed |

## Strategy

- Deadlock first, then witnesses, then properties, then mutants.  The first
  two take seconds and catch the models that prove everything.
- For a finite model, `sal-smc` first: it is complete, and on a model this
  size it answers in a second.  Move to `sal-bmc -i` when the BDDs stop
  finishing, and to `sal-inf-bmc` when the data must be unbounded.
- Check every property with a second engine as well.  The engines read an
  out-of-range update differently, so their agreement is evidence that the
  model stays inside its types.
- When k-induction fails on a property `sal-smc` proves, raising the depth
  rarely helps: Peterson's mutual exclusion failed at depth 20.  Run with
  `-ice`.  The induction step's first state is a state no run reaches;
  write the invariant that excludes it, prove it as a lemma, and pass it
  with `-l`.  Peterson's algorithm then proved at depth 2, and the
  example's P002 at depth 1, each with one lemma.
- Start constants small, and grow one at a time while the checks still
  finish.  Record the largest value checked.
- Stop when the bound expires, and say so.  A timeout licenses no claim.

## Additional resources

- `PRELUDE.md` holds the domain knowledge behind this skill: SAL's
  semantics where they differ from other model checkers, and how to judge
  a result.
- `examples/tftp_lockstep.sal` models the lock-step core of PQ-TFTP part F1
  against PQT-REQ-206, 210, and 211, with witnesses, a lemma, and a mutant.
  `examples/check.sh` runs all of it, and `examples/RESULTS.md` is its
  record.  Open them before writing a first model.
- On the NDIST server the SAL tutorial and the tools' manual pages are in
  `/opt/ndist/sal/3.3/doc/`.  The language reference is at
  https://sal.csl.sri.com/.

## Examples

**Triggers this skill:** "Model the TFTP lock-step transfer in SAL and check
PQT-REQ-206 with sal-smc."

**Does not trigger this skill:** "Prove in PVS that the block counter never
exceeds 65535."

Written for NDIST 2026 as a participant's example of `templates/SKILL.md`.
Every SAL behavior it states was observed with SAL 3.3 and Yices 2.8.0 on
the NDIST server on 2026-12-07; `PRELUDE.md` gives the models that showed
each one.
