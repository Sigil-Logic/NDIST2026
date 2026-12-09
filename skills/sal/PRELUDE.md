---
name: sal-model-checking-prelude
description: Domain knowledge for modeling protocols in SAL and judging what its model checkers report. Loaded alongside the sal-model-checking skill.
---

# SAL prelude

What you would tell a new student on their first day with SAL.

## Vocabulary

A *context* is a file of declarations: types, constants, modules, and
assertions.  Its name and its file name must agree.

A *module* is a transition system: typed state, an initialization, and a
list of guarded commands, `guard --> updates`, separated by `[]`.  A
primed name is the next state.  A variable a command does not assign keeps
its value.

`INPUT`, `OUTPUT`, `GLOBAL`, and `LOCAL` say who may write a variable.  An
`INPUT` that nothing in the composition writes is unconstrained at every
step, which is how an environment is modeled most cheaply, and how a model
acquires behavior nobody intended.

*Asynchronous composition*, `A [] B`, takes one step of one module at a
time.  *Synchronous composition*, `A || B`, steps both together.  Protocol
endpoints talking over a network are asynchronous.

A *deadlock* is a reachable state with no successor.  In SAL it is not a
crash: it ends the path, and SAL's temporal logic ranges over infinite
paths only, so every behavior that runs into a deadlock is silently
dropped from every check.

*Stuttering* is a step that changes nothing.  `ELSE -->` stutters when no
other command is enabled, and removes the deadlock.  It also lets that
module do nothing forever, which matters for liveness and for nothing else.

A *witness* is an assertion that a behavior never happens, written so that
its counterexample shows the behavior does.  A *mutant* is the system with
the defect a requirement forbids, used to show the property would notice.

## Conventions

The header comment of the context lists the abstractions, numbered, each
with what it removes from the claim.  The record of every run repeats them.

One module per actor, one per piece of environment.  Nondeterminism lives
in the environment modules, where a reviewer can see each choice.

Every transition has a label.  A counterexample names the label of every
step, so a trace with labels reads as a story and a trace without them as a
table of numbers.

Assertion names start with their identifier: `p001_no_apprentice`,
`w001_duplicate_ack`.  The defect a mutant carries is a module parameter,
`sender[apprentice: BOOLEAN]`, so the mutant and the system share every
other line.

## Traps

Every SAL behavior below was observed with SAL 3.3 and Yices 2.8.0 on the
NDIST server on 2026-12-07, the 16-bit case included.

**A deadlock makes false properties prove.**  In this module, `bad` is
reachable at step 2 and has no successor:

```sal
S: TYPE = {idle, busy, bad};
m: MODULE = BEGIN LOCAL s : S INITIALIZATION s = idle
  TRANSITION [ s = idle --> s' = busy [] s = busy --> s' = bad ] END;
```

| Check | Reported | True of the system |
|---|---|---|
| `sal-smc` on `G(NOT(s = bad))` | `Counterexample:` | false |
| `sal-smc` on `G(s = bad => F(s = idle))` | `proved.` and a warning | false |
| `sal-bmc -s yices2 -d 2` on `G(NOT(s = bad))` | `Counterexample:` | false |
| `sal-bmc -s yices2 -d 10` on `G(NOT(s = bad))` | `no counterexample between depths: [0, 10].` | false |
| `sal-bmc -s yices2 -i -d 5` on `G(NOT(s = bad))` | `proved.` | false |
| `sal-deadlock-checker` | `Total number of deadlock states: 1.0` | |

Adding `[] ELSE -->` makes every row report what is true.  Run the deadlock
checker first, always.

**An update that leaves its type is not an error, and the engines disagree
about it.**  With `x : [0..3]` and the command `TRUE --> x' = x + 1`:

| Engine | At x = 3 | So |
|---|---|---|
| `sal-smc`, `sal-bmc` | x becomes 0 | `G(x = 3 => X(x = 0))` is proved |
| `sal-inf-bmc` | no successor | `G(x = 3 => X(x = 3))` is proved, and x = 3, reachable at step 3, is not found by a search to depth 8 |
| `sal-deadlock-checker` | a successor exists | `ok` |

With `x : [0..4]`, whose top does not fill its bits, the finite engines
find no successor either, and the deadlock checker reports it.  So the
silent case is the subrange whose size is a power of two.  This matters
for a 16-bit block number: `[0..65535]` with `b' = b + 1` wraps under
`sal-smc`, which happens to be what some TFTP implementations do and is
what PQT-REQ-211 forbids, and deadlocks under `sal-inf-bmc`.  Write the
behavior you mean as a guarded command: an explicit wrap, or an explicit
refusal.

**True is not inductive.**  Peterson's mutual exclusion is proved by
`sal-smc`, and `sal-bmc -i` fails on it at every depth tried up to 20.  The
induction step can start in a state no run reaches, such as a process in
its critical section with its flag down, and step from there into a
violation.  `-ice` prints that step.  The lemma that excludes it, that each
process's flag is up exactly when it is not idle, is proved by induction
at depth 1, and with it mutual exclusion is proved at depth 2.

**A witness can pass for the wrong reason.**  A counterexample to
`G(NOT behavior)` shows the behavior occurs once, from one initial state.
It does not show that the property's other antecedents occur together with
it.  Write the witness for the whole antecedent of the property.

**A mutant can fail to be a mutant.**  Deleting the sender's response to a
duplicate ACK does not violate PQT-REQ-206; it leaves the ACK unconsumed,
and the property still holds.  The mutant has to add the forbidden
behavior, not remove the required one.

**One error stops every check.**  SAL type-checks the whole context before
it checks any assertion, so an unknown name in one assertion reports the
same error for all of them.

## Costs

`sal-wfc` and `sal-deadlock-checker` take a second on a model of this
size.  `sal-smc` is complete and fast while the reachable states fit in
BDDs, and the variable ordering, not the state count, is usually what makes
it stop finishing.  `sal-bmc` grows with depth, and `-i` at depth 1 or 2
with the right lemma is usually cheaper than a deep search.
`sal-inf-bmc` is as fast as its arithmetic is linear.

Bound every run with `timeout` and a memory limit before starting it.
Five minutes per check is generous at this size; a check that needs more
is telling you something about the model.

## Judging a result

A result is worth having when the deadlock check passed, the property's
witness yields a counterexample, the property is `proved.` by an engine
that proves, a second engine agrees, a mutant shows the property can fail,
the abstractions are listed beside it, and a committed script reproduces
all of it.

A result is hollow when any of those is missing.  The usual missing one is
the deadlock check, and the second is the witness.  Ask for them first.
