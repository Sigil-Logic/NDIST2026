---
name: acl2-prelude
description: Domain knowledge for writing and proving ACL2 books. Loaded alongside the acl2 skill.
---

# ACL2 prelude

What you would tell a new student on their first day proving theorems in
ACL2.

## Vocabulary

An *event* is a form that changes the logical world: `defun`, `defthm`,
`include-book`, `in-theory`.  The *world* is everything admitted so far.

A *book* is a file of events.  *Certifying* it replays them from scratch and
writes a `.cert` file; including a certified book later adds its non-local
events without proving them again.  A `local` event exists only while the
book is being certified, and is invisible to books that include it.

The *portcullis* is the setup a book needs before its first event, mainly
package definitions, loaded from `cert.acl2` or `<book>.acl2`.

A *rule* is how a theorem is used later.  A `defthm` is a `:rewrite` rule
unless it says otherwise; `:linear` and `:forward-chaining` are the other
common classes, and `:rule-classes nil` stores the theorem without using it
automatically.  A rule is *enabled* or *disabled* in the current *theory*.

A *guard* is a function's intended domain.  It governs execution, not
logic: every function is total, and a theorem about it holds for all
inputs, inside the guard or not.  `(car 5)` is `nil` in the logic.

A *checkpoint* is a goal the prover could not simplify further and handed
to the next technique.  The *key checkpoints* printed after a failure are
the place to start reading.

`:logic` mode functions are part of the logic; `:program` mode functions
can be run but no theorem can mention them.

## Conventions

Match the conventions of the book being edited: `define` or `defun`,
`defrule` or `defthm`, `b*` or `let` and `mv-let`, line width and
formatting.

Only a book's intended interface is non-local.  Intermediate lemmas, helper
definitions and theory adjustments are `local`.

A theorem about a strictly boolean condition uses `equal`, not `iff`.  `iff`
is for a side that is not boolean, as with `member-equal`.

Document each definition and interface theorem in prose: a `:short` string
where the book uses `define` or XDOC, a comment otherwise.  Say what the
function computes or what the theorem states, not how it is implemented or
proved.  Write it before the formal text and compare the two afterwards:
where they disagree, one of them is wrong.

## Choosing rules

Choose each rule's class, and whether it is enabled, deliberately.  Enable
a rule that is broadly useful; disable one that is expensive, splits cases,
or serves only narrow situations, and enable it in hints where needed.

State each rule as generally as it holds.  Drop any hypothesis the rule
does not need, or move it into the conclusion where that gives a less
conditional rule.  After proving a theorem, check whether a more general
rule subsumes it.

Keep enabled rewrite rules cheap.  A rule `X-when-P` whose hypothesis `P` is
uncommon where `X` appears costs a failed backchain at every `X`: disable
it, or make it a forward-chaining rule.  Likewise disable a rule that opens
a stable term into a case split.

## When to split

A proof that needs more than one round of induction (a goal named `*1.1`)
should be refactored into lemmas that each prove by a single induction.

A proof that splits into hundreds of subgoals, needs more than two or three
hints, or takes much longer than the events around it is also a sign that
lemmas are missing: prove one about each function involved.

Keep the terms in a theorem's statement simple, and avoid `let` bindings
there.  A statement that seems to need them, or that contains any very
large term, is usually several lemmas, or calls for a new definition that
names the term.

## Traps

The mistakes that look like success, beyond those the skill's Prohibitions
and Failures name:

- A theorem that holds for a degenerate reason.  Because functions are
  total, a statement can be true only because out-of-domain inputs are
  coerced to defaults (`nil`, `0`).  Read what the theorem says about the
  inputs the requirement is about.
- A vacuous theorem.  A theorem whose hypotheses nothing satisfies proves,
  with no warning.  It is easiest to miss when a hypothesis is a defined
  predicate, such as a well-formedness check, that is false of every value
  by mistake: every theorem that assumes it then proves.  Build by hand one
  value that satisfies each such predicate, and evaluate it.
- Trusting the session.  `include-book` of the certified book gives only
  its exported world, without its local lemmas; `ld` of the book runs its
  local events, so later forms see rules that certification would not.

## Costs

Evaluation is instant.  Including large
libraries (`std`, `ihs`, arithmetic books) takes seconds and changes which
rules fire.  Proofs get expensive through case splits (many `if`s, enabled
definitions that open into cases), broad enabled rules with free variables
or hard hypotheses, and induction on the wrong variable.  A proof that runs
for minutes is usually missing a lemma rather than short of time.  When you
do raise a certification bound, record it.

Most books certify in under 10 seconds, some take more like 30, and a few
take a couple of minutes.  Most sessions need no more than a gigabyte or
two of memory.  Set the time and memory bounds for a run from these
figures.

## Judging a result

The skill's Acceptance list decides whether a result counts; the item most
often missing is the check that the hypotheses can hold.  A result that
passes is still worth a second look when its proof needed many hints: that
often means the statement is not the natural one.
