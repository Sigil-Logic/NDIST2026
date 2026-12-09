/-
The logic the grammar's readings are written in: many-sorted first-order
formulas, printed in Alloy's syntax so that Alloy can check them.

A term carries its sort.  Building an atom checks the sorts of its terms
against the signature in `lexicon.tsv`, and an atom whose sorts disagree
becomes `bad`, with the reason.  A reading is well sorted when no part of
it is `bad`.  Sorts are checked here, in the semantics, and not in the
syntactic types: the Lambek calculus sees one category of noun phrase,
and the sorts decide afterwards which of its derivations mean anything.
GF does the opposite, with the sorts in its abstract syntax's types, and
the two must agree (see README.md).
-/
namespace Tlg

/-- A term: an Alloy expression, its sort, and the first sort error met
in building it. -/
structure Tm where
  s   : String
  srt : String
  err : Option String := none
deriving Inhabited

/-- A relation of the signature: a verb's or a relational noun's. -/
structure Rel where
  name : String
  dom  : String
  cod  : String
  /-- A passive: the relation is stored from object to subject. -/
  rev  : Bool := false
deriving Inhabited

inductive F where
  | tt
  | atom (s : String)
  | bad (why : String)
  | neg (a : F)
  | conj (a b : F)
  | imp (a b : F)
  | quant (k v srt : String) (body : F)
  | card (v srt : String) (body : F) (n : Nat)
deriving Inhabited

/-- Conjunction, leaving out a trivial conjunct. -/
def F.and : F → F → F
  | .tt, b => b
  | a, .tt => a
  | a, b => .conj a b

/-- Implication, leaving out a trivial antecedent. -/
def F.implies : F → F → F
  | .tt, b => b
  | a, b => .imp a b

def F.render : F → String
  | .tt => "(no none)"
  | .atom s => s
  | .bad w => s!"BAD[{w}]"
  | .neg a => s!"(not {a.render})"
  | .conj a b => s!"({a.render} and {b.render})"
  | .imp a b => s!"({a.render} implies {b.render})"
  | .quant k v srt b => s!"({k} {v}: {srt} | {b.render})"
  | .card v srt b n => "(#{" ++ v ++ ": " ++ srt ++ " | " ++ b.render ++ "} = " ++ toString n ++ ")"

def F.errors : F → List String
  | .bad w => [w]
  | .neg a => a.errors
  | .conj a b | .imp a b => a.errors ++ b.errors
  | .quant _ _ _ b | .card _ _ b _ => b.errors
  | _ => []

/-- A formula awaiting the index of its next fresh variable.  A
quantifier at index k binds `xk` and evaluates its restriction and its
scope at k + 1, so a variable's index is the number of generated
binders around it. -/
abbrev Fm := Nat → F

/-- The Alloy type of a sort: the sort itself, except numbers. -/
def alloySort (s : String) : String := if s == "Num" then "Int" else s

def need (what srt : String) (t : Tm) : Option String :=
  if t.srt == srt then none else some s!"{what} wants {srt}, not {t.srt}"

/-- An atom, or `bad` with the first error among `errs`. -/
def atomOf (errs : List (Option String)) (s : String) : F :=
  match errs.findSome? id with
  | some e => .bad e
  | none => .atom s

/-- `t.r`: the value of a relational noun, a term of its value sort. -/
def join (t : Tm) (r : Rel) : Tm :=
  { s := s!"{t.s}.{r.name}", srt := r.cod,
    err := t.err <|> need r.name r.dom t }

/-- `x -> y in r`: a verb, from its subject to its object. -/
def relAtom (r : Rel) (x y : Tm) : F :=
  atomOf [x.err, y.err, need r.name r.dom x, need r.name r.cod y]
    (if r.rev then s!"{y.s} -> {x.s} in {r.name}" else s!"{x.s} -> {y.s} in {r.name}")

/-- `x in set`: a noun's, an adjective's, or an intransitive verb's set,
a subset of `srt`. -/
def inSet (srt set : String) (x : Tm) : F :=
  atomOf [x.err, need set srt x] s!"{x.s} in {set}"

/-- What a bare noun says of a term: nothing, if the sorts agree. -/
def sortIs (srt : String) (x : Tm) : F :=
  match x.err <|> need srt srt x with
  | some e => .bad e
  | none => .tt

/-- `x in t.r`: "is an R of t". -/
def memberAtom (x t : Tm) (r : Rel) : F :=
  atomOf [x.err, t.err, need r.name r.dom t, need r.name r.cod x] s!"{x.s} in {t.s}.{r.name}"

def eqAtom (x t : Tm) : F :=
  atomOf [x.err, t.err, need "=" x.srt t] s!"{x.s} = {t.s}"

def cmpAtom (op : String) (x t : Tm) : F :=
  atomOf [x.err, t.err, need op "Num" x, need op "Num" t] s!"{x.s} {op} {t.s}"

/-- Determiners, by the quantifier each denotes. -/
inductive Q | every | some | no | one | lone | two
deriving DecidableEq, Repr

/-- What "has Q r" says of `x`, for a determiner that counts a relational
noun's values. -/
def hasAtom (d : Q) (x : Tm) (r : Rel) : F :=
  let e := s!"{x.s}.{r.name}"
  atomOf [x.err, need r.name r.dom x] <|
    match d with
    | .every | .some => s!"some {e}"
    | .no => s!"no {e}"
    | .one => s!"one {e}"
    | .lone => s!"lone {e}"
    | .two => s!"#{e} = 2"

/-- A generalized quantifier: determiner, the sort it ranges over, the
restriction, and the scope. -/
def gq (d : Q) (srt : String) (restr : Tm → Fm) (scope : Tm → Fm) : Fm := fun k =>
  let x : Tm := { s := s!"x{k}", srt := srt }
  let r := restr x (k + 1)
  let b := scope x (k + 1)
  let a := alloySort srt
  match d with
  | .every => .quant "all" x.s a (F.implies r b)
  | .some => .quant "some" x.s a (F.and r b)
  | .no => .quant "no" x.s a (F.and r b)
  | .one => .quant "one" x.s a (F.and r b)
  | .lone => .quant "lone" x.s a (F.and r b)
  | .two => .card x.s a (F.and r b) 2

end Tlg
