/-
The lexicon: the structural words, written here, and the domain's words,
read from lexicon.tsv.  Each entry pairs a category with a meaning of
that category's semantic type (`Entry := Σ A : Tp, A.den`), so a meaning
of the wrong type does not compile.
-/
import Tlg.Lambek

namespace Tlg

abbrev Entry := Σ A : Tp, A.den

namespace Cat
abbrev S    : Tp := .at .s
abbrev C    : Tp := .at .c
abbrev NP   : Tp := .at .np
abbrev TM   : Tp := .at .tm
abbrev N    : Tp := .at .n
abbrev PP   : Tp := .at .pp
abbrev RN   : Tp := .at .rn
abbrev RNF  : Tp := .at .rnf
abbrev RQ   : Tp := .at .rq
abbrev PRED : Tp := .at .pred
abbrev ADJ  : Tp := .at .adj
abbrev VB   : Tp := .at .vb
abbrev CM   : Tp := .at .cm
abbrev VPB  : Tp := .at .vpb
/-- A verb phrase: np\c. -/
abbrev VP   : Tp := .ld NP C
end Cat

open Cat

/-- The positions a quantified noun phrase can fill, each with its own
category.  A subject takes the verb phrase to its right.  An object
lowers into the verb before it and takes scope there, under the subject:
"narrow" scope, for a finite verb and for a base-form verb after "does
not".  English also lets an object at the end of a clause take scope over
the whole clause, over the subject: "wide" scope, available only in the
English reading mode.  The controlled language reads every sentence with
surface scope, and so does GF. -/
inductive Pos | subj | objF | objB | objW

def Pos.tp : Pos → Tp
  | .subj => .rd C VP
  | .objF => .ld (.rd VP NP) VP
  | .objB => .ld (.rd VPB NP) VPB
  | .objW => .ld (.rd C NP) C

/-- A generalized quantifier, placed in a position. -/
def Pos.val : (p : Pos) → ((Tm → Fm) → Fm) → p.tp.den
  | .subj, g => g
  | .objF, g => fun v x => g (fun y => v y x)
  | .objB, g => fun v x => g (fun y => v y x)
  | .objW, g => g

def positions (english : Bool) : List Pos :=
  [.subj, .objF, .objB] ++ (if english then [.objW] else [])

/-- A determiner's entries: with a noun, with a relational noun and its
"of" phrase, and, for the determiners that can count, after "has". -/
def detEntries (d : Q) (counts : Bool) (english : Bool) : List Entry :=
  ((positions english).map fun p =>
    (⟨.rd p.tp N, fun (n : String × (Tm → Fm)) => p.val (gq d n.1 n.2)⟩ : Entry)) ++
  ((positions english).map fun p =>
    (⟨.rd (.rd p.tp PP) RN, fun (r : Rel) (t : Tm) =>
      p.val (gq d r.cod (fun x _ => memberAtom x t r))⟩ : Entry)) ++
  (if counts then
    [(⟨.rd RQ RN, fun (r : Rel) (x : Tm) (_ : Nat) => hasAtom d x r⟩ : Entry),
     (⟨.rd RQ RNF, fun (r : Rel) (x : Tm) (_ : Nat) => hasAtom d x r⟩ : Entry)]
   else [])

def neg (f : Fm) : Fm := fun k => .neg (f k)

/-- The copula's entries, negated or not. -/
def copula (negated : Bool) : List Entry :=
  let w : Fm → Fm := if negated then neg else id
  [⟨.rd VP PRED, fun (p : Tm → Fm) (x : Tm) => w (p x)⟩,
   ⟨.rd VP ADJ, fun (a : String × String) (x : Tm) => w (fun _ => inSet a.1 a.2 x)⟩,
   ⟨.rd VP TM, fun (t : Tm) (x : Tm) => w (fun _ => eqAtom x t)⟩]

def comparative (op : String) (negated : Bool) : List Entry :=
  let w : Fm → Fm := if negated then neg else id
  [⟨.rd VP TM, fun (t : Tm) (x : Tm) => w (fun _ => cmpAtom op x t)⟩]

/-- "for every N X, ...": binds the variable X over the sentence after
the comma, which is a clause or another binder. -/
def forEveryVal (n : String × (Tm → Fm)) (v : String × String) (_ : Unit) (φ : Fm) : Fm :=
  fun k =>
    let x : Tm := { s := v.1, srt := v.2 }
    let r := F.and (sortIs n.1 x) (n.2 x k)
    .quant "all" v.1 (alloySort n.1) (F.implies r (φ k))

def forEvery : List Entry :=
  [⟨.rd (.rd (.rd (.rd S C) CM) VB) N, forEveryVal⟩,
   ⟨.rd (.rd (.rd (.rd S S) CM) VB) N, forEveryVal⟩]

/-- "the R of t": a functional relational noun names one thing; any other
describes, in Russell's way, the one thing it is true of, and asserts
that there is exactly one. -/
def theEntries (english : Bool) : List Entry :=
  [⟨.rd (.rd NP PP) RNF, fun (r : Rel) (t : Tm) => join t r⟩,
   ⟨.rd (.rd TM PP) RNF, fun (r : Rel) (t : Tm) => join t r⟩] ++
  ((positions english).map fun p =>
    (⟨.rd (.rd p.tp PP) RN, fun (r : Rel) (t : Tm) =>
      p.val (fun scope k =>
        F.and (atomOf [t.err, need r.name r.dom t] s!"one {t.s}.{r.name}") (scope (join t r) k))⟩ : Entry))

/-- The structural words.  Multi-word ones are single tokens. -/
def structural (english : Bool) : List (String × List Entry) :=
  [("every", detEntries .every false english),
   ("a", detEntries .some true english ++
      [⟨.rd PRED N, fun (n : String × (Tm → Fm)) (x : Tm) => n.2 x⟩,
       ⟨.rd (.rd PRED PP) RN, fun (r : Rel) (t : Tm) (x : Tm) (_ : Nat) => memberAtom x t r⟩]),
   ("no", detEntries .no true english),
   ("exactly one", detEntries .one true english),
   ("at most one", detEntries .lone true english),
   ("at least one", detEntries .some true english),
   ("exactly two", detEntries .two true english),
   ("the", theEntries english),
   ("of", [⟨.rd PP NP, fun (t : Tm) => t⟩]),
   ("is", copula false),
   ("is not", copula true),
   ("is at least", comparative ">=" false),
   ("is at most", comparative "<=" false),
   ("is greater than", comparative ">" false),
   ("is less than", comparative "<" false),
   ("is not at least", comparative ">=" true),
   ("is not at most", comparative "<=" true),
   ("is not greater than", comparative ">" true),
   ("is not less than", comparative "<" true),
   ("has", [⟨.rd VP RQ, fun (q : Tm → Fm) => q⟩]),
   ("have", [⟨.rd VPB RQ, fun (q : Tm → Fm) => q⟩]),
   ("does not", [⟨.rd VP VPB, fun (v : Tm → Fm) (x : Tm) => neg (v x)⟩]),
   ("and", [⟨.rd (.ld VP VP) VP, fun (b : Tm → Fm) (a : Tm → Fm) (x : Tm) =>
      fun k => F.and (a x k) (b x k)⟩]),
   ("that", [⟨.rd (.ld N N) VP, fun (v : Tm → Fm) (n : String × (Tm → Fm)) =>
               (n.1, fun x k => F.and (n.2 x k) (v x k))⟩,
             ⟨.rd (.ld N N) (.rd C NP), fun (v : Tm → Fm) (n : String × (Tm → Fm)) =>
               (n.1, fun y k => F.and (n.2 y k) (v y k))⟩]),
   ("only if", [⟨.rd (.ld C C) C, fun (b : Fm) (a : Fm) => fun k => .imp (a k) (b k)⟩]),
   ("for every", forEvery),
   (",", [⟨CM, ()⟩])]

/-- One line of lexicon.tsv. -/
structure Row where
  kind : String
  form : String
  form2 : String
  sort : String
  arg : String
  sem : String
  dom : String

def parseRows (text : String) : List Row :=
  (text.splitOn "\n").filterMap fun line =>
    if line.isEmpty || line.startsWith "#" then none else
    match line.splitOn "\t" with
    | [k, f, f2, s, a, m, d] => some ⟨k, f, f2, s, a, m, d⟩
    | _ => none

def rel (r : Row) : Rel :=
  if r.sem.startsWith "~" then { name := (r.sem.drop 1).toString, dom := r.sort, cod := r.arg, rev := true }
  else { name := r.sem, dom := r.sort, cod := r.arg }

/-- A domain word's entries, under each of its forms. -/
def rowEntries (r : Row) : List (String × Entry) :=
  let tm : Tm := { s := r.sem, srt := r.sort }
  match r.kind with
  | "noun" =>
    let e : Entry := ⟨N, ((r.sort, fun x _ =>
      if r.sem == "-" then sortIs r.sort x else inSet r.sort r.sem x) : String × (Tm → Fm))⟩
    [(r.form, e), (r.form2, e)]
  | "adj" =>
    [(r.form, ⟨.rd N N, fun (n : String × (Tm → Fm)) =>
        (n.1, fun x k => F.and (inSet r.sort r.sem x) (n.2 x k))⟩),
     (r.form, ⟨ADJ, (r.sort, r.sem)⟩)]
  | "v2" =>
    let v : Tm → Tm → Fm := fun y x _ => relAtom (rel r) x y
    [(r.form, ⟨.rd VP NP, v⟩), (r.form2, ⟨.rd VPB NP, v⟩)]
  | "v1" =>
    let v : Tm → Fm := fun x _ => inSet r.sort r.sem x
    [(r.form, ⟨VP, v⟩), (r.form2, ⟨VPB, v⟩)]
  | "rn" => [(r.form, ⟨RN, rel r⟩), (r.form2, ⟨RN, rel r⟩)]
  | "rnf" => [(r.form, ⟨RNF, rel r⟩), (r.form2, ⟨RNF, rel r⟩)]
  | "name" => [(r.form, ⟨NP, tm⟩), (r.form, ⟨TM, tm⟩)]
  | "num" => [(r.form, ⟨NP, tm⟩), (r.form, ⟨TM, tm⟩)]
  | "var" =>
    let v : Tm := { s := r.form, srt := r.sort }
    [(r.form, ⟨NP, v⟩), (r.form, ⟨TM, v⟩), (r.form, ⟨VB, (r.form, r.sort)⟩)]
  | _ => []

structure Lexicon where
  words : List (String × List Entry)

def Lexicon.lookup (lx : Lexicon) (w : String) : List Entry :=
  (lx.words.filter (·.1 == w)).flatMap (·.2)

def Lexicon.keys (lx : Lexicon) : List String :=
  (lx.words.map (·.1)).eraseDups

def mkLexicon (rows : List Row) (english : Bool) : Lexicon :=
  { words := structural english ++
      (rows.flatMap rowEntries).map fun (w, e) => (w, [e]) }

end Tlg
