/-
The product-free Lambek calculus L, its Curry-Howard semantics, and a
focused proof search.

`D Γ A` is the type of cut-free derivations of the sequent Γ ⊢ A.  It is
indexed by the sequent, so a value of it is a derivation of that sequent
and of no other: the search below can only return derivations, and Lean's
type checker is what guarantees it.  `D.sem` reads a derivation as a
function from the meanings of the words to the meaning of the sentence.
Its type, `Env Γ → A.den`, is fixed by the derivation's sequent, so every
reading the grammar produces is well typed by construction: the
semantics of a category is computed from the category alone (`Tp.den`),
as Curry-Howard requires.

What is not proved here is completeness: that the search finds every
derivation, up to the identity of their readings.  It is the standard
goal-directed search for L, which applies the right rules first and then
focuses on one antecedent formula whose head matches the goal; that it
finds each reading once is the normal-form result for product-free L.
The tests in the corpus exercise it.
-/
import Tlg.Logic

namespace Tlg

/-- Atomic categories.  `s` is a sentence that may open with a binder,
`c` a clause; `np` a noun phrase used as an argument, `tm` a referring
term; `n` a common noun; `pp` an "of" phrase; `rn` and `rnf` relational
nouns, the second functional; `rq` "Q relational noun" after "has";
`pred` a predicative "a N"; `adj` an adjective after "is"; `vb` a bound
variable; `cm` a comma; `vpb` a verb phrase in the base form, after
"does not". -/
inductive At | s | c | np | tm | n | pp | rn | rnf | rq | pred | adj | vb | cm | vpb
deriving DecidableEq, Repr, Inhabited

def At.all : List At := [.s, .c, .np, .tm, .n, .pp, .rn, .rnf, .rq, .pred, .adj, .vb, .cm, .vpb]

/-- Categories.  `rd b a` is b/a, which takes an `a` on its right;
`ld a b` is a\b, which takes an `a` on its left. -/
inductive Tp | at (a : At) | rd (b a : Tp) | ld (a b : Tp)
deriving DecidableEq, Repr, Inhabited

/-- The semantic value of an atomic category. -/
@[reducible] def At.den : At → Type
  | .s | .c => Fm
  | .np | .tm | .pp => Tm
  | .n => String × (Tm → Fm)
  | .rn | .rnf => Rel
  | .rq | .pred | .vpb => Tm → Fm
  | .adj => String × String
  | .vb => String × String
  | .cm => Unit

/-- Curry-Howard: a category's semantic type, from its atoms. -/
@[reducible] def Tp.den : Tp → Type
  | .at a => a.den
  | .rd b a => a.den → b.den
  | .ld a b => a.den → b.den

def Tp.head : Tp → At
  | .at a => a
  | .rd b _ => b.head
  | .ld _ b => b.head

/-- Occurrences of an atom, with result occurrences counted positive and
argument occurrences negative.  A sequent Γ ⊢ A is derivable in L only if,
for every atom, the counts of Γ sum to the count of A (van Benthem's count
invariant); Main.lean uses it to prune assignments of categories to
words before any search. -/
def Tp.count (p : At) : Tp → Int
  | .at a => if a = p then 1 else 0
  | .rd b a => b.count p - a.count p
  | .ld a b => b.count p - a.count p

def Tp.render : Tp → String
  | .at a => ((reprStr a).drop 5).toString
  | .rd b a => s!"({b.render}/{a.render})"
  | .ld a b => s!"({a.render}\\{b.render})"

/-- Cut-free derivations in L, indexed by their end sequents.  L allows
no empty antecedent, so the right rules require a non-empty Γ (the
search enforces it). -/
inductive D : List Tp → Tp → Type where
  | ax (a : At) : D [.at a] (.at a)
  | rdR {Γ : List Tp} {A B : Tp} : D (Γ ++ [A]) B → D Γ (.rd B A)
  | ldR {Γ : List Tp} {A B : Tp} : D (A :: Γ) B → D Γ (.ld A B)
  | rdL {Γ Δ Γ' : List Tp} {A B C : Tp} :
      D Δ A → D (Γ ++ B :: Γ') C → D (Γ ++ .rd B A :: (Δ ++ Γ')) C
  | ldL {Γ Δ Γ' : List Tp} {A B C : Tp} :
      D Δ A → D (Γ ++ B :: Γ') C → D (Γ ++ (Δ ++ .ld A B :: Γ')) C

/-- The meanings of a sequence of words, one per category. -/
inductive Env : List Tp → Type where
  | nil : Env []
  | cons {A : Tp} {Γ : List Tp} : A.den → Env Γ → Env (A :: Γ)

def Env.append : {Γ Δ : List Tp} → Env Γ → Env Δ → Env (Γ ++ Δ)
  | _, _, .nil, e => e
  | _, _, .cons a e, e' => .cons a (Env.append e e')

def Env.split : (Γ : List Tp) → {Δ : List Tp} → Env (Γ ++ Δ) → Env Γ × Env Δ
  | [], _, e => (.nil, e)
  | _ :: Γ, _, .cons a e =>
    let p := Env.split Γ e
    (.cons a p.1, p.2)

/-- Curry-Howard: a derivation as a function from the words' meanings to
the sentence's.  The left rules apply a function to its argument; the
right rules abstract over a hypothesis. -/
def D.sem : {Γ : List Tp} → {A : Tp} → D Γ A → Env Γ → A.den
  | _, _, .ax _, .cons a .nil => a
  | _, _, .rdR d, e => fun x => d.sem (Env.append e (.cons x .nil))
  | _, _, .ldR d, e => fun x => d.sem (.cons x e)
  | _, _, @D.rdL Γ Δ Γ' _ _ _ dA dC, e =>
    match Env.split Γ e with
    | (e1, .cons f e3) =>
      let p := Env.split Δ e3
      dC.sem (Env.append e1 (.cons (f (dA.sem p.1)) p.2))
  | _, _, @D.ldL Γ Δ Γ' _ _ _ dA dC, e =>
    let p := Env.split Γ e
    let q := Env.split Δ p.2
    match q.2 with
    | .cons f e4 => dC.sem (Env.append p.1 (.cons (f (dA.sem q.1)) e4))

/-- Move a derivation to an equal sequent, checked at run time. -/
def castD {Γ Γ' : List Tp} {A : Tp} (d : D Γ A) : List (D Γ' A) :=
  if h : Γ = Γ' then [h ▸ d] else []

/-- Every way to split a list in two, the first part non-empty. -/
def splitsFront {α : Type} : List α → List (List α × List α)
  | [] => []
  | x :: xs => ([x], xs) :: (splitsFront xs).map (fun p => (x :: p.1, p.2))

/-- Every way to split a list in two, the second part non-empty. -/
def splitsBack {α : Type} (xs : List α) : List (List α × List α) :=
  (splitsFront xs.reverse).map (fun p => (p.2.reverse, p.1.reverse))

mutual
/-- All focused derivations of Γ ⊢ A. -/
partial def prove (Γ : List Tp) (A : Tp) : List (D Γ A) :=
  if Γ.isEmpty then [] else
  match A with
  | .rd B C => (prove (Γ ++ [C]) B).map D.rdR
  | .ld C B => (prove (C :: Γ) B).map D.ldR
  | .at p =>
    (List.range Γ.length).flatMap fun i =>
      match Γ.drop i with
      | F :: R =>
        if F.head = p then (focus (Γ.take i) F R p).flatMap castD else []
      | [] => []

/-- Derivations of L, F, R ⊢ p that decompose F, the focus. -/
partial def focus (L : List Tp) (F : Tp) (R : List Tp) (p : At) :
    List (D (L ++ F :: R) (.at p)) :=
  match F with
  | .at q => if h : q = p then castD (h ▸ D.ax q) else []
  | .rd B C =>
    (splitsFront R).flatMap fun (Δ, R') =>
      (prove Δ C).flatMap fun dC =>
        (focus L B R' p).flatMap fun dB => castD (D.rdL dC dB)
  | .ld C B =>
    (splitsBack L).flatMap fun (L', Δ) =>
      (prove Δ C).flatMap fun dC =>
        (focus L' B R p).flatMap fun dB => castD (D.ldL (Γ := L') (Δ := Δ) dC dB)
end

end Tlg
