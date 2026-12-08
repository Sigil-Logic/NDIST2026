/-
tlg: read every sentence of the corpus with the type-logical grammar.

  tlg LEXICON.tsv CORPUS.tsv

For each sentence and each mode (cnl: surface scope, as the controlled
language reads it; english: with the wide object scope English allows),
prints one summary line and one line per reading:

  S  id  mode  well-sorted  all     (counts of distinct readings)
  R  id  mode  formula              (a well-sorted reading)
  X  id  mode  formula              (an ill-sorted one, with its errors)
-/
import Tlg.Lexicon

open Tlg

/-- Words, with the final period dropped, commas split off, and "an"
read as "a". -/
def words (s : String) : List String :=
  let s := if s.endsWith "." then (s.take (s.length - 1)).toString else s
  let s := s.replace "," " ,"
  ((s.splitOn " ").filter (· ≠ "")).map fun w => if w == "an" then "a" else w

/-- Every way to cut the words into the lexicon's keys, some of which are
several words long. -/
partial def segmentations (keys : List String) : List String → List (List String)
  | [] => [[]]
  | ws =>
    (List.range (min 5 ws.length)).flatMap fun i =>
      let k := " ".intercalate (ws.take (i + 1))
      if keys.contains k then
        (segmentations keys (ws.drop (i + 1))).map (k :: ·)
      else []

def countVec (A : Tp) : List Int := At.all.map fun p => A.count p

def addVec (u v : List Int) : List Int := List.zipWith (· + ·) u v

/-- The words' meanings, as an environment for a derivation. -/
def mkEnv : (es : List Entry) → Env (es.map Sigma.fst)
  | [] => .nil
  | ⟨_, v⟩ :: es => .cons v (mkEnv es)

/-- For each suffix of the candidate lists, the least and the greatest
count of each atom its entries can contribute. -/
def suffixBounds (cs : List (List (Entry × List Int))) : List (List Int × List Int) :=
  let zero := At.all.map fun _ => (0 : Int)
  cs.foldr (fun c acc =>
    let (lo, hi) := acc.headD (zero, zero)
    let vs := c.map (·.2)
    let mn := (List.range At.all.length).map fun i => (vs.map (·.getD i 0)).foldl min (vs.headD zero |>.getD i 0)
    let mx := (List.range At.all.length).map fun i => (vs.map (·.getD i 0)).foldl max (vs.headD zero |>.getD i 0)
    (addVec lo mn, addVec hi mx) :: acc) []

/-- The readings of one segmentation as a sentence of category s (with a
binder) or c: every assignment of entries to its tokens that passes the
count check, and every derivation of each, read by Curry-Howard.  The
count check is applied as the assignment is built: a partial assignment
is dropped as soon as no choice for the remaining words can balance it. -/
partial def readingsOf (cands : List (List Entry)) (binder : Bool) : List F :=
  let goal : Tp := if binder then .at .s else .at .c
  let target := countVec goal
  let cs := cands.map fun c => c.map fun e => (e, countVec e.1)
  let bounds := suffixBounds cs
  let feasible (sum : List Int) (b : List Int × List Int) : Bool :=
    (List.zip (List.zip sum target) (List.zip b.1 b.2)).all fun ((s, t), (lo, hi)) =>
      s + lo ≤ t && t ≤ s + hi
  let rec go : List (List (Entry × List Int)) → List (List Int × List Int) → List Entry → List Int → List F
    | [], _, chosen, sum =>
      if sum != target then [] else
      let es := chosen.reverse
      let Γ := es.map Sigma.fst
      if binder then (prove Γ (.at .s)).map fun d => d.sem (mkEnv es) 0
      else (prove Γ (.at .c)).map fun d => d.sem (mkEnv es) 0
    | c :: cs, b :: bs, chosen, sum =>
      if !feasible sum b then [] else
      c.flatMap fun (e, v) => go cs bs (e :: chosen) (addVec sum v)
    | _, _, _, _ => []
  go cs bounds [] (At.all.map fun _ => 0)

def readings (lx : Lexicon) (sentence : String) : List F :=
  let segs := segmentations lx.keys (words sentence)
  segs.flatMap fun seg =>
    let cands := seg.map lx.lookup
    if cands.any (·.isEmpty) then [] else
    readingsOf cands false ++ readingsOf cands true

def distinct (fs : List F) : List F :=
  fs.foldl (fun acc f => if acc.any (·.render == f.render) then acc else acc ++ [f]) []

def main (args : List String) : IO UInt32 := do
  match args with
  | [lexPath, corpusPath] =>
    let rows := parseRows (← IO.FS.readFile lexPath)
    let corpus := ((← IO.FS.readFile corpusPath).splitOn "\n").filterMap fun line =>
      if line.isEmpty || line.startsWith "#" then none else
      match line.splitOn "\t" with
      | id :: _ :: _ :: _ :: _ :: sentence :: _ => some (id, sentence)
      | _ => none
    for (mode, english) in [("cnl", false), ("english", true)] do
      let lx := mkLexicon rows english
      for (id, sentence) in corpus do
        let rs := distinct (readings lx sentence)
        let good := rs.filter (·.errors.isEmpty)
        let ill := rs.filter (!·.errors.isEmpty)
        IO.println s!"S\t{id}\t{mode}\t{good.length}\t{rs.length}"
        for f in good do IO.println s!"R\t{id}\t{mode}\t{f.render}"
        for f in ill do IO.println s!"X\t{id}\t{mode}\t{f.render}"
    return 0
  | _ =>
    IO.eprintln "usage: tlg LEXICON.tsv CORPUS.tsv"
    return 2
