-- The controlled language's constructions.  Each has one reading, its
-- surface scope; check.py gives each its meaning in Alloy's logic.
abstract Domain = DomainLex ** {
  flags startcat = S ;
  fun
    UseCl    : Cl -> S ;
    ForEvery : (s : Sort) -> CN s -> Var s -> S -> S ;           -- for every CN X, S
    PredCl   : (s : Sort) -> NP s -> VP s -> Cl ;
    NegCl    : (s : Sort) -> NP s -> VP s -> Cl ;                -- does not, is not
    OnlyIf   : Cl -> Cl -> Cl ;
    DetCN    : (s : Sort) -> Det -> CN s -> NP s ;
    DetRN    : (s, t : Sort) -> Det -> RN s t -> Term s -> NP t ;  -- every R of x
    TheRN    : (s, t : Sort) -> RN s t -> Term s -> NP t ;         -- the R of x, described
    TermNP   : (s : Sort) -> Term s -> NP s ;
    TheFRN   : (s, t : Sort) -> FRN s t -> Term s -> Term t ;      -- the R of x, named
    VarTerm  : (s : Sort) -> Var s -> Term s ;
    V2NP     : (s, t : Sort) -> V2 s t -> NP t -> VP s ;
    UseV1    : (s : Sort) -> V1 s -> VP s ;
    HasRN    : (s, t : Sort) -> RDet -> RN s t -> VP s ;
    HasFRN   : (s, t : Sort) -> RDet -> FRN s t -> VP s ;
    IsCN     : (s : Sort) -> CN s -> VP s ;                      -- is a CN
    IsAdj    : (s : Sort) -> Adj s -> VP s ;
    IsTerm   : (s : Sort) -> Term s -> VP s ;                    -- is x
    IsRNOf   : (s, t : Sort) -> RN s t -> Term s -> VP t ;       -- is an R of x
    IsCmp    : Cmp -> Term Num -> VP Num ;
    AndVP    : (s : Sort) -> VP s -> VP s -> VP s ;
    AdjCN    : (s : Sort) -> Adj s -> CN s -> CN s ;
    RelVP    : (s : Sort) -> CN s -> VP s -> CN s ;              -- CN that VP
    RelSlash : (s, t : Sort) -> CN t -> NP s -> V2 s t -> CN t ; -- CN that NP V2
    every_Det, a_Det, no_Det, exactly_one_Det, at_most_one_Det, at_least_one_Det, exactly_two_Det : Det ;
    a_RDet, no_RDet, exactly_one_RDet, at_most_one_RDet, at_least_one_RDet, exactly_two_RDet : RDet ;
    at_least_Cmp, at_most_Cmp, greater_Cmp, less_Cmp : Cmp ;
}
