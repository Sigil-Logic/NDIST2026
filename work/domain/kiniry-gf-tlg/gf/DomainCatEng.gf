-- The English of the categories.  The controlled language fixes its
-- surface forms exactly, so it is written with strings rather than the
-- Resource Grammar Library: every subject is singular and every verb is
-- in the present tense.
concrete DomainCatEng of DomainCat = open Prelude in {
  param Number = Sg | Pl ;
  lincat
    S, Cl, Sort, Term, NP, Var, Adj, Cmp = {s : Str} ;
    CN, RN, FRN = {s : Number => Str} ;
    VP = {pos : Str ; neg : Str} ;
    V2, V1 = {s : Str ; neg : Str} ;
    Det, RDet = {s : Str ; n : Number} ;
  oper
    mkCN : Str -> Str -> {s : Number => Str} = \sg,pl -> {s = table {Sg => sg ; Pl => pl}} ;
    -- "a" or "an", by the sound the next word begins with: its first
    -- letter, and the initialisms spoken from a consonant's name ("an RRQ")
    artA : Str = pre {"a" ; "an" / strs {"a" ; "e" ; "i" ; "o" ; "u" ; "A" ; "E" ; "I" ; "O" ; "U" ; "RRQ"}} ;
}
