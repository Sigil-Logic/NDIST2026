-- The categories of the domain grammar.  Sort is the ontology's sorts;
-- every other category is indexed by the sorts it is about, so that the
-- abstract syntax's type checker is the domain model's sort checker: a
-- tree that says an epoch is accepted, or calls a direction a mode, does
-- not typecheck.
abstract DomainCat = {
  cat
    S ;                 -- a sentence: a clause, or a binder and its body
    Cl ;                -- a clause
    Sort ;              -- a sort of the ontology
    CN Sort ;           -- a common noun, with its sort
    NP Sort ;           -- a noun phrase: quantified, described, or a term
    Term Sort ;         -- a referring term
    VP Sort ;           -- a verb phrase, by its subject's sort
    V2 Sort Sort ;      -- a transitive verb: subject's sort, object's sort
    V1 Sort ;           -- an intransitive verb
    Adj Sort ;          -- an adjective
    RN Sort Sort ;      -- a relational noun: owner's sort, value's sort
    FRN Sort Sort ;     -- a functional one: the R of x is one thing
    Var Sort ;          -- a variable
    Det ;               -- a determiner of a noun phrase
    RDet ;              -- a determiner after "has"
    Cmp ;               -- a comparison of numbers
}
