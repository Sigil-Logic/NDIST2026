Require Import skylabs.lang.cpp.cpp.
Require Import brick_examples.spike_cpp.
#[local] Open Scope Z_scope.

Section with_Sigma.
  Context `{Sigma : cpp_logic} {CU : genv}.

  Definition sum_list (bs : list Z) : Z := foldr Z.add 0 bs.

  Definition spike_sum_spec : function_spec :=
    SFunction (cc:=CC_C) Tuint [Tptr (Qconst Tuchar); Tulong] $
    cpp_spec Tuint [Tptr (Qconst Tuchar); Tulong] $
    \with (p : ptr) (q : cQp.t) (bs : list Z)
    \arg "p" (Vptr p)
    \arg "n" (Vint (Z.of_nat (length bs)))
    \prepost p |-> arrayR Tuchar (fun b => ucharR q b) bs
    \post[Vint (trim 32 (sum_list bs))] emp.
End with_Sigma.
