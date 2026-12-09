Require Import skylabs.lang.cpp.cpp.
Require Import skylabs.iris.extra.proofmode.proofmode.
Require Import skylabs.lang.cpp.parser.plugin.cpp2v.
#[local] Open Scope Z_scope.

cpp.prog idsrc flags "-std=c++20" prog cpp:{{
  extern "C" unsigned spike_id(unsigned x) { return x; }
}}.

Definition id_lookup := Eval vm_compute in (idsrc.(symbols) !! (Nglobal (Nid "spike_id"))).

Section with_Sigma.
  Context `{Sigma : cpp_logic} {CU : genv}.

  Definition id_spec : function_spec :=
    SFunction (cc:=CC_C) Tuint [Tuint] $
    cpp_spec Tuint [Tuint] $
    \with (x : Z)
    \arg "x" (Vint x)
    \post[Vint x] emp.
End with_Sigma.

Definition id_func : Func :=
  Eval vm_compute in
  match id_lookup with Some (Ofunction f) => f | _ => Build_Func Tvoid nil CC_C Ar_Definite exception_spec.NoThrow nil None end.

Section proof.
  Context `{Sigma : cpp_logic} {CU : genv}.
  Lemma id_ok : |-- func_ok idsrc id_func id_spec.
  Proof.
    rewrite /func_ok. iSplit; first by iPureIntro.
    iModIntro. iIntros (Q vals) "H".
    rewrite /id_spec /=.
    iDestruct "H" as (pv v) "(%Hv & Hpv & H)". subst vals.
    iDestruct "H" as (x) "(%Hx & HQ)". injection Hx as ->.
    iEval (rewrite tptsto_fuzzyR_Vxxx_primR //) in "Hpv".
    iApply wp_func_intro. rewrite /id_func /=.
    iNext. iApply wp_seq. rewrite wp_block_unfold /wp_block_head /=.
    iModIntro. iNext. iModIntro. iApply wp_return. iIntros (p). cbn.
    iApply wp_initialize_unqualified_intro_val; [done..|]. cbn.
    iApply wp_operand_cast_l2r. rewrite wp_glval_lval //.
    iApply wp_lval_var. rewrite /read_decl /=.
    iDestruct (observe (reference_to _ _) with "Hpv") as "#Href". iFrame "Href".
    iExists (Vint x). iSplit.
    { iExists _. rewrite _at_initializedR.
      iDestruct (_at_primR with "Hpv") as "(_ & $ & $)". }
    iIntros "Hp". rewrite interp_unfold /=.
    iModIntro. iNext. iModIntro. rewrite /Kcleanup /Kat_exit /Kreturn /=.
    iNext. iApply "HQ"; first done. iFrame "Hp".
    by rewrite primR_anyR.
  Qed.
  Goal True. idtac "AXIOMS-OF id_ok". exact Logic.I. Qed.
  Print Assumptions id_ok.
End proof.
