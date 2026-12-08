Require Import skylabs.lang.cpp.cpp.
Require Import skylabs.iris.extra.proofmode.proofmode.
Require Import skylabs.lang.cpp.parser.plugin.cpp2v.
#[local] Open Scope Z_scope.

cpp.prog sumsrc flags "-std=c++20" prog cpp:{{
  extern "C" unsigned spike_sum(const unsigned char *p, unsigned long n) {
    unsigned s = 0;
    for (unsigned long i = 0; i < n; i++) { s += p[i]; }
    return s;
  }
}}.

Definition sum_lookup := Eval vm_compute in (sumsrc.(symbols) !! (Nglobal (Nid "spike_sum"))).

Definition sum_func : Func :=
  Eval vm_compute in
  match sum_lookup with Some (Ofunction f) => f | _ => Build_Func Tvoid nil CC_C Ar_Definite exception_spec.NoThrow nil None end.

Definition sum_list (bs : list Z) : Z := foldr Z.add 0 bs.

Ltac solve_int :=
  apply has_int_type; rewrite /bitsize.bound /bitsize.min_val /bitsize.max_val /=; lia.

Lemma trim32_small x : 0 <= x < 4294967296 -> trim 32 x = x.
Proof. intros. rewrite /trim. apply Z.mod_small. simpl. lia. Qed.

Lemma trim32_idem z : trim 32 (trim 32 z) = trim 32 z.
Proof.
  apply trim32_small. change (trim 32 z) with (z mod 4294967296).
  have := Z.mod_pos_bound z 4294967296. lia.
Qed.

(* Read a local variable held as [a |-> primR ty q v] in hypothesis [H]:
   discharges [wp_operand (Ecast Cl2r (Evar x ty)) Q] down to [Q v 1],
   keeping [H]. *)
Lemma sum_list_snoc l x : sum_list (l ++ [x]) = sum_list l + x.
Proof. induction l as [|a l IH]; rewrite /sum_list /=; first lia. rewrite /sum_list in IH. rewrite IH. lia. Qed.
Lemma trim32_add_l a b : trim 32 (trim 32 a + b) = trim 32 (a + b).
Proof. change (trim 32 ?z) with (z mod 4294967296). by rewrite Zplus_mod_idemp_l. Qed.

Ltac read_prim H :=
  iApply wp_operand_cast_l2r; rewrite wp_glval_lval //;
  iApply wp_lval_var; rewrite /read_decl /=;
  iDestruct (observe (reference_to _ _) with H) as "#Href_"; iFrame "Href_"; iClear "Href_";
  iExists _; iSplit;
  [ iExists _; rewrite _at_initializedR; iDestruct (_at_primR with H) as "(_ & $ & $)" | ].

Section proof.
  Context `{Sigma : cpp_logic} {CU : genv}.

  Lemma valid_trim32 z : has_type_prop (Vint (trim 32 z)) Tuint.
  Proof.
    apply has_int_type. rewrite /bitsize.bound /bitsize.min_val /bitsize.max_val /=.
    change (trim 32 z) with (z mod 4294967296).
    have := Z.mod_pos_bound z 4294967296. lia.
  Qed.

  Definition sum_spec : function_spec :=
    SFunction (cc:=CC_C) Tuint [Tptr (Qconst Tuchar); Tulong] $
    cpp_spec Tuint [Tptr (Qconst Tuchar); Tulong] $
    \with (p : ptr) (q : cQp.t) (bs : list Z)
    \arg "p" (Vptr p)
    \arg "n" (Vint (Z.of_nat (length bs)))
    \prepost p |-> arrayR Tuchar (fun b => ucharR q b) bs
    \post[Vint (trim 32 (sum_list bs))] emp.

  Lemma sum_ok : |-- func_ok sumsrc sum_func sum_spec.
  Proof.
    rewrite /func_ok. iSplit; first by iPureIntro.
    iModIntro. iIntros (Q vals) "H".
    rewrite /sum_spec /=.
    iDestruct "H" as (pp vp pn vn) "(%Hvals & Hpp & Hpn & H)". subst vals.
    iDestruct "H" as (p q bs) "(%Hargs & Harr & HQ)".
    injection Hargs as -> ->.
    iApply wp_func_intro. rewrite /sum_func /=.
    iNext. iApply wp_seq. rewrite wp_block_unfold /wp_block_head /=.
    rewrite wp_decls_eq /=.
    iModIntro. iNext. iIntros (sa).
    cbn. iApply wp_initialize_unqualified_intro_val; [done..|]. cbn.
    iApply wp_operand_cast_integral. iApply wp_operand_int. iSplit.
    { iPureIntro. solve_int. }
    iSplit; first done. iExists (Vint 0). iSplit.
    { iPureIntro. split; [solve_int|done]. }
    iIntros "Hs". rewrite interp_unfold /=.
    iModIntro. iModIntro. iModIntro. iNext. iModIntro.
    rewrite wp_block_unfold /wp_block_head /=.
    iModIntro. iNext. iModIntro.
    iApply wp_for_init. iApply wp_seq.
    rewrite wp_block_unfold /wp_block_head /= wp_decls_eq /=.
    iModIntro. iNext. iIntros (ia).
    cbn. iApply wp_initialize_unqualified_intro_val; [done..|]. cbn.
    iApply wp_operand_cast_integral. iApply wp_operand_int. iSplit.
    { iPureIntro. solve_int. }
    iSplit; first done. iExists (Vint 0). iSplit.
    { iPureIntro. split; [solve_int|done]. }
    iIntros "Hi". rewrite interp_unfold /=.
    iModIntro. iModIntro. iModIntro. iNext. iModIntro.
    rewrite wp_block_unfold /wp_block_head /=.
    iModIntro. iNext. iModIntro.
    lazymatch goal with |- environments.envs_entails _ (wp _ _ _ ?k) => set (K := k) end.
    iRevert "HQ".
    lazymatch goal with |- environments.envs_entails _ (?P -∗ _) => set (HQP := P) end.
    iIntros "HQ".
    rewrite !tptsto_fuzzyR_Vxxx_primR //.
    set (Inv := (∃ i : Z, [| 0 <= i <= Z.of_nat (length bs) |] ∗
                 sa |-> uintR 1$m (trim 32 (sum_list (take (Z.to_nat i) bs))) ∗
                 ia |-> ulongR 1$m i ∗
                 pp |-> primR "unsigned char*" 1$m (Vptr p) ∗
                 pn |-> ulongR 1$m (Z.of_nat (length bs)) ∗
                 p |-> arrayR "unsigned char" (λ b : Z, ucharR q b) bs ∗
                 HQP)%I).
    iAssert Inv with "[Hs Hi Hpp Hpn Harr HQ]" as "HI".
    { iExists 0. rewrite (_ : trim 32 (sum_list (take (Z.to_nat 0) bs)) = 0) //.
      iFrame. iPureIntro. lia. }
    iApply (wp_for_inv _ Inv with "HI").
    clear. iIntros "HI". iDestruct "HI" as (i) "(%Hi & Hs & Hi & Hpp & Hpn & Harr & HQ)".
    rewrite /for_unroll /for_body_unroll /=.
    iApply wp_if. cbn. iNext.
    iApply wp_operand_binop; first done. cbn.
    iDestruct (observe [| has_type_prop _ _ |] with "Hi") as %Hti.
    iDestruct (observe [| has_type_prop _ _ |] with "Hpn") as %Htn.
    (* Both evaluation orders of [i < n] reach the same continuation: name it,
       prove it once as a wand, and discharge each order with two reads. *)
    lazymatch goal with |- environments.envs_entails _ (nd_seq _ _ ?k) => set (Ktest := k) end.
    set (R := (sa |-> uintR 1$m (trim 32 (sum_list (take (Z.to_nat i) bs))) ∗
               ia |-> ulongR 1$m i ∗
               pp |-> primR "unsigned char*" 1$m (Vptr p) ∗
               pn |-> ulongR 1$m (Z.of_nat (length bs)) ∗
               p |-> arrayR "unsigned char" (λ b : Z, ucharR q b) bs ∗
               HQP)%I).
    iAssert (R -∗ Ktest (Vint i, Vint (Z.of_nat (length bs))) (1 >*> 1)%free)%I with "[]" as "Hrest"; last first.
    { rewrite /nd_seq.
      iSplit; [read_prim "Hi"; read_prim "Hpn" | read_prim "Hpn"; read_prim "Hi"].
      all: iApply "Hrest"; iFrame. }
    iIntros "(Hs & Hi & Hpp & Hpn & Harr & HQ)". rewrite /Ktest.
    iExists (Vbool (bool_decide (i < Z.of_nat (length bs)))).
    iSplit.
    { iSplitL ""; [|done]. iLeft. iPureIntro. apply eval_lt; try done. apply _. }
    rewrite /=. iApply interp_intro_seq. do 2 iApply interp_intro_id.
    destruct (bool_decide_reflect (i < Z.of_nat (length bs))) as [Hlt|Hge]; simpl; last first.
    { (* loop exit *)
      iApply wp_break. iNext. rewrite /K /=.
      rewrite wp_block_unfold.
      iModIntro. iNext. iModIntro. iModIntro.
      rewrite /Klabels /= /Kfree /=.
      iApply interp_intro_seq. iApply interp_intro_id. iApply interp_intro_delete.
      iApply anyR_destroy_val_val; first done. cbn.
      iSplitL "Hi"; first by rewrite primR_anyR.
      rewrite wp_block_unfold /wp_block_head /=.
      iModIntro. iNext. iModIntro. iApply wp_return. iIntros (rp). cbn.
      iApply wp_initialize_unqualified_intro_val; [done..|]. cbn.
      read_prim "Hs".
      iIntros "Hrp". iApply interp_intro_id.
      iNext. iModIntro. rewrite /Kfree /=.
      iApply interp_intro_seq. iApply interp_intro_id. iApply interp_intro_delete.
      iApply anyR_destroy_val_val; first done. cbn.
      iSplitL "Hs"; first by rewrite primR_anyR.
      rewrite /Kcleanup /Kat_exit /Kreturn /=.
      iModIntro. iNext. rewrite /HQP.
      assert (take (Z.to_nat i) bs = bs) as -> by (apply take_ge; lia).
      iSpecialize ("HQ" with "[$Harr]"). iApply ("HQ" $! rp).
      iSplitL "Hpp"; first by rewrite primR_anyR.
      iSplitL "Hpn"; first by rewrite primR_anyR.
      iExact "Hrp". }
    (* loop body *)
    iApply wp_seq. rewrite wp_block_unfold /wp_block_head /=.
    iModIntro. iNext. iModIntro. iApply wp_expr. iNext. rewrite /wp_discard /=.
    iApply wp_lval_bop_assign; first done. cbn.
    rewrite /eval2 /evaluation_order.since_cpp17 /=.
    rewrite /wp.WPE.Mmap /wp.WPE.Mseq /wp.WPE.Mbind /=.
    iApply wp_operand_cast_integral. iApply wp_operand_cast_l2r. rewrite wp_glval_lval //.
    iApply wp_lval_subscript; first done. cbn.
    rewrite /eval2 /evaluation_order.since_cpp17 /= /wp_ptr /wp_int /=.
    rewrite /wp.WPE.Mmap /wp.WPE.Mseq /wp.WPE.Mbind /=.
    read_prim "Hpp". iExists p. iSplit; first done. rewrite /wp.WPE.Mmap /=.
    read_prim "Hi". iExists i. iSplit; first done. rewrite /=.
    destruct (lookup_lt_is_Some_2 bs (Z.to_nat i)) as [x Hx]; first lia.
    iAssert (p .[ "unsigned char" ! i ] |-> ucharR q x ∗
             (p .[ "unsigned char" ! i ] |-> ucharR q x -∗
              p |-> arrayR "unsigned char" (λ b : Z, ucharR q b) bs))%I
      with "[Harr]" as "[Hcell Hclose]".
    { rewrite {1}(arrayR_cell _ _ bs (Z.to_nat i) x i) //; last lia.
      rewrite !_at_sep !_at_offsetR.
      iDestruct "Harr" as "(Hpre & #Htp & Hcell & Hpost)". iFrame "Hcell".
      iIntros "Hcell".
      rewrite (arrayR_cell _ _ bs (Z.to_nat i) x i) //; last lia.
      rewrite !_at_sep !_at_offsetR. iFrame "Hpre Htp Hcell Hpost". }
    iDestruct (observe [| has_type_prop _ _ |] with "Hcell") as %Htx.
    iDestruct (observe (reference_to _ _) with "Hcell") as "#Href".
    iSplitR.
    { rewrite (reference_to_erase "const unsigned char").
      first [ iExact "Href" | (cbn; iExact "Href") | (rewrite (reference_to_erase "unsigned char"); iExact "Href") ]. }
    iExists (Vint x). iSplit.
    { iExists q. rewrite _at_initializedR. iDestruct (_at_primR with "Hcell") as "(_ & $ & $)". }
    iSplit; first done. iExists (Vint x). iSplit.
    { iPureIntro. split; first done.
      set (t := type_of _). vm_compute in t. subst t. cbn.
      move: Htx => /has_int_type.
      rewrite /bitsize.bound /bitsize.min_val /bitsize.max_val /= => Hb.
      rewrite trim32_small //. lia. }
    iApply wp_lval_var. rewrite /read_decl /=.
    iDestruct (observe (reference_to _ _) with "Hs") as "#Hrefs". iFrame "Hrefs".
    set (Sm := sum_list (take (Z.to_nat i) bs)).
    iExists (Vint (trim 32 Sm)), (Vint (trim 32 Sm)), (Vint (trim 32 (trim 32 Sm + x))), (Vint (trim 32 (trim 32 Sm + x))).
    iSplit.
    { iSplit.
      { iPureIntro. left. split; first apply valid_trim32. cbn. by rewrite trim32_idem. }
      iSplit; first done.
      iSplit.
      { iLeft. iPureIntro. apply eval_add; [apply valid_trim32| |done|apply valid_trim32].
        move: Htx => /has_int_type.
        rewrite /bitsize.bound /bitsize.min_val /bitsize.max_val /= => Hb.
        apply has_int_type. rewrite /bitsize.bound /bitsize.min_val /bitsize.max_val /=. lia. }
      iSplit; last done.
      iPureIntro. left. split; first apply valid_trim32. cbn. by rewrite trim32_idem. }
    iFrame "Hs". iIntros "Hs".
    iApply interp_intro_seq. iApply interp_intro_id.
    iApply interp_intro_seq. do 2 iApply interp_intro_id.
    rewrite wp_block_unfold. iModIntro. iNext. iModIntro. iModIntro.
    rewrite /Kpost /=.
    iApply wp_operand_postinc. rewrite /post_op /=.
    iApply wp_lval_var. rewrite /read_decl /=.
    iDestruct (observe (reference_to _ _) with "Hi") as "#Hrefi". iFrame "Hrefi".
    iExists (Vint i), (Vint (i + 1)). iSplit.
    { iSplitL ""; [|done]. rewrite /inc_dec_op /=.
      move: (Hti) (Htn) => /has_int_type Hbi /has_int_type Hbn.
      rewrite /bitsize.bound /bitsize.min_val /bitsize.max_val /= in Hbi Hbn.
      have Hsm : trim 64 (i + 1) = i + 1.
      { rewrite /trim. apply Z.mod_small. simpl. lia. }
      have Hsi : trim 64 i = i.
      { rewrite /trim. apply Z.mod_small. simpl. lia. }
      have Hv1 : has_type_prop (Vint (i + 1)) Tulong.
      { apply has_int_type. rewrite /bitsize.bound /bitsize.min_val /bitsize.max_val /=. lia. }
      iExists (Vint i), (Vint (i + 1)). iSplit.
      { iPureIntro. split; first done. cbn. by rewrite Hsi. }
      iSplit.
      { iLeft. iPureIntro. rewrite -{1}Hsm. apply eval_add; [done| |done|by rewrite Hsm].
        apply has_int_type. rewrite /bitsize.bound /bitsize.min_val /bitsize.max_val /=. lia. }
      iPureIntro. split; first done. cbn. by rewrite Hsm. }
    iFrame "Hi". iIntros "Hi". iApply interp_intro_id. iNext.
    iDestruct ("Hclose" with "Hcell") as "Harr".
    rewrite /Inv. iExists (i + 1). iFrame "Hpp Hpn Harr HQ Hi".
    iSplit. { iPureIntro. lia. }
    rewrite (_ : Z.to_nat (i + 1) = S (Z.to_nat i)); last lia.
    rewrite (take_S_r _ _ _ Hx) sum_list_snoc -/Sm trim32_add_l. iFrame "Hs".
  Qed.
  Goal True. idtac "AXIOMS-OF sum_ok". exact Logic.I. Qed.
  Print Assumptions sum_ok.
End proof.
