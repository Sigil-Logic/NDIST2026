# Models, specs and proofs

Sections 3 and 5 were compiled against BRiCk `25a220935` on 2026-12-08 (`examples/spec.v`,
`examples/manual.v`, `examples/loop.v`). Section 4 needs the proprietary automation and is summarised
from upstream's tutorial, unchecked. Section 6 is a proposal for the PQ-TFTP parts, unchecked.

## Contents

1. Vocabulary
2. Representation predicates
3. Specs with the open notations
4. Part A: with the proprietary automation
5. Part B: with only the open parts
6. Shapes the PQ-TFTP parts need
7. Debugging

## 1. Vocabulary

- `mpred`: a separation-logic proposition. `Rep`: a predicate awaiting a location; `p |-> R` applies it.
- `**` separating conjunction, `[| P |]` pure fact, `Exists`/`∃`, `|--` entailment, `emp`.
- `ptr`: abstract pointer with provenance. Paths: `p ,, o` (offset), `p ., "C::f"`, `_field "C::f"`,
  `p .[ ty ! n ]` (array index; `.[ ty ! n ] |-> R` as an offset is `o_sub`), `_global "g"`, `_local ρ "x"`.
- Fractions are `cQp.t`: `1$m` full mutable, `1$c` full const, `(1/2)$c`. Older files do
  `Import cQp_compat` and use bare `Qp`; do not mix the two styles in one file.
- Values: `Vint z`, `Vn n`, `Vbool b`, `Vchar c`, `Vptr p`, `Vref p` (same as `Vptr`), `Vvoid`, `Vundef`.
- Section boilerplate, open style: ``Context `{Sigma : cpp_logic} {CU : genv}.``
  Automation style: ``Context `{Σ : cpp_logic} `{MOD : !source ⊧ σ}.``

## 2. Representation predicates

Primitives: `primR ty q v` (initialised, implies the value is valid at `ty`), `uninitR ty q`,
`anyR ty q` (either). Shorthands: `intR`, `uintR`, `ucharR`, `ulongR`, `size_tR`, `boolR`,
`u8R`…`u64R`, `i8R`…`i64R`, `ptrR<ty> q p`, `refR<ty> q p`. Also `nullR`, `validR`, `svalidR`,
`type_ptrR ty`, `structR "C" q`, `pureR P`, `as_Rep`, and for raw storage `blockR sz q`, `tblockR ty q`.

A struct's predicate is the product of its fields **and `structR`** (which owns padding and identity):

```coq
Definition IntCellR (q : cQp.t) (m : IntCellT) : Rep :=
  _field "IntCell::n" |-> intR q m.(foo_n) ** structR "IntCell" q.
```

Arrays: `arrayR ty (P : X → Rep) (xs : list X)`; it includes one-past-the-end validity and a
`type_ptrR ty` per cell. A byte buffer of known contents:

```coq
p |-> arrayR Tuchar (fun b => ucharR q b) bytes ** [| length bytes = n |]
```

Use `anyR`/`uninitR` cells, not `primR`, for an output buffer the caller has not initialised;
`primR` cannot hold an indeterminate value.

## 3. Specs with the open notations

A `function_spec` is `SFunction ret argtypes (cpp_spec ret argtypes (…clauses…))`. `SFunction` alone
with the clauses fails with "Cannot infer … WithArg": `cpp_spec` is what turns value-level `\arg`
clauses into the pointer-level spec. For an `extern "C"` function give `(cc:=CC_C)`. This one compiles
against the cpp2v AST of `examples/spike.cpp`:

```coq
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
```

Clauses: `\with (x : T)`, `\let x := e`, `\arg "x" (Vint x)`, `\arg{x} "x" (Vint x)` (binds `x` too),
`\args es`, `\this this`, `\require P` (pure), `\pre P`, `\prepost P` (returned unchanged),
`\persist P`, `\post Q`, `\post[r] Q` (return value `r`), `\post{x ..}[r] Q` (existentials; must
come last). Builders: `SFunction`, `SMethod`, `SConstructor`, `SDestructor`.

Integers:

- **A by-value argument needs no validity precondition.** The elaborated spec hands the callee each
  parameter as `tptsto_fuzzyR ty 1$m v`, which the read rule cannot use directly. Turn it into `primR`
  once, at function entry, with `tptsto_fuzzyR_Vxxx_primR` (holds for any `v` that is not `Vundef` or
  `Vraw`); `primR` carries the range fact, and `observe [| has_type_prop _ _ |]` extracts it when
  arithmetic needs the bound. Adding `\require valid<ty> (Vint x)` to the spec is unnecessary and
  only burdens callers.
- Write lengths as `Z.of_nat (length bs)`, not `lengthZ bs`: `lengthZ` is a notation that `lia` does
  not see through and `rewrite /lengthZ` cannot unfold.
- Two validity notations: `valid<ty> v` is the pure `has_type_prop`, for `\require`; `validP<ty> v` is
  the separation-logic `has_type`. `has_type_prop_has_type_noptr` goes from the first to the second for
  non-pointer primitive types.
- Unsigned results are `Vint (trim 32 (x + y))`; drop the `trim` with
  `modulo.useless_trim : 0 ≤ a < 2 ^ bits → a = trim bits a`. Signed arithmetic needs a precondition
  that the result is in range, since overflow is undefined behaviour.

To get at a function in the AST, look it up by name and print it (it is how to learn what there is to prove):

```coq
Definition id_lookup := Eval vm_compute in (idsrc.(symbols) !! (Nglobal (Nid "spike_id"))).
Print id_lookup.   (* Some (Ofunction {| f_return := …; f_params := …; f_cc := CC_C; f_body := Some (Impl …) |}) *)
```

## 4. Part A: with the proprietary automation

Only if `rocq-skylabs-auto-cpp` is installed. Nothing in this section was run for this skill, and its
code is not reproduced here: the worked files are in the tutorial at `skylabsai.github.io/auto-docs`.
The shape, for orientation:

- Spec files import `skylabs.auto.cpp.prelude.spec`, proof files `skylabs.auto.cpp.prelude.proof`.
- `cpp.spec "<signature>" from <tu> as <name> with (<clauses>)` registers a spec, using the clauses of
  section 3. The statement is `Lemma f_ok : verify[tu] f_spec.` and a proof starts with `verify_spec`.
- `verify[tu] spec` finds callee specs from the `cpp.spec` registrations in imported files.
  `verify?[tu]` tolerates missing callee specs: fine while exploring, never in a finished proof.
- Tactics: `go` (main driver), `work` (no stepping through code), `run1`/`step` (one step),
  `wp_if => H`, `wp_while`, `wp_for`, `wp_do_while`, `go using <hint>`. Loop tactics take the invariant
  as a predicate over the local environment, true just before each loop test.
- Hints for your own predicates are derived (`#[only(lazy_unfold)] derive R.` and relatives).

## 5. Part B: with only the open parts

The statement to prove is `func_ok` (`logic/func.v`):

```coq
Definition func_ok `{Σ : cpp_logic, σ : genv} (tu : translation_unit) (f : Func) (spec : function_spec) : mpred :=
  [| type_of_spec spec = type_of_value (Ofunction f) |] **
  □ Forall (Q : ptr -> epred) vals, spec.(fs_spec) vals Q -* wp_func tu f vals Q.
```

with `method_ok`, `ctor_ok`, `dtor_ok` alongside, and `denoteModule tu` giving the code facts for calls.

`examples/manual.v` is a complete proof of

```cpp
extern "C" unsigned spike_id(unsigned x) { return x; }
```

against `\arg "x" (Vint x) \post[Vint x] emp`:

```coq
Lemma id_ok : |-- func_ok idsrc id_func id_spec.
Proof.
  rewrite /func_ok. iSplit; first by iPureIntro.             (* types of spec and function agree *)
  iModIntro. iIntros (Q vals) "H".
  rewrite /id_spec /=.
  iDestruct "H" as (pv v) "(%Hv & Hpv & H)". subst vals.     (* pv: where the parameter lives *)
  iDestruct "H" as (x) "(%Hx & HQ)". injection Hx as ->.
  iEval (rewrite tptsto_fuzzyR_Vxxx_primR //) in "Hpv".      (* parameter as primR: now readable *)
  iApply wp_func_intro. rewrite /id_func /=.                 (* unfold to wp of the body *)
  iNext. iApply wp_seq. rewrite wp_block_unfold /wp_block_head /=.
  iModIntro. iNext. iModIntro. iApply wp_return. iIntros (p). cbn.
  iApply wp_initialize_unqualified_intro_val; [done..|]. cbn.
  iApply wp_operand_cast_l2r. rewrite wp_glval_lval //.      (* the lvalue-to-rvalue read of x *)
  iApply wp_lval_var. rewrite /read_decl /=.
  iDestruct (observe (reference_to _ _) with "Hpv") as "#Href". iFrame "Href".
  iExists (Vint x). iSplit.
  { iExists _. rewrite _at_initializedR.
    iDestruct (_at_primR with "Hpv") as "(_ & $ & $)". }
  iIntros "Hp". rewrite interp_unfold /=.                    (* destroy temporaries: none *)
  iModIntro. iNext. iModIntro. rewrite /Kcleanup /Kat_exit /Kreturn /=.
  iNext. iApply "HQ"; first done. iFrame "Hp".
  by rewrite primR_anyR.                                     (* give the parameter's storage back *)
Qed.
```

What this shows about the manual route:

- It works, and the logic's rules are usable directly. One rule per AST node, plus later-modality and
  update-modality steps (`iNext`, `iModIntro`) between statements.
- The cost is high: about twenty lines for `return x`, and about 180 for the three-line loop below
  (60 lines of proof per line of C++). The lines are regular, though, so a small library of derived
  lemmas or Ltac for "read local", "declare and initialise", "destroy local", "return value" should come
  out of the first few proofs; `read_prim` in `loop.v` is the first. Put it in one file and grow it
  deliberately; that library is the real product of early proofs.
- How each line was found: print the goal with `Show.`, read the head AST node, find its rule in
  `rocq-skylabs-brick/theories/lang/cpp/logic/` (`stmt.v` for statements, `expr.v` for expressions,
  `initializers.v`, `func.v`, `destroy.v`), and use `Search` with two of the predicates involved for the
  glue lemmas (`Search tptsto_fuzzyR anyR.`).
- `Print Assumptions id_ok` lists 103 entries (`examples/id_ok.axioms.txt`): BRiCk's rules and model
  parameters plus Rocq's primitive integers and strings.

Imports for this style:

```coq
Require Import skylabs.lang.cpp.cpp.
Require Import skylabs.iris.extra.proofmode.proofmode.
```

### A loop over a byte buffer

`examples/loop.v` proves, with `Qed` and no admits (checks in about 15 s),

```cpp
extern "C" unsigned spike_sum(const unsigned char *p, unsigned long n) {
  unsigned s = 0;
  for (unsigned long i = 0; i < n; i++) { s += p[i]; }
  return s;
}
```

against the `spike_sum_spec` of section 3. Read the file for the script; what it took, in order:

- **Declarations.** `wp_decls_eq`, `iIntros (addr)`, `wp_initialize_unqualified_intro_val`, then the
  initialiser expression (`wp_operand_cast_integral`, `wp_operand_int`), giving `addr |-> primR …`.
- **Invariant.** A plain `mpred` holding *every* resource the rest of the function needs: the locals,
  the parameters, the array, and the postcondition wand. `wp_for_init`, then
  `iApply (wp_for_inv _ Inv with "HI")`. Name the wand first with `set` so the invariant can mention
  it. Do not call the invariant `I` (clashes with `True`'s constructor), nor any variable `S`.

```coq
set (Inv := (∃ i : Z, [| 0 <= i <= Z.of_nat (length bs) |] ∗
     sa |-> uintR 1$m (trim 32 (sum_list (take (Z.to_nat i) bs))) ∗ ia |-> ulongR 1$m i ∗
     pp |-> primR "unsigned char*" 1$m (Vptr p) ∗ pn |-> ulongR 1$m (Z.of_nat (length bs)) ∗
     p |-> arrayR "unsigned char" (λ b : Z, ucharR q b) bs ∗ HQP)%I).
```

- **Reading a variable** is five lines every time; `Ltac read_prim H` in the file does it.
- **Binary operators** (`i < n`) evaluate their operands in an unspecified order: the goal is `nd_seq`,
  a conjunction of both orders. Prove the continuation once as a wand
  (`iAssert (R -∗ K (v1, v2) free)`), then discharge each order with `read_prim` twice and that wand.
  Otherwise the rest of the proof is duplicated. Then `eval_lt`, and case on `bool_decide`.
- **Loop exit.** `wp_break`, destroy the loop variable (`interp_intro_delete`,
  `anyR_destroy_val_val`, `primR_anyR`), `wp_return`, destroy the remaining local, hand the parameters
  back as `anyR`, apply the postcondition wand. `take_ge` turns the prefix into the whole list.
- **Array read** `p[i]`: `wp_lval_subscript`, then borrow one cell from the `arrayR` as a pair
  "cell ∗ (cell -∗ array)" using `arrayR_cell` in both directions; `reference_to_erase` reconciles the
  `const` on the element type.
- **Compound assignment** `s += …`: `wp_lval_bop_assign`; four values to supply (old, converted,
  sum, converted back) with `conv_int` and `eval_add` side conditions that come down to `trim` facts.
- **`i++`**: `wp_operand_postinc`; `inc_dec_op` unfolds to two `conv_int` and an `eval_add`, needing
  `i + 1` in range, which follows from `i < n` and the bound observed from `n`'s `primR`.
- **Temporaries** are freed through `interp`: peel with `interp_intro_seq`/`interp_intro_id` in the
  shape the free-list has (`1 >*> (1 >*> 1)` needs seq, id, seq, id, id).
- **Arithmetic.** Small lemmas about `trim 32` (`trim32_small`, `trim32_idem`, `trim32_add_l`) and
  `sum_list_snoc`; `has_int_type` moves between `has_type_prop (Vint z) ty` and bounds on `z`.
- `Print Assumptions sum_ok`: 135 entries (`examples/sum_ok.axioms.txt`).

Not yet tried manually: calls (including through a function pointer), struct fields, writes through a
pointer, `Cbitcast`. Try each on a few-line function before meeting it inside a real part, and add the working
proof to `examples/`. Report cost as lines of proof per line of C++, so the price of a whole
part is visible early.

## 6. Shapes the PQ-TFTP parts need

Each is a proposal, not yet compiled; confirm it on a small function first (SKILL.md, Strategy).

- **Model-refinement spec.** The shape is `{state ↦ S} f {state ↦ Model.f S inputs}`:

```coq
\with (S : Model.state) (ev : Model.event)
\arg{m} "m" (Vptr m) \arg{evp} "ev" (Vptr evp)
\pre m |-> xferR 1$m S
\prepost evp |-> eventR q ev
\post{st}[Vint st] m |-> xferR 1$m (Model.step S ev).1 ** [| st = Model.status (Model.step S ev) |]
```

- **Status-dependent postconditions.** One `\post` whose body cases on the returned status, with the ICD's
  rule that a precondition failure leaves the instance unchanged (07-c-api.md §4) as the failure branch.
- **Views** (§5 rule 3): state the returned span as a pointer equation `out_ptr = d .[ Tuchar ! k ]`
  and leave ownership of the bytes with the caller's `arrayR`. No slice predicate.
- **Provider table**: a `Rep` for `pqt_crypto_ops` whose fields hold function pointers, each with a spec
  over abstract `H`, `KDF`, `MAC`, `Verify`, written "if status = 0 then ideal result else unspecified".
- **Wipe** (PQT-SC-311.1): the postcondition gives the key bytes as zeros. It does not show the compiler
  keeps the writes.

## 7. Debugging

- A large stuck `wp` goal is usually blocked by a small side condition further down: a pure fact, a
  validity or `type_ptr` obligation, or a missing `structR`. Look for that before changing the invariant.
- Stuck on `reference_to "C" p` or `type_ptr`: `#[only(type_ptr="C")] derive CR.` (automation), or carry
  `type_ptrR` in the predicate (open).
- The automation ignores named spatial hypotheses. Keep manual Iris steps short (`iFrame`, `iDestruct`)
  and hand control back.
- Do not use plain `induction` inside a proof-mode goal; generalise and prove a separate lemma.
- Step with `run1`/`step`; then `with_log!`, `Set SL Debug`, `Set Typeclasses Debug`. Go back to the last
  clean state and change the approach there rather than patching a messy goal.
- A stuck goal at a construct may be an unsupported feature, not a missing fact: check
  `limits-and-tcb.md` (`__builtin_memcpy` from struct assignment is the likely one in PQ-TFTP code).
- Null cases: prove `nullptr |-> R … |-- False` once per predicate.
