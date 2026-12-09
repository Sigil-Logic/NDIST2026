/-
The payload properties of the F4 model, proved in Lean for every payload type, every key and tag
type, and every MAC.  Each restates the Cryptol property of the same identifier in
`work/f4/launchbury-cryptol/F4Props.cry`; there SAW proves it at payloads of 1, 2, 16 and 512
octets.  Here it is proved once, for all of them and for 65,464 octets (`p050_at_protocol_size`).

The set (John's choice, 9 Dec 2026) is the properties in which payloads occur: P010, P011, P020,
P021, P022, P050, P051, P052, P053, and the satisfiability checks R004 and R005.
-/
import F4

namespace F4

variable {α K T : Type} [Zero α] [Zero K] [Zero T] [DecidableEq T]
set_option linter.unusedSectionVars false
variable (mac : K → UInt16 → UInt16 → α → T)

def isFail (v : UInt8) : Prop := v = V_DROP ∨ v = V_ABORT
def tagged (op : UInt16) : Prop := op = OP_ADATA ∨ op = OP_AACK
def plain (op : UInt16) : Prop := op = OP_DATA ∨ op = OP_ACK

omit [DecidableEq T] in
/-- A failure is DROP or ABORT, never PASS, and its status is OK (SL-CRY-D010). -/
theorem failure_fails (s : State K) :
    isFail (failure s : Result α K T).verdict ∧ (failure s : Result α K T).status = ST_OK := by
  unfold isFail failure; simp only; split <;> simp

omit [DecidableEq T] in
theorem failure_not_pass (s : State K) : (failure s : Result α K T).verdict ≠ V_PASS := by
  unfold failure; simp only; split <;> decide

-- ------------------------------------------------------------------ wrap: PQT-REQ-401, 402

/-- SL-CRY-P010  PQT-REQ-401: a DATA goes out as ADATA, same block and payload, tagged
MAC(Kdata, be16(block) ‖ payload). -/
theorem p010_wrap_data (s : State K) (p : Packet α T) (hl : live s = true) (hop : p.op = OP_DATA) :
    (wrap mac s p).status = ST_OK ∧
    (wrap mac s p).pkt = { p with op := OP_ADATA, tag := mac s.kdata p.block p.plen p.payload } := by
  simp (config := { decide := true }) [wrap, hl, hop]

/-- SL-CRY-P011  PQT-REQ-402: an ACK goes out as AACK tagged MAC(Kack, be16(block)). -/
theorem p011_wrap_ack (s : State K) (p : Packet α T) (hl : live s = true) (hop : p.op = OP_ACK) :
    (wrap mac s p).status = ST_OK ∧
    (wrap mac s p).pkt = { p with op := OP_AACK, tag := mac s.kack p.block 0 Zero.zero } := by
  simp (config := { decide := true }) [wrap, hl, hop]

-- ------------------------------------------------------------------ unwrap: PQT-REQ-401..403

/-- SL-CRY-P020  PQT-REQ-401, D-F4-2, SC-404.1: an ADATA passes exactly when its tag is
MAC(Kdata, be16(block) ‖ payload); otherwise the call succeeds and the packet is a failure. -/
theorem p020_adata_iff (s : State K) (p : Packet α T) (hl : live s = true) (hop : p.op = OP_ADATA) :
    (unwrap mac s p).status = ST_OK ∧
    (if p.tag = mac s.kdata p.block p.plen p.payload
     then (unwrap mac s p).verdict = V_PASS else isFail (unwrap mac s p).verdict) := by
  by_cases ht : p.tag = mac s.kdata p.block p.plen p.payload <;>
    simp (config := { decide := true }) [unwrap, hl, hop, ht, failure_fails]

/-- SL-CRY-P021  PQT-REQ-402, D-F4-2, SC-404.1: an AACK passes exactly when its tag is
MAC(Kack, be16(block)); otherwise the call succeeds and the packet is a failure. -/
theorem p021_aack_iff (s : State K) (p : Packet α T) (hl : live s = true) (hop : p.op = OP_AACK) :
    (unwrap mac s p).status = ST_OK ∧
    (if p.tag = mac s.kack p.block 0 Zero.zero
     then (unwrap mac s p).verdict = V_PASS else isFail (unwrap mac s p).verdict) := by
  by_cases ht : p.tag = mac s.kack p.block 0 Zero.zero <;>
    simp (config := { decide := true }) [unwrap, hl, hop, ht, failure_fails]

/-- SL-CRY-P022  PQT-REQ-401, 402, 07-c-api §8: what passes is the DATA or ACK inside, with the same
block and payload, the tag excluded. -/
theorem p022_pass_contents (s : State K) (p : Packet α T) (hl : live s = true) (ht : tagged p.op)
    (hv : (unwrap mac s p).verdict = V_PASS) :
    (unwrap mac s p).pkt =
      { p with op := if p.op = OP_ADATA then OP_DATA else OP_ACK, tag := Zero.zero } := by
  rcases ht with hop | hop
  · by_cases ht : p.tag = mac s.kdata p.block p.plen p.payload
    · simp (config := { decide := true }) [unwrap, hl, hop, ht]
    · simp (config := { decide := true }) [unwrap, hl, hop, ht] at hv
      exact absurd hv (failure_not_pass s)
  · by_cases ht : p.tag = mac s.kack p.block 0 Zero.zero
    · simp (config := { decide := true }) [unwrap, hl, hop, ht]
    · simp (config := { decide := true }) [unwrap, hl, hop, ht] at hv
      exact absurd hv (failure_not_pass s)

-- ------------------------------------------------------------------ consequences of A-01

/-- SL-CRY-P050  PQT-SC-401.1: an ADATA altered in payload or block, keeping its original tag, is not
passed.  The hypothesis marked A-01 is SL-CRY-A001. -/
theorem p050_altered_dropped (s : State K) (p : Packet α T) (b' n' : UInt16) (P' : α)
    (hl : live s = true) (hop : p.op = OP_ADATA)
    (htag : p.tag = mac s.kdata p.block p.plen p.payload)
    (ha01 : mac s.kdata b' n' P' ≠ mac s.kdata p.block p.plen p.payload) :
    (unwrap mac s { p with block := b', plen := n', payload := P' }).verdict ≠ V_PASS := by
  have hne : ¬ (p.tag = mac s.kdata b' n' P') := by rw [htag]; exact fun h => ha01 h.symm
  simp (config := { decide := true }) [unwrap, hl, hop, hne, failure_not_pass]

/-- SL-CRY-P051  PQT-SC-402.1, D-F4-3: a tag taken from a real packet of one kind does not verify on
the other kind, in both directions.  The hypotheses are SL-CRY-A001 with A003. -/
theorem p051_key_separation (s : State K) (p : Packet α T) (b n : UInt16) (P : α)
    (hl : live s = true)
    (h1 : mac s.kdata b n P ≠ mac s.kack p.block 0 Zero.zero)
    (h2 : mac s.kack b 0 Zero.zero ≠ mac s.kdata p.block p.plen p.payload) :
    (unwrap mac s { p with op := OP_AACK, tag := mac s.kdata b n P }).verdict ≠ V_PASS ∧
    (unwrap mac s { p with op := OP_ADATA, tag := mac s.kack b 0 Zero.zero }).verdict ≠ V_PASS := by
  refine ⟨?_, ?_⟩ <;> simp (config := { decide := true }) [unwrap, hl, h1, h2, failure_not_pass]

/-- SL-CRY-P052  PQT-REQ-401, 402, and the single-packet case of PQT-REQ-405: with nothing forged,
unwrap undoes wrap.  No hypothesis about the MAC; a plain packet carries no tag (07-c-api §2). -/
theorem p052_round_trip (s : State K) (p : Packet α T) (hl : live s = true)
    (hz : p.tag = Zero.zero) (hp : plain p.op) :
    (unwrap mac s (wrap mac s p).pkt).verdict = V_PASS ∧
    (unwrap mac s (wrap mac s p).pkt).pkt = p := by
  rcases p with ⟨op, block, plen, payload, tag, body⟩
  simp only at hz hp; subst hz
  rcases hp with hop | hop <;> subst hop <;> simp (config := { decide := true }) [wrap, unwrap, hl]

/-- SL-CRY-P053  As P052, across the two ends of a transfer: the sender's and the receiver's
instances share the transfer keys (D-F3-3) but keep separate counts and limits. -/
theorem p053_round_trip_two_ends (snd rcv : State K) (p : Packet α T)
    (hs : live snd = true) (hr : live rcv = true)
    (hkd : snd.kdata = rcv.kdata) (hka : snd.kack = rcv.kack)
    (hz : p.tag = Zero.zero) (hp : plain p.op) :
    (unwrap mac rcv (wrap mac snd p).pkt).verdict = V_PASS ∧
    (unwrap mac rcv (wrap mac snd p).pkt).pkt = p := by
  rcases p with ⟨op, block, plen, payload, tag, body⟩
  simp only at hz hp; subst hz
  rcases hp with hop | hop <;> subst hop <;> simp (config := { decide := true }) [wrap, unwrap, hs, hr, hkd, hka]

-- ------------------------------------------------------------------ the hypotheses can be met

/-- A small instance for the satisfiability checks: payloads, keys and tags are natural numbers,
and the MAC adds the key to the block number. -/
def macN (k : Nat) (b _ : UInt16) (_ : Nat) : Nat := k + b.toNat

def s0 : State Nat := { kdata := 0, kack := 10, maxf := 8, fails := 0, aborted := false, wiped := false }

/-- SL-CRY-R004: the hypotheses of P050 can be met. -/
theorem r004_p050_hyp :
    ∃ (s : State Nat) (p : Packet Nat Nat) (b' n' : UInt16) (P' : Nat),
      live s = true ∧ p.op = OP_ADATA ∧ p.tag = macN s.kdata p.block p.plen p.payload ∧
      macN s.kdata b' n' P' ≠ macN s.kdata p.block p.plen p.payload :=
  ⟨s0, ⟨OP_ADATA, 0, 0, 0, 0, 0⟩, 1, 0, 0, by decide⟩

/-- SL-CRY-R005: the hypotheses of P051 can be met. -/
theorem r005_p051_hyp :
    ∃ (s : State Nat) (p : Packet Nat Nat) (b n : UInt16) (P : Nat),
      live s = true ∧ macN s.kdata b n P ≠ macN s.kack p.block 0 0 ∧
      macN s.kack b 0 0 ≠ macN s.kdata p.block p.plen p.payload :=
  ⟨s0, ⟨OP_DATA, 0, 0, 0, 0, 0⟩, 0, 0, 0, by decide⟩

-- ------------------------------------------------------------------ at the protocol's size

instance : Zero (Vector UInt8 n) := ⟨Vector.replicate n 0⟩

/-- P050 at the protocol's payload, 65,464 octets (PQT_BLKSIZE_RFC_MAX), with 32-octet keys and
tags as in Cryptol: an instance of the theorem above, not a separate proof. -/
theorem p050_at_protocol_size
    (mac : Vector UInt8 32 → UInt16 → UInt16 → Vector UInt8 65464 → Vector UInt8 32)
    (s : State (Vector UInt8 32)) (p : Packet (Vector UInt8 65464) (Vector UInt8 32))
    (b' n' : UInt16) (P' : Vector UInt8 65464)
    (hl : live s = true) (hop : p.op = OP_ADATA)
    (htag : p.tag = mac s.kdata p.block p.plen p.payload)
    (ha01 : mac s.kdata b' n' P' ≠ mac s.kdata p.block p.plen p.payload) :
    (unwrap mac s { p with block := b', plen := n', payload := P' }).verdict ≠ V_PASS :=
  p050_altered_dropped mac s p b' n' P' hl hop htag ha01

end F4
