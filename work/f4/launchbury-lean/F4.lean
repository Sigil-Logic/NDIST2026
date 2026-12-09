/-
F4, the per-block integrity layer of PQ-TFTP, restated in Lean from the Cryptol model.

Source: `work/f4/launchbury-cryptol/F4.cry` (Sigil-Logic/NDIST2026 #59, commit af5d418).  Each
definition carries the Cryptol model's identifier (SL-CRY-Dnnn) and follows its text line for line;
README.md, "From Cryptol to Lean", lists the correspondences and the two places the types differ.

The model is generic in three types:
  α  the payload, with only equality and a zero (F4Params.cry's `Payload`);
  K  a key, and T a tag, each with only equality and a zero (Cryptol fixes both as [32][8]);
and in `mac : K → UInt16 → UInt16 → α → T`, which every definition takes as an argument.
A theorem about this model therefore holds for every payload type, every key and tag type, and
every MAC, the Cryptol instantiations (payloads of 1 to 65,464 octets) among them.
-/
namespace F4

-- ---------------------------------------------------------------- opcodes (pqt_codec.h)

abbrev OP_RRQ   : UInt16 := 1
abbrev OP_WRQ   : UInt16 := 2
abbrev OP_DATA  : UInt16 := 3
abbrev OP_ACK   : UInt16 := 4
abbrev OP_ERROR : UInt16 := 5
abbrev OP_OACK  : UInt16 := 6
abbrev OP_ADATA : UInt16 := 0x4144   -- "AD"
abbrev OP_AACK  : UInt16 := 0x4141   -- "AA"

-- ---------------------------------------------------------------- results (pqt_common.h, pqt_integrity.h)

abbrev ST_OK                 : UInt8 := 0
abbrev ST_E_INVALID_ARGUMENT : UInt8 := 1
abbrev ST_E_STATE            : UInt8 := 3

abbrev V_NONE  : UInt8 := 0
abbrev V_PASS  : UInt8 := 1
abbrev V_DROP  : UInt8 := 2
abbrev V_ABORT : UInt8 := 3

-- ---------------------------------------------------------------- packets

/-- SL-CRY-D004: the fields of `pqt_packet` F4 reads; `body` is everything else, opaque. -/
structure Packet (α T : Type) where
  op      : UInt16
  block   : UInt16
  plen    : UInt16
  payload : α
  tag     : T
  body    : UInt64
deriving DecidableEq, Repr

variable {α K T : Type} [Zero α] [Zero K] [Zero T] [DecidableEq T]

/-- An empty output: Cryptol's `noPacket = zero`. -/
def noPacket : Packet α T := ⟨0, 0, 0, Zero.zero, Zero.zero, 0⟩

-- ---------------------------------------------------------------- state

/-- SL-CRY-D007: one F4 instance (one transfer).  `fails` counts drops (D-F4-2). -/
structure State (K : Type) where
  kdata   : K
  kack    : K
  maxf    : UInt8
  fails   : UInt8
  aborted : Bool
  wiped   : Bool
deriving DecidableEq, Repr

structure Result (α K T : Type) where
  st      : State K
  status  : UInt8
  verdict : UInt8
  pkt     : Packet α T
deriving DecidableEq, Repr

def live (s : State K) : Bool := !s.aborted && !s.wiped

def refused (s : State K) : Result α K T :=
  { st := s, status := ST_E_STATE, verdict := V_NONE, pkt := noPacket }

-- ---------------------------------------------------------------- operations

/-- PQT-PAR-07, tolerated authentication failures: a ceiling, reference value 8. -/
def PQT_PAR_07 : UInt8 := 8

/-- SL-CRY-D008: `pqt_integ_init`.  SL-CRY-M001: `auth_failure_max = 0` is refused, and the
refused state holds no keys and takes no calls.  SL-CRY-M002: so is a value above PQT-PAR-07
(a ceiling; 04-product-line.md, Binding). -/
def init (kd ka : K) (m : UInt8) : UInt8 × State K :=
  if m = 0 ∨ m > PQT_PAR_07 then
    (ST_E_INVALID_ARGUMENT,
     { kdata := Zero.zero, kack := Zero.zero, maxf := 0, fails := 0, aborted := false, wiped := true })
  else
    (ST_OK, { kdata := kd, kack := ka, maxf := m, fails := 0, aborted := false, wiped := false })

variable (mac : K → UInt16 → UInt16 → α → T)

/-- SL-CRY-D009: `pqt_integ_wrap` (D-F4-1, PQT-REQ-401, 402). -/
def wrap (s : State K) (p : Packet α T) : Result α K T :=
  let out :=
    if p.op = OP_DATA then { p with op := OP_ADATA, tag := mac s.kdata p.block p.plen p.payload }
    else if p.op = OP_ACK then { p with op := OP_AACK, tag := mac s.kack p.block 0 Zero.zero }
    else p
  if !live s then refused s
  else { st := s, status := ST_OK, verdict := V_NONE, pkt := out }

/-- SL-CRY-D010: one failure (D-F4-2).  `+` wraps, as Cryptol's `[8]` does. -/
def failure (s : State K) : Result α K T :=
  let f := s.fails + 1
  { st := { s with fails := f, aborted := decide (f = s.maxf) }, status := ST_OK,
    verdict := if f = s.maxf then V_ABORT else V_DROP, pkt := noPacket }

/-- SL-CRY-D011: `pqt_integ_unwrap` (D-F4-2, PQT-REQ-401..403). -/
def unwrap (s : State K) (p : Packet α T) : Result α K T :=
  let pass := fun (q : Packet α T) => ({ st := s, status := ST_OK, verdict := V_PASS, pkt := q } : Result α K T)
  if !live s then refused s
  else if p.op = OP_ADATA then
    (if p.tag = mac s.kdata p.block p.plen p.payload
       then pass { p with op := OP_DATA, tag := Zero.zero } else failure s)
  else if p.op = OP_AACK then
    (if p.tag = mac s.kack p.block 0 Zero.zero
       then pass { p with op := OP_ACK, tag := Zero.zero } else failure s)
  else if p.op = OP_DATA ∨ p.op = OP_ACK then failure s
  else pass p

/-- SL-CRY-D012: `pqt_integ_note_malformed` (D-F4-2). -/
def noteMalformed (s : State K) : Result α K T :=
  if !live s then refused s else failure s

/-- SL-CRY-D013: `pqt_integ_wipe` (PQT-REQ-311). -/
def wipe (s : State K) : State K :=
  { s with kdata := Zero.zero, kack := Zero.zero, wiped := true }

end F4
